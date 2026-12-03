// SPDX-License-Identifier: AGPL-3.0-or-later
//! The OPAQUE server role for Naisho (spec §4), with exactly the cipher suite of `@serenity-kit/opaque` 1.x, so the
//! app's client library and this server speak the same protocol. Loaded by the .NET server through P/Invoke.
//!
//! The cipher suite (`DefaultCipherSuite`, `CustomKsf`) and the message handling follow serenity-kit/opaque's
//! `src/lib.rs` (https://github.com/serenity-kit/opaque, MIT licence, Copyright (c) 2023 Naisho GmbH; see
//! THIRD-PARTY-NOTICES.md). Messages cross the boundary as serenity-kit's strings: base64url without
//! padding. The server setup and the login state are raw bytes, kept by the server.
//!
//! The C ABI: every function returns a status (`NAISHO_OK`, `NAISHO_INVALID`, `NAISHO_FAILED`, `NAISHO_PANIC`) and
//! writes its results through out-pointers as buffers that the caller frees with `naisho_free`. No panic crosses
//! the boundary: each entry point runs inside `catch_unwind`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use argon2::{Algorithm, Argon2, ParamsBuilder, Version};
use base64::{engine::general_purpose as b64, Engine as _};
use generic_array::{ArrayLength, GenericArray};
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::errors::InternalError;
use opaque_ke::ksf::Ksf;
use opaque_ke::rand::rngs::OsRng;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, Identifiers, RegistrationRequest,
    RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use zeroize::Zeroize;

// ---- Cipher suite (vendored from serenity-kit/opaque, MIT) ----

pub struct DefaultCipherSuite;

impl CipherSuite for DefaultCipherSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = CustomKsf;
}

/// serenity-kit's Argon2id wrapper: a zero salt of the recommended length, the parameters chosen by the client.
/// The server never runs it (it only appears in the type); the test client does.
#[derive(Default)]
pub struct CustomKsf {
    argon: Argon2<'static>,
}

impl Ksf for CustomKsf {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> std::result::Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        self.argon
            .hash_password_into(&input, &[0; argon2::RECOMMENDED_SALT_LEN], &mut output)
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

impl CustomKsf {
    /// Argon2id with the given cost: serenity-kit's default ("memory-constrained") is `(3, 65536, 4)`.
    pub fn argon2id(t_cost: u32, m_cost: u32, parallelism: u32) -> Option<CustomKsf> {
        let mut builder = ParamsBuilder::default();
        builder.t_cost(t_cost).m_cost(m_cost).p_cost(parallelism);
        let params = builder.build().ok()?;
        Some(CustomKsf {
            argon: Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        })
    }
}

const BASE64: b64::GeneralPurpose = b64::URL_SAFE_NO_PAD;

/// Why a call failed: malformed input, or a well-formed protocol run that did not succeed (wrong password).
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Failed,
}

type Result<T> = std::result::Result<T, Error>;

fn decode(input: &str) -> Result<Vec<u8>> {
    // Every OPAQUE message of this suite is well under 1 KiB; refuse anything larger before decoding.
    if input.len() > 4096 {
        return Err(Error::Invalid);
    }
    BASE64.decode(input).map_err(|_| Error::Invalid)
}

fn no_identifiers() -> Identifiers<'static> {
    Identifiers {
        client: None,
        server: None,
    }
}

// ---- Server role (Rust API, used by the C ABI and the test CLI) ----

pub fn server_setup_new() -> Vec<u8> {
    let setup = ServerSetup::<DefaultCipherSuite>::new(&mut OsRng);
    take_zeroizing(setup.serialize())
}

/// The bytes of a serialised secret as a `Vec`, with the intermediate array wiped: `serialize()` returns it by
/// value, and a plain `to_vec()` would leave that copy of the server setup or the login state behind.
fn take_zeroizing<L: ArrayLength<u8>>(mut bytes: GenericArray<u8, L>) -> Vec<u8> {
    let out = bytes.to_vec();
    bytes.as_mut_slice().zeroize();
    out
}

fn decode_setup(setup: &[u8]) -> Result<ServerSetup<DefaultCipherSuite>> {
    ServerSetup::<DefaultCipherSuite>::deserialize(setup).map_err(|_| Error::Invalid)
}

/// `createServerRegistrationResponse`: the response to a client's registration request for `user_id`.
pub fn registration_response(setup: &[u8], user_id: &[u8], request: &str) -> Result<String> {
    let setup = decode_setup(setup)?;
    let request = RegistrationRequest::<DefaultCipherSuite>::deserialize(&decode(request)?)
        .map_err(|_| Error::Invalid)?;
    let result = ServerRegistration::<DefaultCipherSuite>::start(&setup, request, user_id)
        .map_err(|_| Error::Invalid)?;
    Ok(BASE64.encode(result.message.serialize()))
}

/// Whether `record` (a client's `registrationRecord`) is well formed, so a broken one is refused at registration
/// rather than discovered at the next login.
pub fn record_check(record: &str) -> bool {
    decode(record)
        .ok()
        .and_then(|bytes| RegistrationUpload::<DefaultCipherSuite>::deserialize(&bytes).ok())
        .is_some()
}

/// `startServerLogin`: with `record` None, opaque-ke answers with a dummy record that the client cannot tell apart
/// from a real one with a wrong password. Returns the login response and the server's login state.
pub fn login_start(
    setup: &[u8],
    record: Option<&str>,
    user_id: &[u8],
    request: &str,
) -> Result<(String, Vec<u8>)> {
    let setup = decode_setup(setup)?;
    let record = match record {
        Some(r) => {
            let upload = RegistrationUpload::<DefaultCipherSuite>::deserialize(&decode(r)?)
                .map_err(|_| Error::Invalid)?;
            Some(ServerRegistration::finish(upload))
        }
        None => None,
    };
    let request = CredentialRequest::<DefaultCipherSuite>::deserialize(&decode(request)?)
        .map_err(|_| Error::Invalid)?;
    let params = ServerLoginParameters {
        identifiers: no_identifiers(),
        context: None,
    };
    let result = ServerLogin::start(&mut OsRng, &setup, record, request, user_id, params)
        .map_err(|_| Error::Invalid)?;
    Ok((
        BASE64.encode(result.message.serialize()),
        take_zeroizing(result.state.serialize()),
    ))
}

/// `finishServerLogin`: the session key when the client proved the password, `Error::Failed` otherwise.
pub fn login_finish(state: &[u8], finish: &str) -> Result<Vec<u8>> {
    let state =
        ServerLogin::<DefaultCipherSuite>::deserialize(state).map_err(|_| Error::Invalid)?;
    let finish = CredentialFinalization::<DefaultCipherSuite>::deserialize(&decode(finish)?)
        .map_err(|_| Error::Invalid)?;
    let params = ServerLoginParameters {
        identifiers: no_identifiers(),
        context: None,
    };
    let result = state.finish(finish, params).map_err(|_| Error::Failed)?;
    Ok(result.session_key.to_vec())
}

// ---- Client role (tests only) ----

#[cfg(any(test, feature = "test-client"))]
pub mod client {
    use super::*;
    use opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };

    /// Cheap Argon2id parameters: the server never runs the KSF, so its tests need not pay for it. The interop test
    /// (tests/interop.mjs) uses serenity-kit's own defaults.
    fn ksf() -> CustomKsf {
        CustomKsf::argon2id(1, 1024, 1).expect("valid parameters")
    }

    pub fn registration_start(password: &[u8]) -> Result<(Vec<u8>, String)> {
        let r = ClientRegistration::<DefaultCipherSuite>::start(&mut OsRng, password)
            .map_err(|_| Error::Invalid)?;
        Ok((
            r.state.serialize().to_vec(),
            BASE64.encode(r.message.serialize()),
        ))
    }

    /// Returns the registration record and the export key.
    pub fn registration_finish(
        state: &[u8],
        password: &[u8],
        response: &str,
    ) -> Result<(String, Vec<u8>)> {
        let state = ClientRegistration::<DefaultCipherSuite>::deserialize(state)
            .map_err(|_| Error::Invalid)?;
        let response = RegistrationResponse::<DefaultCipherSuite>::deserialize(&decode(response)?)
            .map_err(|_| Error::Invalid)?;
        let ksf = ksf();
        let params = ClientRegistrationFinishParameters::new(no_identifiers(), Some(&ksf));
        let r = state
            .finish(&mut OsRng, password, response, params)
            .map_err(|_| Error::Failed)?;
        Ok((BASE64.encode(r.message.serialize()), r.export_key.to_vec()))
    }

    pub fn login_start(password: &[u8]) -> Result<(Vec<u8>, String)> {
        let r = ClientLogin::<DefaultCipherSuite>::start(&mut OsRng, password)
            .map_err(|_| Error::Invalid)?;
        Ok((
            r.state.serialize().to_vec(),
            BASE64.encode(r.message.serialize()),
        ))
    }

    /// Returns the finish request and the export key, or `Error::Failed` for a wrong password or a dummy record.
    pub fn login_finish(
        state: &[u8],
        password: &[u8],
        response: &str,
    ) -> Result<(String, Vec<u8>)> {
        let state =
            ClientLogin::<DefaultCipherSuite>::deserialize(state).map_err(|_| Error::Invalid)?;
        let response = CredentialResponse::<DefaultCipherSuite>::deserialize(&decode(response)?)
            .map_err(|_| Error::Invalid)?;
        let ksf = ksf();
        let params = ClientLoginFinishParameters::new(None, no_identifiers(), Some(&ksf));
        let r = state
            .finish(&mut OsRng, password, response, params)
            .map_err(|_| Error::Failed)?;
        Ok((BASE64.encode(r.message.serialize()), r.export_key.to_vec()))
    }
}

// ---- C ABI ----

pub const NAISHO_OK: i32 = 0;
pub const NAISHO_INVALID: i32 = 1;
pub const NAISHO_FAILED: i32 = 2;
pub const NAISHO_PANIC: i32 = 3;

/// Upper bound for any input buffer: nothing in this protocol comes near it.
const MAX_INPUT: usize = 64 * 1024;

unsafe fn input<'a>(ptr: *const u8, len: usize) -> std::result::Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || len > MAX_INPUT {
        return Err(Error::Invalid);
    }
    Ok(std::slice::from_raw_parts(ptr, len))
}

unsafe fn input_str<'a>(ptr: *const u8, len: usize) -> std::result::Result<&'a str, Error> {
    std::str::from_utf8(input(ptr, len)?).map_err(|_| Error::Invalid)
}

unsafe fn output(bytes: Vec<u8>, out: *mut *mut u8, out_len: *mut usize) {
    let boxed = bytes.into_boxed_slice();
    *out_len = boxed.len();
    *out = Box::into_raw(boxed) as *mut u8;
}

fn status(e: Error) -> i32 {
    match e {
        Error::Invalid => NAISHO_INVALID,
        Error::Failed => NAISHO_FAILED,
    }
}

/// Runs `f` with panics caught; out-pointers that are null make the call invalid.
fn guard<F: FnOnce() -> std::result::Result<(), Error>>(outs: &[bool], f: F) -> i32 {
    if outs.iter().any(|null| *null) {
        return NAISHO_INVALID;
    }
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => NAISHO_OK,
        Ok(Err(e)) => status(e),
        Err(_) => NAISHO_PANIC,
    }
}

/// Frees a buffer returned by any `naisho_*` function. Its contents are zeroed first.
///
/// # Safety
/// `ptr` and `len` must be exactly as returned by this library, and each buffer freed once.
#[no_mangle]
pub unsafe extern "C" fn naisho_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut boxed = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
        boxed.zeroize();
    }));
}

/// # Safety
/// Out-pointers must be valid for writes.
#[no_mangle]
pub unsafe extern "C" fn naisho_server_setup_new(out: *mut *mut u8, out_len: *mut usize) -> i32 {
    guard(&[out.is_null(), out_len.is_null()], || {
        output(server_setup_new(), out, out_len);
        Ok(())
    })
}

/// # Safety
/// Input pointers must be valid for their lengths; out-pointers valid for writes.
#[no_mangle]
pub unsafe extern "C" fn naisho_registration_response(
    setup: *const u8,
    setup_len: usize,
    user_id: *const u8,
    user_id_len: usize,
    request: *const u8,
    request_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    guard(&[out.is_null(), out_len.is_null()], || {
        let response = registration_response(
            input(setup, setup_len)?,
            input(user_id, user_id_len)?,
            input_str(request, request_len)?,
        )?;
        output(response.into_bytes(), out, out_len);
        Ok(())
    })
}

/// Returns `NAISHO_OK` for a well-formed registration record, `NAISHO_INVALID` otherwise.
///
/// # Safety
/// Input pointers must be valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn naisho_record_check(record: *const u8, record_len: usize) -> i32 {
    guard(&[], || {
        if record_check(input_str(record, record_len)?) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    })
}

/// `record` may be null (with length 0): the dummy record of a missing slot or an unknown login name.
///
/// # Safety
/// Input pointers must be valid for their lengths; out-pointers valid for writes.
#[no_mangle]
pub unsafe extern "C" fn naisho_login_start(
    setup: *const u8,
    setup_len: usize,
    record: *const u8,
    record_len: usize,
    user_id: *const u8,
    user_id_len: usize,
    request: *const u8,
    request_len: usize,
    response_out: *mut *mut u8,
    response_len: *mut usize,
    state_out: *mut *mut u8,
    state_len: *mut usize,
) -> i32 {
    let nulls = [
        response_out.is_null(),
        response_len.is_null(),
        state_out.is_null(),
        state_len.is_null(),
    ];
    guard(&nulls, || {
        let record = if record.is_null() {
            None
        } else {
            Some(input_str(record, record_len)?)
        };
        let (response, state) = login_start(
            input(setup, setup_len)?,
            record,
            input(user_id, user_id_len)?,
            input_str(request, request_len)?,
        )?;
        output(response.into_bytes(), response_out, response_len);
        output(state, state_out, state_len);
        Ok(())
    })
}

/// `NAISHO_OK` with the session key when the client proved the password; `NAISHO_FAILED` when it did not.
///
/// # Safety
/// Input pointers must be valid for their lengths; out-pointers valid for writes.
#[no_mangle]
pub unsafe extern "C" fn naisho_login_finish(
    state: *const u8,
    state_len: usize,
    finish: *const u8,
    finish_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    guard(&[out.is_null(), out_len.is_null()], || {
        let key = login_finish(input(state, state_len)?, input_str(finish, finish_len)?)?;
        output(key, out, out_len);
        Ok(())
    })
}

#[cfg(feature = "test-client")]
mod client_ffi {
    use super::*;

    /// # Safety
    /// As for the server functions.
    #[no_mangle]
    pub unsafe extern "C" fn naisho_client_registration_start(
        password: *const u8,
        password_len: usize,
        state_out: *mut *mut u8,
        state_len: *mut usize,
        request_out: *mut *mut u8,
        request_len: *mut usize,
    ) -> i32 {
        let nulls = [
            state_out.is_null(),
            state_len.is_null(),
            request_out.is_null(),
            request_len.is_null(),
        ];
        guard(&nulls, || {
            let (state, request) = client::registration_start(input(password, password_len)?)?;
            output(state, state_out, state_len);
            output(request.into_bytes(), request_out, request_len);
            Ok(())
        })
    }

    /// # Safety
    /// As for the server functions.
    #[no_mangle]
    pub unsafe extern "C" fn naisho_client_registration_finish(
        state: *const u8,
        state_len: usize,
        password: *const u8,
        password_len: usize,
        response: *const u8,
        response_len: usize,
        record_out: *mut *mut u8,
        record_len: *mut usize,
        export_out: *mut *mut u8,
        export_len: *mut usize,
    ) -> i32 {
        let nulls = [
            record_out.is_null(),
            record_len.is_null(),
            export_out.is_null(),
            export_len.is_null(),
        ];
        guard(&nulls, || {
            let (record, export) = client::registration_finish(
                input(state, state_len)?,
                input(password, password_len)?,
                input_str(response, response_len)?,
            )?;
            output(record.into_bytes(), record_out, record_len);
            output(export, export_out, export_len);
            Ok(())
        })
    }

    /// # Safety
    /// As for the server functions.
    #[no_mangle]
    pub unsafe extern "C" fn naisho_client_login_start(
        password: *const u8,
        password_len: usize,
        state_out: *mut *mut u8,
        state_len: *mut usize,
        request_out: *mut *mut u8,
        request_len: *mut usize,
    ) -> i32 {
        let nulls = [
            state_out.is_null(),
            state_len.is_null(),
            request_out.is_null(),
            request_len.is_null(),
        ];
        guard(&nulls, || {
            let (state, request) = client::login_start(input(password, password_len)?)?;
            output(state, state_out, state_len);
            output(request.into_bytes(), request_out, request_len);
            Ok(())
        })
    }

    /// # Safety
    /// As for the server functions.
    #[no_mangle]
    pub unsafe extern "C" fn naisho_client_login_finish(
        state: *const u8,
        state_len: usize,
        password: *const u8,
        password_len: usize,
        response: *const u8,
        response_len: usize,
        finish_out: *mut *mut u8,
        finish_len: *mut usize,
        export_out: *mut *mut u8,
        export_len: *mut usize,
    ) -> i32 {
        let nulls = [
            finish_out.is_null(),
            finish_len.is_null(),
            export_out.is_null(),
            export_len.is_null(),
        ];
        guard(&nulls, || {
            let (finish, export) = client::login_finish(
                input(state, state_len)?,
                input(password, password_len)?,
                input_str(response, response_len)?,
            )?;
            output(finish.into_bytes(), finish_out, finish_len);
            output(export, export_out, export_len);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register(setup: &[u8], user: &[u8], password: &[u8]) -> String {
        let (state, request) = client::registration_start(password).unwrap();
        let response = registration_response(setup, user, &request).unwrap();
        let (record, _) = client::registration_finish(&state, password, &response).unwrap();
        assert!(record_check(&record));
        record
    }

    fn login(setup: &[u8], record: Option<&str>, user: &[u8], password: &[u8]) -> bool {
        let (state, request) = client::login_start(password).unwrap();
        let (response, server_state) = login_start(setup, record, user, &request).unwrap();
        match client::login_finish(&state, password, &response) {
            Ok((finish, _)) => login_finish(&server_state, &finish).is_ok(),
            Err(e) => {
                assert_eq!(e, Error::Failed);
                false
            }
        }
    }

    #[test]
    fn take_zeroizing_keeps_the_bytes() {
        let array = GenericArray::<u8, generic_array::typenum::U4>::clone_from_slice(&[1, 2, 3, 4]);
        assert_eq!(take_zeroizing(array), vec![1, 2, 3, 4]);
        let state = login_start(&server_setup_new(), None, b"u", &client::login_start(b"pw").unwrap().1)
            .unwrap()
            .1;
        assert!(ServerLogin::<DefaultCipherSuite>::deserialize(&state).is_ok());
    }

    #[test]
    fn register_and_login() {
        let setup = server_setup_new();
        let record = register(&setup, b"user", b"correct horse");
        assert!(login(&setup, Some(&record), b"user", b"correct horse"));
        assert!(!login(&setup, Some(&record), b"user", b"wrong"));
        assert!(!login(&setup, None, b"user", b"correct horse"));
    }

    #[test]
    fn malformed_input_is_invalid() {
        let setup = server_setup_new();
        assert_eq!(
            registration_response(&setup, b"u", "!!").unwrap_err(),
            Error::Invalid
        );
        assert_eq!(
            registration_response(&[1, 2, 3], b"u", "AAAA").unwrap_err(),
            Error::Invalid
        );
        assert!(!record_check("AAAA"));
        assert_eq!(login_finish(&[0; 10], "AAAA").unwrap_err(), Error::Invalid);
    }

    #[test]
    fn ffi_round_trip_and_free() {
        unsafe {
            let mut ptr = std::ptr::null_mut();
            let mut len = 0usize;
            assert_eq!(naisho_server_setup_new(&mut ptr, &mut len), NAISHO_OK);
            assert!(len > 0);
            naisho_free(ptr, len);
            assert_eq!(
                naisho_server_setup_new(std::ptr::null_mut(), &mut len),
                NAISHO_INVALID
            );
            assert_eq!(naisho_record_check(std::ptr::null(), 5), NAISHO_INVALID);
        }
    }
}
