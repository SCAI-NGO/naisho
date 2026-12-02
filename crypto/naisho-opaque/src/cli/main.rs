// SPDX-License-Identifier: AGPL-3.0-or-later
//! The server role on stdin/stdout for the interop test (tests/interop.mjs): one JSON request per line, one JSON
//! answer per line. Binary values (server setup, login state) travel as base64url, like the OPAQUE messages.
//! A test tool only: the server loads the library, never this binary.

use std::io::{BufRead, Write};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use naisho_opaque::{
    login_finish, login_start, record_check, registration_response, server_setup_new,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    CreateSetup,
    RegistrationResponse {
        setup: String,
        #[serde(rename = "userIdentifier")]
        user_identifier: String,
        #[serde(rename = "registrationRequest")]
        registration_request: String,
    },
    RecordCheck {
        record: String,
    },
    LoginStart {
        setup: String,
        record: Option<String>,
        #[serde(rename = "userIdentifier")]
        user_identifier: String,
        #[serde(rename = "startLoginRequest")]
        start_login_request: String,
    },
    LoginFinish {
        state: String,
        #[serde(rename = "finishLoginRequest")]
        finish_login_request: String,
    },
}

fn bytes(s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s).map_err(|_| "base64".to_string())
}

fn handle(request: Request) -> Result<Value, String> {
    let err = |e: naisho_opaque::Error| format!("{e:?}");
    Ok(match request {
        Request::CreateSetup => json!({ "setup": B64.encode(server_setup_new()) }),
        Request::RegistrationResponse {
            setup,
            user_identifier,
            registration_request,
        } => {
            let r = registration_response(
                &bytes(&setup)?,
                user_identifier.as_bytes(),
                &registration_request,
            )
            .map_err(err)?;
            json!({ "registrationResponse": r })
        }
        Request::RecordCheck { record } => json!({ "valid": record_check(&record) }),
        Request::LoginStart {
            setup,
            record,
            user_identifier,
            start_login_request,
        } => {
            let (response, state) = login_start(
                &bytes(&setup)?,
                record.as_deref(),
                user_identifier.as_bytes(),
                &start_login_request,
            )
            .map_err(err)?;
            json!({ "loginResponse": response, "state": B64.encode(state) })
        }
        Request::LoginFinish {
            state,
            finish_login_request,
        } => match login_finish(&bytes(&state)?, &finish_login_request) {
            Ok(key) => json!({ "ok": true, "sessionKey": B64.encode(key) }),
            Err(naisho_opaque::Error::Failed) => json!({ "ok": false }),
            Err(e) => return Err(err(e)),
        },
    })
}

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Request>(&line) {
            Ok(request) => handle(request).unwrap_or_else(|e| json!({ "error": e })),
            Err(e) => json!({ "error": e.to_string() }),
        };
        if writeln!(stdout, "{answer}")
            .and_then(|_| stdout.flush())
            .is_err()
        {
            break;
        }
    }
}
