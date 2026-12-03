// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A thin wasm-bindgen wrapper over OpenMLS for the Naisho client (spec §6). It holds no policy: commits that
// others send are only *staged*; the TypeScript layer inspects the added, removed and updated leaves, validates
// their credentials against its trust state and then merges or discards. All state lives in an in-memory store
// that the caller exports with `save()` and persists encrypted.

use std::collections::HashMap;
use std::io::Read;

use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::{random::OpenMlsRand, OpenMlsProvider};
use serde::Serialize;
use wasm_bindgen::prelude::*;

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const PADDING: usize = 256;
const STATE_MAGIC: &[u8; 6] = b"NMLS1\0";

#[derive(Default)]
struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

// Keys of past epochs are kept for one epoch only: every epoch has its own route, and a route closes with its
// commit, so a client processes all application messages of epoch n before the commit to n+1. The one past epoch
// covers the remaining case (an app message the client itself handles right around its own commit, e.g. after a
// lost ack). Keeping fewer old keys shortens what a seized device can still decrypt (forward secrecy).
const MAX_PAST_EPOCHS: usize = 1;

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .padding_size(PADDING)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(32, 1000))
        .build()
}

fn capabilities() -> Capabilities {
    Capabilities::new(None, Some(&[CIPHERSUITE]), Some(&[ExtensionType::LastResort]), None, None)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .padding_size(PADDING)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(32, 1000))
        .build()
}

pub type Result<T> = std::result::Result<T, String>;

fn err<E: std::fmt::Debug>(context: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{context}: {e:?}")
}

#[derive(Serialize, Clone, Debug)]
pub struct MemberInfo {
    pub index: u32,
    #[serde(with = "serde_bytes")]
    pub credential: Vec<u8>,
    #[serde(rename = "sigKey", with = "serde_bytes")]
    pub sig_key: Vec<u8>,
}

impl MemberInfo {
    fn from_member(m: &Member) -> Self {
        MemberInfo {
            index: m.index.u32(),
            credential: m.credential.serialized_content().to_vec(),
            sig_key: m.signature_key.clone(),
        }
    }
    fn from_leaf(index: u32, leaf: &LeafNode) -> Self {
        MemberInfo {
            index,
            credential: leaf.credential().serialized_content().to_vec(),
            sig_key: leaf.signature_key().as_slice().to_vec(),
        }
    }
}

#[derive(Serialize, Debug)]
pub struct Processed {
    /// app | commit | proposal | own | ignored
    pub kind: &'static str,
    #[serde(rename = "groupId", with = "serde_bytes")]
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub sender: Option<MemberInfo>,
    #[serde(with = "serde_bytes")]
    pub plaintext: Option<Vec<u8>>,
    /// Leaves the commit adds (index 0: the final index is only known after merging).
    pub added: Vec<MemberInfo>,
    pub removed: Vec<MemberInfo>,
    /// Indices of removed leaves that proposed their own removal (a member leaving), as opposed to being removed by
    /// someone else; the TypeScript layer lets only group admins remove others (0.2.0 spec §3).
    pub left: Vec<u32>,
    /// Leaves whose content the commit replaces (update proposals and the committer's path).
    pub updated: Vec<MemberInfo>,
    #[serde(rename = "selfRemoved")]
    pub self_removed: bool,
    pub staged: bool,
}

#[derive(Serialize, Debug)]
pub struct CommitOut {
    #[serde(with = "serde_bytes")]
    pub commit: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub welcome: Option<Vec<u8>>,
}

#[derive(Serialize, Debug)]
pub struct WelcomeInfo {
    #[serde(rename = "groupId", with = "serde_bytes")]
    pub group_id: Vec<u8>,
    pub members: Vec<MemberInfo>,
    pub sender: u32,
}

/// The Rust-side client; `MlsClient` exposes it to JavaScript.
pub struct Client {
    provider: Provider,
    signer: SignatureKeyPair,
    credential: Option<Vec<u8>>,
    staged: HashMap<Vec<u8>, StagedCommit>,
    welcomes: HashMap<Vec<u8>, StagedWelcome>,
}

impl Client {
    pub fn generate() -> Result<Self> {
        let provider = Provider::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(err("signer"))?;
        signer.store(provider.storage()).map_err(err("store signer"))?;
        Ok(Client { provider, signer, credential: None, staged: HashMap::new(), welcomes: HashMap::new() })
    }

    pub fn load(state: &[u8]) -> Result<Self> {
        let mut r = state;
        let mut magic = [0u8; 6];
        r.read_exact(&mut magic).map_err(err("state"))?;
        if &magic != STATE_MAGIC {
            return Err("state: bad magic".into());
        }
        let public = read_chunk(&mut r)?;
        let has_credential = read_u32(&mut r)?;
        let credential = if has_credential == 1 { Some(read_chunk(&mut r)?) } else { None };
        let count = read_u32(&mut r)?;
        let provider = Provider::default();
        {
            let mut values = provider.storage.values.write().map_err(|_| "state: lock".to_string())?;
            for _ in 0..count {
                let k = read_chunk(&mut r)?;
                let v = read_chunk(&mut r)?;
                values.insert(k, v);
            }
        }
        if !r.is_empty() {
            return Err("state: trailing bytes".into());
        }
        let signer = SignatureKeyPair::read(provider.storage(), &public, CIPHERSUITE.signature_algorithm())
            .ok_or("state: signer missing")?;
        Ok(Client { provider, signer, credential, staged: HashMap::new(), welcomes: HashMap::new() })
    }

    pub fn save(&self) -> Result<Vec<u8>> {
        let values = self.provider.storage.values.read().map_err(|_| "state: lock".to_string())?;
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(STATE_MAGIC);
        write_chunk(&mut out, self.signer.public());
        match &self.credential {
            Some(c) => {
                out.extend_from_slice(&1u32.to_be_bytes());
                write_chunk(&mut out, c);
            }
            None => out.extend_from_slice(&0u32.to_be_bytes()),
        }
        // Sorted, so the same state always serialises to the same bytes.
        let mut entries: Vec<_> = values.iter().collect();
        entries.sort();
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (k, v) in entries {
            write_chunk(&mut out, k);
            write_chunk(&mut out, v);
        }
        Ok(out)
    }

    pub fn signature_public_key(&self) -> Vec<u8> {
        self.signer.public().to_vec()
    }

    pub fn set_credential(&mut self, credential: Vec<u8>) -> Result<()> {
        if credential.is_empty() {
            return Err("credential: empty".into());
        }
        self.credential = Some(credential);
        Ok(())
    }

    fn credential_with_key(&self) -> Result<CredentialWithKey> {
        let identity = self.credential.clone().ok_or("credential: not set")?;
        Ok(CredentialWithKey {
            credential: BasicCredential::new(identity).into(),
            signature_key: self.signer.public().into(),
        })
    }

    pub fn key_packages(&self, n: u32, last_resort: bool) -> Result<Vec<Vec<u8>>> {
        let cwk = self.credential_with_key()?;
        let mut out = Vec::new();
        let total = n + u32::from(last_resort);
        for i in 0..total {
            let mut builder = KeyPackage::builder().leaf_node_capabilities(capabilities());
            if last_resort && i == n {
                builder = builder.mark_as_last_resort();
            }
            let bundle = builder
                .build(CIPHERSUITE, &self.provider, &self.signer, cwk.clone())
                .map_err(err("key package"))?;
            out.push(bundle.key_package().tls_serialize_detached().map_err(err("key package"))?);
        }
        Ok(out)
    }

    /// Validates a KeyPackage and returns its leaf credential and signature key, so the caller can check whose it is
    /// before adding it.
    pub fn key_package_info(&self, key_package: &[u8]) -> Result<MemberInfo> {
        let kp = validate_key_package(&self.provider, key_package)?;
        Ok(MemberInfo::from_leaf(0, kp.leaf_node()))
    }

    fn group(&self, group_id: &[u8]) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group_id))
            .map_err(err("group load"))?
            .ok_or_else(|| "group: unknown".to_string())
    }

    pub fn create_group(&self) -> Result<Vec<u8>> {
        let id = self.provider.rand().random_vec(32).map_err(err("random"))?;
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &create_config(),
            GroupId::from_slice(&id),
            self.credential_with_key()?,
        )
        .map_err(err("group create"))?;
        Ok(id)
    }

    pub fn add_members(&self, group_id: &[u8], key_packages: &[Vec<u8>]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let mut kps = Vec::with_capacity(key_packages.len());
        for kp in key_packages {
            kps.push(validate_key_package(&self.provider, kp)?);
        }
        let (commit, welcome, _) = group.add_members(&self.provider, &self.signer, &kps).map_err(err("add"))?;
        Ok(CommitOut { commit: to_bytes(&commit)?, welcome: Some(to_bytes(&welcome)?) })
    }

    pub fn remove_members(&self, group_id: &[u8], leaves: &[u32]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let idx: Vec<_> = leaves.iter().map(|&i| LeafNodeIndex::new(i)).collect();
        let (commit, welcome, _) = group.remove_members(&self.provider, &self.signer, &idx).map_err(err("remove"))?;
        Ok(CommitOut { commit: to_bytes(&commit)?, welcome: welcome.map(|w| to_bytes(&w)).transpose()? })
    }

    /// Removes some leaves and adds new members in one commit (a restored account's devices, 0.2.0 spec §5): the
    /// account is never out of the group in between.
    pub fn replace_members(&self, group_id: &[u8], leaves: &[u32], key_packages: &[Vec<u8>]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let mut kps = Vec::with_capacity(key_packages.len());
        for kp in key_packages {
            kps.push(validate_key_package(&self.provider, kp)?);
        }
        if kps.is_empty() {
            return Err("replace: no key packages".to_string());
        }
        let idx: Vec<_> = leaves.iter().map(|&i| LeafNodeIndex::new(i)).collect();
        let bundle = group
            .commit_builder()
            .propose_removals(idx)
            .propose_adds(kps)
            .load_psks(self.provider.storage())
            .map_err(err("replace"))?
            .build(self.provider.rand(), self.provider.crypto(), &self.signer, |_| true)
            .map_err(err("replace"))?
            .stage_commit(&self.provider)
            .map_err(err("replace"))?;
        let welcome = bundle.to_welcome_msg();
        let (commit, _, _) = bundle.into_contents();
        Ok(CommitOut { commit: to_bytes(&commit)?, welcome: welcome.map(|w| to_bytes(&w)).transpose()? })
    }

    pub fn self_update(&self, group_id: &[u8]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let bundle = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(err("self update"))?;
        Ok(CommitOut { commit: to_bytes(bundle.commit())?, welcome: None })
    }

    /// Commits the proposals received earlier (self-removals of leaving members).
    pub fn commit_pending(&self, group_id: &[u8]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let (commit, welcome, _) =
            group.commit_to_pending_proposals(&self.provider, &self.signer).map_err(err("commit pending"))?;
        Ok(CommitOut { commit: to_bytes(&commit)?, welcome: welcome.map(|w| to_bytes(&w)).transpose()? })
    }

    pub fn leave_proposal(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        let mut group = self.group(group_id)?;
        let msg = group.leave_group(&self.provider, &self.signer).map_err(err("leave"))?;
        to_bytes(&msg)
    }

    pub fn merge_pending(&self, group_id: &[u8]) -> Result<()> {
        let mut group = self.group(group_id)?;
        group.merge_pending_commit(&self.provider).map_err(err("merge pending"))
    }

    pub fn clear_pending(&self, group_id: &[u8]) -> Result<()> {
        let mut group = self.group(group_id)?;
        group.clear_pending_commit(self.provider.storage()).map_err(err("clear pending"))
    }

    pub fn encrypt(&self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut group = self.group(group_id)?;
        let msg = group.create_message(&self.provider, &self.signer, plaintext).map_err(err("encrypt"))?;
        to_bytes(&msg)
    }

    pub fn process(&mut self, message: &[u8]) -> Result<Processed> {
        let msg = MlsMessageIn::tls_deserialize_exact(message).map_err(err("message decode"))?;
        let protocol = msg.try_into_protocol_message().map_err(err("not a protocol message"))?;
        if !matches!(protocol, ProtocolMessage::PrivateMessage(_)) {
            return Err("message: not a PrivateMessage".into());
        }
        let group_id = protocol.group_id().as_slice().to_vec();
        if self.staged.contains_key(&group_id) {
            return Err("group: a staged commit awaits merge or discard".into());
        }
        let mut group = self.group(&group_id)?;
        let processed = group.process_message(&self.provider, protocol).map_err(err("process"))?;
        let epoch = processed.epoch().as_u64();
        let sender = match processed.sender() {
            Sender::Member(leaf) => group.member_at(*leaf).map(|m| MemberInfo::from_member(&m)),
            _ => None,
        };
        let mut out = Processed {
            kind: "ignored",
            group_id: group_id.clone(),
            epoch,
            sender,
            plaintext: None,
            added: vec![],
            removed: vec![],
            left: vec![],
            updated: vec![],
            self_removed: false,
            staged: false,
        };
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                out.kind = "app";
                out.plaintext = Some(app.into_bytes());
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                // Only self-removals (a member leaving) are kept; anything else must come inside a commit.
                let keep = match (proposal.proposal(), proposal.sender()) {
                    (Proposal::Remove(r), Sender::Member(s)) => r.removed() == *s,
                    _ => false,
                };
                if keep {
                    if let Some(m) = group.member_at(match proposal.sender() {
                        Sender::Member(s) => *s,
                        _ => unreachable!(),
                    }) {
                        out.removed.push(MemberInfo::from_member(&m));
                    }
                    group.store_pending_proposal(self.provider.storage(), *proposal).map_err(err("store proposal"))?;
                    out.kind = "proposal";
                }
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                out.kind = "commit";
                out.staged = true;
                for add in staged.add_proposals() {
                    out.added.push(MemberInfo::from_leaf(0, add.add_proposal().key_package().leaf_node()));
                }
                for rem in staged.remove_proposals() {
                    let removed = rem.remove_proposal().removed();
                    if let Some(m) = group.member_at(removed) {
                        out.removed.push(MemberInfo::from_member(&m));
                    }
                    if let Sender::Member(s) = rem.sender() {
                        if *s == removed {
                            out.left.push(removed.u32());
                        }
                    }
                }
                for upd in staged.update_proposals() {
                    if let Sender::Member(s) = upd.sender() {
                        out.updated.push(MemberInfo::from_leaf(s.u32(), upd.update_proposal().leaf_node()));
                    }
                }
                if let (Some(leaf), Some(s)) = (staged.update_path_leaf_node(), out.sender.as_ref()) {
                    out.updated.push(MemberInfo::from_leaf(s.index, leaf));
                }
                out.self_removed = staged.self_removed();
                self.staged.insert(group_id, *staged);
            }
            ProcessedMessageContent::OwnPrivateMessage | ProcessedMessageContent::OwnPendingCommit => {
                out.kind = "own";
            }
            _ => {}
        }
        Ok(out)
    }

    pub fn merge_staged(&mut self, group_id: &[u8]) -> Result<()> {
        let staged = self.staged.remove(group_id).ok_or("no staged commit")?;
        let mut group = self.group(group_id)?;
        group.merge_staged_commit(&self.provider, staged).map_err(err("merge staged"))
    }

    pub fn discard_staged(&mut self, group_id: &[u8]) -> bool {
        self.staged.remove(group_id).is_some()
    }

    /// Opens a Welcome without joining yet; the caller validates the members and then accepts or rejects.
    pub fn stage_welcome(&mut self, welcome: &[u8]) -> Result<WelcomeInfo> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(err("welcome decode"))?;
        let welcome = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err("welcome: not a Welcome".into()),
        };
        if welcome.ciphersuite() != CIPHERSUITE {
            return Err("welcome: wrong ciphersuite".into());
        }
        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None).map_err(err("welcome"))?;
        let group_id = staged.group_context().group_id().as_slice().to_vec();
        if MlsGroup::load(self.provider.storage(), &GroupId::from_slice(&group_id)).map_err(err("group load"))?.is_some() {
            return Err("welcome: group already joined".into());
        }
        let info = WelcomeInfo {
            group_id: group_id.clone(),
            members: staged.members().map(|m| MemberInfo::from_member(&m)).collect(),
            sender: staged.welcome_sender_index().u32(),
        };
        self.welcomes.insert(group_id, staged);
        Ok(info)
    }

    pub fn accept_welcome(&mut self, group_id: &[u8]) -> Result<()> {
        let staged = self.welcomes.remove(group_id).ok_or("no staged welcome")?;
        staged.into_group(&self.provider).map_err(err("join"))?;
        Ok(())
    }

    pub fn reject_welcome(&mut self, group_id: &[u8]) -> bool {
        self.welcomes.remove(group_id).is_some()
    }

    pub fn delete_group(&mut self, group_id: &[u8]) -> Result<()> {
        self.staged.remove(group_id);
        let mut group = self.group(group_id)?;
        group.delete(self.provider.storage()).map_err(err("delete"))
    }

    pub fn export_secret(&self, group_id: &[u8], label: &str, context: &[u8], len: usize) -> Result<Vec<u8>> {
        let group = self.group(group_id)?;
        group.export_secret(self.provider.crypto(), label, context, len).map_err(err("export"))
    }

    pub fn epoch(&self, group_id: &[u8]) -> Result<u64> {
        Ok(self.group(group_id)?.epoch().as_u64())
    }

    pub fn is_active(&self, group_id: &[u8]) -> Result<bool> {
        Ok(self.group(group_id)?.is_active())
    }

    pub fn own_index(&self, group_id: &[u8]) -> Result<u32> {
        Ok(self.group(group_id)?.own_leaf_index().u32())
    }

    pub fn members(&self, group_id: &[u8]) -> Result<Vec<MemberInfo>> {
        Ok(self.group(group_id)?.members().map(|m| MemberInfo::from_member(&m)).collect())
    }
}

fn validate_key_package(provider: &Provider, bytes: &[u8]) -> Result<KeyPackage> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(err("key package decode"))?;
    let kp = kp_in.validate(provider.crypto(), ProtocolVersion::Mls10).map_err(err("key package invalid"))?;
    if kp.ciphersuite() != CIPHERSUITE {
        return Err("key package: wrong ciphersuite".into());
    }
    Ok(kp)
}

fn to_bytes(m: &MlsMessageOut) -> Result<Vec<u8>> {
    m.tls_serialize_detached().map_err(err("encode"))
}

fn write_chunk(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn read_u32(r: &mut &[u8]) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).map_err(err("state"))?;
    Ok(u32::from_be_bytes(b))
}

fn read_chunk(r: &mut &[u8]) -> Result<Vec<u8>> {
    let len = read_u32(r)? as usize;
    if len > r.len() {
        return Err("state: truncated".into());
    }
    let (head, tail) = r.split_at(len);
    *r = tail;
    Ok(head.to_vec())
}

// ---- JavaScript surface ----

fn js_err(e: String) -> JsError {
    JsError::new(&e)
}

fn to_js<T: Serialize>(v: &T) -> std::result::Result<JsValue, JsError> {
    let s = serde_wasm_bindgen::Serializer::new().serialize_large_number_types_as_bigints(false);
    v.serialize(&s).map_err(|e| JsError::new(&e.to_string()))
}

fn bytes_list(v: Vec<Vec<u8>>) -> js_sys::Array {
    v.into_iter().map(|b| JsValue::from(js_sys::Uint8Array::from(b.as_slice()))).collect()
}

fn from_bytes_list(a: &js_sys::Array) -> std::result::Result<Vec<Vec<u8>>, JsError> {
    a.iter()
        .map(|v| v.dyn_into::<js_sys::Uint8Array>().map(|u| u.to_vec()).map_err(|_| JsError::new("expected Uint8Array")))
        .collect()
}

#[wasm_bindgen]
pub struct MlsClient {
    inner: Client,
}

#[wasm_bindgen]
impl MlsClient {
    /// A new client with a fresh Ed25519 signature key; set the credential before making key packages or groups.
    pub fn generate() -> std::result::Result<MlsClient, JsError> {
        Ok(MlsClient { inner: Client::generate().map_err(js_err)? })
    }

    pub fn load(state: &[u8]) -> std::result::Result<MlsClient, JsError> {
        Ok(MlsClient { inner: Client::load(state).map_err(js_err)? })
    }

    pub fn save(&self) -> std::result::Result<Vec<u8>, JsError> {
        self.inner.save().map_err(js_err)
    }

    #[wasm_bindgen(js_name = signaturePublicKey)]
    pub fn signature_public_key(&self) -> Vec<u8> {
        self.inner.signature_public_key()
    }

    #[wasm_bindgen(js_name = setCredential)]
    pub fn set_credential(&mut self, credential: Vec<u8>) -> std::result::Result<(), JsError> {
        self.inner.set_credential(credential).map_err(js_err)
    }

    #[wasm_bindgen(js_name = keyPackages)]
    pub fn key_packages(&self, n: u32, last_resort: bool) -> std::result::Result<js_sys::Array, JsError> {
        Ok(bytes_list(self.inner.key_packages(n, last_resort).map_err(js_err)?))
    }

    #[wasm_bindgen(js_name = keyPackageInfo)]
    pub fn key_package_info(&self, key_package: &[u8]) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.key_package_info(key_package).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = createGroup)]
    pub fn create_group(&self) -> std::result::Result<Vec<u8>, JsError> {
        self.inner.create_group().map_err(js_err)
    }

    #[wasm_bindgen(js_name = addMembers)]
    pub fn add_members(&self, group_id: &[u8], key_packages: js_sys::Array) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.add_members(group_id, &from_bytes_list(&key_packages)?).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = removeMembers)]
    pub fn remove_members(&self, group_id: &[u8], leaves: Vec<u32>) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.remove_members(group_id, &leaves).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = replaceMembers)]
    pub fn replace_members(&self, group_id: &[u8], leaves: Vec<u32>, key_packages: js_sys::Array) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.replace_members(group_id, &leaves, &from_bytes_list(&key_packages)?).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = selfUpdate)]
    pub fn self_update(&self, group_id: &[u8]) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.self_update(group_id).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = commitPending)]
    pub fn commit_pending(&self, group_id: &[u8]) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.commit_pending(group_id).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = leaveProposal)]
    pub fn leave_proposal(&self, group_id: &[u8]) -> std::result::Result<Vec<u8>, JsError> {
        self.inner.leave_proposal(group_id).map_err(js_err)
    }

    /// Our own commit was accepted by the delivery service.
    #[wasm_bindgen(js_name = mergePending)]
    pub fn merge_pending(&self, group_id: &[u8]) -> std::result::Result<(), JsError> {
        self.inner.merge_pending(group_id).map_err(js_err)
    }

    /// Our own commit was refused (another commit won the epoch).
    #[wasm_bindgen(js_name = clearPending)]
    pub fn clear_pending(&self, group_id: &[u8]) -> std::result::Result<(), JsError> {
        self.inner.clear_pending(group_id).map_err(js_err)
    }

    pub fn encrypt(&self, group_id: &[u8], plaintext: &[u8]) -> std::result::Result<Vec<u8>, JsError> {
        self.inner.encrypt(group_id, plaintext).map_err(js_err)
    }

    #[wasm_bindgen(js_name = processMessage)]
    pub fn process_message(&mut self, message: &[u8]) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.process(message).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = mergeStaged)]
    pub fn merge_staged(&mut self, group_id: &[u8]) -> std::result::Result<(), JsError> {
        self.inner.merge_staged(group_id).map_err(js_err)
    }

    #[wasm_bindgen(js_name = discardStaged)]
    pub fn discard_staged(&mut self, group_id: &[u8]) -> bool {
        self.inner.discard_staged(group_id)
    }

    #[wasm_bindgen(js_name = stageWelcome)]
    pub fn stage_welcome(&mut self, welcome: &[u8]) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.stage_welcome(welcome).map_err(js_err)?)
    }

    #[wasm_bindgen(js_name = acceptWelcome)]
    pub fn accept_welcome(&mut self, group_id: &[u8]) -> std::result::Result<(), JsError> {
        self.inner.accept_welcome(group_id).map_err(js_err)
    }

    #[wasm_bindgen(js_name = rejectWelcome)]
    pub fn reject_welcome(&mut self, group_id: &[u8]) -> bool {
        self.inner.reject_welcome(group_id)
    }

    #[wasm_bindgen(js_name = deleteGroup)]
    pub fn delete_group(&mut self, group_id: &[u8]) -> std::result::Result<(), JsError> {
        self.inner.delete_group(group_id).map_err(js_err)
    }

    #[wasm_bindgen(js_name = exportSecret)]
    pub fn export_secret(&self, group_id: &[u8], label: &str, context: &[u8], len: usize) -> std::result::Result<Vec<u8>, JsError> {
        self.inner.export_secret(group_id, label, context, len).map_err(js_err)
    }

    pub fn epoch(&self, group_id: &[u8]) -> std::result::Result<f64, JsError> {
        Ok(self.inner.epoch(group_id).map_err(js_err)? as f64)
    }

    #[wasm_bindgen(js_name = isActive)]
    pub fn is_active(&self, group_id: &[u8]) -> std::result::Result<bool, JsError> {
        self.inner.is_active(group_id).map_err(js_err)
    }

    #[wasm_bindgen(js_name = ownIndex)]
    pub fn own_index(&self, group_id: &[u8]) -> std::result::Result<u32, JsError> {
        self.inner.own_index(group_id).map_err(js_err)
    }

    pub fn members(&self, group_id: &[u8]) -> std::result::Result<JsValue, JsError> {
        to_js(&self.inner.members(group_id).map_err(js_err)?)
    }
}

#[cfg(test)]
mod tests;
