//! Encrypted storage of conversations, files, settings and skills (§22.9.5)
//! and its synchronisation (§22.10).
//!
//! The decrypted JSON of an object is kept as a map: members this version
//! does not know stay in place when the object is written again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rmpv::Value as Pack;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use super::keys::{self, Key, MasterKeyRecord, MasterKeys, Purpose, associated, eligibility};
use super::request::Job;
use crate::api::client::Request;
use crate::config::AssistantConfig;
use crate::config::limits::assistant as limits;
use crate::error::{Error, Result};
use crate::mobile::session::MobileSession;
use crate::mobile::wire::{flex_i64, flex_opt_i64, null_string};
use crate::mobile::{field, field_or_default, get_json, is_not_found};
use crate::util::{api_path, b64, b64_decode};

/// Decrypted JSON of a stored object.
pub type Content = Map<String, Value>;

/// Unix seconds of a time in a response (a date-time string).
pub fn time(v: &Value) -> Option<i64> {
    let s = match v {
        Value::Number(n) => return n.as_i64(),
        Value::String(s) => s.trim(),
        _ => return None,
    };
    chrono::DateTime::parse_from_rfc3339(s).map(|t| t.timestamp()).ok().or_else(|| s.parse().ok())
}

/// `SpaceType` (Appendix C.72).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceKind {
    Default,
    Project,
    CodeSession,
    Schedule,
}

impl SpaceKind {
    fn code(self) -> i64 {
        match self {
            SpaceKind::Default => 0,
            SpaceKind::Project => 1,
            SpaceKind::CodeSession => 2,
            SpaceKind::Schedule => 3,
        }
    }

    /// `None` for a type this version does not know: ignore the space.
    fn read(code: Option<i64>, content: &Content) -> Option<Self> {
        Some(match code.unwrap_or(0) {
            0 if content.contains_key("schedule") => SpaceKind::Schedule,
            0 if content.get("isProject") == Some(&true.into()) => SpaceKind::Project,
            0 => SpaceKind::Default,
            1 => SpaceKind::Project,
            2 => SpaceKind::CodeSession,
            3 => SpaceKind::Schedule,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct SpaceRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    id: String,
    #[serde(deserialize_with = "null_string")]
    space_key: String,
    #[serde(deserialize_with = "null_string")]
    space_tag: String,
    #[serde(deserialize_with = "flex_opt_i64")]
    space_type: Option<i64>,
    encrypted: Option<String>,
    create_time: Value,
    delete_time: Value,
    conversations: Option<Vec<ConversationRecord>>,
    assets: Option<Vec<AssetRecord>>,
}

/// A conversation as listed; [`AssistantStorage::open_conversation`] reads it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConversationRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    pub id: String,
    #[serde(rename = "SpaceID", deserialize_with = "null_string")]
    pub space_id: String,
    #[serde(deserialize_with = "null_string")]
    pub conversation_tag: String,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    pub is_starred: bool,
    pub encrypted: Option<String>,
    pub create_time: Value,
    pub update_time: Value,
    /// Non-null: deleted.
    pub delete_time: Value,
    messages: Option<Vec<MessageRecord>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct MessageRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    id: String,
    #[serde(deserialize_with = "null_string")]
    message_tag: String,
    #[serde(deserialize_with = "flex_i64")]
    role: i64,
    #[serde(rename = "ParentID")]
    parent_id: Option<String>,
    #[serde(deserialize_with = "flex_opt_i64")]
    status: Option<i64>,
    encrypted: Option<String>,
    create_time: Value,
    delete_time: Value,
}

/// A file as listed, without its content.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AssetRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    pub id: String,
    #[serde(rename = "SpaceID", deserialize_with = "null_string")]
    pub space_id: String,
    #[serde(deserialize_with = "null_string")]
    pub asset_tag: String,
    /// 1 generated image, 3 generated document; absent for uploads.
    #[serde(deserialize_with = "flex_opt_i64")]
    pub asset_type: Option<i64>,
    pub create_time: Value,
    pub delete_time: Value,
    encrypted: Option<String>,
}

/// A space, unlocked.
#[derive(Clone)]
pub struct Space {
    pub id: String,
    pub tag: String,
    pub kind: SpaceKind,
    pub content: Content,
    pub created_at: Option<i64>,
    pub conversations: Vec<ConversationRecord>,
    pub assets: Vec<AssetRecord>,
    key: Key,
    data_key: Key,
    /// Its key was wrapped with an earlier master key
    /// ([`AssistantStorage::save_space`] wraps it again).
    pub needs_rewrap: bool,
    /// The Service sent no content, so `content` is not what is stored.
    content_missing: bool,
}

/// A list with the tags of the objects in it that cannot be read: they exist,
/// and MUST NOT be taken for deleted ones.
#[derive(Debug, Clone)]
pub struct Listed<T> {
    pub items: Vec<T>,
    pub unreadable: Vec<String>,
}

#[derive(Clone)]
pub struct Conversation {
    pub id: String,
    pub tag: String,
    pub is_starred: bool,
    pub content: Content,
    pub messages: Vec<Message>,
}

impl Conversation {
    pub fn title(&self) -> &str {
        self.content.get("title").and_then(Value::as_str).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRole {
    User,
    Assistant,
}

impl MessageRole {
    fn read(code: i64) -> Option<Self> {
        match code {
            1 => Some(Self::User),
            2 => Some(Self::Assistant),
            _ => None,
        }
    }

    fn code(self) -> i64 {
        if self == Self::User { 1 } else { 2 }
    }

    fn name(self) -> &'static str {
        if self == Self::User { "user" } else { "assistant" }
    }
}

/// An entry of a conversation's message tree: an edited question or another
/// answer is a sibling.
#[derive(Clone)]
pub struct Message {
    pub id: String,
    pub tag: String,
    pub role: MessageRole,
    /// Remote ID of the parent.
    pub parent_id: Option<String>,
    /// `Some(true)` succeeded, `Some(false)` failed.
    pub succeeded: Option<bool>,
    /// `None` when it does not decrypt.
    pub content: Option<Content>,
    pub created_at: Option<i64>,
}

/// A message to store. Messages cannot be changed later, and system messages
/// are never stored.
#[derive(Clone)]
pub struct NewMessage {
    pub tag: String,
    pub role: MessageRole,
    /// Remote ID and tag of the parent, stored before it.
    pub parent: Option<(String, String)>,
    pub succeeded: Option<bool>,
    pub content: Content,
    /// Every job of the answer, earlier tool rounds and the title included:
    /// the Service discards them once the message is saved.
    pub generation_jobs: Vec<Job>,
}

/// The content of a file.
#[derive(Clone, Default, PartialEq)]
pub struct Asset {
    pub filename: Option<String>,
    pub mime_type: Option<String>,
    pub data: Option<Vec<u8>>,
    /// Extracted text.
    pub markdown: Option<String>,
    /// Size in octets.
    pub raw_bytes: Option<u64>,
    /// Further members, kept as they are.
    pub other: Vec<(String, Pack)>,
}

/// Read a MessagePack map; `null` members are absent.
fn unpack(data: &[u8]) -> Result<Vec<(String, Pack)>> {
    let bad = || Error::Invalid("malformed MessagePack".into());
    let mut r = data;
    let v = rmpv::decode::read_value(&mut r).map_err(|_| bad())?;
    let Pack::Map(m) = v else { return Err(bad()) };
    Ok(m.into_iter().filter(|(_, v)| !v.is_nil()).filter_map(|(k, v)| Some((k.as_str()?.to_string(), v))).collect())
}

fn pack(members: Vec<(String, Pack)>) -> Result<Vec<u8>> {
    let m = members.into_iter().map(|(k, v)| (Pack::from(k), v)).collect();
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, &Pack::Map(m)).map_err(|e| Error::Other(e.to_string()))?;
    Ok(out)
}

impl Asset {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut m: Vec<(String, Pack)> = Vec::new();
        let mut put = |k: &str, v: Option<Pack>| m.extend(v.map(|v| (k.to_string(), v)));
        put("filename", self.filename.as_deref().map(Pack::from));
        put("mimeType", self.mime_type.as_deref().map(Pack::from));
        put("data", self.data.clone().map(Pack::Binary));
        put("markdown", self.markdown.as_deref().map(Pack::from));
        put("rawBytes", self.raw_bytes.map(Pack::from));
        m.extend(self.other.iter().cloned());
        pack(m)
    }

    fn decode(data: &[u8]) -> Result<Self> {
        let mut a = Self::default();
        for (k, v) in unpack(data)? {
            match (k.as_str(), v) {
                ("filename", Pack::String(s)) => a.filename = s.into_str(),
                ("mimeType", Pack::String(s)) => a.mime_type = s.into_str(),
                ("markdown", Pack::String(s)) => a.markdown = s.into_str(),
                ("data", Pack::Binary(b)) => a.data = Some(b),
                ("rawBytes", Pack::Integer(n)) => a.raw_bytes = n.as_u64(),
                (_, v) => a.other.push((k, v)),
            }
        }
        Ok(a)
    }
}

/// The preferences, as read. Only a value that was read can be written: a
/// write after a failed read would erase what is stored.
#[derive(Clone)]
pub struct Settings {
    pub values: Content,
    stored: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct SkillRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    id: String,
    #[serde(deserialize_with = "null_string")]
    skill_tag: String,
    #[serde(deserialize_with = "null_string")]
    skill_key: String,
    encrypted: Option<String>,
    update_time: Value,
    delete_time: Value,
    files: Option<Vec<SkillFileRecord>>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SkillFileRecord {
    #[serde(rename = "ID", deserialize_with = "null_string")]
    pub id: String,
    #[serde(deserialize_with = "null_string")]
    pub skill_file_tag: String,
}

/// A stored set of instructions.
#[derive(Clone)]
pub struct Skill {
    pub id: String,
    pub tag: String,
    /// `name`, `description`, `instructions`, `enabled`, `source` and
    /// optional members.
    pub content: Content,
    pub files: Vec<SkillFileRecord>,
    pub updated_at: Option<i64>,
    key: Key,
    data_key: Key,
    pub needs_rewrap: bool,
}

/// A skill's file. Files are added and deleted, never changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkillFile {
    pub path: String,
    pub mime_type: String,
    pub data: Vec<u8>,
}

redacted!(Space { id, tag, kind });
redacted!(Conversation { id, tag });
redacted!(Message { id, tag, role });
redacted!(NewMessage { tag, role });
redacted!(Asset {});
redacted!(Settings { stored });
redacted!(Skill { id, tag });

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Change {
    #[serde(rename = "ID")]
    id: String,
    /// 0 deleted, 1 created, 2 updated.
    #[serde(rename = "Action", deserialize_with = "flex_i64")]
    action: i64,
}

impl Change {
    fn is_deletion(&self) -> bool {
        self.action == 0
    }
}

/// A page of the change log. It carries no content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ChangePage {
    #[serde(rename = "EventID")]
    pub event_id: String,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    pub more: bool,
    #[serde(deserialize_with = "crate::mobile::wire::flex_bool")]
    refresh: bool,
    lumo_spaces: Option<Vec<Change>>,
    lumo_conversations: Option<Vec<Change>>,
    lumo_user_settings: Option<Vec<Change>>,
    lumo_skills: Option<Vec<Change>>,
}

/// What a change-log page asks of the client, by remote ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangePlan {
    /// Repeat the initial pull ([`AssistantStorage::spaces`]). The spaces and
    /// conversations below are empty then.
    pub pull: bool,
    pub read_spaces: Vec<String>,
    pub read_conversations: Vec<String>,
    /// Delete these locally only.
    pub deleted_spaces: Vec<String>,
    pub deleted_conversations: Vec<String>,
    /// Read the settings again.
    pub read_settings: bool,
    /// The settings were deleted: back to the defaults.
    pub reset_settings: bool,
    /// Reconcile all skills ([`AssistantStorage::skills`]).
    pub skills: bool,
}

impl ChangePage {
    /// `known` tells whether the client has a space or conversation, by
    /// remote ID.
    pub fn plan(&self, known: impl Fn(&str) -> bool) -> ChangePlan {
        let of = |c: &Option<Vec<Change>>| c.clone().unwrap_or_default();
        let (spaces, conversations) = (of(&self.lumo_spaces), of(&self.lumo_conversations));
        let settings = of(&self.lumo_user_settings);
        let reset_settings = !settings.is_empty() && settings.iter().all(Change::is_deletion);
        let mut plan = ChangePlan {
            read_settings: self.refresh || (!settings.is_empty() && !reset_settings),
            reset_settings: reset_settings && !self.refresh,
            skills: self.refresh || !of(&self.lumo_skills).is_empty(),
            ..Default::default()
        };
        let many = |c: &[Change]| c.len() > limits::EVENT_PULL_ABOVE;
        let unknown = |c: &[Change]| c.iter().any(|c| !c.is_deletion() && !known(&c.id));
        plan.pull = self.refresh || [&spaces, &conversations].iter().any(|c| many(c) || unknown(c));
        if !plan.pull {
            let ids = |c: &[Change], deleted: bool| {
                c.iter().filter(|c| c.is_deletion() == deleted).map(|c| c.id.clone()).collect()
            };
            plan.read_spaces = ids(&spaces, false);
            plan.deleted_spaces = ids(&spaces, true);
            plan.read_conversations = ids(&conversations, false);
            plan.deleted_conversations = ids(&conversations, true);
        }
        plan
    }
}

/// What the failure of a write means (§22.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteFailure {
    /// The tag exists, typically because an earlier response was lost. The
    /// `create_…` functions find the object themselves.
    Exists,
    /// A limit was reached: tell the user.
    LimitReached,
    /// The object no longer exists: treat it as deleted.
    Gone,
    /// Do not retry.
    Refused,
    /// Retry with back-off.
    Retry,
}

/// Classify the error of a write; `creating` for a `POST`.
pub fn write_failure(e: &Error, creating: bool) -> WriteFailure {
    match e.status() {
        _ if is_not_found(e) => WriteFailure::Gone,
        Some(409) => WriteFailure::Exists,
        Some(422) if creating => WriteFailure::LimitReached,
        Some(s) if (400..500).contains(&s) => WriteFailure::Refused,
        Some(_) => WriteFailure::Retry,
        None if e.is_transient() => WriteFailure::Retry,
        None => WriteFailure::Refused,
    }
}

fn is_deleted(delete_time: &Value) -> bool {
    !delete_time.is_null()
}

fn open_json(key: &Key, encrypted: Option<&str>, aad: &str) -> Result<Content> {
    let e = encrypted.filter(|e| !e.is_empty()).ok_or_else(|| Error::NotFound("the object has no content".into()))?;
    // Not the parser's error, which can quote the content.
    serde_json::from_slice(&key.open(e, aad)?).map_err(|_| Error::Invalid("the object's content is not JSON".into()))
}

fn seal_json(key: &Key, content: &Content, aad: &str) -> Result<String> {
    key.seal(&serde_json::to_vec(content)?, aad)
}

/// A new tag.
pub fn new_tag() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The assistant storage of a signed-in user. Private chats and guests MUST
/// NOT use it (§22.9.6).
pub struct AssistantStorage {
    session: Arc<MobileSession>,
    cfg: Arc<AssistantConfig>,
    keys: Mutex<Option<MasterKeys>>,
    loading: tokio::sync::Mutex<()>,
    requests: Semaphore,
}

impl AssistantStorage {
    pub fn new(session: Arc<MobileSession>, cfg: Arc<AssistantConfig>) -> Self {
        Self {
            session,
            cfg,
            keys: Mutex::default(),
            loading: tokio::sync::Mutex::default(),
            requests: Semaphore::new(limits::STORAGE_REQUESTS),
        }
    }

    async fn send(&self, r: Request) -> Result<Value> {
        let _permit = self.requests.acquire().await.map_err(|_| Error::Cancelled)?;
        get_json(&self.session.api, r).await
    }

    async fn get<T: DeserializeOwned>(&self, path: String, name: &str) -> Result<T> {
        field(&self.send(Request::get(path)).await?, name)
    }

    /// `POST` a new object → its remote ID.
    async fn post(&self, path: String, name: &str, body: Value) -> Result<String> {
        let v = self.send(Request::post(path).json(body)).await?;
        let id = v[name]["ID"].as_str().filter(|id| !id.is_empty());
        id.map(Into::into).ok_or_else(|| Error::Invalid(format!("the created {name} has no ID")))
    }

    async fn unit(&self, r: Request) -> Result<()> {
        self.send(r).await.map(|_| ())
    }

    // -- Master keys --------------------------------------------------------

    async fn envelopes(&self) -> Result<(i64, Vec<MasterKeyRecord>)> {
        // Both are required: an answer without them must not pass for "there
        // are no keys".
        let v = self.send(Request::get("/lumo/v1/masterkeys")).await?;
        Ok((field(&v, "Eligibility")?, field(&v, "MasterKeys")?))
    }

    /// `None`: there are no envelopes. [`Error::KeyUnlock`]: none decrypts.
    fn open_envelopes(&self, records: &[MasterKeyRecord]) -> Result<Option<keys::Opened>> {
        if records.is_empty() {
            return Ok(None);
        }
        let user = self.session.user_ring()?;
        let addresses = self.session.addresses();
        let rings: Vec<_> = addresses.iter().filter_map(|a| self.session.address_ring(&a.id).ok()).collect();
        let every = !addresses.is_empty() && rings.len() == addresses.len();
        let rings: Vec<_> = rings.iter().map(Arc::as_ref).collect();
        match keys::open_envelopes(records, &user, &rings, &self.cfg) {
            Some(o) => Ok(Some(o)),
            None if every => Err(Error::KeyUnlock),
            // An old envelope may be under a key that is not at hand.
            None => Err(Error::Invalid("the master key needs address keys that are not available".into())),
        }
    }

    async fn store_master_key(&self, key: &Key) -> Result<()> {
        let e = keys::envelope(key, &*self.session.user_ring()?, &self.cfg)?;
        self.unit(Request::post("/lumo/v1/masterkeys").json(json!({ "MasterKey": e }))).await
    }

    /// The master keys, loaded once and created for a new user (§22.9.2).
    ///
    /// [`Error::KeyUnlock`] means that there are keys but none can be
    /// decrypted. Then [`AssistantStorage::start_over`] makes the product
    /// usable again; any other error is a failed request and MUST NOT be
    /// taken for that.
    pub async fn master_keys(&self) -> Result<MasterKeys> {
        let _one = self.loading.lock().await;
        if let Some(k) = self.keys.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Ok(k);
        }
        let (eligible, records) = self.envelopes().await?;
        let keys = match self.open_envelopes(&records)? {
            Some(o) => {
                if o.needs_reencryption {
                    let primary = o.keys.clone();
                    if let Err(e) = self.store_master_key(primary.primary()).await {
                        tracing::debug!("the master key stays under an address key: {e}");
                    }
                }
                o.keys
            }
            None if eligible != eligibility::ELIGIBLE => {
                return Err(Error::NotAllowed("the assistant's storage is not open to this account yet".into()));
            }
            None => self.create_master_key().await?,
        };
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = Some(keys.clone());
        Ok(keys)
    }

    /// Create a master key and read the list back: another client may have
    /// created one at the same time.
    async fn create_master_key(&self) -> Result<MasterKeys> {
        let key = Key::generate();
        self.store_master_key(&key).await?;
        for wait in [None].into_iter().chain(limits::MASTER_KEY_WAITS.map(Some)) {
            if let Some(w) = wait {
                tokio::time::sleep(w).await;
            }
            match self.envelopes().await.and_then(|(_, r)| self.open_envelopes(&r)) {
                Ok(Some(o)) => return Ok(o.keys),
                Ok(None) | Err(Error::KeyUnlock) => {}
                Err(e) if e.is_transient() => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::Network("the new master key did not appear".into()))
    }

    /// After [`Error::KeyUnlock`]: create a new master key beside those that
    /// cannot be decrypted. Tell the user that earlier content is unreadable.
    /// It is kept: reactivated user keys (§17.6.7) make it readable again.
    pub async fn start_over(&self) -> Result<MasterKeys> {
        let _one = self.loading.lock().await;
        let (eligible, records) = self.envelopes().await?;
        let keys = match self.open_envelopes(&records) {
            Err(Error::KeyUnlock) if eligible == eligibility::ELIGIBLE => self.create_master_key().await?,
            Ok(Some(o)) => o.keys,
            Ok(None) => return Err(Error::Invalid("there is no master key to replace".into())),
            Err(e) => return Err(e),
        };
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = Some(keys.clone());
        Ok(keys)
    }

    /// Forget the keys (sign-out, or user keys reactivated).
    pub fn forget_keys(&self) {
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    // -- Spaces -------------------------------------------------------------

    fn open_space(&self, r: SpaceRecord, keys: &MasterKeys) -> Option<Space> {
        let (key, needs_rewrap) = keys.unwrap(&r.space_key).ok()?;
        let data_key = key.data_key(Purpose::Space).ok()?;
        let content = match r.encrypted.as_deref() {
            None | Some("") => Content::new(),
            e => open_json(&data_key, e, &associated::space(&r.space_tag)).ok()?,
        };
        Some(Space {
            content_missing: r.encrypted.is_none_or(|e| e.is_empty()),
            kind: SpaceKind::read(r.space_type, &content)?,
            id: r.id,
            tag: r.space_tag,
            content,
            created_at: time(&r.create_time),
            conversations: r.conversations.unwrap_or_default(),
            assets: r.assets.unwrap_or_default(),
            key,
            data_key,
            needs_rewrap,
        })
    }

    /// Every space, newest first (the initial pull), and those that cannot be
    /// read: of an unknown type, or without a usable key.
    pub async fn spaces(&self) -> Result<Listed<Space>> {
        let keys = self.master_keys().await?;
        let mut out = Listed { items: Vec::new(), unreadable: Vec::new() };
        let mut seen = std::collections::HashSet::new();
        let mut until: Option<i64> = None;
        loop {
            let mut r = Request::get("/lumo/v1/spaces");
            if let Some(t) = until {
                r = r.query("CreateTimeUntil", t);
            }
            let page: Vec<SpaceRecord> = field(&self.send(r).await?, "Spaces")?;
            // From the raw page: a page of ignored spaces must not end it.
            let oldest = page.iter().filter_map(|s| time(&s.create_time)).min();
            for s in page {
                if !seen.insert(s.id.clone()) || is_deleted(&s.delete_time) {
                    continue;
                }
                let tag = s.space_tag.clone();
                match self.open_space(s, &keys) {
                    Some(s) => out.items.push(s),
                    None => out.unreadable.push(tag),
                }
            }
            match oldest {
                _ if seen.len() > limits::SPACES => return Err(Error::Limit("the list of spaces does not end".into())),
                Some(t) if until.is_none_or(|u| t < u) => until = Some(t),
                _ => return Ok(out),
            }
        }
    }

    pub async fn space(&self, id: &str) -> Result<Space> {
        let keys = self.master_keys().await?;
        let r: SpaceRecord = self.get(api_path!("/lumo/v1/spaces/{}", id), "Space").await?;
        if is_deleted(&r.delete_time) {
            return Err(Error::NotFound("the space is deleted".into()));
        }
        self.open_space(r, &keys).ok_or_else(|| Error::Crypto("the space cannot be read".into()))
    }

    fn space_body(keys: &MasterKeys, key: &Key, data_key: &Key, tag: &str, kind: SpaceKind, content: &Content) -> Result<Value> {
        Ok(json!({
            "SpaceKey": keys.wrap(key)?, "SpaceTag": tag, "SpaceType": kind.code(),
            "Encrypted": seal_json(data_key, content, &associated::space(tag))?,
        }))
    }

    /// Create a space. `tag` ([`new_tag`]) stays the same when the creation
    /// is repeated after a lost response.
    pub async fn create_space(&self, tag: &str, kind: SpaceKind, mut content: Content) -> Result<Space> {
        let keys = self.master_keys().await?;
        let key = Key::generate();
        let data_key = key.data_key(Purpose::Space)?;
        if kind == SpaceKind::Project {
            content.insert("isProject".into(), true.into());
        }
        let body = Self::space_body(&keys, &key, &data_key, tag, kind, &content)?;
        match self.post("/lumo/v1/spaces".into(), "Space", body).await {
            Ok(id) => Ok(Space {
                id,
                tag: tag.into(),
                kind,
                content,
                created_at: None,
                conversations: Vec::new(),
                assets: Vec::new(),
                key,
                data_key,
                needs_rewrap: false,
                content_missing: false,
            }),
            Err(e) if write_failure(&e, true) == WriteFailure::Exists => {
                self.spaces().await?.items.into_iter().find(|s| s.tag == tag).ok_or(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Store a changed `content`; also wraps the key again when it was under
    /// an earlier master key.
    pub async fn save_space(&self, s: &mut Space) -> Result<()> {
        if s.content_missing {
            return Err(Error::Invalid("the stored content of this space was not received".into()));
        }
        let keys = self.master_keys().await?;
        let mut body = Self::space_body(&keys, &s.key, &s.data_key, &s.tag, s.kind, &s.content)?;
        body["ID"] = s.id.as_str().into();
        self.unit(Request::put(api_path!("/lumo/v1/spaces/{}", s.id)).json(body)).await?;
        s.needs_rewrap = false;
        Ok(())
    }

    /// Delete a space with its conversations and files.
    pub async fn delete_space(&self, id: &str) -> Result<()> {
        self.unit(Request::delete(api_path!("/lumo/v1/spaces/{}", id))).await
    }

    /// Delete **all** spaces of the user.
    pub async fn delete_all_spaces(&self) -> Result<()> {
        self.unit(Request::delete("/lumo/v1/spaces")).await
    }

    // -- Conversations and messages -----------------------------------------

    /// Read a listed conversation without its messages.
    pub fn open_conversation(&self, space: &Space, r: &ConversationRecord) -> Result<Conversation> {
        if is_deleted(&r.delete_time) {
            return Err(Error::NotFound("the conversation is deleted".into()));
        }
        let aad = associated::conversation(&r.conversation_tag, &space.tag);
        Ok(Conversation {
            id: r.id.clone(),
            tag: r.conversation_tag.clone(),
            is_starred: r.is_starred,
            content: open_json(&space.data_key, r.encrypted.as_deref(), &aad)?,
            messages: Vec::new(),
        })
    }

    async fn conversation_record(&self, id: &str) -> Result<ConversationRecord> {
        self.get(api_path!("/lumo/v1/conversations/{}", id), "Conversation").await
    }

    /// A conversation with its messages.
    pub async fn conversation(&self, space: &Space, id: &str) -> Result<Conversation> {
        let mut r = self.conversation_record(id).await?;
        let mut records = r.messages.take().unwrap_or_default();
        let mut c = self.open_conversation(space, &r)?;
        for m in &mut records {
            if m.encrypted.is_none() && !is_deleted(&m.delete_time) {
                let full: MessageRecord = self.get(api_path!("/lumo/v1/messages/{}", m.id), "Message").await?;
                m.encrypted = full.encrypted;
            }
        }
        c.messages = Self::open_messages(space, &c.tag, records);
        Ok(c)
    }

    fn open_messages(space: &Space, conversation: &str, records: Vec<MessageRecord>) -> Vec<Message> {
        let tags: HashMap<String, String> = records.iter().map(|m| (m.id.clone(), m.message_tag.clone())).collect();
        let open = |m: MessageRecord| {
            let role = MessageRole::read(m.role).filter(|_| !is_deleted(&m.delete_time))?;
            let parent_id = m.parent_id.filter(|p| !p.is_empty());
            // A parent that is missing makes the message unreadable: its tag
            // is part of the associated data.
            let parent = parent_id.as_ref().map(|p| tags.get(p).map(String::as_str));
            let content = match parent {
                Some(None) => None,
                p => {
                    let aad = associated::message(&m.message_tag, conversation, p.flatten(), role.name());
                    open_json(&space.data_key, m.encrypted.as_deref(), &aad).ok()
                }
            };
            Some(Message {
                id: m.id,
                tag: m.message_tag,
                role,
                parent_id,
                succeeded: m.status.map(|s| s == 2),
                content,
                created_at: time(&m.create_time),
            })
        };
        records.into_iter().filter_map(open).collect()
    }

    fn conversation_body(space: &Space, tag: &str, is_starred: bool, content: &Content) -> Result<Value> {
        if !content.get("title").is_some_and(Value::is_string) {
            return Err(Error::Invalid("a conversation needs a title".into()));
        }
        Ok(json!({
            "SpaceID": space.id, "IsStarred": is_starred, "ConversationTag": tag,
            "Encrypted": seal_json(&space.data_key, content, &associated::conversation(tag, &space.tag))?,
        }))
    }

    pub async fn create_conversation(&self, space: &Space, tag: &str, content: Content) -> Result<Conversation> {
        let body = Self::conversation_body(space, tag, false, &content)?;
        let id = match self.post(api_path!("/lumo/v1/spaces/{}/conversations", space.id), "Conversation", body).await {
            Err(e) if write_failure(&e, true) == WriteFailure::Exists => {
                let s = self.space(&space.id).await?;
                s.conversations.into_iter().find(|c| c.conversation_tag == tag).ok_or(e)?.id
            }
            r => r?,
        };
        Ok(Conversation { id, tag: tag.into(), is_starred: false, content, messages: Vec::new() })
    }

    /// Store a changed title, star or other content.
    pub async fn save_conversation(&self, space: &Space, c: &Conversation) -> Result<()> {
        let body = Self::conversation_body(space, &c.tag, c.is_starred, &c.content)?;
        self.unit(Request::put(api_path!("/lumo/v1/conversations/{}", c.id)).json(body)).await
    }

    pub async fn delete_conversation(&self, id: &str) -> Result<()> {
        self.unit(Request::delete(api_path!("/lumo/v1/conversations/{}", id))).await
    }

    /// Store a message → its remote ID. Its parent MUST be stored first.
    pub async fn create_message(&self, space: &Space, conversation: &Conversation, m: &NewMessage) -> Result<String> {
        let parent = m.parent.as_ref().map(|(_, tag)| tag.as_str());
        let aad = associated::message(&m.tag, &conversation.tag, parent, m.role.name());
        let mut body = json!({
            "ConversationID": conversation.id, "MessageTag": m.tag, "Role": m.role.code(),
            "Encrypted": seal_json(&space.data_key, &m.content, &aad)?,
        });
        if let Some((id, _)) = &m.parent {
            // Both spellings, for the Service's current deployment.
            body["ParentID"] = id.as_str().into();
            body["ParentId"] = id.as_str().into();
        }
        if let Some(ok) = m.succeeded {
            body["Status"] = (if ok { 2 } else { 1 }).into();
        }
        if !m.generation_jobs.is_empty() {
            body["GenerationJobs"] =
                m.generation_jobs.iter().map(|j| json!({ "JobID": j.id, "Token": j.token })).collect();
        }
        match self.post(api_path!("/lumo/v1/conversations/{}/messages", conversation.id), "Message", body).await {
            Err(e) if write_failure(&e, true) == WriteFailure::Exists => {
                let stored = self.conversation_record(&conversation.id).await?.messages.unwrap_or_default();
                Ok(stored.into_iter().find(|s| s.message_tag == m.tag).ok_or(e)?.id)
            }
            r => r,
        }
    }

    pub async fn delete_message(&self, id: &str) -> Result<()> {
        self.unit(Request::delete(api_path!("/lumo/v1/messages/{}", id))).await
    }

    // -- Files --------------------------------------------------------------

    /// Store a file → its remote ID. `asset_type`: 1 generated image, 3
    /// generated document, `None` for an upload.
    pub async fn create_asset(&self, space: &Space, tag: &str, asset_type: Option<i64>, a: &Asset) -> Result<String> {
        let encrypted = space.data_key.seal(&a.encode()?, &associated::asset(tag))?;
        if encrypted.len() > limits::ASSET_ENCRYPTED_MAX {
            return Err(Error::Limit("the file is too large".into()));
        }
        let mut body = json!({ "SpaceID": space.id, "AssetTag": tag, "Encrypted": encrypted });
        if let Some(t) = asset_type {
            body["AssetType"] = t.into();
        }
        match self.post(api_path!("/lumo/v1/spaces/{}/assets", space.id), "Asset", body).await {
            Err(e) if write_failure(&e, true) == WriteFailure::Exists => {
                let s = self.space(&space.id).await?;
                Ok(s.assets.into_iter().find(|a| a.asset_tag == tag).ok_or(e)?.id)
            }
            r => r,
        }
    }

    /// The content of a listed file.
    pub async fn asset(&self, space: &Space, listed: &AssetRecord) -> Result<Asset> {
        let r: AssetRecord = self.get(api_path!("/lumo/v1/assets/{}", listed.id), "Asset").await?;
        let e = r.encrypted.filter(|_| !is_deleted(&r.delete_time));
        let e = e.ok_or_else(|| Error::NotFound("the file is deleted".into()))?;
        // Under the listed tag: the Service cannot answer with another file.
        Asset::decode(&space.data_key.open(&e, &associated::asset(&listed.asset_tag))?)
    }

    pub async fn delete_asset(&self, id: &str) -> Result<()> {
        self.unit(Request::delete(api_path!("/lumo/v1/assets/{}", id))).await
    }

    /// Generated files of all spaces, newest first; `until` (Unix seconds)
    /// for older ones.
    pub async fn generated_assets(&self, asset_type: Option<i64>, until: Option<i64>) -> Result<Vec<AssetRecord>> {
        let mut r = Request::get("/lumo/v1/assets/generated");
        if let Some(t) = asset_type {
            r = r.query("AssetType", t);
        }
        if let Some(t) = until {
            r = r.query("CreateTimeUntil", t);
        }
        field_or_default(&self.send(r).await?, "Assets")
    }

    // -- Settings -----------------------------------------------------------

    /// The preferences; empty when none are stored. An error when they
    /// cannot be read, so that nobody overwrites them.
    pub async fn settings(&self) -> Result<Settings> {
        let v: Value = self.get("/lumo/v1/settings".into(), "UserSettings").await?;
        let bad = || Error::Invalid("malformed assistant settings".into());
        let e = match v.get("Encrypted") {
            // Only an explicit null says that nothing is stored.
            Some(Value::Null) => return Ok(Settings { values: Content::new(), stored: false }),
            Some(Value::String(e)) => e,
            _ => return Err(bad()),
        };
        let m = unpack(&b64_decode(e)?)?;
        let get = |k: &str| m.iter().find(|(n, _)| n == k).and_then(|(_, v)| v.as_str()).ok_or_else(bad);
        let (key, _) = self.master_keys().await?.unwrap(get("wrappedKey")?)?;
        Ok(Settings { values: open_json(&key, Some(get("encrypted")?), &associated::settings())?, stored: true })
    }

    /// Store the preferences under a new key.
    pub async fn save_settings(&self, s: &mut Settings) -> Result<()> {
        let key = Key::generate();
        let packed = pack(vec![
            ("wrappedKey".into(), self.master_keys().await?.wrap(&key)?.into()),
            ("encrypted".into(), seal_json(&key, &s.values, &associated::settings())?.into()),
        ])?;
        let r = if s.stored { Request::put("/lumo/v1/settings") } else { Request::post("/lumo/v1/settings") };
        self.unit(r.json(json!({ "UserSettingsTag": new_tag(), "Encrypted": b64(packed) }))).await?;
        s.stored = true;
        Ok(())
    }

    // -- Skills -------------------------------------------------------------

    /// The skills, and the tags of those that cannot be read. One in neither
    /// list was deleted elsewhere.
    pub async fn skills(&self) -> Result<Listed<Skill>> {
        let keys = self.master_keys().await?;
        let records: Vec<SkillRecord> = field(&self.send(Request::get("/lumo/v1/skills")).await?, "Skills")?;
        let open = |r: &SkillRecord| {
            let (key, needs_rewrap) = keys.unwrap(&r.skill_key).ok()?;
            let data_key = key.data_key(Purpose::Skill).ok()?;
            Some(Skill {
                content: open_json(&data_key, r.encrypted.as_deref(), &associated::skill(&r.skill_tag)).ok()?,
                id: r.id.clone(),
                tag: r.skill_tag.clone(),
                files: r.files.clone().unwrap_or_default(),
                updated_at: time(&r.update_time),
                key,
                data_key,
                needs_rewrap,
            })
        };
        let mut out = Listed { items: Vec::new(), unreadable: Vec::new() };
        for r in records.iter().filter(|r| !is_deleted(&r.delete_time)) {
            match open(r) {
                Some(s) => out.items.push(s),
                None => out.unreadable.push(r.skill_tag.clone()),
            }
        }
        Ok(out)
    }

    fn skill_content(content: &Content) -> Result<()> {
        match ["name", "description", "instructions", "enabled", "source"].iter().find(|k| !content.contains_key(**k)) {
            Some(k) => Err(Error::Invalid(format!("a skill needs `{k}`"))),
            None => Ok(()),
        }
    }

    /// Create a skill. The tag of a deleted skill stays taken.
    pub async fn create_skill(&self, tag: &str, content: Content) -> Result<Skill> {
        Self::skill_content(&content)?;
        let key = Key::generate();
        let data_key = key.data_key(Purpose::Skill)?;
        let body = json!({
            "SkillTag": tag, "SkillKey": self.master_keys().await?.wrap(&key)?,
            "Encrypted": seal_json(&data_key, &content, &associated::skill(tag))?,
        });
        match self.post("/lumo/v1/skills".into(), "Skill", body).await {
            Ok(id) => Ok(Skill {
                id,
                tag: tag.into(),
                content,
                files: Vec::new(),
                updated_at: None,
                key,
                data_key,
                needs_rewrap: false,
            }),
            Err(e) if write_failure(&e, true) == WriteFailure::Exists => {
                self.skills().await?.items.into_iter().find(|s| s.tag == tag).ok_or(e)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn save_skill(&self, s: &mut Skill) -> Result<()> {
        Self::skill_content(&s.content)?;
        let body = json!({
            "SkillKey": self.master_keys().await?.wrap(&s.key)?,
            "Encrypted": seal_json(&s.data_key, &s.content, &associated::skill(&s.tag))?,
        });
        self.unit(Request::put(api_path!("/lumo/v1/skills/{}", s.id)).json(body)).await?;
        s.needs_rewrap = false;
        Ok(())
    }

    pub async fn delete_skill(&self, id: &str) -> Result<()> {
        self.unit(Request::delete(api_path!("/lumo/v1/skills/{}", id))).await
    }

    /// Add a file to a skill → its remote ID.
    pub async fn add_skill_file(&self, s: &Skill, tag: &str, f: &SkillFile) -> Result<String> {
        let packed = pack(vec![
            ("path".into(), f.path.as_str().into()),
            ("mimeType".into(), f.mime_type.as_str().into()),
            ("data".into(), Pack::Binary(f.data.clone())),
        ])?;
        let encrypted = s.data_key.seal(&packed, &associated::skill_file(tag, &s.tag))?;
        let body = json!({ "SkillFileTag": tag, "Encrypted": encrypted });
        match self.post(api_path!("/lumo/v1/skills/{}/files", s.id), "SkillFile", body).await {
            Err(e) if write_failure(&e, true) == WriteFailure::Exists => {
                let stored = self.skills().await?.items.into_iter().find(|k| k.tag == s.tag);
                let mut files = stored.into_iter().flat_map(|k| k.files);
                Ok(files.find(|f| f.skill_file_tag == tag).ok_or(e)?.id)
            }
            r => r,
        }
    }

    pub async fn skill_file(&self, s: &Skill, f: &SkillFileRecord) -> Result<SkillFile> {
        let v: Value = self.get(api_path!("/lumo/v1/skill-files/{}", f.id), "SkillFile").await?;
        let e = v["Encrypted"].as_str().filter(|_| v["DeleteTime"].is_null());
        let e = e.ok_or_else(|| Error::NotFound("the file is deleted".into()))?;
        let mut out = SkillFile { path: String::new(), mime_type: String::new(), data: Vec::new() };
        for (k, v) in unpack(&s.data_key.open(e, &associated::skill_file(&f.skill_file_tag, &s.tag))?)? {
            match (k.as_str(), v) {
                ("path", v) => out.path = v.as_str().unwrap_or_default().into(),
                ("mimeType", v) => out.mime_type = v.as_str().unwrap_or_default().into(),
                ("data", Pack::Binary(b)) => out.data = b,
                _ => {}
            }
        }
        Ok(out)
    }

    pub async fn delete_skill_file(&self, id: &str) -> Result<()> {
        self.unit(Request::delete(api_path!("/lumo/v1/skill-files/{}", id))).await
    }

    // -- Change log ---------------------------------------------------------

    /// The ID of the newest change-log page: take it before the initial pull,
    /// so that nothing in between is missed.
    pub async fn latest_event(&self) -> Result<String> {
        self.get("/lumo/v1/events/latest".into(), "EventID").await
    }

    /// The change-log page after `event_id`. Apply its [`ChangePage::plan`],
    /// keep its ID, and go on while [`ChangePage::more`].
    pub async fn changes(&self, event_id: &str) -> Result<ChangePage> {
        Ok(serde_json::from_value(self.send(Request::get(api_path!("/lumo/v1/events/{}", event_id))).await?)?)
    }
}

#[cfg(test)]
#[path = "storage_tests.rs"]
mod tests;
