//! Aliases (§18.13): creation, details and contacts, mailboxes, domains and
//! settings, and synchronising aliases created elsewhere.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::content::{Empty, Item, ItemContent};
use super::items::{ItemRevision, create_request};
use super::{OpenItem, VaultClient, paginate};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// A suffix offered for new aliases (valid for 10 minutes).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Suffix {
    pub suffix: String,
    pub signed_suffix: String,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub is_premium: bool,
    #[serde(default)]
    pub domain: String,
}

/// A mailbox choice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailboxChoice {
    #[serde(rename = "ID")]
    pub id: i64,
    pub email: String,
}

/// `GET /pass/v1/share/{id}/alias/options`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AliasOptions {
    #[serde(default)]
    pub suffixes: Vec<Suffix>,
    #[serde(default)]
    pub mailboxes: Vec<MailboxChoice>,
    #[serde(default)]
    pub can_create_alias: bool,
}

/// Alias options.
pub async fn options(api: &ApiClient, share_id: &str) -> Result<AliasOptions> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/alias/options", share_id)),
    )
    .await?;
    crate::mobile::field(&v, "Options")
}

/// A custom alias to create.
#[derive(Debug, Clone, Default)]
pub struct NewAlias {
    pub prefix: String,
    pub signed_suffix: String,
    pub mailbox_ids: Vec<i64>,
    pub alias_name: Option<String>,
    /// Item name and note (in the encrypted metadata).
    pub name: String,
    pub note: String,
}

impl VaultClient {
    fn alias_request(&self, share_id: &str, a: &NewAlias) -> Result<(Value, super::SymKey, Item)> {
        let share = self.open_share(share_id)?;
        let item = Item::new(&a.name, &a.note, ItemContent::Alias(Empty::default()));
        let (req, key) = create_request(&item, &share, None, &self.sealer())?;
        let mut body = Map::new();
        body.insert("Prefix".into(), json!(a.prefix));
        body.insert("SignedSuffix".into(), json!(a.signed_suffix));
        body.insert("MailboxIDs".into(), json!(a.mailbox_ids));
        if let Some(n) = &a.alias_name {
            body.insert("AliasName".into(), json!(n));
        }
        body.insert("Item".into(), req);
        Ok((Value::Object(body), key, item))
    }

    /// Create a custom alias (address = prefix ‖ suffix).
    pub async fn create_alias(&self, share_id: &str, a: &NewAlias) -> Result<OpenItem> {
        let (body, key, item) = self.alias_request(share_id, a)?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/alias/custom", share_id)).json(body),
        )
        .await?;
        let rev: ItemRevision = crate::mobile::field(&v, "Item")?;
        self.open_items(share_id, vec![rev.clone()])?;
        Ok(OpenItem {
            revision: rev,
            key,
            content: item,
        })
    }

    /// Create a login and its alias together; returns (alias, login).
    pub async fn create_login_with_alias(
        &self,
        share_id: &str,
        a: &NewAlias,
        login: &Item,
    ) -> Result<(ItemRevision, ItemRevision)> {
        let share = self.open_share(share_id)?;
        let (alias, _, _) = self.alias_request(share_id, a)?;
        let (item, _) = create_request(login, &share, None, &self.sealer())?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/item/with_alias", share_id))
                .json(json!({"Alias": alias, "Item": item})),
        )
        .await?;
        let a: ItemRevision =
            crate::lenient::from_value(v.pointer("/Bundle/Alias").cloned().unwrap_or_default())?;
        let i: ItemRevision =
            crate::lenient::from_value(v.pointer("/Bundle/Item").cloned().unwrap_or_default())?;
        self.open_items(share_id, vec![a.clone(), i.clone()])?;
        Ok((a, i))
    }

    /// Create an alias with a Service-chosen address.
    pub async fn create_random_alias(
        &self,
        share_id: &str,
        name: &str,
        note: &str,
    ) -> Result<ItemRevision> {
        let share = self.open_share(share_id)?;
        let item = Item::new(name, note, ItemContent::Alias(Empty::default()));
        let (req, _) = create_request(&item, &share, None, &self.sealer())?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/alias/random", share_id)).json(req),
        )
        .await?;
        let rev: ItemRevision = crate::mobile::field(&v, "Item")?;
        self.open_items(share_id, vec![rev.clone()])?;
        Ok(rev)
    }

    /// Re-read the alias-sync state and, if aliases created elsewhere are
    /// pending, create their items in the default vault for them. Returns
    /// how many were created.
    pub async fn import_pending_aliases(&self) -> Result<usize> {
        let (enabled, pending) = sync_status(&self.api).await?;
        let access = super::access::get_access(&self.api).await?;
        let share = access.user_data.default_share_id.clone().filter(|s| !s.is_empty());
        self.with_state(|s| s.access = Some(access));
        match share {
            Some(s) if enabled && pending > 0 => self.sync_pending_aliases(&s).await,
            _ => Ok(0),
        }
    }

    /// Create items for aliases created elsewhere (§18.13.5): name = the
    /// alias email, note = `AliasNote`; ≤ 100 per request.
    pub async fn sync_pending_aliases(&self, share_id: &str) -> Result<usize> {
        let pending = pending_aliases(&self.api).await?;
        let share = self.open_share(share_id)?;
        let sealer = self.sealer();
        let mut n = 0;
        for chunk in pending.chunks(limits::ITEM_BATCH) {
            let mut list = Vec::new();
            for p in chunk {
                let item = Item::new(
                    &p.alias_email,
                    &p.alias_note,
                    ItemContent::Alias(Empty::default()),
                );
                let (req, _) = create_request(&item, &share, None, &sealer)?;
                list.push(json!({"PendingAliasID": p.pending_alias_id, "Item": req}));
            }
            let v = get_json(
                &self.api,
                Request::post(crate::util::api_path!("/pass/v1/alias_sync/share/{}/create", share_id))
                    .json(json!({"Items": list})),
            )
            .await?;
            if let Some(r) = v
                .pointer("/Revisions/RevisionsData")
                .filter(|r| !r.is_null())
            {
                let revs: Vec<ItemRevision> = crate::lenient::from_value(r.clone())?;
                n += revs.len();
                self.open_items(share_id, revs)?;
            }
        }
        Ok(n)
    }
}

/// Alias details (statistics cover the last 14 days).
pub async fn details(api: &ApiClient, share_id: &str, item_id: &str) -> Result<Value> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/alias/{}", share_id, item_id)),
    )
    .await?;
    Ok(v.get("Alias").cloned().unwrap_or(Value::Null))
}

/// Details of several aliases (≤ 100 item IDs per request).
pub async fn details_bulk(
    api: &ApiClient,
    share_id: &str,
    item_ids: &[String],
) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for chunk in item_ids.chunks(limits::ALIAS_BULK) {
        let v = get_json(
            api,
            Request::post(crate::util::api_path!("/pass/v1/share/{}/alias/bulk/get", share_id))
                .json(json!({"ItemIDs": chunk})),
        )
        .await?;
        out.extend(crate::mobile::field_or_default::<Vec<Value>>(
            &v, "Aliases",
        )?);
    }
    Ok(out)
}

/// Enable or disable an alias (disabled aliases carry item flag 4).
pub async fn set_enabled(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    enabled: bool,
) -> Result<ItemRevision> {
    let v = get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/share/{}/alias/{}/status", share_id, item_id))
            .json(json!({"Enable": enabled})),
    )
    .await?;
    crate::mobile::field(&v, "Item")
}

/// Set the mailboxes of an alias.
pub async fn set_mailboxes(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    mailbox_ids: &[i64],
) -> Result<Value> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/pass/v1/share/{}/alias/{}/mailbox", share_id, item_id))
            .json(json!({"MailboxIDs": mailbox_ids})),
    )
    .await
}

/// The sender name used when replying through the alias.
pub async fn set_name(api: &ApiClient, share_id: &str, item_id: &str, name: &str) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/share/{}/alias/{}/name", share_id, item_id))
            .json(json!({"Name": name})),
    )
    .await
    .map(|_| ())
}

/// The note stored in the alias service (distinct from the item note).
pub async fn set_note(api: &ApiClient, share_id: &str, item_id: &str, note: &str) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/share/{}/alias/{}/note", share_id, item_id))
            .json(json!({"Note": note})),
    )
    .await
    .map(|_| ())
}

/// An alias contact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AliasContact {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub blocked: bool,
    /// Write to this address so that mail reaches the contact from the alias.
    #[serde(default)]
    pub reverse_alias: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub replied_emails: i64,
    #[serde(default)]
    pub forwarded_emails: i64,
    #[serde(default)]
    pub blocked_emails: i64,
}

/// The contacts of an alias.
pub async fn contacts(api: &ApiClient, share_id: &str, item_id: &str) -> Result<Vec<AliasContact>> {
    paginate(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/alias/{}/contact", share_id, item_id)),
        "/Contacts",
        "/LastID",
        "Since",
    )
    .await
}

/// Create a contact.
pub async fn create_contact(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    email: &str,
    name: Option<&str>,
) -> Result<AliasContact> {
    let mut body = json!({"Email": email});
    if let Some(n) = name {
        body["Name"] = json!(n);
    }
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/pass/v1/share/{}/alias/{}/contact", share_id, item_id)).json(body),
    )
    .await?;
    crate::mobile::field(&v, "Contact")
}

/// One contact, including its statistics.
pub async fn contact(api: &ApiClient, share_id: &str, item_id: &str, contact_id: i64) -> Result<AliasContact> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/share/{}/alias/{}/contact/{}", share_id, item_id, contact_id)),
    )
    .await?;
    crate::mobile::field(&v, "Contact")
}

/// Delete a contact.
pub async fn delete_contact(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    contact_id: i64,
) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/pass/v1/share/{}/alias/{}/contact/{}", share_id, item_id, contact_id)),
    )
    .await
    .map(|_| ())
}

/// Block or unblock a contact.
pub async fn set_contact_blocked(
    api: &ApiClient,
    share_id: &str,
    item_id: &str,
    contact_id: i64,
    blocked: bool,
) -> Result<AliasContact> {
    let v = get_json(
        api,
        Request::put(crate::util::api_path!("/pass/v1/share/{}/alias/{}/contact/{}/blocked", share_id, item_id, contact_id))
        .json(json!({"Blocked": blocked})),
    )
    .await?;
    crate::mobile::field(&v, "Contact")
}

/// A mailbox (§18.13.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Mailbox {
    #[serde(rename = "MailboxID")]
    pub mailbox_id: i64,
    pub email: String,
    #[serde(default)]
    pub pending_email: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub alias_count: i64,
    #[serde(default)]
    pub can_be_edited: bool,
}

/// `GET /pass/v1/user/alias/mailbox`.
pub async fn mailboxes(api: &ApiClient) -> Result<Vec<Mailbox>> {
    let v = get_json(api, Request::get("/pass/v1/user/alias/mailbox")).await?;
    crate::mobile::field_or_default(&v, "Mailboxes")
}

/// Add a mailbox; a verification code is sent to it.
pub async fn create_mailbox(api: &ApiClient, email: &str) -> Result<Mailbox> {
    let v = get_json(
        api,
        Request::post("/pass/v1/user/alias/mailbox").json(json!({"Email": email})),
    )
    .await?;
    crate::mobile::field(&v, "Mailbox")
}

/// Verify a mailbox with its code.
pub async fn verify_mailbox(api: &ApiClient, id: i64, code: &str) -> Result<Mailbox> {
    let v = get_json(
        api,
        Request::post(crate::util::api_path!("/pass/v1/user/alias/mailbox/{}/verify", id))
            .json(json!({"Code": code})),
    )
    .await?;
    crate::mobile::field(&v, "Mailbox")
}

/// Resend a mailbox verification code → the mailbox.
pub async fn resend_mailbox_code(api: &ApiClient, id: i64) -> Result<Option<Mailbox>> {
    let v = get_json(
        api,
        Request::get(crate::util::api_path!("/pass/v1/user/alias/mailbox/{}/verify", id)),
    )
    .await?;
    crate::mobile::field_or_default(&v, "Mailbox")
}

/// Start (`Some`, → the mailbox with its pending email) or cancel (`None`)
/// a mailbox email change.
pub async fn change_mailbox_email(api: &ApiClient, id: i64, email: Option<&str>) -> Result<Option<Mailbox>> {
    let path = crate::util::api_path!("/pass/v1/user/alias/mailbox/{}/email", id);
    let r = match email {
        Some(e) => Request::put(path).json(json!({"Email": e})),
        None => Request::delete(path),
    };
    let v = get_json(api, r).await?;
    crate::mobile::field_or_default(&v, "Mailbox")
}

/// Delete a mailbox, optionally moving its aliases.
pub async fn delete_mailbox(api: &ApiClient, id: i64, transfer_to: Option<i64>) -> Result<()> {
    let mut body = json!({});
    if let Some(t) = transfer_to {
        body["TransferMailboxID"] = json!(t);
    }
    get_json(
        api,
        Request::delete(crate::util::api_path!("/pass/v1/user/alias/mailbox/{}", id)).json(body),
    )
    .await
    .map(|_| ())
}

/// `GET /pass/v1/user/alias/domain`.
pub async fn domains(api: &ApiClient) -> Result<Vec<Value>> {
    let v = get_json(api, Request::get("/pass/v1/user/alias/domain")).await?;
    crate::mobile::field_or_default(&v, "Domains")
}

/// `GET /pass/v1/user/alias/settings`.
pub async fn settings(api: &ApiClient) -> Result<Value> {
    let v = get_json(api, Request::get("/pass/v1/user/alias/settings")).await?;
    Ok(v.get("Settings").cloned().unwrap_or(Value::Null))
}

/// Set the default alias domain.
pub async fn set_default_domain(api: &ApiClient, domain: Option<&str>) -> Result<Value> {
    let v = get_json(
        api,
        Request::put("/pass/v1/user/alias/settings/default_alias_domain")
            .json(json!({"DefaultAliasDomain": domain})),
    )
    .await?;
    Ok(v.get("Settings").cloned().unwrap_or(Value::Null))
}

/// Set the default mailbox.
pub async fn set_default_mailbox(api: &ApiClient, id: i64) -> Result<Value> {
    let v = get_json(
        api,
        Request::put("/pass/v1/user/alias/settings/default_mailbox_id")
            .json(json!({"DefaultMailboxID": id})),
    )
    .await?;
    Ok(v.get("Settings").cloned().unwrap_or(Value::Null))
}

/// Every custom domain: iteration stops once `Total` domains were read
/// (the cursor may be non-null on the last page).
pub async fn custom_domains(api: &ApiClient) -> Result<Vec<Value>> {
    let mut out: Vec<Value> = Vec::new();
    let mut last: Option<String> = None;
    loop {
        let mut r = Request::get("/pass/v1/user/alias/custom_domain");
        if let Some(l) = &last {
            r = r.query("LastID", l);
        }
        let v = get_json(api, r).await?;
        let page: Vec<Value> = match v.pointer("/CustomDomains/Domains") {
            Some(d) if !d.is_null() => crate::lenient::from_value(d.clone())?,
            _ => Vec::new(),
        };
        let total = v
            .pointer("/CustomDomains/Total")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let n = page.len();
        out.extend(page);
        let next = v.pointer("/CustomDomains/LastID").and_then(|c| {
            c.as_str()
                .map(str::to_string)
                .or_else(|| c.as_i64().map(|n| n.to_string()))
        });
        if out.len() >= total || n == 0 || next.is_none() || next == last {
            return Ok(out);
        }
        last = next;
    }
}

/// Custom-domain operations.
pub mod custom_domain {
    use super::*;

    /// Create a custom domain.
    pub async fn create(api: &ApiClient, domain: &str) -> Result<Value> {
        get_json(
            api,
            Request::post("/pass/v1/user/alias/custom_domain").json(json!({"Domain": domain})),
        )
        .await
    }
    /// Re-run DNS verification.
    pub async fn verify(api: &ApiClient, id: i64) -> Result<Value> {
        let v = get_json(
            api,
            Request::post(crate::util::api_path!("/pass/v1/user/alias/custom_domain/{}", id)),
        )
        .await?;
        Ok(v.get("CustomDomainValidation")
            .cloned()
            .unwrap_or(Value::Null))
    }
    /// One domain.
    pub async fn get(api: &ApiClient, id: i64) -> Result<Value> {
        get_json(
            api,
            Request::get(crate::util::api_path!("/pass/v1/user/alias/custom_domain/{}", id)),
        )
        .await
    }
    /// Delete a domain.
    pub async fn delete(api: &ApiClient, id: i64) -> Result<()> {
        get_json(
            api,
            Request::delete(crate::util::api_path!("/pass/v1/user/alias/custom_domain/{}", id)),
        )
        .await
        .map(|_| ())
    }
    /// The domain settings.
    pub async fn settings(api: &ApiClient, id: i64) -> Result<Value> {
        let v = get_json(
            api,
            Request::get(crate::util::api_path!("/pass/v1/user/alias/custom_domain/{}/settings", id)),
        )
        .await?;
        Ok(v.get("Settings").cloned().unwrap_or(Value::Null))
    }
    /// A domain setting: `catch_all` / `{"CatchAll"}`, `mailboxes` /
    /// `{"MailboxIDs"}`, `name` / `{"Name"}`, `random_prefix` /
    /// `{"RandomPrefixGeneration"}`.
    pub async fn set(api: &ApiClient, id: i64, setting: &str, body: Value) -> Result<Value> {
        get_json(
            api,
            Request::put(crate::util::api_path!("/pass/v1/user/alias/custom_domain/{}/settings/{}", id, setting))
            .json(body),
        )
        .await
    }
}

/// `GET /pass/v1/user/alias/count`.
pub async fn count(api: &ApiClient) -> Result<i64> {
    let v = get_json(api, Request::get("/pass/v1/user/alias/count")).await?;
    Ok(v.pointer("/AliasCount/Total")
        .and_then(Value::as_i64)
        .unwrap_or(0))
}

/// `GET /pass/v1/alias_sync/status` → (enabled, pending count).
pub async fn sync_status(api: &ApiClient) -> Result<(bool, i64)> {
    let v = get_json(api, Request::get("/pass/v1/alias_sync/status")).await?;
    Ok((
        v.pointer("/SyncStatus/Enabled")
            .is_some_and(crate::mobile::wire::value_truthy),
        v.pointer("/SyncStatus/PendingAliasCount")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    ))
}

/// Enable synchronisation into a vault.
pub async fn enable_sync(api: &ApiClient, default_share_id: Option<&str>) -> Result<()> {
    let mut body = json!({});
    if let Some(s) = default_share_id {
        body["DefaultShareID"] = json!(s);
    }
    get_json(api, Request::post("/pass/v1/alias_sync/sync").json(body))
        .await
        .map(|_| ())
}

/// An alias waiting for its item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PendingAlias {
    #[serde(rename = "PendingAliasID")]
    pub pending_alias_id: String,
    pub alias_email: String,
    #[serde(default)]
    pub alias_note: String,
}

/// `GET /pass/v1/alias_sync/pending` (every page).
pub async fn pending_aliases(api: &ApiClient) -> Result<Vec<PendingAlias>> {
    paginate(
        api,
        Request::get("/pass/v1/alias_sync/pending"),
        "/PendingAliases/Aliases",
        "/PendingAliases/LastToken",
        "Since",
    )
    .await
}

/// Aliases that lost their item.
pub async fn missing(api: &ApiClient) -> Result<Vec<Value>> {
    let v = get_json(api, Request::get("/pass/v1/user/alias/missing")).await?;
    crate::mobile::field_or_default(&v, "MissingAlias")
}

/// Whether a suffix is still valid (10 minutes after it was offered).
pub fn suffix_valid(offered_at: i64, now: i64) -> bool {
    now - offered_at < limits::ALIAS_SUFFIX_VALIDITY_SECS
}

/// Reject an empty prefix locally.
pub fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.trim().is_empty() {
        return Err(Error::Invalid("the alias prefix must not be empty".into()));
    }
    Ok(())
}
