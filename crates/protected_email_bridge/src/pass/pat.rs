//! Personal access tokens (§18.15). The credential `<Token>::<key>` grants
//! read access to every vault granted to it and MUST be stored as a secret.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::content::AuditPayload;
use super::crypto::{SymKey, Tag};
use super::proto::Message;
use super::shares::{role, target};
use super::{Sealer, VaultClient, paginate};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::pass as limits;
use crate::crypto::KeyRing;
use crate::error::{Error, Result};
use crate::mobile::get_json;
use crate::util::{b64, b64_decode, b64url_np, b64url_np_decode};

/// The credential handed to the token holder: `<Token>::<B64URL-NP(A)>`
/// (Appendix E.18).
pub fn credential(token: &str, key: &SymKey) -> Zeroizing<String> {
    Zeroizing::new(format!("{token}::{}", b64url_np(key.as_bytes())))
}

/// Split a credential into the token and the token key.
pub fn parse_credential(c: &str) -> Result<(String, SymKey)> {
    let (t, k) = c
        .split_once("::")
        .ok_or_else(|| Error::Invalid("malformed access-token credential".into()))?;
    Ok((t.to_string(), SymKey::from_slice(&b64url_np_decode(k)?)?))
}

/// A personal access token.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AccessToken {
    #[serde(rename = "PersonalAccessTokenID")]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// *A* encrypted to and signed by the primary user key (B64).
    #[serde(default)]
    pub personal_access_token_key: String,
    #[serde(default)]
    pub expire_time: Option<i64>,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub modify_time: i64,
    /// An integer mask (older responses carried a string).
    #[serde(default, deserialize_with = "crate::mobile::wire::flex_opt_i64")]
    pub token_mask: Option<i64>,
    /// Returned only at creation.
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub flags: Option<Value>,
}

/// A newly created token and its credential.
pub struct CreatedToken {
    pub token: AccessToken,
    pub key: SymKey,
    pub credential: Zeroizing<String>,
}

/// Unwrap a token key with the user keys (a valid signature is required).
pub fn token_key(t: &AccessToken, user_ring: &KeyRing) -> Result<SymKey> {
    let plain = user_ring.decrypt_and_verify(
        &b64_decode(&t.personal_access_token_key)?,
        &user_ring.public_keys(),
        None,
    )?;
    SymKey::from_slice(&plain)
}

/// An audit record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuditRecord {
    #[serde(
        rename = "PatMonitorRecordID",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<String>,
    #[serde(rename = "VaultID")]
    pub vault_id: String,
    #[serde(rename = "ObjectID", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    /// Appendix C.43.
    pub action: i64,
    /// B64 AES-GCM under *A* of an [`AuditPayload`].
    pub payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_time: Option<i64>,
}

/// The activity codes a token holder may record (Appendix C.43).
pub const RECORDABLE_ACTIONS: [i64; 7] = [2, 20, 21, 22, 23, 24, 31];

/// Build an audit record.
pub fn audit_record(
    sealer: &Sealer<'_>,
    key: &SymKey,
    vault_id: &str,
    object_id: Option<&str>,
    action: i64,
    payload: &AuditPayload,
) -> Result<AuditRecord> {
    if !RECORDABLE_ACTIONS.contains(&action) {
        return Err(Error::Invalid(format!(
            "activity code {action} cannot be recorded"
        )));
    }
    Ok(AuditRecord {
        id: None,
        vault_id: vault_id.into(),
        object_id: object_id.map(str::to_string),
        action,
        payload: sealer.seal(key, &payload.encode_to_vec(), Tag::ActionPayload)?,
        action_time: None,
    })
}

/// Decrypt an audit record's payload.
pub fn open_record(sealer: &Sealer<'_>, key: &SymKey, r: &AuditRecord) -> Result<AuditPayload> {
    AuditPayload::decode(&sealer.open(key, &r.payload, Tag::ActionPayload)?)
}

impl VaultClient {
    /// Create a token (§18.15 steps 1–3): a token key encrypted to and
    /// signed by the primary user key; the credential combines the returned
    /// token with the key.
    pub async fn create_access_token(
        &self,
        name: &str,
        expire_time: i64,
        agent: bool,
    ) -> Result<CreatedToken> {
        let key = SymKey::generate();
        let wrapped = b64(self.keys.user_ring()?.encrypt(key.as_bytes(), true, "")?.0);
        let flags = if agent {
            let mut m = Map::new();
            m.insert(self.cfg.prop_pat_agent_flag.clone(), json!(true));
            Value::Object(m)
        } else {
            Value::Null
        };
        let v = get_json(
            &self.api,
            Request::post("/account/v4/personal-access-token").json(json!({
                "Name": name,
                "Products": [self.cfg.pat_product],
                "PersonalAccessTokenKey": wrapped,
                "ExpireTime": expire_time,
                "Flags": flags,
            })),
        )
        .await?;
        let token: AccessToken = crate::mobile::field(&v, "PersonalAccessToken")?;
        let t = token
            .token
            .clone()
            .ok_or_else(|| Error::Invalid("the token was not returned".into()))?;
        Ok(CreatedToken {
            credential: credential(&t, &key),
            token,
            key,
        })
    }

    /// Grant a token read access to a vault: every rotation of the vault key
    /// wrapped with the token key (`sharekey`).
    pub async fn grant_vault(
        &self,
        pat_id: &str,
        token_key: &SymKey,
        share_id: &str,
    ) -> Result<String> {
        self.grant_vault_as(pat_id, token_key, share_id, role::READ).await
    }

    /// Grant a token access to a vault with `share_role` [`role::READ`] or
    /// [`role::WRITE`] (§18.15 step 4). Only vaults the user can write to
    /// may be granted; the manager role is never offered.
    pub async fn grant_vault_as(
        &self,
        pat_id: &str,
        token_key: &SymKey,
        share_id: &str,
        share_role: &str,
    ) -> Result<String> {
        if share_role != role::READ && share_role != role::WRITE {
            return Err(Error::Invalid(format!("access tokens get read or write access, not role {share_role}")));
        }
        let share = self.open_share(share_id)?;
        if !share.share.can_write() {
            return Err(Error::NotAllowed("only vaults the user can write to may be granted".into()));
        }
        let keys: Vec<Value> = share
            .keys
            .iter()
            .map(|(r, k)| Ok(json!({"KeyRotation": r, "Key": self.sealer().wrap(token_key, k, Tag::ShareKey)?})))
            .collect::<Result<_>>()?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/personal-access-token/{}/access", pat_id)).json(json!({
                "ShareID": share_id, "TargetType": target::VAULT, "ShareRoleID": share_role, "Keys": keys,
            })),
        )
        .await?;
        Ok(v.pointer("/Access/ShareID")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Grant a token read access to one item: every rotation of its key.
    pub async fn grant_item(
        &self,
        pat_id: &str,
        token_key: &SymKey,
        share_id: &str,
        item_id: &str,
    ) -> Result<String> {
        let keys: Vec<Value> = self
            .item_key_rotations(share_id, item_id)
            .await?
            .iter()
            .map(|(r, k)| Ok(json!({"KeyRotation": r, "Key": self.sealer().wrap(token_key, k, Tag::ShareKey)?})))
            .collect::<Result<_>>()?;
        let v = get_json(
            &self.api,
            Request::post(crate::util::api_path!("/pass/v1/personal-access-token/{}/access", pat_id)).json(json!({
                "ShareID": share_id, "TargetType": target::ITEM, "TargetID": item_id, "ShareRoleID": role::READ, "Keys": keys,
            })),
        )
        .await?;
        Ok(v.pointer("/Access/ShareID")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Read a token's audit records (the owner), decrypting each payload.
    pub async fn audit_records(
        &self,
        t: &AccessToken,
    ) -> Result<Vec<(AuditRecord, Option<AuditPayload>)>> {
        let key = token_key(t, &*self.keys.user_ring()?)?;
        let records = audit_log(&self.api, &t.id).await?;
        let sealer = self.sealer();
        Ok(records
            .into_iter()
            .map(|r| {
                let p = open_record(&sealer, &key, &r).ok();
                (r, p)
            })
            .collect())
    }
}

/// The token-scoped shares of a token.
pub async fn grants(api: &ApiClient, pat_id: &str) -> Result<Vec<Value>> {
    paginate(
        api,
        Request::get(crate::util::api_path!("/pass/v1/personal-access-token/{}/access", pat_id)),
        "/Shares",
        "/LastToken",
        "Since",
    )
    .await
}

/// Revoke a grant (`share_id` is the token-scoped share from [`grants`]).
pub async fn revoke_grant(api: &ApiClient, pat_id: &str, share_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/pass/v1/personal-access-token/{}/access/{}", pat_id, share_id)),
    )
    .await
    .map(|_| ())
}

/// List tokens (including expired ones).
pub async fn list(api: &ApiClient, pat_product: &str) -> Result<Vec<AccessToken>> {
    let v = get_json(
        api,
        Request::get("/account/v4/personal-access-token")
            .query("IncludeExpired", 1)
            .query("Product", pat_product),
    )
    .await?;
    // `{"PersonalAccessTokens": {"PersonalAccessTokens": [...], "Total",
    // "LastToken"}}` (double nested); a bare array is accepted as well.
    match v.get("PersonalAccessTokens") {
        Some(Value::Object(o)) => crate::mobile::field_or_default(&Value::Object(o.clone()), "PersonalAccessTokens"),
        Some(a @ Value::Array(_)) => Ok(crate::lenient::from_value(a.clone())?),
        _ => Ok(Vec::new()),
    }
}

/// Delete a token.
pub async fn delete(api: &ApiClient, pat_id: &str) -> Result<()> {
    get_json(
        api,
        Request::delete(crate::util::api_path!("/account/v4/personal-access-token/{}", pat_id)),
    )
    .await
    .map(|_| ())
}

/// Token holders: record actions.
pub async fn record(api: &ApiClient, records: &[AuditRecord]) -> Result<()> {
    get_json(
        api,
        Request::post("/pass/v1/pat/monitor").json(json!({"Records": records})),
    )
    .await
    .map(|_| ())
}

/// The owner: every audit record of a token. A page shorter than
/// `PageSize` is the last one, even with a non-null `NextSince`.
pub async fn audit_log(api: &ApiClient, pat_id: &str) -> Result<Vec<AuditRecord>> {
    let mut out = Vec::new();
    let mut since: Option<String> = None;
    loop {
        let mut r = Request::get(crate::util::api_path!("/pass/v1/pat/monitor/{}", pat_id))
            .query("PageSize", limits::PAT_AUDIT_PAGE);
        if let Some(s) = &since {
            r = r.query("Since", s);
        }
        let v = get_json(api, r).await?;
        let page: Vec<AuditRecord> = match v.pointer("/Actions/Records") {
            Some(x) if !x.is_null() => crate::lenient::from_value(x.clone())?,
            _ => Vec::new(),
        };
        let n = page.len();
        out.extend(page);
        let next = v.pointer("/Actions/NextSince").and_then(|c| {
            c.as_str()
                .map(str::to_string)
                .or_else(|| c.as_i64().map(|n| n.to_string()))
        });
        if n < limits::PAT_AUDIT_PAGE || next.is_none() || next == since {
            return Ok(out);
        }
        since = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pass::content::AgentAction;

    /// Appendix E.18 (access-token credential).
    #[test]
    fn appendix_e18_credential() {
        let a = SymKey::from_slice(&(0x60u8..0x80).collect::<Vec<_>>()).unwrap();
        let c = credential("pat_example", &a);
        assert_eq!(
            c.as_str(),
            "pat_example::YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8"
        );
        let (t, k) = parse_credential(&c).unwrap();
        assert_eq!((t.as_str(), k), ("pat_example", a));
    }

    #[test]
    fn audit_payloads() {
        let cfg = crate::config::PassConfig {
            aad_action_payload: "ap".into(),
            ..Default::default()
        };
        let s = Sealer(&cfg);
        let k = SymKey::generate();
        let p = AuditPayload {
            agent_action: Some(AgentAction {
                reason: "rotate".into(),
                item_name: "db".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let r = audit_record(&s, &k, "v", Some("i"), 21, &p).unwrap();
        assert_eq!(open_record(&s, &k, &r).unwrap(), p);
        assert!(audit_record(&s, &k, "v", None, 3, &p).is_err());
        let j = serde_json::to_value(&r).unwrap();
        assert!(j.get("PatMonitorRecordID").is_none());
        assert_eq!(j["ObjectID"], "i");
    }
}
