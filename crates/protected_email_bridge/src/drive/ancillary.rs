//! Settings and ancillary endpoints (§20.21), abuse reporting (§20.22),
//! maintenance procedures (§20.23) and organisation volumes (§20.24).

use std::sync::Mutex;
use std::time::Instant;

use serde_json::{Map, Value, json};

use super::api::Entitlements;
use super::crypt;
use super::model::*;
use super::{DriveClient, Signer};
use crate::config::limits::drive as limits;
use crate::error::{Error, Result};
use crate::util::{b64, b64_decode};

/// The user settings (§20.21.1).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DriveSettings {
    pub layout: Option<i64>,
    pub sort: Option<i64>,
    pub revision_retention_days: Option<i64>,
    pub photo_tags: Option<Vec<i64>>,
    /// Encrypted content search (§20.26) enabled.
    pub content_search_enabled: Option<bool>,
    pub docs_comments_notifications_enabled: Option<bool>,
    pub docs_comments_notifications_include_document_name: Option<bool>,
    pub docs_font_preference: Option<String>,
    /// The `Defaults` object as served.
    pub defaults: Value,
}

impl DriveSettings {
    fn parse(v: &Value) -> Self {
        let s = v.get("UserSettings").cloned().unwrap_or_default();
        Self {
            layout: s.get("Layout").and_then(Value::as_i64),
            sort: s.get("Sort").and_then(Value::as_i64),
            revision_retention_days: s.get("RevisionRetentionDays").and_then(Value::as_i64),
            photo_tags: s
                .get("PhotoTags")
                .and_then(|t| crate::lenient::from_value(t.clone()).ok()),
            content_search_enabled: s.get("ContentSearchEnabled").and_then(Value::as_bool),
            docs_comments_notifications_enabled: s
                .get("DocsCommentsNotificationsEnabled")
                .and_then(Value::as_bool),
            docs_comments_notifications_include_document_name: s
                .get("DocsCommentsNotificationsIncludeDocumentName")
                .and_then(Value::as_bool),
            docs_font_preference: s
                .get("DocsFontPreference")
                .and_then(Value::as_str)
                .map(str::to_string),
            defaults: v.get("Defaults").cloned().unwrap_or_default(),
        }
    }
}

/// An abuse report (§20.22). `bona_fide` MUST come from an explicit user
/// confirmation: a report discloses the share's decryption secret.
#[derive(Debug, Clone, Default)]
pub struct AbuseReport {
    pub category: String,
    pub message: Option<String>,
    pub reporter_email: Option<String>,
    pub link_id: Option<String>,
    pub revision_id: Option<String>,
    pub bona_fide: bool,
}

/// Sends the activity ping at most once every 6 hours (§20.21.3).
#[derive(Default)]
pub struct ActivityPinger {
    last: Mutex<Option<Instant>>,
}

impl ActivityPinger {
    /// Ping if due; returns whether a ping was sent.
    pub async fn ping(&self, client: &DriveClient) -> Result<bool> {
        {
            let l = self.last.lock().unwrap_or_else(|e| e.into_inner());
            if l.is_some_and(|t| t.elapsed() < limits::ACTIVITY_PING) {
                return Ok(false);
            }
        }
        client.api.ping_active().await?;
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        Ok(true)
    }
}

impl DriveClient {
    // -- Settings and entitlements (§20.21.1, §20.21.2) ----------------------

    pub async fn settings(&self) -> Result<DriveSettings> {
        Ok(DriveSettings::parse(&self.api.settings().await?))
    }

    /// Change settings (at least one). Sort and retention values are
    /// checked against Appendix C.66.
    pub async fn update_settings(&self, changes: Map<String, Value>) -> Result<DriveSettings> {
        if let Some(s) = changes.get("Sort").and_then(Value::as_i64)
            && ![1, 2, 4, -1, -2, -4].contains(&s)
        {
            return Err(Error::Invalid("invalid sort value".into()));
        }
        if let Some(d) = changes.get("RevisionRetentionDays").and_then(Value::as_i64)
            && !settings_codes::RETENTION_DAYS.contains(&d)
        {
            return Err(Error::Invalid("invalid revision retention".into()));
        }
        if let Some(l) = changes.get("Layout").and_then(Value::as_i64)
            && !matches!(l, 0 | 1)
        {
            return Err(Error::Invalid("invalid layout".into()));
        }
        Ok(DriveSettings::parse(
            &self.api.put_settings(&changes).await?,
        ))
    }

    pub async fn entitlements(&self) -> Result<Entitlements> {
        self.api.entitlements().await
    }

    // -- Recently accessed items (§20.21.5) ----------------------------------

    /// Report opened items `(volume, link, access time)`, ≤ 50 per request.
    pub async fn report_recently_accessed(
        &self,
        photos: bool,
        items: &[(String, String, i64)],
    ) -> Result<()> {
        for chunk in items.chunks(limits::RECENT_ITEMS_BATCH) {
            let v: Vec<Value> = chunk
                .iter()
                .map(|(vol, l, t)| json!({ "VolumeID": vol, "LinkID": l, "AccessTime": t }))
                .collect();
            self.api.recently_accessed(photos, &v).await?;
        }
        Ok(())
    }

    // -- Abuse reporting (§20.22) --------------------------------------------

    fn check_report(&self, r: &AbuseReport, anonymous: bool) -> Result<()> {
        if !r.bona_fide {
            return Err(Error::NotAllowed(
                "an abuse report needs explicit user confirmation".into(),
            ));
        }
        if !abuse_category::ALL.contains(&r.category.as_str()) {
            return Err(Error::Invalid("unknown abuse category".into()));
        }
        let needs = matches!(
            r.category.as_str(),
            abuse_category::COPYRIGHT | abuse_category::STOLEN_DATA
        );
        if needs && r.message.as_deref().is_none_or(str::is_empty) {
            return Err(Error::Invalid("this category needs a message".into()));
        }
        if needs && anonymous && r.reporter_email.as_deref().is_none_or(str::is_empty) {
            return Err(Error::Invalid(
                "this category needs the reporter's e-mail".into(),
            ));
        }
        Ok(())
    }

    fn report_body(&self, r: &AbuseReport, share_id: &str, passphrase: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("ShareID".into(), json!(share_id));
        m.insert("SharePassphrase".into(), json!(b64(passphrase.as_bytes())));
        m.insert("AbuseCategory".into(), json!(r.category));
        m.insert("ReporterMessage".into(), json!(r.message));
        m.insert("ReporterEmail".into(), json!(r.reporter_email));
        m.insert("LinkID".into(), json!(r.link_id));
        m.insert("RevisionID".into(), json!(r.revision_id));
        m.insert("BonaFide".into(), json!(true));
        m
    }

    /// Report a share reached directly (as owner or member). Members also
    /// disclose their key-packet session key.
    pub async fn report_share(&self, share_id: &str, r: &AbuseReport) -> Result<()> {
        self.check_report(r, false)?;
        let s = self.share(share_id).await?;
        let mut body = self.report_body(r, share_id, &s.passphrase);
        let b = self.api.get_share(share_id).await?;
        if let Some(m) = b.memberships.iter().find(|m| !m.key_packet.is_empty())
            && let Ok(ring) = self.address_ring(&m.address_id)
            && let Ok(sk) = ring.decrypt_session_key(&b64_decode(&m.key_packet)?)
        {
            body.insert("MemberSessionKey".into(), json!(b64(&*sk.key)));
        }
        self.api.report_share(&Value::Object(body)).await
    }

    /// Report the currently opened public link: the full URL and password
    /// are disclosed.
    pub async fn report_link(&self, share_id: &str, r: &AbuseReport) -> Result<()> {
        let l = self
            .link
            .clone()
            .ok_or_else(|| Error::Invalid("not a public-link client".into()))?;
        self.check_report(r, self.session.is_none())?;
        let generated = super::links::split_password(l.flags, &l.password).0;
        let url = super::links::link_url(
            None,
            &self.cfg.file_public_link_base_url,
            &l.session.token,
            &generated,
        );
        let mut body = Map::new();
        body.insert("ShareID".into(), json!(share_id));
        body.insert("ShareURL".into(), json!(url));
        body.insert("ShareURLPassword".into(), json!(&*l.password));
        body.insert("AbuseCategory".into(), json!(r.category));
        body.insert("ReporterMessage".into(), json!(r.message));
        body.insert("ReporterEmail".into(), json!(r.reporter_email));
        body.insert("LinkID".into(), json!(r.link_id));
        body.insert("RevisionID".into(), json!(r.revision_id));
        body.insert("BonaFide".into(), json!(true));
        self.api.report_share(&Value::Object(body)).await
    }

    /// Report a pending invitation (§20.22).
    pub async fn report_invitation(&self, inv: &str, r: &AbuseReport) -> Result<()> {
        self.check_report(r, false)?;
        let (share_id, passphrase, sk) = self.invitation_secrets(inv).await?;
        let mut body = self.report_body(r, &share_id, &passphrase);
        body.insert("MemberSessionKey".into(), json!(b64(&*sk.key)));
        self.api.report_share(&Value::Object(body)).await
    }

    // -- Maintenance (§20.23) ------------------------------------------------

    /// Add node-key packets to historical standard shares (§20.23.1).
    /// Returns the migrated share IDs.
    pub async fn migrate_share_key_packets(&self) -> Result<Vec<String>> {
        let ids = match self.api.unmigrated_shares().await {
            Ok(ids) => ids,
            Err(e) if matches!(e.status(), Some(404)) || matches!(super::code(&e), Some(2000)) => {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        };
        let mut migrated = Vec::new();
        let mut packets: Vec<Value> = Vec::new();
        let mut unreadable: Vec<String> = Vec::new();
        for sid in ids {
            let attempt: Result<Value> = async {
                let s = self.share(&sid).await?;
                let root = self.trusted_node(&s.volume_id, &s.root_link_id).await?;
                let k = root.keys()?.key.clone();
                Ok(json!({
                    "ShareID": sid,
                    "PassphraseNodeKeyPacket": b64(s.passphrase_session_key.encrypt_to(&k.public_key())?),
                }))
            }
            .await;
            match attempt {
                Ok(p) => packets.push(p),
                // Readable, but not shown to be the account's: left as it is.
                Err(Error::Unverified { .. }) => {}
                Err(_) => unreadable.push(sid.clone()),
            }
            if packets.len() + unreadable.len() >= limits::MIGRATION_BATCH {
                let r = self.api.migrate_shares(&packets, &unreadable).await?;
                migrated.extend(
                    crate::lenient::from_value::<Vec<String>>(
                        r.get("ShareIDs").cloned().unwrap_or_default(),
                    )
                    .unwrap_or_default(),
                );
                packets.clear();
                unreadable.clear();
            }
        }
        if !packets.is_empty() || !unreadable.is_empty() {
            let r = self.api.migrate_shares(&packets, &unreadable).await?;
            migrated.extend(
                crate::lenient::from_value::<Vec<String>>(
                    r.get("ShareIDs").cloned().unwrap_or_default(),
                )
                .unwrap_or_default(),
            );
        }
        Ok(migrated)
    }

    /// Give folders without a hash key a new one (§20.23.2, deprecated).
    pub async fn fix_missing_hash_keys(&self) -> Result<usize> {
        let mut out = Vec::new();
        for item in self.api.missing_hash_keys().await? {
            let (Some(vol), Some(link)) = (
                item.get("VolumeID").and_then(Value::as_str),
                item.get("LinkID").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Ok(n) = self.node(vol, link).await else {
                continue;
            };
            let Ok(k) = n.keys() else { continue };
            let (_, enc) = crypt::generate_hash_key(&k.key)?;
            out.push(
                json!({ "LinkID": link, "VolumeID": vol, "PGPArmoredEncryptedNodeHashKey": enc }),
            );
        }
        if !out.is_empty() {
            self.api.put_missing_hash_keys(&out).await?;
        }
        Ok(out.len())
    }

    /// Report the progress of a content hash check (§20.23.3): `state` 1
    /// at the start (zero counts), 2 or 3 at the end.
    pub async fn report_hash_check(
        &self,
        client_uid: &str,
        state: i64,
        inspected: u64,
        refreshed: u64,
        failed: u64,
    ) -> Result<()> {
        self.api
            .report_hash_check(&json!({
                "ClientUID": client_uid,
                "RefreshedItemCount": refreshed,
                "InspectedItemCount": inspected,
                "FailedItemCount": failed,
                "State": state,
            }))
            .await
    }

    // -- Organisation volumes (§20.24) ---------------------------------------

    /// Create an organisation volume (administrators): the main-volume body
    /// plus `OrganizationID`, `VolumeName` and `MaxSpace`.
    pub async fn create_organisation_volume(
        &self,
        organization_id: &str,
        volume_name: &str,
        max_space: i64,
    ) -> Result<Value> {
        let Signer::Address {
            address_id,
            address_key_id,
            key,
            ..
        } = self.primary_signer()?
        else {
            unreachable!()
        };
        let (share, root, name, hash_key) = Self::root_payload(&key, limits::ROOT_FOLDER_NAME)?;
        self.api
            .create_organisation_volume(&json!({
                "AddressID": address_id,
                "AddressKeyID": address_key_id,
                "ShareKey": share.armored_key,
                "SharePassphrase": share.passphrase_message,
                "SharePassphraseSignature": share.passphrase_signature,
                "FolderName": name,
                "FolderKey": root.armored_key,
                "FolderPassphrase": root.passphrase_message,
                "FolderPassphraseSignature": root.passphrase_signature,
                "FolderHashKey": hash_key,
                "OrganizationID": organization_id,
                "VolumeName": volume_name,
                "MaxSpace": max_space,
            }))
            .await
    }
}
