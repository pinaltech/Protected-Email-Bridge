//! Users, addresses, keys, labels, events and settings endpoints (§8.2–§8.5,
//! §8.12).

use serde::Deserialize;
use serde_json::json;

use super::client::{ApiClient, Request};
use super::types::*;
use crate::config::limits;
use crate::error::{Error, Result};
use crate::util::null_default;

impl ApiClient {
    /// `GET /core/v4/users`. Human verification headers are attached when
    /// present (first user fetch after login, §5.3).
    pub async fn get_user(&self) -> Result<User> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "User")]
            user: User,
        }
        let req = self.with_hv(Request::get("/core/v4/users")).await;
        Ok(self.send_json::<R>(req).await?.user)
    }

    /// `GET /core/v4/addresses`, sorted by ascending `Order`.
    pub async fn get_addresses(&self) -> Result<Vec<Address>> {
        self.get_addresses_opt(false).await
    }

    /// `GET /core/v4/addresses?Handles`: the addresses including their
    /// address handles (the presence-only `Handles` parameter).
    pub async fn get_addresses_with_handles(&self) -> Result<Vec<Address>> {
        self.get_addresses_opt(true).await
    }

    async fn get_addresses_opt(&self, handles: bool) -> Result<Vec<Address>> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Addresses", default, deserialize_with = "null_default")]
            addresses: Vec<Address>,
        }
        let path = if handles { "/core/v4/addresses?Handles" } else { "/core/v4/addresses" };
        let mut a = self
            .send_json::<R>(Request::get(path))
            .await?
            .addresses;
        sort_addresses(&mut a);
        Ok(a)
    }

    /// `GET /core/v4/addresses/{id}`.
    pub async fn get_address(&self, id: &str) -> Result<Address> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Address")]
            address: Address,
        }
        Ok(self
            .send_json::<R>(Request::get(crate::util::api_path!("/core/v4/addresses/{}", id)))
            .await?
            .address)
    }

    /// `GET /core/v4/keys/salts`.
    pub async fn get_key_salts(&self) -> Result<Vec<KeySalt>> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "KeySalts", default, deserialize_with = "null_default")]
            key_salts: Vec<KeySalt>,
        }
        Ok(self
            .send_json::<R>(Request::get("/core/v4/keys/salts"))
            .await?
            .key_salts)
    }

    /// `GET /core/v4/keys?Email=` (§6.4).
    pub async fn get_public_keys(&self, email: &str) -> Result<PublicKeys> {
        self.send_json(Request::get("/core/v4/keys").query("Email", email))
            .await
    }

    /// `GET /core/v4/labels?Type=<n>`.
    pub async fn get_labels(&self, kind: i64) -> Result<Vec<Label>> {
        // `Labels` may be an array or an object keyed by label ID.
        let v: serde_json::Value = self
            .send_json(Request::get("/core/v4/labels").query("Type", kind))
            .await?;
        Ok(crate::mobile::wire::values_of(
            v.get("Labels").cloned().unwrap_or(serde_json::Value::Null),
        )?)
    }

    /// Labels of the given types, concatenated in order.
    pub async fn get_labels_of(&self, kinds: &[i64]) -> Result<Vec<Label>> {
        let mut out = Vec::new();
        for k in kinds {
            out.extend(self.get_labels(*k).await?);
        }
        Ok(out)
    }

    /// Read a single label by listing the relevant types (§8.4).
    pub async fn get_label(&self, id: &str, kinds: &[i64]) -> Result<Label> {
        self.get_labels_of(kinds)
            .await?
            .into_iter()
            .find(|l| l.id == id)
            .ok_or_else(|| Error::NotFound(format!("label {id}")))
    }

    /// `POST /core/v4/labels`.
    pub async fn create_label(
        &self,
        name: &str,
        color: &str,
        kind: i64,
        parent_id: Option<&str>,
    ) -> Result<Label> {
        self.create_label_with(name, color, kind, parent_id, &LabelOptions::default())
            .await
    }

    /// `POST /core/v4/labels` with the optional `Expanded` flag (`Sticky`
    /// and `Display` are accepted by updates only).
    pub async fn create_label_with(
        &self,
        name: &str,
        color: &str,
        kind: i64,
        parent_id: Option<&str>,
        opts: &LabelOptions,
    ) -> Result<Label> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Label")]
            label: Label,
        }
        let mut body = json!({ "Name": name, "Color": color, "Type": kind });
        if let Some(p) = parent_id.filter(|p| !p.is_empty()) {
            body["ParentID"] = json!(p);
        }
        if let Some(e) = opts.expanded {
            body["Expanded"] = json!(u8::from(e));
        }
        Ok(self
            .send_json::<R>(Request::post("/core/v4/labels").json(body))
            .await?
            .label)
    }

    /// `PUT /core/v4/labels/{id}`.
    pub async fn update_label(
        &self,
        id: &str,
        name: &str,
        color: &str,
        parent_id: Option<&str>,
    ) -> Result<Label> {
        self.update_label_with(id, name, color, parent_id, &LabelOptions::default())
            .await
    }

    /// `PUT /core/v4/labels/{id}` with the optional `Sticky`, `Expanded`
    /// and `Display` flags.
    pub async fn update_label_with(
        &self,
        id: &str,
        name: &str,
        color: &str,
        parent_id: Option<&str>,
        opts: &LabelOptions,
    ) -> Result<Label> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Label")]
            label: Label,
        }
        let mut body = json!({ "Name": name, "Color": color });
        if let Some(p) = parent_id.filter(|p| !p.is_empty()) {
            body["ParentID"] = json!(p);
        }
        for (k, v) in [("Sticky", opts.sticky), ("Expanded", opts.expanded), ("Display", opts.display)] {
            if let Some(v) = v {
                body[k] = json!(u8::from(v));
            }
        }
        Ok(self
            .send_json::<R>(Request::put(crate::util::api_path!("/core/v4/labels/{}", id)).json(body))
            .await?
            .label)
    }

    /// `DELETE /core/v4/labels/{id}`.
    pub async fn delete_label(&self, id: &str) -> Result<()> {
        self.send(Request::delete(crate::util::api_path!("/core/v4/labels/{}", id)))
            .await?;
        Ok(())
    }

    /// `GET /core/v4/events/latest` → EventID.
    pub async fn get_latest_event_id(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "EventID")]
            event_id: String,
        }
        Ok(self
            .send_json::<R>(Request::get("/core/v4/events/latest"))
            .await?
            .event_id)
    }

    /// `GET /core/v4/events/{id}` — a single event.
    pub async fn get_event(&self, event_id: &str) -> Result<Event> {
        self.send_json(Request::get(crate::util::api_path!("/core/v4/events/{}", event_id)))
            .await
    }

    /// [`Self::get_event`], also returning the response exactly as the
    /// Service sent it, with the fields [`Event`] does not model.
    pub async fn get_event_raw(&self, event_id: &str) -> Result<(Event, serde_json::Value)> {
        let raw = self
            .send(Request::get(crate::util::api_path!("/core/v4/events/{}", event_id)))
            .await?;
        Ok((raw.json()?, raw.json()?))
    }

    /// Chained fetch (§8.5): follow `More = 1` up to the chain cap. Returns
    /// an empty list when nothing changed.
    pub async fn get_events_chained(&self, event_id: &str) -> Result<Vec<Event>> {
        Ok(self
            .chain_events(event_id, false)
            .await?
            .into_iter()
            .map(|(e, _)| e)
            .collect())
    }

    /// [`Self::get_events_chained`], with each event's raw response as in
    /// [`Self::get_event_raw`].
    pub async fn get_events_chained_raw(
        &self,
        event_id: &str,
    ) -> Result<Vec<(Event, serde_json::Value)>> {
        Ok(self
            .chain_events(event_id, true)
            .await?
            .into_iter()
            .map(|(e, raw)| (e, raw.unwrap_or_default()))
            .collect())
    }

    async fn chain_events(
        &self,
        event_id: &str,
        keep_raw: bool,
    ) -> Result<Vec<(Event, Option<serde_json::Value>)>> {
        let mut out = Vec::new();
        let mut cursor = event_id.to_string();
        for _ in 0..limits::EVENT_CHAIN_CAP {
            let (ev, raw) = if keep_raw {
                let (ev, raw) = self.get_event_raw(&cursor).await?;
                (ev, Some(raw))
            } else {
                (self.get_event(&cursor).await?, None)
            };
            if ev.event_id == cursor {
                break;
            }
            cursor = ev.event_id.clone();
            let more = ev.more;
            out.push((ev, raw));
            if !more {
                break;
            }
        }
        Ok(out)
    }

    /// `GET /core/v4/settings`.
    pub async fn get_user_settings(&self) -> Result<UserSettings> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "UserSettings", default)]
            user_settings: UserSettings,
        }
        Ok(self
            .send_json::<R>(Request::get("/core/v4/settings"))
            .await?
            .user_settings)
    }
}

/// Optional label flags (§8.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LabelOptions {
    pub sticky: Option<bool>,
    pub expanded: Option<bool>,
    pub display: Option<bool>,
}
