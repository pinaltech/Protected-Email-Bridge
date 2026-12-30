//! Calendar storage: calendars as user-area groups (§13.1), the group root
//! (§13.2), reading events by time range (§13.3), UID-index lookups (§13.5),
//! creating, updating and deleting events (§13.6), alarms through the alarm
//! service (§17.4) and processing received invitations (§13.7).

#[cfg(test)]
mod tests;

use std::sync::Arc;

use super::ics::{self, ParsedCalendar};
use super::{CalendarEvent, RepeatEnd, RepeatRule, Trigger, is_long_event, new_event_id, new_uid, overlaps, short_event_range, uid_index_id};
use crate::blob::{ArchiveDataType, BlobClient, BlobRef};
use crate::crypto::AesKey;
use crate::crypto::sym::wrap_key;
use crate::entities::{EntityClient, Listed};
use crate::entity::Entity;
use crate::entity::codec::encrypt_instance;
use crate::groups::{GroupClient, UserAreaGroup};
use crate::ids::{IdTuple, custom_id_text, new_aggregate_id};
use crate::model::TypeModel;
use crate::push::{AlarmNotification, AlarmOperation};
use crate::rest::MAX_RANGE_COUNT;
use crate::rest::http::Method;
use crate::{Error, Result};

/// Alarm notification operations (Appendix A.12).
const ALARM_CREATE: &str = "0";
const ALARM_DELETE: &str = "2";

/// The lists of a calendar (§13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarRoot {
    pub group: String,
    pub id: String,
    pub short_events: String,
    pub long_events: String,
    pub uid_index: Option<String>,
}

/// An event as stored, with its wire form for later updates.
#[derive(Debug, Clone)]
pub struct StoredEvent {
    pub id: IdTuple,
    pub event: CalendarEvent,
    /// User alarm infos of every user of the calendar (§13.6).
    pub alarm_infos: Vec<IdTuple>,
    pub wire: Entity,
    /// Whether some values could not be decrypted (§7.7.7).
    pub decryption_errors: bool,
}

/// One of the user's alarms on an event (sys#1541).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAlarm {
    pub id: IdTuple,
    pub identifier: String,
    pub trigger: Option<Trigger>,
}

/// A UID-index entry (§13.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UidIndexEntry {
    pub progenitor: Option<IdTuple>,
    pub altered_instances: Vec<IdTuple>,
}

/// A received calendar file waiting to be processed ({M}#1104, §13.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventUpdate {
    pub id: IdTuple,
    pub sender: String,
    pub file: IdTuple,
}

/// What processing one event of a received calendar file did (§13.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvitationOutcome {
    Created(IdTuple),
    Updated(IdTuple),
    Deleted(Vec<IdTuple>),
    /// Not applied, with the reason.
    Ignored(String),
}

/// Calendar operations for a logged-in session.
pub struct CalendarClient<'a> {
    pub entities: &'a EntityClient,
    pub blobs: &'a BlobClient,
}

impl<'a> CalendarClient<'a> {
    pub fn new(entities: &'a EntityClient, blobs: &'a BlobClient) -> Self {
        CalendarClient { entities, blobs }
    }

    fn model(&self, app: &str, type_id: u64) -> Result<Arc<TypeModel>> {
        let app = if app == "M" { self.entities.rest().mail_namespace() } else { app };
        Ok(self.entities.models().require(app, type_id)?.clone())
    }

    /// Creates a calendar (§13.1) and refreshes the memberships so that it can be used; returns its group ID.
    pub async fn create_calendar(&self, name: &str) -> Result<String> {
        let group = GroupClient::new(self.entities).create_user_area_group(UserAreaGroup::Calendar, name).await?;
        self.entities.keys().refresh_memberships().await?;
        Ok(group)
    }

    /// Deletes a calendar with its events (§13.1).
    pub async fn delete_calendar(&self, group: &str) -> Result<()> {
        GroupClient::new(self.entities).delete_user_area_group(UserAreaGroup::Calendar, group).await
    }

    /// The calendar group root of a calendar group (§13.2).
    pub async fn root(&self, group: &str) -> Result<CalendarRoot> {
        let model = self.model("M", 947)?;
        let root = self.entities.rest().load_root(group, &model).await?;
        Ok(CalendarRoot {
            group: group.to_string(),
            id: root.element_id(&model).ok_or_else(|| Error::malformed("calendar group root without ID"))?,
            short_events: root.single_ref(954).ok_or_else(|| Error::malformed("calendar group root without short events"))?,
            long_events: root.single_ref(955).ok_or_else(|| Error::malformed("calendar group root without long events"))?,
            uid_index: root.aggregate(1103).and_then(|i| i.single_ref(1102)),
        })
    }

    async fn stored(&self, model: &TypeModel, wire: Entity) -> Result<StoredEvent> {
        let d = self.entities.decrypt(model, &wire).await?;
        Ok(StoredEvent {
            id: wire.id_tuple(model).ok_or_else(|| Error::malformed("event without ID"))?,
            event: CalendarEvent::from_entity(&d.entity),
            alarm_infos: wire.ref_tuples(946),
            decryption_errors: d.has_errors(),
            wire,
        })
    }

    /// [`stored`](Self::stored) for one event of a list. With `left_out`, one
    /// whose keys don't open is noted there instead of failing the list.
    async fn listed(&self, model: &TypeModel, wire: Entity, left_out: &mut Option<&mut Vec<IdTuple>>) -> Result<Option<StoredEvent>> {
        let id = wire.id_tuple(model);
        match self.stored(model, wire).await {
            Ok(e) => Ok(Some(e)),
            Err(e) => match (left_out, id) {
                (Some(left_out), Some(id)) if e.of_one_instance() => {
                    tracing::warn!("calendar event left out: {e}");
                    left_out.push(id);
                    Ok(None)
                }
                _ => Err(e),
            },
        }
    }

    /// Loads one event.
    pub async fn event(&self, id: &IdTuple) -> Result<StoredEvent> {
        let model = self.model("M", 933)?;
        let wire = self.entities.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
        self.stored(&model, wire).await
    }

    /// Every long event (repeating or longer than 15 days, §13.3).
    pub async fn long_events(&self, root: &CalendarRoot) -> Result<Vec<StoredEvent>> {
        self.long_into(root, None).await
    }

    async fn long_into(&self, root: &CalendarRoot, mut left_out: Option<&mut Vec<IdTuple>>) -> Result<Vec<StoredEvent>> {
        let model = self.model("M", 933)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, &root.long_events).await? {
            out.extend(self.listed(&model, wire, &mut left_out).await?);
        }
        Ok(out)
    }

    /// Short events overlapping `[from, to)`: the short-events list is read from
    /// ID(`from − 15 d`) up to ID(`to + 15 d`) and filtered by the decrypted times (§13.3).
    pub async fn short_events(&self, root: &CalendarRoot, from_ms: i64, to_ms: i64) -> Result<Vec<StoredEvent>> {
        self.short_into(root, from_ms, to_ms, None).await
    }

    async fn short_into(&self, root: &CalendarRoot, from_ms: i64, to_ms: i64, mut left_out: Option<&mut Vec<IdTuple>>) -> Result<Vec<StoredEvent>> {
        let model = self.model("M", 933)?;
        let (mut start, end) = short_event_range(from_ms, to_ms);
        let end_ms: i64 = custom_id_text(&end)?.parse().map_err(|_| Error::malformed("bad range end"))?;
        let mut out = Vec::new();
        loop {
            let page = self.entities.rest().load_range(&model, &root.short_events, &start, MAX_RANGE_COUNT, false).await?;
            let full = page.len() == MAX_RANGE_COUNT;
            let mut past_end = false;
            for wire in page {
                let Some(id) = wire.id_tuple(&model) else { continue };
                if custom_id_text(&id.element_id).ok().and_then(|t| t.parse::<i64>().ok()).is_some_and(|t| t > end_ms) {
                    past_end = true;
                    break;
                }
                start = id.element_id.clone();
                if let Some(stored) = self.listed(&model, wire, &mut left_out).await?
                    && overlaps(&stored.event, from_ms, to_ms)
                {
                    out.push(stored);
                }
            }
            if past_end || !full {
                return Ok(out);
            }
        }
    }

    /// Short events overlapping `[from, to)` and every long event. Long events are
    /// returned unexpanded; their occurrences come from the repeat rule.
    pub async fn events(&self, root: &CalendarRoot, from_ms: i64, to_ms: i64) -> Result<Vec<StoredEvent>> {
        let mut out = self.short_events(root, from_ms, to_ms).await?;
        out.extend(self.long_events(root).await?);
        Ok(out)
    }

    /// [`events`](Self::events), naming the events whose keys don't open
    /// instead of failing. The calendar's own key still has to open.
    pub async fn events_listed(&self, root: &CalendarRoot, from_ms: i64, to_ms: i64) -> Result<Listed<StoredEvent>> {
        self.entities.keys().current_group_key(&root.group).await?;
        let mut left_out = Vec::new();
        let mut items = self.short_into(root, from_ms, to_ms, Some(&mut left_out)).await?;
        items.extend(self.long_into(root, Some(&mut left_out)).await?);
        Ok(Listed { items, left_out })
    }

    /// Looks up a UID in the calendar's UID index (§13.5); `None` when unknown.
    pub async fn lookup_uid(&self, root: &CalendarRoot, uid: &str) -> Result<Option<UidIndexEntry>> {
        let Some(list) = &root.uid_index else { return Ok(None) };
        let model = self.model("M", 1093)?;
        match self.entities.rest().load(&model, Some(list), &uid_index_id(uid)).await {
            Ok(e) => Ok(Some(UidIndexEntry { progenitor: e.single_ref_tuple(1099), altered_instances: e.ref_tuples(1321) })),
            Err(e) if e.status() == Some(404) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Creates an event (§13.6): a UID is assigned when missing, the element ID
    /// is the randomly shifted start in the short or long list, and alarms are
    /// created afterwards (§17.4).
    pub async fn create_event(&self, root: &CalendarRoot, event: &CalendarEvent, alarms: &[Trigger], service_domain: &str) -> Result<IdTuple> {
        let mut event = event.clone();
        if event.uid.is_none() {
            event.uid = Some(new_uid(&root.group, self.entities.rest().clock().now_ms(), service_domain));
        }
        let id = self.insert(root, &event).await?;
        self.save_alarms(&id, &event, alarms).await?;
        Ok(id)
    }

    async fn insert(&self, root: &CalendarRoot, event: &CalendarEvent) -> Result<IdTuple> {
        let model = self.model("M", 933)?;
        let list = if is_long_event(event) { &root.long_events } else { &root.short_events };
        let id = IdTuple::new(list.clone(), new_event_id(event.start_ms));
        let mut plain = event.to_entity();
        plain.set_ref_tuples(946, &[]);
        plain.set_raw(935, serde_json::to_value(&id).expect("ID tuples serialise"));
        self.entities.create(&model, Some(list), plain, &root.group).await?;
        Ok(id)
    }

    /// Updates an event (§13.6). The UID is kept. When the start time moves or
    /// the event switches between short and long, it is deleted and created again
    /// under a new ID; otherwise it is patched in place, keeping the key material
    /// and other users' alarms. The user's alarms are replaced by `alarms`, or
    /// re-created unchanged when `None`. Returns the event's (possibly new) ID.
    pub async fn update_event(&self, root: &CalendarRoot, stored: &StoredEvent, event: &CalendarEvent, alarms: Option<&[Trigger]>) -> Result<IdTuple> {
        if stored.decryption_errors {
            return Err(Error::invalid("cannot update an event with decryption errors"));
        }
        let mut event = event.clone();
        event.uid = stored.event.uid.clone();
        let own = self.user_alarms(stored).await?;
        let triggers: Vec<Trigger> = match alarms {
            Some(t) => t.to_vec(),
            None => own.iter().filter_map(|a| a.trigger).collect(),
        };
        // The event changes first, so that a failed write leaves the old alarms in place.
        let recreate = event.start_ms != stored.event.start_ms || is_long_event(&event) != is_long_event(&stored.event);
        let id = if recreate {
            let model = self.model("M", 933)?;
            self.entities.rest().delete(&model, Some(&stored.id.list_id), &stored.id.element_id).await?;
            match self.insert(root, &event).await {
                Ok(id) => id,
                Err(e) => {
                    // Refused: the old one comes back. With no answer, or a gateway's
                    // timeout, the new one may have been made.
                    if !matches!(e.action(), crate::ErrorAction::Offline | crate::ErrorAction::RetryLater)
                        && let Err(back) = self.restore(root, stored, &own).await
                    {
                        tracing::warn!("calendar event not made again: {back}");
                    }
                    return Err(e);
                }
            }
        } else {
            let model = self.model("M", 933)?;
            let mut modified = self.entities.decrypt(&model, &stored.wire).await?.entity;
            for (k, v) in event.to_entity().0 {
                modified.0.insert(k, v);
            }
            let own_ids: Vec<&IdTuple> = own.iter().map(|a| &a.id).collect();
            let kept: Vec<IdTuple> = stored.alarm_infos.iter().filter(|a| !own_ids.contains(a)).cloned().collect();
            modified.set_ref_tuples(946, &kept);
            self.entities.update(&model, &stored.wire, &modified).await?;
            stored.id.clone()
        };
        self.delete_alarms(stored, &own).await?;
        self.save_alarms(&id, &event, &triggers).await?;
        Ok(id)
    }

    /// Makes a deleted event again, with the user's alarms.
    async fn restore(&self, root: &CalendarRoot, stored: &StoredEvent, own: &[UserAlarm]) -> Result<()> {
        let id = self.insert(root, &stored.event).await?;
        self.delete_alarms(stored, own).await?;
        let triggers: Vec<Trigger> = own.iter().filter_map(|a| a.trigger).collect();
        self.save_alarms(&id, &stored.event, &triggers).await
    }

    /// Deletes an event and the user's alarms on it.
    pub async fn delete_event(&self, stored: &StoredEvent) -> Result<()> {
        let own = self.user_alarms(stored).await?;
        self.delete_alarms(stored, &own).await?;
        let model = self.model("M", 933)?;
        self.entities.rest().delete(&model, Some(&stored.id.list_id), &stored.id.element_id).await
    }

    async fn user_alarm_list(&self) -> Result<(Entity, String)> {
        let user = self.entities.keys().load_user().await?;
        let list = user.aggregate(crate::keys::user_attr::ALARM_INFO_LIST).and_then(|l| l.single_ref(1551)).ok_or_else(|| Error::malformed("user without alarm info list"))?;
        Ok((user, list))
    }

    /// The user's own alarms on an event (those in the user's alarm info list).
    pub async fn user_alarms(&self, stored: &StoredEvent) -> Result<Vec<UserAlarm>> {
        let (_, list) = self.user_alarm_list().await?;
        let ids: Vec<String> = stored.alarm_infos.iter().filter(|a| a.list_id == list).map(|a| a.element_id.clone()).collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let model = self.model("sys", 1541)?;
        let mut out = Vec::new();
        for d in self.entities.load_multiple(&model, Some(&list), &ids).await? {
            let info = d.entity.aggregate(1548).unwrap_or_default();
            out.push(UserAlarm {
                id: d.entity.id_tuple(&model).ok_or_else(|| Error::malformed("alarm info without ID"))?,
                identifier: info.string(1539),
                trigger: info.str(1538).filter(|s| !s.is_empty()).and_then(|t| Trigger::parse(t).ok()),
            });
        }
        Ok(out)
    }

    /// Every alarm of the user as a CREATE notification, for a device that
    /// registered after the alarms were set (§17.4 "New device"): the server
    /// does not replay them, so the device schedules these locally. Alarms of
    /// events that no longer exist are skipped.
    pub async fn local_alarms(&self) -> Result<Vec<AlarmNotification>> {
        let (user, list) = self.user_alarm_list().await?;
        let model = self.model("sys", 1541)?;
        let mut out = Vec::new();
        let mut events: std::collections::HashMap<IdTuple, Option<CalendarEvent>> = std::collections::HashMap::new();
        for d in self.entities.load_all(&model, &list).await? {
            let info = d.entity.aggregate(1548).unwrap_or_default();
            let Some(r) = info.aggregate(1540) else { continue };
            let event_id = IdTuple::new(r.string(1535), r.string(1534));
            if !events.contains_key(&event_id) {
                let loaded = match self.event(&event_id).await {
                    Ok(e) => Some(e.event),
                    Err(e) if e.status() == Some(404) => None,
                    Err(e) => return Err(e),
                };
                events.insert(event_id.clone(), loaded);
            }
            let Some(Some(event)) = events.get(&event_id) else { continue };
            out.push(AlarmNotification {
                operation: AlarmOperation::Create,
                alarm_identifier: info.string(1539),
                summary: event.summary.clone(),
                event_start_ms: event.start_ms,
                event_end_ms: event.end_ms,
                trigger: info.str(1538).filter(|s| !s.is_empty()).and_then(|t| Trigger::parse(t).ok()),
                event: event_id,
                repeat_rule: event.repeat_rule.as_ref().map(repeat_rule_ta),
                user: Some(user.string(crate::keys::user_attr::ID)),
            });
        }
        Ok(out)
    }

    /// The user's enabled push identifiers with their session keys (§17.4);
    /// identifiers whose session key cannot be resolved are skipped.
    async fn push_identifiers(&self, user: &Entity) -> Result<Vec<(IdTuple, AesKey)>> {
        let Some(list) = user.aggregate(crate::keys::user_attr::PUSH_IDENTIFIER_LIST).and_then(|l| l.single_ref(637)) else { return Ok(Vec::new()) };
        let model = self.model("sys", 625)?;
        let mut out = Vec::new();
        for wire in self.entities.rest().load_all(&model, &list).await? {
            if wire.bool(1476) {
                continue;
            }
            let Some(id) = wire.id_tuple(&model) else { continue };
            if let Some(sk) = self.entities.keys().resolve_keys(&model, &wire).await?.material.session_key {
                out.push((id, sk));
            }
        }
        Ok(out)
    }

    /// Posts alarm notifications and user alarm infos to the alarm service (§17.4).
    async fn post_alarms(&self, user: &Entity, notifications: Vec<Entity>, user_alarm_infos: Vec<Entity>) -> Result<()> {
        let keys = self.entities.keys();
        let models = self.entities.models().clone();
        let nsk = AesKey::generate();
        let push = self.push_identifiers(user).await?;
        let session_keys: Vec<Entity> = push
            .iter()
            .map(|(id, sk)| {
                let mut k = Entity::new();
                k.set_bytes(2918, &wrap_key(sk, &nsk)).set_ref_tuples(2917, std::slice::from_ref(id));
                k
            })
            .collect();
        let notifications: Vec<Entity> = notifications
            .into_iter()
            .map(|mut n| {
                n.set_aggregates(2927, session_keys.clone()).set_refs(2928, &[keys.user_id().to_string()]);
                n
            })
            .collect();
        let mut body = Entity::new();
        if !notifications.is_empty() {
            let model = self.model("sys", 2929)?;
            let mut notification = Entity::new();
            notification.set_aggregates(2934, notifications);
            let key = self.entities.session_key_mode(&model, &mut notification, keys.user_group_id(), &nsk).await?;
            body.set_aggregates(2935, vec![encrypt_instance(&models, &model, &notification, Some(&key))?]);
        }
        body.set_aggregates(2936, user_alarm_infos);
        let rest = self.entities.rest();
        let body = rest.dto("sys", 1576, body)?;
        let req = rest.service_request(Method::Post, "sys", "alarmservice", Some(1576), None);
        rest.service(req, Some(body)).await.map(|_| ())
    }

    async fn save_alarms(&self, event_id: &IdTuple, event: &CalendarEvent, triggers: &[Trigger]) -> Result<()> {
        if triggers.is_empty() {
            return Ok(());
        }
        let keys = self.entities.keys();
        let user = keys.load_user().await?;
        let models = self.entities.models().clone();
        let info_model = self.model("sys", 2895)?;
        let mut notifications = Vec::new();
        let mut infos = Vec::new();
        for trigger in triggers {
            let alarm_info = alarm_info_ta(&new_aggregate_id(), &trigger.as_wire(), event_id);
            notifications.push(alarm_notification(ALARM_CREATE, event, alarm_info.clone()));
            let mut info = Entity::new();
            info.set_aggregates(2901, vec![alarm_info]);
            let key = self.entities.new_instance_key(&info_model, &mut info, keys.user_group_id()).await?;
            infos.push(encrypt_instance(&models, &info_model, &info, Some(&key))?);
        }
        self.post_alarms(&user, notifications, infos).await
    }

    /// Withdraws alarms from devices (operation DELETE) and deletes the user alarm infos.
    async fn delete_alarms(&self, stored: &StoredEvent, alarms: &[UserAlarm]) -> Result<()> {
        if alarms.is_empty() {
            return Ok(());
        }
        let (user, list) = self.user_alarm_list().await?;
        let blank = CalendarEvent::default();
        let notifications = alarms.iter().map(|a| alarm_notification(ALARM_DELETE, &blank, alarm_info_ta(&a.identifier, "", &stored.id))).collect();
        self.post_alarms(&user, notifications, Vec::new()).await?;
        let model = self.model("sys", 1541)?;
        let ids: Vec<String> = alarms.iter().map(|a| a.id.element_id.clone()).collect();
        self.entities.rest().delete_multiple(&model, &list, &ids).await
    }

    /// Received calendar files of a mailbox (§13.7).
    pub async fn event_updates(&self, mail_group: &str) -> Result<Vec<EventUpdate>> {
        let root_model = self.model("M", 693)?;
        let root = self.entities.rest().load_root(mail_group, &root_model).await?;
        let Some(list) = root.aggregate(1119).and_then(|l| l.single_ref(1115)) else { return Ok(Vec::new()) };
        let model = self.model("M", 1104)?;
        let mut out = Vec::new();
        for d in self.entities.load_all(&model, &list).await? {
            out.push(EventUpdate {
                id: d.entity.id_tuple(&model).ok_or_else(|| Error::malformed("event update without ID"))?,
                sender: d.entity.string(1111),
                file: d.entity.single_ref_tuple(1112).ok_or_else(|| Error::malformed("event update without file"))?,
            });
        }
        Ok(out)
    }

    /// Downloads and decrypts the `.ics` file of a received calendar update.
    pub async fn event_update_file(&self, update: &EventUpdate) -> Result<String> {
        let model = self.model("M", 13)?;
        let wire = self.entities.rest().load(&model, Some(&update.file.list_id), &update.file.element_id).await?;
        let keys = self.entities.keys().resolve_keys(&model, &wire).await?;
        let sk = keys.session_key().cloned().ok_or_else(|| Error::MissingKey("calendar file session key".into()))?;
        let file = crate::entity::codec::decrypt_instance(self.entities.models(), &model, &wire, &keys.material).entity;
        let blobs: Vec<BlobRef> = file.aggregates(1225).iter().map(BlobRef::from_entity).collect();
        let data = self.blobs.download(ArchiveDataType::Attachments, Some(&update.file.list_id), &update.file.element_id, &blobs, &sk).await?;
        String::from_utf8(data).map_err(|_| Error::malformed("calendar file is not UTF-8"))
    }

    /// Deletes a processed calendar update (§13.7).
    pub async fn delete_event_update(&self, update: &EventUpdate) -> Result<()> {
        let model = self.model("M", 1104)?;
        self.entities.rest().delete(&model, Some(&update.id.list_id), &update.id.element_id).await
    }

    async fn find(&self, root: &CalendarRoot, uid: &str, recurrence_id: Option<i64>) -> Result<(Option<StoredEvent>, UidIndexEntry)> {
        let Some(entry) = self.lookup_uid(root, uid).await? else { return Ok((None, UidIndexEntry::default())) };
        if recurrence_id.is_some() {
            for id in &entry.altered_instances {
                let e = self.event(id).await?;
                if e.event.recurrence_id == recurrence_id {
                    return Ok((Some(e), entry));
                }
            }
            return Ok((None, entry));
        }
        let progenitor = match &entry.progenitor {
            Some(id) => Some(self.event(id).await?),
            None => None,
        };
        Ok((progenitor, entry))
    }

    /// Applies a received calendar file to a calendar (§13.7): REQUEST creates or
    /// updates the event and marks it pending; REPLY updates the status of the
    /// attendee that sent it; CANCEL deletes the event or the occurrence. Other
    /// methods are ignored. Delete the update afterwards with [`delete_event_update`](Self::delete_event_update).
    pub async fn apply_invitation(&self, root: &CalendarRoot, sender: &str, calendar: &ParsedCalendar, service_domain: &str) -> Result<Vec<InvitationOutcome>> {
        let method = calendar.method.clone().unwrap_or_default();
        let mut out = Vec::new();
        for incoming in &calendar.events {
            let Some(uid) = incoming.uid.as_deref() else {
                out.push(InvitationOutcome::Ignored("event without UID".into()));
                continue;
            };
            let (existing, entry) = self.find(root, uid, incoming.recurrence_id).await?;
            let outcome = match method.as_str() {
                "REQUEST" => self.apply_request(root, sender, incoming, existing, service_domain).await?,
                "REPLY" => self.apply_reply(root, sender, incoming, existing).await?,
                "CANCEL" => self.apply_cancel(root, incoming, existing, &entry).await?,
                other => InvitationOutcome::Ignored(format!("method {other:?}")),
            };
            out.push(outcome);
        }
        Ok(out)
    }

    /// Parses a received calendar file and applies it; see [`apply_invitation`](Self::apply_invitation).
    pub async fn process_event_update(&self, root: &CalendarRoot, update: &EventUpdate, service_domain: &str) -> Result<Vec<InvitationOutcome>> {
        let text = self.event_update_file(update).await?;
        let parsed = ics::parse(&text)?;
        // Keep the update when nothing in it could be read.
        if let (true, Some(reason)) = (parsed.events.is_empty(), parsed.failed.first()) {
            return Err(crate::Error::malformed(reason));
        }
        let out = self.apply_invitation(root, &update.sender, &parsed, service_domain).await?;
        self.delete_event_update(update).await?;
        Ok(out)
    }

    async fn apply_request(&self, root: &CalendarRoot, sender: &str, incoming: &CalendarEvent, existing: Option<StoredEvent>, service_domain: &str) -> Result<InvitationOutcome> {
        let mut event = incoming.clone();
        event.alarms.clear();
        event.pending_invitation = Some(true);
        event.sender = Some(sender.to_string());
        match existing {
            Some(stored) if incoming.sequence < stored.event.sequence => Ok(InvitationOutcome::Ignored(format!("sequence {} is older than {}", incoming.sequence, stored.event.sequence))),
            Some(stored) => Ok(InvitationOutcome::Updated(self.update_event(root, &stored, &event, None).await?)),
            None => Ok(InvitationOutcome::Created(self.create_event(root, &event, &[], service_domain).await?)),
        }
    }

    async fn apply_reply(&self, root: &CalendarRoot, sender: &str, incoming: &CalendarEvent, existing: Option<StoredEvent>) -> Result<InvitationOutcome> {
        let Some(stored) = existing else { return Ok(InvitationOutcome::Ignored("reply to an unknown event".into())) };
        let Some(answer) = incoming.attendees.iter().find(|a| a.address.eq_ignore_ascii_case(sender)) else {
            return Ok(InvitationOutcome::Ignored("reply not sent by an attendee it answers for".into()));
        };
        let mut event = stored.event.clone();
        let Some(attendee) = event.attendees.iter_mut().find(|a| a.address.eq_ignore_ascii_case(sender)) else {
            return Ok(InvitationOutcome::Ignored("sender is not an attendee".into()));
        };
        attendee.status = answer.status;
        Ok(InvitationOutcome::Updated(self.update_event(root, &stored, &event, None).await?))
    }

    async fn apply_cancel(&self, root: &CalendarRoot, incoming: &CalendarEvent, existing: Option<StoredEvent>, entry: &UidIndexEntry) -> Result<InvitationOutcome> {
        if let Some(stored) = existing {
            let mut deleted = vec![stored.id.clone()];
            if incoming.recurrence_id.is_none() {
                for id in &entry.altered_instances {
                    let altered = self.event(id).await?;
                    self.delete_event(&altered).await?;
                    deleted.push(id.clone());
                }
            }
            self.delete_event(&stored).await?;
            return Ok(InvitationOutcome::Deleted(deleted));
        }
        // An occurrence that was never altered: exclude it from the series.
        if let (Some(recurrence), Some(progenitor)) = (incoming.recurrence_id, &entry.progenitor) {
            let stored = self.event(progenitor).await?;
            let mut event = stored.event.clone();
            if let Some(rule) = event.repeat_rule.as_mut() {
                if !rule.excluded_dates.contains(&recurrence) {
                    rule.excluded_dates.push(recurrence);
                    rule.excluded_dates.sort_unstable();
                }
                return Ok(InvitationOutcome::Updated(self.update_event(root, &stored, &event, None).await?));
            }
        }
        Ok(InvitationOutcome::Ignored("cancellation of an unknown event".into()))
    }
}

/// An alarm info transfer aggregate (sys#2890).
fn alarm_info_ta(identifier: &str, trigger: &str, event: &IdTuple) -> Entity {
    let mut info = Entity::new().with(2892, trigger).with(2893, identifier);
    info.set_aggregates(2894, vec![Entity::new().with(2888, event.element_id.clone()).with(2889, event.list_id.clone())]);
    info
}

/// An alarm notification transfer aggregate (sys#2919) without session keys and user.
fn alarm_notification(operation: &str, event: &CalendarEvent, alarm_info: Entity) -> Entity {
    let mut n = Entity::new().with(2921, operation).with(2922, event.summary.clone()).with(2923, event.start_ms.to_string()).with(2924, event.end_ms.to_string());
    n.set_aggregates(2925, vec![alarm_info]);
    n.set_aggregates(2926, event.repeat_rule.iter().map(repeat_rule_ta).collect());
    n
}

/// A repeat rule transfer aggregate (sys#2906): the event's rule copied for devices.
fn repeat_rule_ta(rule: &RepeatRule) -> Entity {
    let (end_type, end_value) = match rule.end {
        RepeatEnd::Never => (0, None),
        RepeatEnd::Count(n) => (1, Some(n.to_string())),
        RepeatEnd::Until(t) => (2, Some(t.to_string())),
    };
    let mut e = Entity::new().with(2908, (rule.frequency as u8).to_string()).with(2909, end_type.to_string()).with(2912, rule.interval.max(1).to_string()).with(2913, rule.time_zone.clone());
    e.set_opt_str(2910, end_value);
    e.set_aggregates(2911, rule.excluded_dates.iter().map(|d| Entity::new().with(2885, d.to_string())).collect());
    e.set_aggregates(2914, rule.advanced.iter().map(|(t, v)| Entity::new().with(2904, t.to_string()).with(2905, v.clone())).collect());
    e
}

