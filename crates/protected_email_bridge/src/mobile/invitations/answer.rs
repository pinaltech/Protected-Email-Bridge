//! Answering invitations (§15.6.11–§15.6.15): planning, the alarm policy,
//! execution and the iTIP reply message.

use tracing::warn;

use super::{Fetched, ItemContext, Relation};
use crate::config::limits::mobile as limits;
use crate::crypto::SessionKey;
use crate::error::{Error, Result};
use crate::mobile::calendar::ical::{self, Component, IcalTime};
use crate::mobile::calendar::keys::{self, EventDecryptor};
use crate::mobile::calendar::{self, CalendarEvent, NotificationsUpdate, attendee_status};
use crate::mobile::mail::api::{
    self as mapi, DirectAttachment, DirectMessage, RecipientPayload, SenderPayload,
};
use crate::mobile::mail::compose::alias_address;
use crate::mobile::mail::send::{self as msend, Bodies, PackAttachment};
use crate::mobile::session::MobileSession;
use crate::util::b64;

/// An answer (§15.6.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    Maybe,
    No,
}

impl Answer {
    pub fn status(self) -> i64 {
        match self {
            Answer::Yes => attendee_status::YES,
            Answer::Maybe => attendee_status::MAYBE,
            Answer::No => attendee_status::NO,
        }
    }
    pub fn partstat(self) -> &'static str {
        attendee_status::partstat(self.status())
    }
    pub fn verb(self) -> &'static str {
        match self {
            Answer::Yes => "accepted",
            Answer::Maybe => "tentatively accepted",
            Answer::No => "declined",
        }
    }
}

/// One step of an answer plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Key-packet upgrade of event `index` (§15.5.5).
    Upgrade {
        index: usize,
    },
    UpdateAttendee {
        index: usize,
        attendee_id: String,
        old: i64,
        new: i64,
    },
    UpdatePersonal {
        index: usize,
        color: Option<String>,
        notifications: NotificationsUpdate,
    },
    NotifyOrganizer,
}

/// The alarm decision (§15.6.13).
pub fn alarm_policy(old: i64, new: i64, has_alarms: bool) -> NotificationsUpdate {
    let (o, n) = (
        attendee_status::notifies(old),
        attendee_status::notifies(new),
    );
    match (o, n) {
        (a, b) if a == b => NotificationsUpdate::Unchanged,
        (false, true) if has_alarms => NotificationsUpdate::Unchanged,
        (false, true) => NotificationsUpdate::Defaults,
        _ => NotificationsUpdate::Replace(Vec::new()),
    }
}

/// The event list: the parent, then the single edits of the same calendar.
pub fn event_list(ctx: &ItemContext) -> Vec<CalendarEvent> {
    match &ctx.fetched {
        Fetched::Event { event, edits, .. } => std::iter::once(event.as_ref().clone())
            .chain(
                edits
                    .iter()
                    .filter(|e| e.calendar_id == event.calendar_id)
                    .cloned(),
            )
            .collect(),
        _ => Vec::new(),
    }
}

/// The user's attendee token (§15.6.11 step 3).
pub fn user_token(ctx: &ItemContext) -> Result<String> {
    match ctx.state.relation {
        Relation::Attendee(i) => ctx.state.attendees[i]
            .token
            .clone()
            .ok_or_else(|| Error::Invalid("the user's attendee has no token".into())),
        _ => Err(Error::NotAllowed("not answerable".into())),
    }
}

/// Plan the steps for one event (§15.6.12).
pub fn plan_event(
    index: usize,
    event: &CalendarEvent,
    dec: &EventDecryptor,
    token: &str,
    answer: Answer,
) -> Result<Vec<Step>> {
    for p in &event.calendar_events {
        let text = dec.decrypt_part(p)?;
        if let Ok(c) = ical::parse(&text)
            && let Some(v) = c.children("VEVENT").next()
            && v.text("STATUS")
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("CANCELLED"))
        {
            return Ok(Vec::new());
        }
    }
    let att = event
        .attendees
        .iter()
        .find(|a| a.token == token)
        .ok_or_else(|| Error::Invalid("the user is not an attendee of the event".into()))?;
    let new = if index == 0 {
        answer.status()
    } else if att.status == answer.status() || att.status == attendee_status::UNANSWERED {
        return Ok(Vec::new());
    } else {
        attendee_status::UNANSWERED
    };
    let mut steps = Vec::new();
    if event
        .address_key_packet
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        steps.push(Step::Upgrade { index });
    }
    steps.push(Step::UpdateAttendee {
        index,
        attendee_id: att.id.clone(),
        old: att.status,
        new,
    });
    steps.push(Step::UpdatePersonal {
        index,
        color: event.color.clone(),
        notifications: alarm_policy(att.status, new, event.has_alarms()),
    });
    Ok(steps)
}

/// Plan an answer (§15.6.11).
pub fn plan(ctx: &ItemContext, answer: Answer, internal_invite_prop: &str) -> Result<Vec<Step>> {
    if !ctx.state.answerable {
        return Err(Error::NotAllowed("not answerable".into()));
    }
    let keys = ctx
        .keys
        .as_ref()
        .ok_or_else(|| Error::NotAllowed("not answerable".into()))?;
    let token = user_token(ctx)?;
    let events = event_list(ctx);
    let mut calendar_steps = Vec::new();
    for (i, e) in events.iter().enumerate() {
        let dec = if i == 0 {
            EventDecryptor {
                session_key: keys.decryptor.session_key.clone(),
            }
        } else {
            EventDecryptor::new(e, &keys.event_ring, Some(&keys.calendar_key))?
        };
        calendar_steps.extend(plan_event(i, e, &dec, &token, answer)?);
    }
    let internal = events
        .first()
        .is_some_and(|e| e.is_internal_invite(internal_invite_prop));
    Ok(if internal {
        calendar_steps
            .into_iter()
            .chain(std::iter::once(Step::NotifyOrganizer))
            .collect()
    } else {
        std::iter::once(Step::NotifyOrganizer)
            .chain(calendar_steps)
            .collect()
    })
}

/// Execute an answer strictly in order; the first failure aborts
/// (§15.6.14). On success the local attendee statuses are updated,
/// including the parent event's attendee list.
pub async fn answer(session: &MobileSession, ctx: &mut ItemContext, answer: Answer) -> Result<()> {
    let steps = plan(ctx, answer, &session.cfg.prop_internal_invite_flag)?;
    let mut events = event_list(ctx);
    let now = session.now();
    for step in steps {
        match step {
            Step::Upgrade { index } => {
                let k = ctx.keys.as_ref().expect("planned with keys");
                let cal_pub = k.calendar_key.public_key();
                keys::upgrade(&session.api, &mut events[index], &k.event_ring, &cal_pub).await?;
            }
            Step::UpdateAttendee {
                index,
                attendee_id,
                new,
                ..
            } => {
                let e = &mut events[index];
                calendar::put_attendee(&session.api, &e.calendar_id, &e.id, &attendee_id, new, now)
                    .await?;
                if let Some(a) = e.attendees.iter_mut().find(|a| a.id == attendee_id) {
                    a.status = new;
                }
                if index == 0
                    && let Some(v) = ctx
                        .state
                        .attendees
                        .iter_mut()
                        .find(|v| v.id.as_deref() == Some(&attendee_id))
                {
                    v.status = Some(new);
                }
            }
            Step::UpdatePersonal {
                index,
                color,
                notifications,
            } => {
                let e = &events[index];
                calendar::put_personal(
                    &session.api,
                    &e.calendar_id,
                    &e.id,
                    color.as_deref(),
                    &notifications,
                )
                .await?;
            }
            Step::NotifyOrganizer => send_reply(session, ctx, &events[0], answer).await?,
        }
    }
    if let Fetched::Event { event, edits, .. } = &mut ctx.fetched {
        let cal = event.calendar_id.clone();
        **event = events[0].clone();
        let mut rest = events.into_iter().skip(1);
        for e in edits.iter_mut().filter(|e| e.calendar_id == cal) {
            if let Some(updated) = rest.next() {
                *e = updated;
            }
        }
    }
    Ok(())
}

/// The reply body text (§15.6.15).
pub fn reply_text(attendee: &str, answer: Answer, summary: Option<&str>) -> String {
    format!(
        "{attendee} {} your invitation to {}",
        answer.verb(),
        summary
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(no title)")
    )
}

/// `Re: ` + the trimmed subject unless it already starts with it.
pub fn reply_subject(original: &str) -> String {
    let t = original.trim();
    if t.starts_with(limits::RSVP_SUBJECT_PREFIX) {
        t.to_string()
    } else {
        format!("{}{t}", limits::RSVP_SUBJECT_PREFIX)
    }
}

/// Build the iTIP REPLY (§15.6.15 steps 1–4) from the decrypted
/// `SharedEvents` VEVENTs of the parent. Returns the calendar and the
/// distinct TZIDs of `DTSTART` / `DTEND`.
pub fn build_reply(
    shared: &[Component],
    attendee: &str,
    answer: Answer,
    now: i64,
    prodid: &str,
) -> (Component, Vec<String>) {
    const COPY: &[&str] = &[
        "UID",
        "DTSTART",
        "DTEND",
        "SUMMARY",
        "LOCATION",
        "ORGANIZER",
        "RRULE",
        "SEQUENCE",
        "RECURRENCE-ID",
    ];
    let mut ev = Component::new("VEVENT");
    for name in COPY {
        if let Some(p) = shared
            .iter()
            .filter_map(|c| c.prop(name))
            .find(|p| !p.value.trim().is_empty())
        {
            ev.properties.push(p.clone());
        }
    }
    ev.push("DTSTAMP", &[], &ical::utc_stamp(now));
    ev.push(
        "ATTENDEE",
        &[("PARTSTAT", answer.partstat())],
        &format!("mailto:{attendee}"),
    );
    let mut tzids: Vec<String> = Vec::new();
    for n in ["DTSTART", "DTEND"] {
        if let Some(t) = ev
            .prop(n)
            .and_then(IcalTime::parse)
            .and_then(|t| t.tzid().map(str::to_string))
            && !tzids.contains(&t)
        {
            tzids.push(t);
        }
    }
    let mut cal = Component::new("VCALENDAR");
    cal.push("PRODID", &[], prodid);
    cal.push("VERSION", &[], "2.0");
    cal.push("METHOD", &[], "REPLY");
    cal.components.push(ev);
    (cal, tzids)
}

/// Send the reply to the organizer through the direct-send endpoint
/// (§15.6.15).
pub async fn send_reply(
    session: &MobileSession,
    ctx: &ItemContext,
    parent: &CalendarEvent,
    answer: Answer,
) -> Result<()> {
    let keys = ctx
        .keys
        .as_ref()
        .ok_or_else(|| Error::NotAllowed("not answerable".into()))?;
    let attendee = match ctx.state.relation {
        Relation::Attendee(i) => ctx.state.attendees[i].address.clone(),
        _ => return Err(Error::NotAllowed("not answerable".into())),
    };
    let dec = EventDecryptor::new(parent, &keys.event_ring, Some(&keys.calendar_key)).unwrap_or(
        EventDecryptor {
            session_key: keys.decryptor.session_key.clone(),
        },
    );
    let mut shared = Vec::new();
    for p in &parent.shared_events {
        let cal = ical::parse(&dec.decrypt_part(p)?)?;
        shared.push(ical::single_vevent(&cal)?.clone());
    }
    let (mut cal, tzids) = build_reply(
        &shared,
        &attendee,
        answer,
        session.now(),
        &session.cfg.ical_prodid,
    );
    if !tzids.is_empty() {
        match calendar::vtimezones(&session.api, &tzids).await {
            Ok(zones) => {
                for (_, v) in zones {
                    let parsed = v.as_str().and_then(|t| ical::parse(t).ok());
                    match parsed {
                        Some(c) if c.name == "VTIMEZONE" => cal.components.insert(0, c),
                        Some(c) => match c.children("VTIMEZONE").next() {
                            Some(z) => cal.components.insert(0, z.clone()),
                            None => warn!("skipping a time zone that does not parse as VTIMEZONE"),
                        },
                        None => warn!("skipping a time zone that does not parse"),
                    }
                }
            }
            Err(e) => warn!("time zones could not be fetched; sending the reply without them: {e}"),
        }
    }
    let ics = cal.to_ics();

    let address = &ctx.receiving_address;
    let ring = session.address_ring(&address.id)?;
    let summary = ctx.state.summary.clone();
    let text = reply_text(&attendee, answer, summary.as_deref());
    let body = ring.encrypt_to_self_armored(text.as_bytes(), true)?;
    // Attachment: data packet ‖ key packets ‖ binary detached signature.
    let own = ring.self_encryption_key()?.public_key();
    let sk = SessionKey::for_key(&own);
    let primary = ring.signing_key()?;
    let data_packet = sk.encrypt_data(ics.as_bytes())?;
    let key_packets = sk.encrypt_to(&own)?;
    let signature = primary.sign_detached(ics.as_bytes())?;
    let mut contents = data_packet;
    contents.extend_from_slice(&key_packets);
    contents.extend_from_slice(&signature);

    let x_original_to = ctx
        .message
        .parsed_headers
        .0
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Original-To"))
        .and_then(|(_, v)| v.first().cloned());
    let from = alias_address(&address.email, x_original_to.as_deref());
    let organizer = ctx.state.organizer.reply_address.clone();
    let prefs = msend::resolve_prefs(session, &organizer, "text/plain", false, &[]).await?;
    let bodies = Bodies {
        html: text.clone(),
        plain: text.clone(),
        mime: msend::mime_body(
            "text/plain",
            &text,
            &[msend::MimeFile {
                name: limits::RSVP_ATTACHMENT_NAME.into(),
                mime_type: limits::RSVP_ATTACHMENT_TYPE.into(),
                inline: false,
                content_id: None,
                data: ics.clone().into_bytes(),
            }],
        ),
    };
    let packages = msend::build_packages(
        &ring,
        &[(organizer.clone(), prefs)],
        &bodies,
        &[PackAttachment {
            id: String::new(),
            session_key: sk,
            signature: Some(signature),
        }],
        false,
        None,
    )?;
    let msg = DirectMessage {
        subject: reply_subject(&ctx.message.metadata.subject),
        sender: SenderPayload {
            address: from,
            name: address.display_name.clone(),
        },
        to_list: vec![RecipientPayload {
            address: organizer,
            name: String::new(),
            group: None,
        }],
        cc_list: Vec::new(),
        bcc_list: Vec::new(),
        mime_type: None,
        flags: None,
        body,
        attachments: vec![DirectAttachment {
            filename: limits::RSVP_ATTACHMENT_NAME.into(),
            mime_type: limits::RSVP_ATTACHMENT_TYPE.into(),
            contents: b64(&contents),
        }],
    };
    let sent = mapi::send_direct(
        &session.api,
        &msg,
        Some((&ctx.message.metadata.id, 0)),
        &packages,
        false,
    )
    .await?;
    // Storing the sent reply locally is best effort: the organizer already
    // has it, so a local failure is not a send failure.
    if let Err(e) = session.replica.transaction(|s| {
        s.mail
            .messages
            .insert(sent.metadata.id.clone(), sent.metadata.clone());
        Ok(())
    }) {
        warn!("the sent reply could not be stored locally: {e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{self, KeyRing, UnlockedKey};
    use crate::mobile::calendar::{Attendee, Notification, Part};

    #[test]
    fn alarm_policy_table() {
        use NotificationsUpdate::*;
        assert_eq!(alarm_policy(3, 1, true), Unchanged);
        assert_eq!(alarm_policy(0, 2, false), Unchanged);
        assert_eq!(alarm_policy(0, 3, true), Unchanged);
        assert_eq!(alarm_policy(2, 1, false), Defaults);
        assert_eq!(alarm_policy(3, 2, true), Replace(vec![]));
        assert_eq!(alarm_policy(1, 0, false), Replace(vec![]));
    }

    fn ring() -> KeyRing {
        let k = crypto::generate_key("A <a@x>", b"p").unwrap();
        KeyRing::new(vec![UnlockedKey::unlock(&k, b"p").unwrap()])
    }

    #[test]
    fn per_event_planning() {
        let r = ring();
        let sk = SessionKey::generate();
        let dec = EventDecryptor {
            session_key: sk.clone(),
        };
        let ev = |status: i64, cancelled: bool, akp: bool| CalendarEvent {
            id: "e".into(),
            attendees: vec![Attendee {
                id: "a1".into(),
                token: "t".into(),
                status,
            }],
            calendar_events: if cancelled {
                vec![Part { kind: 1, data: b64(sk.encrypt_data(b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR").unwrap()), ..Default::default() }]
            } else {
                vec![]
            },
            address_key_packet: akp.then(|| "x".to_string()),
            color: Some("#abc".into()),
            notifications: Some(vec![Notification {
                kind: 1,
                trigger: "-PT15M".into(),
            }]),
            ..Default::default()
        };
        let _ = r;
        let s = plan_event(0, &ev(0, false, true), &dec, "t", Answer::Yes).unwrap();
        assert_eq!(s[0], Step::Upgrade { index: 0 });
        assert_eq!(
            s[1],
            Step::UpdateAttendee {
                index: 0,
                attendee_id: "a1".into(),
                old: 0,
                new: 3
            }
        );
        assert_eq!(
            s[2],
            Step::UpdatePersonal {
                index: 0,
                color: Some("#abc".into()),
                notifications: NotificationsUpdate::Unchanged
            }
        );
        assert!(
            plan_event(1, &ev(3, false, false), &dec, "t", Answer::Yes)
                .unwrap()
                .is_empty()
        );
        assert!(
            plan_event(1, &ev(0, false, false), &dec, "t", Answer::No)
                .unwrap()
                .is_empty()
        );
        let reset = plan_event(1, &ev(3, false, false), &dec, "t", Answer::No).unwrap();
        assert_eq!(
            reset[0],
            Step::UpdateAttendee {
                index: 1,
                attendee_id: "a1".into(),
                old: 3,
                new: 0
            }
        );
        assert!(
            plan_event(0, &ev(0, true, false), &dec, "t", Answer::Yes)
                .unwrap()
                .is_empty()
        );
        assert!(plan_event(0, &ev(0, false, false), &dec, "other", Answer::Yes).is_err());
    }

    #[test]
    fn reply_object() {
        let shared = vec![
            ical::parse("BEGIN:VEVENT\r\nUID:u1\r\nDTSTART;TZID=Europe/Zurich:20250107T142500\r\nDTEND;TZID=Europe/Zurich:20250107T152500\r\nORGANIZER:mailto:o@x.org\r\nSEQUENCE:2\r\nX-ALARM:1\r\nEND:VEVENT").unwrap(),
            ical::parse("BEGIN:VEVENT\r\nSUMMARY:Meeting\r\nDESCRIPTION:secret notes\r\nEND:VEVENT").unwrap(),
        ];
        let (cal, tz) = build_reply(&shared, "me@s.org", Answer::Maybe, 0, "-//Test//EN");
        assert_eq!(tz, vec!["Europe/Zurich".to_string()]);
        assert_eq!(cal.text("METHOD").as_deref(), Some("REPLY"));
        let ev = cal.children("VEVENT").next().unwrap();
        assert_eq!(ev.text("SUMMARY").as_deref(), Some("Meeting"));
        assert!(ev.prop("DESCRIPTION").is_none(), "notes are not copied");
        assert!(ev.prop("X-ALARM").is_none());
        let att = ev.prop("ATTENDEE").unwrap();
        assert_eq!(att.value, "mailto:me@s.org");
        assert_eq!(att.param("PARTSTAT"), vec!["TENTATIVE"]);
        assert_eq!(ev.text("DTSTAMP").as_deref(), Some("19700101T000000Z"));
        assert_eq!(
            reply_text("me@s.org", Answer::No, None),
            "me@s.org declined your invitation to (no title)"
        );
        assert_eq!(reply_subject(" Re: Party "), "Re: Party");
        assert_eq!(reply_subject("Party"), "Re: Party");
    }
}
