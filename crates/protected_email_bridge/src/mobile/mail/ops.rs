//! High-level mailbox operations built on the offline action model
//! (§16.8): moves, label-as, spam / phishing, unsubscribe, fetching
//! conversations for reading, sender changes and prefetch.

use super::api as mapi;
use super::compose::{self, Draft};
use super::local::Target;
use super::model::*;
use crate::error::{Error, Result};
use crate::mobile::actions::{self, Action};
use crate::mobile::session::MobileSession;

/// Move items to `dest` (§16.8.2). A no-op move is not queued.
pub fn move_to(
    session: &MobileSession,
    target: Target,
    ids: &[String],
    dest: &str,
    spam_action: bool,
) -> Result<Option<u64>> {
    // Category destinations are only for items in Inbox (§16.8.2 step 5).
    if crate::mobile::mail::model::label_id::is_active_category(dest)
        && session.replica.read(|s| {
            ids.iter().any(|id| {
                !crate::mobile::mail::local::current_labels(&s.mail, target, id)
                    .iter()
                    .any(|l| l == crate::mobile::mail::model::label_id::INBOX)
            })
        })
    {
        return Err(crate::error::Error::Invalid("only items in Inbox can be moved to a category".into()));
    }
    if session
        .replica
        .read(|s| actions::is_noop_move(s, target, ids, dest))
    {
        return Ok(None);
    }
    actions::enqueue(
        session,
        Action::Move {
            target,
            ids: ids.to_vec(),
            dest: dest.to_string(),
            spam_action,
        },
    )
    .map(Some)
}

/// Label as (§16.8.3): label/unlabel requests grouped by label, then an
/// optional move to Archive.
pub fn label_as(
    session: &MobileSession,
    target: Target,
    ids: &[String],
    add: &[String],
    remove: &[String],
    also_archive: bool,
) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    for l in add {
        let changing: Vec<String> = session.replica.read(|s| {
            ids.iter()
                .filter(|i| !super::local::current_labels(&s.mail, target, i).contains(l))
                .cloned()
                .collect()
        });
        if !changing.is_empty() {
            out.push(actions::enqueue(
                session,
                Action::Label {
                    target,
                    ids: changing,
                    label: l.clone(),
                    add: true,
                },
            )?);
        }
    }
    for l in remove {
        let changing: Vec<String> = session.replica.read(|s| {
            ids.iter()
                .filter(|i| super::local::current_labels(&s.mail, target, i).contains(l))
                .cloned()
                .collect()
        });
        if !changing.is_empty() {
            out.push(actions::enqueue(
                session,
                Action::Label {
                    target,
                    ids: changing,
                    label: l.clone(),
                    add: false,
                },
            )?);
        }
    }
    if also_archive && let Some(id) = move_to(session, target, ids, label_id::ARCHIVE, false)? {
        out.push(id);
    }
    Ok(out)
}

/// Star (label `10`) or unstar.
pub fn star(session: &MobileSession, target: Target, ids: &[String], on: bool) -> Result<u64> {
    actions::enqueue(
        session,
        Action::Label {
            target,
            ids: ids.to_vec(),
            label: label_id::STARRED.into(),
            add: on,
        },
    )
}

/// Report spam: a move to Spam, with `SpamAction` = 1 if the user also
/// wants to unsubscribe (§16.8.8).
pub fn report_spam(
    session: &MobileSession,
    target: Target,
    ids: &[String],
    unsubscribe: bool,
) -> Result<Option<u64>> {
    move_to(session, target, ids, label_id::SPAM, unsubscribe)
}

/// Not spam: a move to Inbox, then flag 27 and `mark/ham` per message.
pub fn not_spam(session: &MobileSession, message_ids: &[String]) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    if let Some(m) = move_to(
        session,
        Target::Messages,
        message_ids,
        label_id::INBOX,
        false,
    )? {
        out.push(m);
    }
    out.push(actions::enqueue_after(
        session,
        Action::MarkHam {
            ids: message_ids.to_vec(),
        },
        &out.clone(),
    )?);
    Ok(out)
}

/// Report phishing: a move to Spam, then flag 31 and the report with the
/// decrypted body, which removes end-to-end protection for that message
/// (§24 item 23).
pub fn report_phishing(
    session: &MobileSession,
    message_id: &str,
    mime_type: &str,
    decrypted_body: &str,
) -> Result<Vec<u64>> {
    let ids = vec![message_id.to_string()];
    let mut out = Vec::new();
    if let Some(m) = move_to(session, Target::Messages, &ids, label_id::SPAM, false)? {
        out.push(m);
    }
    out.push(actions::enqueue_after(
        session,
        Action::ReportPhishing {
            id: message_id.into(),
            mime_type: mime_type.into(),
            decrypted_body: decrypted_body.into(),
        },
        &out.clone(),
    )?);
    Ok(out)
}

/// The targets of a `List-Unsubscribe` header: the first `mailto:` URL
/// and the first other URL (§16.8.9 step 1).
pub fn list_unsubscribe(header: &str) -> (Option<String>, Option<String>) {
    let mut mailto = None;
    let mut other = None;
    for entry in header.split(',') {
        let e = entry
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>')
            .trim();
        let Ok(u) = url::Url::parse(e) else { continue };
        if u.scheme().eq_ignore_ascii_case("mailto") {
            mailto.get_or_insert_with(|| e.to_string());
        } else {
            other.get_or_insert_with(|| e.to_string());
        }
    }
    (mailto, other)
}

/// Queue a newsletter unsubscribe. Only non-`mailto` targets are
/// supported. The direct request reveals the device's network address to
/// the list operator (§24 item 22).
pub fn unsubscribe(session: &MobileSession, message: &Message) -> Result<u64> {
    let header = message
        .header_value("List-Unsubscribe")
        .ok_or_else(|| Error::NotAllowed("the message has no List-Unsubscribe header".into()))?;
    let (_, url) = list_unsubscribe(header);
    let url =
        url.ok_or_else(|| Error::NotAllowed("mail-based unsubscribe is not supported".into()))?;
    actions::enqueue(
        session,
        Action::Unsubscribe {
            id: message.metadata.id.clone(),
            url,
        },
    )
}

/// Fetch a conversation for reading (§16.9.1): fetch it with its message
/// metadata and store them; a conversation with `DisplaySnoozedReminder`
/// set is marked read, which clears the flag.
pub async fn fetch_conversation(
    session: &MobileSession,
    id: &str,
) -> Result<(Conversation, Vec<MessageMetadata>)> {
    let (conv, msgs) = mapi::get_conversation(&session.api, id).await?;
    super::sync::store_listed(session, vec![conv.clone()], msgs.clone()).await?;
    if conv.display_snoozed_reminder {
        actions::enqueue(
            session,
            Action::Read {
                target: Target::Conversations,
                ids: vec![id.to_string()],
                unread: false,
                label: String::new(),
            },
        )?;
    }
    Ok((conv, msgs))
}

/// Prefetch and cache the bodies of `ids` (§16.7.8, optional). Failures
/// are ignored.
pub async fn prefetch(session: &MobileSession, ids: &[String]) -> usize {
    let mut n = 0;
    for id in ids {
        if super::read::get_body(session, id, None).await.is_ok() {
            n += 1;
        }
    }
    n
}

/// Change the sender of a local draft (§16.10.3): the public-key
/// attachment is replaced by the new address's key, and the draft body and
/// attachment key packets are re-encrypted to the new address on the next
/// save.
pub fn change_sender(session: &MobileSession, local_id: &str, address_id: &str) -> Result<()> {
    let address = session
        .address(address_id)
        .ok_or_else(|| Error::NotFound("address".into()))?;
    let paid = session.user().is_some_and(|u| u.has_paid_mail());
    if !compose::can_send_from(&address, paid, &[]) {
        return Err(Error::NotAllowed("the address cannot send".into()));
    }
    let ring = session.address_ring(&address.id)?;
    let old: Draft = session
        .replica
        .read(|s| s.mail.drafts.get(local_id).cloned())
        .ok_or_else(|| Error::NotFound("draft".into()))?;
    let had_key = old.attachments.iter().any(|a| a.is_public_key);
    let key_att = if had_key {
        Some(compose::public_key_attachment(&address.email, &ring)?)
    } else {
        None
    };
    session.replica.transaction(|s| {
        let d = s.mail.drafts.get_mut(local_id).expect("present");
        for a in d.attachments.iter_mut() {
            if a.remote_id.is_some() && a.inherited_from_address.is_none() {
                a.inherited_from_address = Some(old.address_id.clone());
            }
        }
        d.address_id = address.id.clone();
        d.sender_email = address.email.clone();
        if !address.display_name.is_empty() {
            d.sender_name = address.display_name.clone();
        }
        if let Some(k) = &key_att {
            d.attachments.retain(|a| !a.is_public_key);
            d.attachments.push(k.clone());
        }
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsubscribe_header() {
        let (m, o) = list_unsubscribe(
            "<mailto:u@x.org?subject=unsub>, <https://x.org/u?id=1>, <https://y.org/>",
        );
        assert_eq!(m.as_deref(), Some("mailto:u@x.org?subject=unsub"));
        assert_eq!(o.as_deref(), Some("https://x.org/u?id=1"));
        assert_eq!(list_unsubscribe("<mailto:a@b.org>").1, None);
    }
}
