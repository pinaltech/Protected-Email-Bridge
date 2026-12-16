//! Local (optimistic) mutations of the mail replica: label changes, read
//! state and counters (§16.8.1).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::model::*;

/// Whether an action targets conversations or messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Target {
    Conversations,
    Messages,
}

fn bump(
    counts: &mut std::collections::BTreeMap<String, Count>,
    label: &str,
    total: i64,
    unread: i64,
) {
    let c = counts.entry(label.to_string()).or_insert_with(|| Count {
        label_id: label.to_string(),
        ..Default::default()
    });
    c.total = (c.total + total).max(0);
    c.unread = (c.unread + unread).max(0);
}

/// Change the labels of one message; adjust message counters and the
/// conversation. Returns the labels actually added and removed.
pub fn message_labels(
    state: &mut MailState,
    id: &str,
    add: &[String],
    remove: &[String],
) -> (Vec<String>, Vec<String>) {
    let Some(m) = state.messages.get_mut(id) else {
        return (vec![], vec![]);
    };
    let unread = i64::from(m.unread);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for l in remove {
        if let Some(pos) = m.label_ids.iter().position(|x| x == l) {
            m.label_ids.remove(pos);
            removed.push(l.clone());
        }
    }
    for l in add {
        if !m.label_ids.contains(l) {
            m.label_ids.push(l.clone());
            added.push(l.clone());
        }
    }
    let conv = m.conversation_id.clone();
    let (time, size, atts) = (m.time, m.size, m.num_attachments);
    for l in &removed {
        bump(&mut state.message_counts, l, -1, -unread);
    }
    for l in &added {
        bump(&mut state.message_counts, l, 1, unread);
    }
    if let Some(c) = state.conversations.get_mut(&conv) {
        for l in &removed {
            let mut drop = false;
            let was_listed = c.has_label(l);
            if let Some(cl) = c.labels.iter_mut().find(|x| &x.id == l) {
                cl.context_num_messages -= 1;
                cl.context_num_unread = (cl.context_num_unread - unread).max(0);
                cl.context_size = (cl.context_size - size).max(0);
                drop = cl.context_num_messages <= 0;
            }
            if drop {
                let was_unread = c.is_unread_in(l);
                c.labels.retain(|x| &x.id != l);
                if was_listed {
                    bump(
                        &mut state.conversation_counts,
                        l,
                        -1,
                        -i64::from(was_unread),
                    );
                }
            }
        }
        for l in &added {
            match c.labels.iter_mut().find(|x| &x.id == l) {
                Some(cl) => {
                    let was_unread = cl.context_num_unread > 0;
                    cl.context_num_messages += 1;
                    cl.context_num_unread += unread;
                    cl.context_size += size;
                    cl.context_num_attachments += atts;
                    cl.context_time = cl.context_time.max(time);
                    if !was_unread && cl.context_num_unread > 0 {
                        bump(&mut state.conversation_counts, l, 0, 1);
                    }
                }
                None => {
                    c.labels.push(ConversationLabel {
                        id: l.clone(),
                        context_num_messages: 1,
                        context_num_unread: unread,
                        context_num_attachments: atts,
                        context_size: size,
                        context_time: time,
                        ..Default::default()
                    });
                    bump(&mut state.conversation_counts, l, 1, unread.min(1));
                }
            }
        }
    }
    (added, removed)
}

/// Change the labels of a conversation and of its local messages. Returns
/// the conversation labels actually added and removed.
pub fn conversation_labels(
    state: &mut MailState,
    id: &str,
    add: &[String],
    remove: &[String],
) -> (Vec<String>, Vec<String>) {
    let msgs: Vec<String> = state
        .conversation_messages(id)
        .iter()
        .map(|m| m.id.clone())
        .collect();
    // Message counters first (they also touch the conversation, which is
    // overwritten below).
    for m in &msgs {
        let Some(mm) = state.messages.get_mut(m) else {
            continue;
        };
        let unread = i64::from(mm.unread);
        for l in remove {
            if let Some(pos) = mm.label_ids.iter().position(|x| x == l) {
                mm.label_ids.remove(pos);
                bump(&mut state.message_counts, l, -1, -unread);
            }
        }
        for l in add {
            if !mm.label_ids.contains(l) {
                mm.label_ids.push(l.clone());
                bump(&mut state.message_counts, l, 1, unread);
            }
        }
    }
    let Some(c) = state.conversations.get_mut(id) else {
        return (vec![], vec![]);
    };
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let latest = c.labels.iter().map(|l| l.context_time).max().unwrap_or(0);
    for l in remove {
        if let Some(pos) = c.labels.iter().position(|x| &x.id == l) {
            let was_unread = c.labels[pos].context_num_unread > 0;
            c.labels.remove(pos);
            bump(
                &mut state.conversation_counts,
                l,
                -1,
                -i64::from(was_unread),
            );
            removed.push(l.clone());
        }
    }
    for l in add {
        if !c.has_label(l) {
            c.labels.push(ConversationLabel {
                id: l.clone(),
                context_num_messages: c.num_messages,
                context_num_unread: c.num_unread,
                context_num_attachments: c.num_attachments,
                context_size: c.size,
                context_time: latest,
                ..Default::default()
            });
            bump(
                &mut state.conversation_counts,
                l,
                1,
                i64::from(c.num_unread > 0),
            );
            added.push(l.clone());
        }
    }
    (added, removed)
}

/// Apply a label change to items of either kind.
pub fn labels(
    state: &mut MailState,
    target: Target,
    id: &str,
    add: &[String],
    remove: &[String],
) -> (Vec<String>, Vec<String>) {
    match target {
        Target::Conversations => conversation_labels(state, id, add, remove),
        Target::Messages => message_labels(state, id, add, remove),
    }
}

/// Current labels of an item.
pub fn current_labels(state: &MailState, target: Target, id: &str) -> Vec<String> {
    match target {
        Target::Conversations => state
            .conversations
            .get(id)
            .map(|c| c.labels.iter().map(|l| l.id.clone()).collect())
            .unwrap_or_default(),
        Target::Messages => state
            .messages
            .get(id)
            .map(|m| m.label_ids.clone())
            .unwrap_or_default(),
    }
}

/// Set a message's read state; adjusts counters. Returns the previous
/// `Unread` if it changed.
pub fn message_unread(state: &mut MailState, id: &str, unread: bool) -> Option<bool> {
    let m = state.messages.get_mut(id)?;
    if m.unread == unread {
        return None;
    }
    m.unread = unread;
    let d = if unread { 1 } else { -1 };
    let labels = m.label_ids.clone();
    let conv = m.conversation_id.clone();
    for l in &labels {
        bump(&mut state.message_counts, l, 0, d);
    }
    if let Some(c) = state.conversations.get_mut(&conv) {
        c.num_unread = (c.num_unread + d).max(0);
        for cl in c.labels.iter_mut().filter(|cl| labels.contains(&cl.id)) {
            let before = cl.context_num_unread > 0;
            cl.context_num_unread = (cl.context_num_unread + d).max(0);
            let after = cl.context_num_unread > 0;
            if before != after {
                bump(
                    &mut state.conversation_counts,
                    &cl.id,
                    0,
                    if after { 1 } else { -1 },
                );
            }
        }
    }
    Some(!unread)
}

/// Mark every local message of a conversation read (§16.8.4). Returns the
/// messages whose state changed.
pub fn conversation_read(state: &mut MailState, id: &str) -> Vec<String> {
    let msgs: Vec<String> = state
        .conversation_messages(id)
        .iter()
        .filter(|m| m.unread)
        .map(|m| m.id.clone())
        .collect();
    for m in &msgs {
        message_unread(state, m, false);
    }
    if let Some(c) = state.conversations.get_mut(id) {
        for cl in c.labels.iter_mut() {
            if cl.context_num_unread > 0 {
                cl.context_num_unread = 0;
                bump(&mut state.conversation_counts, &cl.id, 0, -1);
            }
        }
        c.num_unread = 0;
    }
    msgs
}

/// Mark the newest message of a conversation in `label` unread (§16.8.4).
/// A conversation that already has unread messages there is a no-op.
pub fn conversation_unread(state: &mut MailState, id: &str, label: &str) -> Option<String> {
    let c = state.conversations.get(id)?;
    if c.is_unread_in(label) {
        return None;
    }
    let newest = state
        .conversation_messages(id)
        .into_iter()
        .filter(|m| m.has_label(label))
        .max_by_key(|m| (m.time, m.order))
        .map(|m| m.id.clone());
    match newest {
        Some(m) => {
            message_unread(state, &m, true);
            Some(m)
        }
        None => {
            let c = state.conversations.get_mut(id)?;
            if let Some(cl) = c.labels.iter_mut().find(|l| l.id == label) {
                cl.context_num_unread = 1;
                c.num_unread = c.num_unread.max(1);
                bump(&mut state.conversation_counts, label, 0, 1);
            }
            Some(String::new())
        }
    }
}

/// The labels removed and added by a move to `dest` (§16.8.2 steps 2–5),
/// computed from the item's current labels.
pub fn move_delta(
    current: &[String],
    dest: &str,
    labels: &std::collections::BTreeMap<String, Label>,
) -> (Vec<String>, Vec<String>) {
    let mut remove: BTreeSet<String> = BTreeSet::new();
    let mut add: BTreeSet<String> = BTreeSet::new();
    // Category moves are for items in Inbox only (§16.8.2 step 5);
    // `ops::move_to` rejects the others before they get here.
    if label_id::is_active_category(dest) && !current.iter().any(|l| l == label_id::INBOX) {
        return (Vec::new(), Vec::new());
    }
    if dest == label_id::TRASH || dest == label_id::SPAM {
        for l in current {
            if !label_id::NON_REMOVABLE.contains(&l.as_str()) && l != dest {
                remove.insert(l.clone());
            }
        }
    } else if !label_id::is_category(dest) {
        let mut from_trash_or_spam = false;
        for l in current {
            let movable = label_id::MOVABLE.contains(&l.as_str())
                || labels.get(l).is_some_and(|x| x.kind == label_type::FOLDER)
                || l == label_id::SNOOZED;
            if movable && l != dest {
                remove.insert(l.clone());
            }
            if l == label_id::TRASH || l == label_id::SPAM {
                from_trash_or_spam = true;
            }
        }
        if from_trash_or_spam && !current.iter().any(|l| l == label_id::ALMOST_ALL_MAIL) {
            add.insert(label_id::ALMOST_ALL_MAIL.into());
        }
    }
    if !current.iter().any(|l| l == dest) {
        add.insert(dest.to_string());
    }
    if label_id::is_active_category(dest) {
        for l in current {
            if label_id::is_active_category(l) && l != dest {
                remove.insert(l.clone());
            }
        }
    }
    (add.into_iter().collect(), remove.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn move_semantics() {
        let mut labels = BTreeMap::new();
        labels.insert(
            "f1".to_string(),
            Label {
                id: "f1".into(),
                kind: 3,
                ..Default::default()
            },
        );
        labels.insert(
            "l1".to_string(),
            Label {
                id: "l1".into(),
                kind: 1,
                ..Default::default()
            },
        );
        // To Trash: everything but non-removable labels goes.
        let (add, rem) = move_delta(&s(&["0", "5", "10", "l1", "20"]), "3", &labels);
        assert_eq!(add, s(&["3"]));
        assert_eq!(rem, s(&["0", "10", "l1"]));
        // Out of Spam to Inbox: Spam removed, Almost All Mail added.
        let (add, rem) = move_delta(&s(&["4", "5"]), "0", &labels);
        assert_eq!(add, s(&["0", "15"]));
        assert_eq!(rem, s(&["4"]));
        // Folder to Archive: folder and Snoozed removed, labels kept.
        let (add, rem) = move_delta(&s(&["f1", "16", "l1", "5"]), "6", &labels);
        assert_eq!(add, s(&["6"]));
        assert_eq!(rem, s(&["16", "f1"]));
        // Category: other categories removed, folder kept.
        let (add, rem) = move_delta(&s(&["0", "24"]), "21", &labels);
        assert_eq!(add, s(&["21"]));
        assert_eq!(rem, s(&["24"]));
        // No-op.
        let (add, rem) = move_delta(&s(&["6", "5"]), "6", &labels);
        assert!(add.is_empty() && rem.is_empty());
    }

    #[test]
    fn counters_follow_label_and_read_changes() {
        let mut st = MailState::default();
        st.conversations.insert(
            "c".into(),
            Conversation {
                id: "c".into(),
                num_messages: 1,
                num_unread: 1,
                labels: vec![ConversationLabel {
                    id: "0".into(),
                    context_num_messages: 1,
                    context_num_unread: 1,
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        st.messages.insert(
            "m".into(),
            MessageMetadata {
                id: "m".into(),
                conversation_id: "c".into(),
                label_ids: s(&["0", "5"]),
                unread: true,
                ..Default::default()
            },
        );
        st.message_counts.insert(
            "0".into(),
            Count {
                label_id: "0".into(),
                total: 1,
                unread: 1,
            },
        );
        st.conversation_counts.insert(
            "0".into(),
            Count {
                label_id: "0".into(),
                total: 1,
                unread: 1,
            },
        );
        let (a, r) = message_labels(&mut st, "m", &s(&["6"]), &s(&["0"]));
        assert_eq!((a, r), (s(&["6"]), s(&["0"])));
        assert_eq!(st.message_counts["0"].total, 0);
        assert_eq!(st.message_counts["6"].unread, 1);
        assert!(!st.conversations["c"].has_label("0"));
        assert!(st.conversations["c"].is_unread_in("6"));
        assert_eq!(st.conversation_counts["0"].total, 0);
        assert_eq!(conversation_read(&mut st, "c"), s(&["m"]));
        assert_eq!(st.message_counts["6"].unread, 0);
        assert_eq!(st.conversation_counts["6"].unread, 0);
        assert_eq!(conversation_unread(&mut st, "c", "6").as_deref(), Some("m"));
        assert!(
            conversation_unread(&mut st, "c", "6").is_none(),
            "already unread: no-op"
        );
    }
}
