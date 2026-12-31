//! Inbox-rule evaluation (§11.11, Appendix A.30, A.31).

use regex::RegexBuilder;

use crate::entity::Entity;
use crate::ids::IdTuple;

/// Inbox rule condition types (Appendix A.30).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionType {
    FromEquals = 0,
    ToEquals = 1,
    CcEquals = 2,
    BccEquals = 3,
    SubjectContains = 4,
    HeaderContains = 5,
    AnyRecipientEquals = 6,
    HasAttachment = 7,
    HasNoAttachment = 8,
}

impl ConditionType {
    pub fn from_number(n: u64) -> Option<Self> {
        use ConditionType::*;
        [FromEquals, ToEquals, CcEquals, BccEquals, SubjectContains, HeaderContains, AnyRecipientEquals, HasAttachment, HasNoAttachment].into_iter().find(|c| *c as u64 == n)
    }
}

/// Inbox rule action types (Appendix A.31).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionType {
    Move = 0,
    Label = 1,
    MarkRead = 2,
    ExcludeFromSpamFilter = 3,
}

impl ActionType {
    pub fn from_number(n: u64) -> Option<Self> {
        use ActionType::*;
        [Move, Label, MarkRead, ExcludeFromSpamFilter].into_iter().find(|a| *a as u64 == n)
    }
}

/// An expanded inbox rule ({M}#2003), decrypted.
#[derive(Debug, Clone, PartialEq)]
pub struct InboxRule {
    pub id: Option<IdTuple>,
    pub name: String,
    pub enabled: bool,
    pub conditions: Vec<(ConditionType, String)>,
    /// Action and its target mail set, if any.
    pub actions: Vec<(ActionType, Option<IdTuple>)>,
}

impl InboxRule {
    /// From a decrypted expanded inbox rule. One with a condition or action of
    /// a type unknown here is off: without that part it would do more than it says.
    pub fn from_entity(e: &Entity) -> Self {
        let mut rule = InboxRule {
            id: e.raw(2005).and_then(|v| serde_json::from_value(v.clone()).ok()),
            name: e.string(2012),
            enabled: e.bool(2013),
            conditions: e.aggregates(2014).iter().filter_map(|c| Some((ConditionType::from_number(c.str(1997)?.parse().ok()?)?, c.string(1998)))).collect(),
            actions: e.aggregates(2015).iter().filter_map(|a| Some((ActionType::from_number(a.str(2001)?.parse().ok()?)?, a.single_ref_tuple(2002)))).collect(),
        };
        rule.enabled &= rule.conditions.len() == e.aggregates(2014).len() && rule.actions.len() == e.aggregates(2015).len();
        rule
    }

    /// The plaintext rule values ({M}#2003) without system attributes.
    pub fn to_entity(&self) -> Entity {
        let mut e = Entity::new().with(2012, self.name.clone());
        e.set_bool(2013, self.enabled);
        e.set_aggregates(2014, self.conditions.iter().map(|(t, v)| Entity::new().with(1997, (*t as u8).to_string()).with(1998, v.clone())).collect());
        e.set_aggregates(
            2015,
            self.actions
                .iter()
                .map(|(t, target)| {
                    let mut a = Entity::new().with(2001, (*t as u8).to_string());
                    a.set_ref_tuples(2002, target.as_slice());
                    a
                })
                .collect(),
        );
        e
    }
}

/// The parts of a mail inbox rules look at.
#[derive(Debug, Clone, Default)]
pub struct RuleMail {
    pub from: String,
    /// The SMTP envelope sender when it differs from the From address.
    pub envelope_sender: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub headers: String,
    pub has_attachments: bool,
}

/// `/pattern/flags` values are ECMAScript regular expressions (§11.11).
fn regex_value(value: &str) -> Option<regex::Regex> {
    let rest = value.strip_prefix('/')?;
    let end = rest.rfind('/')?;
    let (pattern, flags) = (&rest[..end], &rest[end + 1..]);
    if !flags.chars().all(|c| "gimsuyd".contains(c)) {
        return None;
    }
    RegexBuilder::new(pattern).case_insensitive(flags.contains('i')).multi_line(flags.contains('m')).dot_matches_new_line(flags.contains('s')).build().ok()
}

fn address_matches(value: &str, address: &str) -> bool {
    if let Some(re) = regex_value(value) {
        return re.is_match(address);
    }
    let value = value.trim().to_lowercase();
    let address = address.trim().to_lowercase();
    if address == value {
        return true;
    }
    // A bare domain matches every address of that domain.
    !value.contains('@') && address.rsplit_once('@').is_some_and(|(_, domain)| domain == value)
}

fn text_contains(value: &str, text: &str) -> bool {
    match regex_value(value) {
        Some(re) => re.is_match(text),
        None => text.to_lowercase().contains(&value.to_lowercase()),
    }
}

/// Whether one condition matches.
pub fn condition_matches(kind: ConditionType, value: &str, mail: &RuleMail) -> bool {
    let any = |list: &[String]| list.iter().any(|a| address_matches(value, a));
    match kind {
        ConditionType::FromEquals => address_matches(value, &mail.from) || mail.envelope_sender.as_deref().is_some_and(|s| address_matches(value, s)),
        ConditionType::ToEquals => any(&mail.to),
        ConditionType::CcEquals => any(&mail.cc),
        ConditionType::BccEquals => any(&mail.bcc),
        ConditionType::AnyRecipientEquals => any(&mail.to) || any(&mail.cc) || any(&mail.bcc),
        ConditionType::SubjectContains => text_contains(value, &mail.subject),
        ConditionType::HeaderContains => text_contains(value, &mail.headers),
        ConditionType::HasAttachment => mail.has_attachments,
        ConditionType::HasNoAttachment => !mail.has_attachments,
    }
}

/// Whether every condition of an enabled rule matches.
pub fn rule_matches(rule: &InboxRule, mail: &RuleMail) -> bool {
    rule.enabled && !rule.conditions.is_empty() && rule.conditions.iter().all(|(k, v)| condition_matches(*k, v, mail))
}

/// The first matching rule, in the mailbox properties' rule order (§11.11).
pub fn first_matching<'a>(rules_in_order: &'a [InboxRule], mail: &RuleMail) -> Option<&'a InboxRule> {
    rules_in_order.iter().find(|r| rule_matches(r, mail))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail() -> RuleMail {
        RuleMail {
            from: "News@Shop.example".into(),
            envelope_sender: Some("bounce@mailer.example".into()),
            to: vec!["me@example.org".into()],
            cc: vec!["team@corp.example".into()],
            subject: "Your Weekly Offer".into(),
            headers: "List-Id: <offers.shop.example>".into(),
            ..Default::default()
        }
    }

    #[test]
    fn address_conditions() {
        let m = mail();
        assert!(condition_matches(ConditionType::FromEquals, "news@shop.example", &m));
        assert!(condition_matches(ConditionType::FromEquals, "shop.example", &m));
        assert!(condition_matches(ConditionType::FromEquals, "mailer.example", &m), "envelope sender counts for FROM");
        assert!(!condition_matches(ConditionType::FromEquals, "example", &m));
        assert!(condition_matches(ConditionType::AnyRecipientEquals, "corp.example", &m));
        assert!(condition_matches(ConditionType::ToEquals, "/^me@/i", &m));
        assert!(!condition_matches(ConditionType::CcEquals, "me@example.org", &m));
    }

    #[test]
    fn contains_and_attachment_conditions() {
        let m = mail();
        assert!(condition_matches(ConditionType::SubjectContains, "weekly", &m));
        assert!(condition_matches(ConditionType::SubjectContains, "/Offer$/", &m));
        assert!(!condition_matches(ConditionType::SubjectContains, "/offer$/", &m), "regular expressions are case-sensitive without the i flag");
        assert!(condition_matches(ConditionType::HeaderContains, "list-id", &m));
        assert!(condition_matches(ConditionType::HasNoAttachment, "", &m));
    }

    #[test]
    fn rules_need_all_conditions_and_respect_order() {
        let m = mail();
        let rule = |name: &str, conditions: Vec<(ConditionType, &str)>| InboxRule {
            id: None,
            name: name.into(),
            enabled: true,
            conditions: conditions.into_iter().map(|(k, v)| (k, v.to_string())).collect(),
            actions: vec![(ActionType::MarkRead, None)],
        };
        let rules = vec![
            rule("a", vec![(ConditionType::FromEquals, "shop.example"), (ConditionType::HasAttachment, "")]),
            rule("b", vec![(ConditionType::FromEquals, "shop.example"), (ConditionType::SubjectContains, "offer")]),
            rule("c", vec![(ConditionType::FromEquals, "shop.example")]),
        ];
        assert_eq!(first_matching(&rules, &m).unwrap().name, "b");
    }
}
