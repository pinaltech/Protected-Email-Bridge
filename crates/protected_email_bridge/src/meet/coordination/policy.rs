//! The room policy of a meeting group (§21.19.9, Appendix C.71): the
//! participant list and its differences, the policy templates, and what each
//! role may put into a commit.
//!
//! The Service compares policies octet for octet, so the templates are
//! written out exactly as listed, repetitions included. The capability codes
//! are those of the MIMI room policy (draft-ietf-mimi-room-policy §10.2),
//! whose authorisation rules are applied here.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use super::cbor::Value;
use super::credential::{AccountRole, Claims, ClientType};
use super::wire::{Reader, Writer};
use crate::error::{Error, Result};

/// Component IDs of the application-data dictionary (§21.19.5).
pub mod component {
    pub const LIST: u16 = 0x0001;
    pub const SAFE_AAD: u16 = 0x0002;
    pub const MEDIA_TYPES: u16 = 0x0003;
    pub const PARTICIPANTS: u16 = 0x0022;
    pub const ROOM_METADATA: u16 = 0x0023;
    pub const ROLES: u16 = 0x0025;
    pub const PREAUTHORIZATION: u16 = 0x0026;
}

/// Role indices (§21.19.9).
pub mod role {
    pub const NONE: u32 = 0;
    pub const BANNED: u32 = 1;
    pub const MEMBER: u32 = 3;
    pub const ADMIN: u32 = 4;
    pub const AGENT: u32 = 5;
    /// Reserved for the Service.
    pub const ENFORCER: u32 = 240;
}

mod cap {
    pub const ADD_PARTICIPANT: u16 = 0x0000;
    pub const REMOVE_PARTICIPANT: u16 = 0x0001;
    pub const ADD_OWN_CLIENT: u16 = 0x0002;
    pub const REMOVE_OWN_CLIENT: u16 = 0x0003;
    pub const OPEN_JOIN: u16 = 0x0004;
    pub const JOIN_IF_PREAUTHORIZED: u16 = 0x0005;
    pub const REMOVE_SELF: u16 = 0x0006;
    pub const BAN: u16 = 0x000a;
    pub const UNBAN: u16 = 0x000b;
    pub const KICK: u16 = 0x000c;
    pub const CHANGE_USER_ROLE: u16 = 0x000f;
    pub const CHANGE_OWN_ROLE: u16 = 0x0010;
    pub const CHANGE_ROLE_DEFINITIONS: u16 = 0x0503;
    pub const CHANGE_PREAUTHORIZATION: u16 = 0x0504;
}

fn refused(why: &str) -> Error {
    Error::NotAllowed(format!("room policy: {why}"))
}

/// One role definition.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Role {
    index: u32,
    name: &'static str,
    capabilities: Vec<u16>,
    min_participants: u32,
    max_participants: Option<u32>,
    max_active: Option<u32>,
    changes: Vec<(u32, Vec<u32>)>,
}

impl Role {
    fn can(&self, c: u16) -> bool {
        self.capabilities.contains(&c)
    }

    /// Whether `allowed_role_changes` lists *from* → *to*.
    fn may_change(&self, from: u32, to: u32) -> bool {
        self.changes.iter().any(|(f, t)| *f == from && t.contains(&to))
    }

    fn write(&self, w: &mut Writer) {
        w.u32(self.index).opaque(self.name.as_bytes()).opaque(self.name.as_bytes());
        w.vector(|w| self.capabilities.iter().for_each(|c| {
            w.u16(*c);
        }));
        w.u32(self.min_participants).optional(self.max_participants, |w, v| {
            w.u32(v);
        });
        w.u32(0).optional(self.max_active, |w, v| {
            w.u32(v);
        });
        w.vector(|w| {
            for (from, to) in &self.changes {
                w.u32(*from).vector(|w| to.iter().for_each(|t| {
                    w.u32(*t);
                }));
            }
        });
    }
}

/// A policy template (Appendix C.71).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Template {
    /// Generation 1.
    First { waiting_room: bool },
    /// Generation 2.
    Second { waiting_room: bool, host_present: bool },
}

const ALL_TEMPLATES: [Template; 6] = [
    Template::First { waiting_room: false },
    Template::First { waiting_room: true },
    Template::Second { waiting_room: false, host_present: true },
    Template::Second { waiting_room: false, host_present: false },
    Template::Second { waiting_room: true, host_present: true },
    Template::Second { waiting_room: true, host_present: false },
];

struct Built {
    template: Template,
    roles: Vec<Role>,
    roles_data: Vec<u8>,
    preauthorization_data: Vec<u8>,
}

static BUILT: LazyLock<Vec<Built>> = LazyLock::new(|| {
    ALL_TEMPLATES
        .iter()
        .map(|t| {
            let roles = t.build_roles();
            let mut w = Writer::default();
            w.vector(|w| roles.iter().for_each(|r| r.write(w)));
            Built { template: *t, roles, roles_data: w.finish(), preauthorization_data: t.build_preauthorization() }
        })
        .collect()
});

impl Template {
    pub fn waiting_room(self) -> bool {
        match self {
            Template::First { waiting_room } | Template::Second { waiting_room, .. } => waiting_room,
        }
    }

    fn built(self) -> &'static Built {
        BUILT.iter().find(|b| b.template == self).expect("every template is built")
    }

    /// The roles component (0x0025).
    pub fn roles_data(self) -> &'static [u8] {
        &self.built().roles_data
    }

    /// The pre-authorisation component (0x0026).
    pub fn preauthorization_data(self) -> &'static [u8] {
        &self.built().preauthorization_data
    }

    /// The template with exactly these components.
    pub fn identify(roles: &[u8], preauthorization: &[u8]) -> Option<Template> {
        BUILT
            .iter()
            .find(|b| b.roles_data == roles && b.preauthorization_data == preauthorization)
            .map(|b| b.template)
    }

    /// The template a room administrator switches to for the waiting room
    /// to be `on`, in the same generation.
    pub fn with_waiting_room(self, on: bool) -> Template {
        match self {
            Template::First { .. } => Template::First { waiting_room: on },
            Template::Second { .. } => Template::Second { waiting_room: on, host_present: true },
        }
    }

    /// Whether a room administrator may replace this template by `to`.
    pub fn may_become(self, to: Template) -> bool {
        match (self, to) {
            (Template::First { waiting_room: a }, Template::First { waiting_room: b }) => a != b,
            (Template::First { .. }, Template::Second { host_present, .. }) => host_present,
            (Template::Second { .. }, Template::First { .. }) => false,
            (Template::Second { .. }, Template::Second { host_present: true, .. }) => self != to,
            (
                Template::Second { waiting_room: a, host_present: true },
                Template::Second { waiting_room: b, host_present: false },
            ) => a == b,
            _ => false,
        }
    }

    fn role(self, index: u32) -> Option<&'static Role> {
        self.built().roles.iter().find(|r| r.index == index)
    }

    /// The role of the first pre-authorisation entry `claims` match.
    pub fn preauthorized(self, claims: &Claims) -> Option<u32> {
        match claims.account_role {
            AccountRole::Service => Some(role::ENFORCER),
            _ if claims.host => Some(role::ADMIN),
            AccountRole::OrganisationAdmin => Some(role::ADMIN),
            _ if !self.waiting_room() => Some(role::MEMBER),
            _ => None,
        }
    }

    fn build_roles(self) -> Vec<Role> {
        const X: [u16; 37] = [
            0x0003, 0x0006, 0x0100, 0x0111, 0x0101, 0x0102, 0x0104, 0x0105, 0x0106, 0x0107, 0x0109, 0x010d, 0x010e,
            0x0200, 0x0202, 0x0201, 0x0203, 0x0204, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020a, 0x020b, 0x0401,
            0x0402, 0x0403, 0x0404, 0x0405, 0x0406, 0x0407, 0x010a, 0x0602, 0x0010, 0x0605, 0x0604,
        ];
        const Y: [u16; 15] = [
            0x0002, 0x0380, 0x0381, 0x0382, 0x0383, 0x0603, 0x0601, 0x0605, 0x0604, 0x0100, 0x0110, 0x0111, 0x0005,
            0x000f, 0x0006,
        ];
        let waiting = self.waiting_room();
        let host_absent = matches!(self, Template::Second { host_present: false, .. });
        let member_first: Vec<u16> = [
            &Y[..],
            if waiting { &[0x0504] } else { &[0x0504, 0x0000] },
            &X,
            &[0x0504, 0x0009, 0x0005, 0x0103, 0x010c, 0x0400],
        ]
        .concat();
        let member = match self {
            Template::First { .. } => member_first.clone(),
            Template::Second { .. } => [
                &Y[..],
                if waiting { &[] } else { &[0x0000] },
                &X,
                &[0x0009, 0x0005, 0x0103, 0x010c, 0x0400],
                if host_absent { &[0x0001] } else { &[] },
            ]
            .concat(),
        };
        let admin = [
            &[0x0006, 0x0605, 0x0001, 0x000a, 0x000b, 0x000c, 0x0000][..],
            &member_first,
            &[0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0501, 0x000f, 0x0504, 0x010b],
            if waiting { &[] } else { &[0x000e] },
            &[0x0503],
        ]
        .concat();
        let mut member_changes = vec![(3, vec![0]), (0, vec![3, 5])];
        if host_absent {
            member_changes.push((5, vec![0]));
        }
        let plain = |index, name, capabilities, changes| Role {
            index,
            name,
            capabilities,
            min_participants: 0,
            max_participants: None,
            max_active: None,
            changes,
        };
        let none = if waiting { vec![0x0006, 0x0010] } else { vec![0x0006, 0x0010, 0x0004, 0x0605, 0x0009, 0x000d] };
        vec![
            Role { max_active: Some(0), ..plain(role::NONE, "no role", none, vec![(0, vec![3])]) },
            Role { max_active: Some(0), ..plain(role::BANNED, "banned", vec![], vec![]) },
            plain(role::MEMBER, "member", member, member_changes),
            Role {
                min_participants: 1,
                ..plain(
                    role::ADMIN,
                    "room admin",
                    admin,
                    vec![(0, vec![1, 3, 4, 5]), (1, vec![0, 3, 4]), (3, vec![0, 1, 4]), (4, vec![0, 1, 3]), (5, vec![0, 1])],
                )
            },
            plain(
                role::AGENT,
                "agent",
                vec![0x0005, 0x0006, 0x0401, 0x0403, 0x0100, 0x0101, 0x0603],
                vec![(5, vec![0])],
            ),
            Role {
                min_participants: 1,
                max_participants: Some(1),
                max_active: Some(0),
                ..plain(
                    role::ENFORCER,
                    "policy enforcer",
                    vec![
                        0x000a, 0x000b, 0x000c, 0x0501, 0x0503, 0x0504, 0x0505, 0x0600, 0x0601, 0x0604, 0x0001, 0x000f,
                        0x0502,
                    ],
                    vec![(0, vec![1]), (1, vec![0]), (3, vec![0, 1]), (4, vec![0, 1, 3]), (240, vec![0, 1, 3, 4])],
                )
            },
        ]
    }

    fn build_preauthorization(self) -> Vec<u8> {
        // The embedded roles are always those with the host present.
        let source = match self {
            Template::Second { waiting_room, .. } => Template::Second { waiting_room, host_present: true },
            t => t,
        };
        let roles = source.build_roles();
        let find = |i: u32| roles.iter().find(|r| r.index == i).expect("a listed role");
        let entry = |w: &mut Writer, claim: Option<(i64, Value)>, target: u32| {
            w.vector(|w| {
                if let Some((label, value)) = claim {
                    let id = Value::Array(vec![Value::Array(vec![Value::Uint(0), label.into()])]);
                    w.u16(super::credential::CREDENTIAL_TYPE).opaque(&id.encode()).opaque(&value.encode());
                }
            });
            find(target).write(w);
        };
        use super::credential::claim;
        let mut w = Writer::default();
        w.vector(|w| {
            entry(w, Some((claim::ACCOUNT_ROLE, Value::Uint(3))), role::ENFORCER);
            entry(w, Some((claim::HOST, true.into())), role::ADMIN);
            entry(w, Some((claim::ACCOUNT_ROLE, Value::Uint(2))), role::ADMIN);
            if !self.waiting_room() {
                entry(w, None, role::MEMBER);
            }
        });
        w.finish()
    }
}

/// The participant list (0x0022): users, not devices, with their roles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParticipantList(pub Vec<(String, u32)>);

impl ParticipantList {
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let list = r.vector(|r| Ok((r.text()?, r.u32()?)))?;
        r.end()?;
        let users: BTreeSet<_> = list.iter().map(|(u, _)| u).collect();
        if users.len() != list.len() {
            return Err(Error::Invalid("a user is listed twice in the participant list".into()));
        }
        Ok(Self(list))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.vector(|w| {
            for (u, r) in &self.0 {
                w.opaque(u.as_bytes()).u32(*r);
            }
        });
        w.finish()
    }

    pub fn role(&self, user: &str) -> Option<u32> {
        self.0.iter().find(|(u, _)| u == user).map(|(_, r)| *r)
    }

    fn index(&self, user: &str) -> Option<u32> {
        self.0.iter().position(|(u, _)| u == user).map(|i| i as u32)
    }

    /// Apply a difference: changed roles, then removals (both by index in
    /// this list), then additions at the end.
    pub fn apply(&self, d: &ListUpdate) -> Result<Self> {
        let bad = || Error::Invalid("inconsistent participant-list update".into());
        let mut list: Vec<Option<(String, u32)>> = self.0.iter().cloned().map(Some).collect();
        let mut touched = BTreeSet::new();
        for (i, r) in &d.changed {
            let e = list.get_mut(*i as usize).and_then(Option::as_mut).ok_or_else(bad)?;
            if !touched.insert(*i) {
                return Err(bad());
            }
            e.1 = *r;
        }
        for i in &d.removed {
            if !touched.insert(*i) {
                return Err(bad());
            }
            list.get_mut(*i as usize).and_then(Option::take).ok_or_else(bad)?;
        }
        let mut list = Self(list.into_iter().flatten().collect());
        for (u, r) in &d.added {
            if list.role(u).is_some() {
                return Err(bad());
            }
            list.0.push((u.clone(), *r));
        }
        Ok(list)
    }

    /// Whether applying `updates` one after the other does what each meant
    /// when it was made from this list.
    pub fn keeps_intent(&self, updates: &[ListUpdate]) -> bool {
        let mut meant: BTreeMap<&str, u32> = self.0.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        let user = |i: &u32| self.0.get(*i as usize).map(|(u, _)| u.as_str());
        let mut result = self.clone();
        for d in updates {
            let Ok(next) = result.apply(d) else { return false };
            result = next;
            for (i, r) in &d.changed {
                user(i).and_then(|u| meant.insert(u, *r));
            }
            for i in &d.removed {
                user(i).and_then(|u| meant.remove(u));
            }
            meant.extend(d.added.iter().map(|(u, r)| (u.as_str(), *r)));
        }
        meant == result.0.iter().map(|(u, r)| (u.as_str(), *r)).collect()
    }

    /// The difference that removes `users` (those listed).
    pub fn removing<'a>(&self, users: impl IntoIterator<Item = &'a str>) -> ListUpdate {
        ListUpdate { removed: users.into_iter().filter_map(|u| self.index(u)).collect(), ..Default::default() }
    }

    /// The difference that gives a listed user another role.
    pub fn changing(&self, user: &str, to: u32) -> Option<ListUpdate> {
        Some(ListUpdate { changed: vec![(self.index(user)?, to)], ..Default::default() })
    }
}

/// An update of the participant list (§21.19.9).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListUpdate {
    pub changed: Vec<(u32, u32)>,
    pub removed: Vec<u32>,
    pub added: Vec<(String, u32)>,
}

impl ListUpdate {
    pub fn adding(users: Vec<(String, u32)>) -> Self {
        Self { added: users, ..Default::default() }
    }

    pub fn is_empty(&self) -> bool {
        self.changed.is_empty() && self.removed.is_empty() && self.added.is_empty()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.vector(|w| {
            for (i, r) in &self.changed {
                w.u32(*i).u32(*r);
            }
        });
        w.vector(|w| self.removed.iter().for_each(|i| {
            w.u32(*i);
        }));
        w.vector(|w| {
            for (u, r) in &self.added {
                w.opaque(u.as_bytes()).u32(*r);
            }
        });
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let d = Self {
            changed: r.vector(|r| Ok((r.u32()?, r.u32()?)))?,
            removed: r.vector(|r| r.u32())?,
            added: r.vector(|r| Ok((r.text()?, r.u32()?)))?,
        };
        r.end()?;
        Ok(d)
    }
}

/// The policy state of a group at one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub template: Template,
    pub participants: ParticipantList,
}

/// Who made a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proposer {
    /// The member at this leaf.
    Member(u32),
    /// The client that joins with it (an external commit or proposal).
    Joiner,
}

/// What a proposal asks for, as far as the policy is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Add a client with these claims.
    Add(Claims),
    /// Remove a leaf.
    Remove(u32),
    /// Update the component of the application-data dictionary.
    Update(u16, Vec<u8>),
    /// A PSK proposal or an ephemeral one: no policy applies.
    Neutral,
    /// Anything else.
    Other,
}

/// A commit, for [`Policy::check`].
pub struct Changes<'a> {
    /// The members before the commit, by leaf.
    pub members: &'a BTreeMap<u32, Claims>,
    /// The client that joins by external commit.
    pub joiner: Option<&'a Claims>,
    /// The proposals in commit order.
    pub proposals: &'a [(Proposer, Action)],
}

/// Someone acting on the group: their user, claims and role (`None`
/// outside the participant list).
struct Actor<'a> {
    user: String,
    claims: &'a Claims,
    role: Option<&'static Role>,
}

impl Actor<'_> {
    fn can(&self, c: u16) -> bool {
        self.role.is_some_and(|r| r.can(c))
    }

    fn may(&self, c: u16, from: u32, to: u32) -> bool {
        self.role.is_some_and(|r| r.can(c) && r.may_change(from, to))
    }
}

impl Policy {
    fn role_of(&self, user: &str) -> u32 {
        self.participants.role(user).unwrap_or(role::NONE)
    }

    /// Whether a client that is not a member may join on its own: as a
    /// further device of a listed user, or in the role the
    /// pre-authorisation list gives it. The result is the role to add its
    /// user with, `None` when the user is listed already.
    pub fn joins_as(&self, claims: &Claims) -> Result<Option<u32>> {
        let user = claims.user_uri()?;
        if let Some(r) = self.participants.role(&user) {
            let listed = self.template.role(r);
            return if listed.is_some_and(|r| r.can(cap::ADD_OWN_CLIENT)) || (r == role::AGENT && claims.is_agent()) {
                Ok(None)
            } else {
                Err(refused("this user may not join"))
            };
        }
        let target = self.template.preauthorized(claims).ok_or_else(|| refused("only a host can admit this client"))?;
        let allowed = self.template.role(target).is_some_and(|r| r.can(cap::JOIN_IF_PREAUTHORIZED))
            || self.template.role(role::NONE).is_some_and(|r| r.can(cap::OPEN_JOIN) && r.may_change(role::NONE, target));
        if allowed { Ok(Some(target)) } else { Err(refused("this client may not join")) }
    }

    /// Check every proposal of a commit against the policy and the members
    /// it leaves behind. The result is the policy of the next epoch.
    ///
    /// The minimum of one room administrator is not enforced: a meeting
    /// that starts without its host has none.
    pub fn check(&self, c: &Changes<'_>) -> Result<Policy> {
        let mut participants = self.participants.clone();
        let mut roles = None;
        let mut preauthorization = None;
        let mut removed = BTreeSet::new();
        let adds = c.proposals.iter().filter_map(|(_, a)| match a {
            Action::Add(claims) => Some(claims),
            _ => None,
        });
        let added: Vec<&Claims> = c.joiner.into_iter().chain(adds).collect();
        if let Some(j) = c.joiner {
            self.joins_as(j)?;
        }
        for (proposer, action) in c.proposals {
            let actor = match (proposer, action) {
                (Proposer::Member(leaf), _) => {
                    let claims = c.members.get(leaf).ok_or_else(|| refused("unknown proposer"))?;
                    let user = claims.user_uri()?;
                    let role = self.participants.role(&user).and_then(|r| self.template.role(r));
                    Actor { user, claims, role }
                }
                // An external Add speaks for the client it adds.
                (Proposer::Joiner, Action::Add(claims)) => {
                    self.joins_as(claims)?;
                    continue;
                }
                (Proposer::Joiner, _) => {
                    let claims = c.joiner.ok_or_else(|| refused("only a joining client can propose from outside"))?;
                    Actor { user: claims.user_uri()?, claims, role: None }
                }
            };
            match action {
                Action::Add(claims) => {
                    let user = claims.user_uri()?;
                    // Agents too: with the waiting room on only a host admits
                    // them (§21.19.14).
                    let own = user == actor.user;
                    let allowed = actor.can(if own { cap::ADD_OWN_CLIENT } else { cap::ADD_PARTICIPANT });
                    if !allowed {
                        return Err(refused("the proposer may not add this client"));
                    }
                }
                Action::Remove(leaf) => {
                    let target = c.members.get(leaf).ok_or_else(|| refused("removal of an empty leaf"))?.user_uri()?;
                    let from = self.role_of(&target);
                    let allowed = if target == actor.user {
                        actor.role.is_none() || actor.can(cap::REMOVE_OWN_CLIENT) || actor.can(cap::REMOVE_SELF)
                    } else {
                        actor.can(cap::KICK)
                            || actor.may(cap::REMOVE_PARTICIPANT, from, role::NONE)
                            || actor.may(cap::BAN, from, role::BANNED)
                    };
                    if !allowed || !removed.insert(*leaf) {
                        return Err(refused("the proposer may not remove this client"));
                    }
                }
                Action::Update(component::PARTICIPANTS, data) => {
                    let update = ListUpdate::decode(data)?;
                    self.check_list_update(&actor, &participants, &update, &added)?;
                    participants = participants.apply(&update)?;
                }
                Action::Update(id @ (component::ROLES | component::PREAUTHORIZATION), data) => {
                    let (cap, slot) = if *id == component::ROLES {
                        (cap::CHANGE_ROLE_DEFINITIONS, &mut roles)
                    } else {
                        (cap::CHANGE_PREAUTHORIZATION, &mut preauthorization)
                    };
                    let admin = actor.role.is_some_and(|r| r.index == role::ADMIN);
                    if !admin || !actor.can(cap) || slot.replace(data.as_slice()).is_some() {
                        return Err(refused("the proposer may not change the policy"));
                    }
                }
                Action::Neutral => {}
                Action::Update(..) | Action::Other => return Err(refused("proposal type not allowed")),
            }
        }
        let mut template = self.template;
        if roles.is_some() || preauthorization.is_some() {
            template = Template::identify(
                roles.unwrap_or(self.template.roles_data()),
                preauthorization.unwrap_or(self.template.preauthorization_data()),
            )
            .filter(|t| self.template.may_become(*t))
            .ok_or_else(|| refused("not an allowed policy change"))?;
        }
        // A device is in the group once. Its leaf can only be replaced by one
        // with the same key, in the commit that removes it (§21.19.8).
        for (n, a) in added.iter().enumerate() {
            let twice = added[..n].iter().any(|b| b.device_uri == a.device_uri);
            let there = c.members.iter().find(|(_, m)| m.device_uri == a.device_uri);
            if twice || there.is_some_and(|(l, m)| m.holder_key != a.holder_key || !removed.contains(l)) {
                return Err(refused("this device is in the group already"));
            }
        }
        let next = Policy { template, participants };
        let remaining = c.members.iter().filter(|(l, _)| !removed.contains(l)).map(|(_, m)| m);
        next.check_members(remaining.chain(added))?;
        Ok(next)
    }

    fn check_list_update(
        &self,
        actor: &Actor<'_>,
        list: &ParticipantList,
        update: &ListUpdate,
        added: &[&Claims],
    ) -> Result<()> {
        let at = |i: u32| {
            list.0.get(i as usize).map(|(u, r)| (u.as_str(), *r)).ok_or_else(|| refused("update of an unknown participant"))
        };
        let no = |what: &str| Err(refused(what));
        for (i, to) in &update.changed {
            let (user, from) = at(*i)?;
            let allowed = if user == actor.user {
                actor.can(cap::CHANGE_OWN_ROLE) && self.template.preauthorized(actor.claims) == Some(*to)
            } else {
                *to != role::NONE
                    && (actor.may(cap::CHANGE_USER_ROLE, from, *to)
                        || (*to == role::BANNED && actor.may(cap::BAN, from, *to))
                        || (from == role::BANNED && actor.may(cap::UNBAN, from, *to)))
            };
            if !allowed || self.template.role(*to).is_none() {
                return no("the proposer may not change this role");
            }
        }
        for i in &update.removed {
            let (user, from) = at(*i)?;
            let c = if user == actor.user { cap::REMOVE_SELF } else { cap::REMOVE_PARTICIPANT };
            if !actor.may(c, from, role::NONE) {
                return no("the proposer may not remove this participant");
            }
        }
        for (user, to) in &update.added {
            let allowed = if *user == actor.user {
                // A joining client adds itself, in its pre-authorised role.
                actor.role.is_none() && self.joins_as(actor.claims)? == Some(*to)
            } else {
                // Only with a client: a user listed ahead could join later
                // without a host, past the waiting room.
                added.iter().any(|a| a.is_agent() == (*to == role::AGENT) && a.user_uri().is_ok_and(|u| u == *user))
                    && actor.may(cap::ADD_PARTICIPANT, role::NONE, *to)
            };
            if !allowed {
                return no("the proposer may not add this participant");
            }
        }
        Ok(())
    }

    /// Every client belongs to a listed user whose role may be present, and
    /// agents, and only they, have the agent's role.
    pub fn check_members<'a>(&self, members: impl Iterator<Item = &'a Claims>) -> Result<()> {
        for m in members {
            let user = m.user_uri()?;
            let Some(r) = self.participants.role(&user).and_then(|r| self.template.role(r)) else {
                return Err(refused("a client's user is not in the participant list"));
            };
            if r.max_active == Some(0) || (r.index == role::AGENT) != (m.client_type == ClientType::Agent) {
                return Err(refused("a client's role does not allow it to be present"));
            }
        }
        for r in &self.template.built().roles {
            let n = self.participants.0.iter().filter(|(_, i)| *i == r.index).count();
            if r.max_participants.is_some_and(|m| n > m as usize) {
                return Err(refused("too many participants in a role"));
            }
        }
        Ok(())
    }

    /// Whether the member with `claims` can add an agent (`true`) or remove
    /// one (`false`), §21.19.14.
    pub fn may_handle_agents(&self, claims: &Claims, add: bool) -> bool {
        let Some(r) = claims.user_uri().ok().and_then(|u| self.template.role(self.role_of(&u))) else { return false };
        let may = |c, from, to| r.can(c) && r.may_change(from, to);
        if add {
            may(cap::ADD_PARTICIPANT, role::NONE, role::AGENT)
        } else {
            may(cap::REMOVE_PARTICIPANT, role::AGENT, role::NONE)
        }
    }

    /// Whether the member with `claims` is a room administrator.
    pub fn is_admin(&self, claims: &Claims) -> bool {
        claims.user_uri().is_ok_and(|u| self.role_of(&u) == role::ADMIN)
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn templates_have_the_check_values_of_c71() {
        let t = |waiting_room, host_present| Template::Second { waiting_room, host_present };
        let expected = [
            (Template::First { waiting_room: false }, 750, "20c614c7fa5a0f4b41ae6b92503cf8c6db309c56ab185fc7bf2a3aa64a0cf882", 932, "8f1144a4958d1712fea7ad331d92033fefed824bfc9cd2842d0b1fffac4488e0"),
            (t(false, true), 746, "5565bce99ce51f58e687adeaf81be5bdaa120c6eab8a56434d6b0d6db96f2f28", 928, "3403667c3f771563ad01aacf5ae2fd80c55c76c343bc6e34103e8f60bbfd7037"),
            (t(false, false), 757, "04310134441ea415c7998931565a922b791932e75bc4f29ae1110cf8817a8d29", 928, "3403667c3f771563ad01aacf5ae2fd80c55c76c343bc6e34103e8f60bbfd7037"),
            (Template::First { waiting_room: true }, 736, "93e3069087fb3f32ec6bd19dce72b5c1cde262ab63476e769de58abd32e5db9f", 750, "b5eac7ae8cf53080be64c0f4b3e0b6b6b2e41524ec2a822af5a823d240bc0781"),
            (t(true, true), 732, "ee387251352d056f59ed5da8d837be8dc35e613b3c628dd29832277206b3e1d9", 750, "b5eac7ae8cf53080be64c0f4b3e0b6b6b2e41524ec2a822af5a823d240bc0781"),
            (t(true, false), 743, "d5a26a16207b594e4eab3fbfd0ff42386993b968bcf8885bd0819057dd4bb3de", 750, "b5eac7ae8cf53080be64c0f4b3e0b6b6b2e41524ec2a822af5a823d240bc0781"),
        ];
        for (t, rl, rh, pl, ph) in expected {
            assert_eq!((t.roles_data().len(), hex::encode(Sha256::digest(t.roles_data())).as_str()), (rl, rh), "{t:?}");
            let p = t.preauthorization_data();
            assert_eq!((p.len(), hex::encode(Sha256::digest(p)).as_str()), (pl, ph), "{t:?}");
            assert_eq!(Template::identify(t.roles_data(), p), Some(t));
        }
        let g1 = Template::First { waiting_room: false };
        assert!(g1.may_become(Template::First { waiting_room: true }) && !g1.may_become(g1));
        assert!(g1.may_become(t(true, true)) && !g1.may_become(t(false, false)));
        assert!(!t(false, true).may_become(g1));
        assert!(t(false, true).may_become(t(false, false)) && !t(false, true).may_become(t(true, false)));
        assert!(t(false, false).may_become(t(true, true)) && !t(false, false).may_become(t(true, false)));
    }

    fn person(name: &str) -> Claims {
        Claims { device_uri: format!("mimi://x.example/d/{name}/dev"), ..Claims::default() }
    }

    fn user(name: &str) -> String {
        format!("mimi://x.example/u/{name}")
    }

    fn policy(template: Template, users: &[(&str, u32)]) -> Policy {
        Policy { template, participants: ParticipantList(users.iter().map(|(u, r)| (user(u), *r)).collect()) }
    }

    const OPEN: Template = Template::First { waiting_room: false };
    const WAIT: Template = Template::First { waiting_room: true };

    fn list(u: ListUpdate) -> Action {
        Action::Update(component::PARTICIPANTS, u.encode())
    }

    /// host 0 (admin), alice 1 and bob 2 (members).
    fn check(t: Template, joiner: Option<&Claims>, proposals: &[(Proposer, Action)]) -> Result<Policy> {
        let members = BTreeMap::from([(0, person("host")), (1, person("alice")), (2, person("bob"))]);
        policy(t, &[("host", 4), ("alice", 3), ("bob", 3)]).check(&Changes { members: &members, joiner, proposals })
    }

    #[test]
    fn list_updates() {
        let l = policy(OPEN, &[("a", 4), ("b", 3), ("c", 3)]).participants;
        assert_eq!(ParticipantList::decode(&l.encode()).unwrap(), l);
        let d = ListUpdate { changed: vec![(2, 4)], removed: vec![0], added: vec![(user("d"), 5)] };
        assert_eq!(ListUpdate::decode(&d.encode()).unwrap(), d);
        assert_eq!(l.apply(&d).unwrap().0, vec![(user("b"), 3), (user("c"), 4), (user("d"), 5)]);
        for bad in [
            ListUpdate { removed: vec![3], ..Default::default() },
            ListUpdate { removed: vec![1, 1], ..Default::default() },
            ListUpdate { changed: vec![(1, 4)], removed: vec![1], ..Default::default() },
            ListUpdate::adding(vec![(user("b"), 3)]),
        ] {
            assert!(l.apply(&bad).is_err());
        }
    }

    #[test]
    fn updates_made_from_the_same_list() {
        let l = policy(OPEN, &[("a", 4), ("b", 3), ("c", 3), ("d", 3)]).participants;
        let remove = |i: u32| ListUpdate { removed: vec![i], ..Default::default() };
        assert!(l.keeps_intent(&[remove(2), remove(1)]));
        assert!(!l.keeps_intent(&[remove(1), remove(2)]), "takes `d` off instead of `c`");
        assert!(!l.keeps_intent(&[remove(1), remove(3)]));
        assert!(l.keeps_intent(&[ListUpdate { changed: vec![(3, 4)], ..Default::default() }, remove(1)]));
    }

    #[test]
    fn joining_from_outside() {
        let carol = person("carol");
        let me = |r| [(Proposer::Joiner, list(ListUpdate::adding(vec![(user("carol"), r)])))];
        assert!(check(OPEN, Some(&carol), &me(3)).is_ok());
        assert!(check(OPEN, Some(&carol), &me(4)).is_err(), "not her pre-authorised role");
        assert!(check(OPEN, Some(&carol), &[]).is_err(), "not listed");
        assert!(check(WAIT, Some(&carol), &me(3)).is_err(), "must wait for the host");
        let host = Claims { host: true, ..carol.clone() };
        assert!(check(WAIT, Some(&host), &me(4)).is_ok());
        let service = Claims { account_role: AccountRole::Service, ..carol.clone() };
        assert!(check(OPEN, Some(&service), &me(240)).is_err());
        let two = ListUpdate::adding(vec![(user("carol"), 3), (user("eve"), 3)]);
        assert!(check(OPEN, Some(&carol), &[(Proposer::Joiner, list(two))]).is_err(), "someone else too");
        assert!(check(OPEN, Some(&carol), &[(Proposer::Joiner, Action::Remove(1))]).is_err());
        // A listed user comes back: with a new device, or replacing its leaf
        // when that has the same key.
        assert!(check(WAIT, Some(&person("alice")), &[(Proposer::Joiner, Action::Remove(1))]).is_ok());
        assert!(check(WAIT, Some(&person("alice")), &[]).is_err(), "twice in the group");
        let rekeyed = Claims { holder_key: [1; 32], ..person("alice") };
        assert!(check(WAIT, Some(&rekeyed), &[(Proposer::Joiner, Action::Remove(1))]).is_err());
        let tablet = Claims { device_uri: "mimi://x.example/d/alice/tablet".into(), ..rekeyed };
        assert!(check(WAIT, Some(&tablet), &[]).is_ok());
        let banned = policy(OPEN, &[("carol", role::BANNED)]);
        assert!(banned.joins_as(&carol).is_err());
    }

    #[test]
    fn members_adding_and_removing() {
        let l = policy(OPEN, &[("host", 4), ("alice", 3), ("bob", 3)]).participants;
        let carol = person("carol");
        let add = |who: Proposer, by: u32, r: u32| {
            vec![
                (who, Action::Add(carol.clone())),
                (Proposer::Member(by), list(ListUpdate::adding(vec![(user("carol"), r)]))),
            ]
        };
        assert!(check(OPEN, None, &add(Proposer::Joiner, 1, 3)).is_ok());
        assert!(check(OPEN, None, &add(Proposer::Member(1), 1, 3)).is_ok());
        assert!(check(OPEN, None, &add(Proposer::Member(1), 1, 4)).is_err(), "a member cannot make hosts");
        assert!(check(OPEN, None, &add(Proposer::Member(1), 1, 3)[1..]).is_err(), "listed without a client");
        assert!(check(WAIT, None, &add(Proposer::Joiner, 0, 3)).is_err());
        assert!(check(WAIT, None, &add(Proposer::Member(1), 1, 3)).is_err());
        assert!(check(WAIT, None, &add(Proposer::Member(0), 0, 3)).is_ok(), "the host admits");

        let kick = |by: u32, name: &str, leaf: u32| {
            vec![
                (Proposer::Member(by), Action::Remove(leaf)),
                (Proposer::Member(by), list(l.removing([user(name).as_str()]))),
            ]
        };
        assert!(check(OPEN, None, &kick(0, "bob", 2)).is_ok());
        assert!(check(OPEN, None, &kick(1, "bob", 2)).is_err());
        assert!(check(OPEN, None, &kick(2, "bob", 2)).is_ok(), "leaving");
        assert!(check(OPEN, None, &kick(0, "bob", 2)[1..]).is_err(), "listed off but still present");
        let absent = Template::Second { waiting_room: false, host_present: false };
        assert!(check(absent, None, &kick(1, "bob", 2)).is_ok());
        assert!(check(absent, None, &kick(1, "host", 0)).is_err(), "never an administrator");
        assert!(check(OPEN, None, &[(Proposer::Member(1), Action::Other)]).is_err());
        assert!(check(OPEN, None, &[(Proposer::Member(0), Action::Update(component::ROOM_METADATA, vec![]))]).is_err());
    }

    #[test]
    fn agents() {
        let bot = Claims { client_type: ClientType::Agent, ..person("bot") };
        let add = |c: &Claims, r: u32| {
            let name = c.device_uri.split('/').nth(4).unwrap().to_string();
            vec![
                (Proposer::Member(1), Action::Add(c.clone())),
                (Proposer::Member(1), list(ListUpdate::adding(vec![(user(&name), r)]))),
            ]
        };
        assert!(check(OPEN, None, &add(&bot, 5)).is_ok());
        assert!(check(WAIT, None, &add(&bot, 5)).is_err(), "only a host");
        let p = |t| policy(t, &[("host", 4), ("alice", 3)]);
        let absent = Template::Second { waiting_room: true, host_present: false };
        assert!(p(WAIT).may_handle_agents(&person("host"), true) && !p(WAIT).may_handle_agents(&person("alice"), true));
        assert!(p(OPEN).may_handle_agents(&person("alice"), true) && !p(OPEN).may_handle_agents(&person("alice"), false));
        assert!(p(absent).may_handle_agents(&person("alice"), false));
        assert!(check(OPEN, None, &add(&bot, 3)).is_err());
        assert!(check(OPEN, None, &add(&person("carol"), 5)).is_err());
    }

    #[test]
    fn roles_and_templates() {
        let l = policy(OPEN, &[("host", 4), ("alice", 3), ("bob", 3)]).participants;
        let claim = [(Proposer::Member(1), list(l.changing(&user("alice"), 4).unwrap()))];
        assert!(check(OPEN, None, &claim).is_err(), "no host claim");
        let members = BTreeMap::from([(1, Claims { host: true, ..person("alice") })]);
        let p = policy(OPEN, &[("alice", 3)]);
        let own = [(Proposer::Member(1), list(p.participants.changing(&user("alice"), 4).unwrap()))];
        assert!(p.check(&Changes { members: &members, joiner: None, proposals: &own }).is_ok());

        let switch = |by: u32, t: Template| {
            [
                (Proposer::Member(by), Action::Update(component::ROLES, t.roles_data().to_vec())),
                (Proposer::Member(by), Action::Update(component::PREAUTHORIZATION, t.preauthorization_data().to_vec())),
            ]
        };
        assert_eq!(check(OPEN, None, &switch(0, WAIT)).unwrap().template, WAIT);
        assert!(check(OPEN, None, &switch(1, WAIT)).is_err());
        assert!(check(OPEN, None, &switch(0, WAIT)[..1]).is_err(), "a mix of templates");
    }
}
