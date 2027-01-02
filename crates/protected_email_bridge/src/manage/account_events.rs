//! Core change-log collections for account entities (§17.27): a
//! [`Subscriber`] of the core event source that keeps the organisation,
//! members, domains, SSO configurations, groups, invitations, delegated
//! accesses, devices, payment state, entitlements and pending sign-in
//! approvals current.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use serde_json::Value;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::events::{ChangeRef, Envelope, FetchCache, Subscriber};
use crate::mobile::get_json;

/// How a collection's entries are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetch {
    /// Fetch the object at the path (with `{ID}` replaced) and take the
    /// response field.
    Object { path: &'static str, field: &'static str },
    /// Re-fetch a whole model at the path.
    Model { path: &'static str },
}

/// A collection of §17.27: (event field, local model name, fetch rule).
pub const COLLECTIONS: [(&str, &str, Fetch); 18] = [
    ("Organizations", "organization", Fetch::Model { path: "/core/v4/organizations" }),
    ("OrganizationSettings", "organization_settings", Fetch::Model { path: "/core/v4/organizations/settings" }),
    ("Members", "members", Fetch::Object { path: "/core/v4/members/{ID}", field: "Member" }),
    ("Domains", "domains", Fetch::Object { path: "/core/v4/domains/{ID}", field: "Domain" }),
    ("Sso", "sso", Fetch::Model { path: "/core/v4/saml/configs" }),
    ("Groups", "groups", Fetch::Object { path: "/core/v4/groups/{ID}", field: "Group" }),
    ("GroupMembers", "group_members", Fetch::Object { path: "/core/v4/groups/members/{ID}", field: "GroupMember" }),
    ("GroupOwners", "group_owner_invites", Fetch::Model { path: "/core/v4/groups/owners/invites" }),
    ("UserInvitations", "user_invitations", Fetch::Object { path: "/core/v4/users/invitations/{ID}", field: "UserInvitation" }),
    ("OutgoingDelegatedAccess", "outgoing_access", Fetch::Object { path: "/account/v1/access/outgoing/{ID}", field: "DelegatedAccess" }),
    ("IncomingDelegatedAccess", "incoming_access", Fetch::Object { path: "/account/v1/access/incoming/{ID}", field: "DelegatedAccess" }),
    ("AuthDevices", "auth_devices", Fetch::Object { path: "/auth/v4/devices/{ID}", field: "AuthDevice" }),
    ("MemberAuthDevices", "member_auth_devices", Fetch::Object { path: "/core/v4/members/devices/{ID}", field: "MemberAuthDevice" }),
    ("Subscriptions", "subscription", Fetch::Model { path: "/payments/v4/subscription" }),
    ("PaymentsMethods", "payment_methods", Fetch::Object { path: "/payments/v5/methods/{ID}", field: "PaymentMethod" }),
    ("Invoices", "invoices", Fetch::Model { path: "/payments/v5/invoices" }),
    ("OrganizationEntitlements", "entitlements", Fetch::Model { path: "/core/v5/entitlements" }),
    // Any entry means "re-fetch the pending sign-in approvals" (§17.28.3).
    ("SessionVerification", "session_verifications", Fetch::Model { path: "/account/v1/session-verifications" }),
];

/// `MemberEntitlements` re-fetches the same model as
/// `OrganizationEntitlements`.
const MEMBER_ENTITLEMENTS: &str = "MemberEntitlements";

/// What the account may read (§17.27 read preconditions). Re-evaluate it
/// whenever the user, the organisation or the permissions change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadContext {
    /// `User.Subscribed` ≠ 0.
    pub paid: bool,
    /// `User.Role` = 2.
    pub admin: bool,
    /// The account is locked (`User.LockedFlags` ≠ 0).
    pub locked: bool,
    /// Owner of at least one group (§D.9.5).
    pub group_owner: bool,
    /// The effective organisation permissions (§D.10).
    pub permissions: super::org::roles::Permissions,
}

impl ReadContext {
    /// Derive the context from the User object and the permissions.
    pub fn of(user: &crate::mobile::core::User, permissions: super::org::roles::Permissions, group_owner: bool) -> Self {
        Self {
            paid: user.subscribed != 0,
            admin: user.role == crate::mobile::core::user_role::ADMIN,
            locked: user.locked_flags != 0,
            group_owner,
            permissions,
        }
    }

    /// Whether the model may be fetched; unknown models are always
    /// readable.
    pub fn readable(&self, model: &str) -> bool {
        match model {
            "organization" | "organization_settings" => self.paid || (self.admin && self.locked),
            "members" => self.admin || self.permissions.has("account.user.read"),
            "domains" => self.admin || self.permissions.has("account.domain.read"),
            "groups" | "group_members" => self.admin || self.group_owner,
            "sso" => self.paid,
            "subscription" => self.paid && self.admin,
            _ => true,
        }
    }
}

/// The local state: per-ID objects of each collection and whole models.
#[derive(Debug, Clone, Default)]
pub struct AccountState {
    pub objects: BTreeMap<String, BTreeMap<String, Value>>,
    pub models: BTreeMap<String, Value>,
    /// Incremented whenever the cached organisation key must be dropped
    /// (every change of `Organizations`).
    pub org_key_generation: u64,
}

impl AccountState {
    pub fn object(&self, model: &str, id: &str) -> Option<&Value> {
        self.objects.get(model)?.get(id)
    }
}

/// Called when the organisation changes, to invalidate the cached
/// organisation key (§17.27).
pub type OrgKeyInvalidator = Arc<dyn Fn() + Send + Sync>;

/// The subscriber.
pub struct AccountEntities {
    api: ApiClient,
    state: Mutex<AccountState>,
    context: Mutex<ReadContext>,
    /// Models answered with HTTP 403: not retried until the context
    /// changes.
    forbidden: Mutex<std::collections::BTreeSet<String>>,
    on_org_change: Option<OrgKeyInvalidator>,
}

impl AccountEntities {
    pub fn new(api: ApiClient, on_org_change: Option<OrgKeyInvalidator>) -> Self {
        Self {
            api,
            state: Mutex::new(AccountState::default()),
            context: Mutex::new(ReadContext::default()),
            forbidden: Mutex::new(Default::default()),
            on_org_change,
        }
    }

    /// Install a new read context. Models that became unreadable are
    /// reset to their empty default; earlier 403 answers are forgotten.
    pub fn set_context(&self, ctx: ReadContext) {
        let mut c = self.context.lock().expect("context");
        if *c == ctx {
            return;
        }
        *c = ctx.clone();
        self.forbidden.lock().expect("forbidden").clear();
        let mut st = self.state.lock().expect("account state");
        st.models.retain(|m, _| ctx.readable(m));
        st.objects.retain(|m, _| ctx.readable(m));
    }

    fn may_read(&self, model: &str) -> bool {
        self.context.lock().expect("context").readable(model)
            && !self.forbidden.lock().expect("forbidden").contains(model)
    }

    /// Fetch for `model`: `Ok(None)` when the object is gone (422) or the
    /// model is not available to the account (403, remembered).
    async fn fetch_for(&self, model: &str, path: &str) -> Result<Option<Value>> {
        match self.fetch_model(path).await {
            Err(e) if e.status() == Some(403) => {
                self.forbidden.lock().expect("forbidden").insert(model.to_string());
                Ok(None)
            }
            other => other,
        }
    }

    pub fn state(&self) -> AccountState {
        self.state.lock().expect("account state").clone()
    }

    async fn fetch_model(&self, path: &str) -> Result<Option<Value>> {
        match get_json(&self.api, Request::get(path)).await {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.status() == Some(422) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn apply_event(&self, event: &Envelope, cache: &FetchCache) -> Result<()> {
        let mut objects: Vec<(&str, String, Option<Value>)> = Vec::new();
        let mut models: Vec<(&str, Option<Value>)> = Vec::new();
        let mut org_changed = false;
        let mut refetched: Vec<&str> = Vec::new();
        for (key, model, rule) in COLLECTIONS {
            let mut refs = changes(&event.raw, key);
            if key == "OrganizationEntitlements" {
                refs.extend(changes(&event.raw, MEMBER_ENTITLEMENTS));
            }
            if refs.is_empty() {
                continue;
            }
            if key == "Organizations" {
                org_changed = true;
            }
            if !self.may_read(model) {
                // Held at its empty default.
                match rule {
                    Fetch::Model { .. } => models.push((model, None)),
                    Fetch::Object { .. } => refs.into_iter().for_each(|r| objects.push((model, r.id, None))),
                }
                continue;
            }
            match rule {
                Fetch::Model { path } => {
                    if !refetched.contains(&path) {
                        refetched.push(path);
                        models.push((model, self.fetch_for(model, path).await?));
                    }
                }
                Fetch::Object { path, field } => {
                    for r in refs {
                        if r.action == 0 {
                            objects.push((model, r.id, None));
                            continue;
                        }
                        let v = match cache.get::<Value>(model, &r.id) {
                            Some(v) => Some(v),
                            None => {
                                let p = path.replace("{ID}", &r.id);
                                let got = self.fetch_for(model, &p).await?.and_then(|v| v.get(field).cloned());
                                if let Some(v) = &got {
                                    cache.put(model, &r.id, v);
                                }
                                got
                            }
                        };
                        objects.push((model, r.id, v));
                    }
                }
            }
        }
        // One local transaction.
        let mut st = self.state.lock().expect("account state");
        for (model, id, v) in objects {
            let m = st.objects.entry(model.to_string()).or_default();
            match v {
                Some(v) => {
                    m.insert(id, v);
                }
                None => {
                    m.remove(&id);
                }
            }
        }
        for (model, v) in models {
            match v {
                Some(v) => {
                    st.models.insert(model.to_string(), v);
                }
                None => {
                    st.models.remove(model);
                }
            }
        }
        if org_changed {
            st.org_key_generation += 1;
        }
        drop(st);
        if org_changed && let Some(f) = &self.on_org_change {
            f();
        }
        Ok(())
    }
}

fn changes(raw: &Value, key: &str) -> Vec<ChangeRef> {
    raw.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| crate::lenient::from_value(x.clone()).ok()).collect())
        .unwrap_or_default()
}

impl Subscriber for AccountEntities {
    fn apply<'a>(&'a self, event: &'a Envelope, cache: &'a FetchCache) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.apply_event(event, cache))
    }

    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut st = AccountState {
                org_key_generation: self.state.lock().expect("account state").org_key_generation + 1,
                ..Default::default()
            };
            for (_, model, rule) in COLLECTIONS {
                if let Fetch::Model { path } = rule
                    && self.may_read(model)
                    && let Some(v) = self.fetch_for(model, path).await?
                {
                    st.models.insert(model.to_string(), v);
                }
            }
            *self.state.lock().expect("account state") = st;
            if let Some(f) = &self.on_org_change {
                f();
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn applies_collections() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/core/v4/members/m1" => (200, r#"{"Code":1000,"Member":{"ID":"m1","Name":"A"}}"#.into()),
            "/core/v4/members/gone" => (422, r#"{"Code":2501}"#.into()),
            "/core/v4/organizations" => (200, r#"{"Code":1000,"Organization":{"ID":"o"}}"#.into()),
            "/core/v5/entitlements" => (200, r#"{"Code":1000,"UserEntitlements":[]}"#.into()),
            _ => (404, "{}".into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let sub = AccountEntities::new(api, Some(Arc::new(move || {
            n2.fetch_add(1, Ordering::SeqCst);
        })));
        sub.set_context(ReadContext { paid: true, admin: true, ..Default::default() });
        let ev = Envelope::parse(json!({
            "EventID": "e1",
            "Members": [{"ID": "m1", "Action": 1}, {"ID": "gone", "Action": 2}],
            "Organizations": [{"ID": "o", "Action": 2}],
            "OrganizationEntitlements": [{"ID": "x", "Action": 2}],
            "MemberEntitlements": [{"ID": "y", "Action": 2}],
        }))
        .unwrap();
        sub.apply(&ev, &FetchCache::default()).await.unwrap();
        let st = sub.state();
        assert_eq!(st.object("members", "m1").unwrap()["Name"], "A");
        assert!(st.object("members", "gone").is_none());
        assert_eq!(st.models["organization"]["Organization"]["ID"], "o");
        assert_eq!(st.org_key_generation, 1);
        assert_eq!(n.load(Ordering::SeqCst), 1);
        // Entitlements were fetched once for both collections.
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen.iter().filter(|s| s.path == "/core/v5/entitlements").count(), 1);
        // A delete removes the object without a request.
        let ev = Envelope::parse(json!({"EventID": "e2", "Members": [{"ID": "m1", "Action": 0}]})).unwrap();
        sub.apply(&ev, &FetchCache::default()).await.unwrap();
        assert!(sub.state().object("members", "m1").is_none());
    }

    #[tokio::test]
    async fn preconditions_and_forbidden_models() {
        let stub = test_support::start(Arc::new(|s| match s.path.as_str() {
            "/core/v4/saml/configs" => (403, r#"{"Code":2011}"#.into()),
            _ => (200, r#"{"Code":1000}"#.into()),
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let sub = AccountEntities::new(api, None);
        // Not paid: the organisation and members are not fetched.
        let ev = Envelope::parse(json!({"EventID": "e", "Organizations": [{"ID": "o", "Action": 2}],
            "Members": [{"ID": "m", "Action": 1}], "Sso": [{"ID": "s", "Action": 2}]}))
        .unwrap();
        sub.apply(&ev, &FetchCache::default()).await.unwrap();
        assert!(stub.seen.lock().unwrap().is_empty());
        // Paid: SSO is fetched once, answered 403, and not retried.
        sub.set_context(ReadContext { paid: true, ..Default::default() });
        sub.apply(&ev, &FetchCache::default()).await.unwrap();
        sub.apply(&ev, &FetchCache::default()).await.unwrap();
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen.iter().filter(|s| s.path == "/core/v4/saml/configs").count(), 1);
        assert!(!seen.iter().any(|s| s.path.starts_with("/core/v4/members")));
        assert!(!sub.state().models.contains_key("sso"));
        let mut perms = ReadContext { paid: true, ..Default::default() };
        perms.permissions = crate::manage::org::roles::Permissions::new(&["account.user.read".into()]);
        assert!(perms.readable("members") && !perms.readable("domains") && !perms.readable("subscription"));
        assert!(ReadContext { admin: true, locked: true, ..Default::default() }.readable("organization"));
    }
}
