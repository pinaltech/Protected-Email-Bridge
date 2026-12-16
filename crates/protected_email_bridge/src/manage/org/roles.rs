//! Organisation roles and permissions (§D.10).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;
use crate::mobile::wire::{flex_bool, flex_i64, null_string};
use crate::mobile::{field_or_default, get_json};

/// The account resources and their actions.
pub const ACCOUNT_PERMISSIONS: [(&str, &[&str]); 10] = [
    // `approve_password_reset`: restore access for a managed member who
    // lost their password (§17.5.2).
    ("user", &["create", "read", "update", "delete", "approve_password_reset"]),
    ("group", &["create", "read", "update", "delete"]),
    ("security_policy", &["create", "read", "update", "delete"]),
    ("data_retention", &["create", "read", "update", "delete"]),
    ("sso_config", &["create", "read", "update", "delete"]),
    ("domain", &["create", "read", "update", "delete"]),
    ("gateway", &["create", "read", "update", "delete"]),
    ("service_account", &["create", "read", "update", "delete"]),
    ("activity_log", &["read", "export"]),
    ("shared_server", &["read", "update"]),
];

/// Whether `p` is one of the listed account permissions
/// (`account.<resource>.<action>`).
pub fn is_known_permission(p: &str) -> bool {
    let mut it = p.split('.');
    let (Some("account"), Some(r), Some(a), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return false;
    };
    ACCOUNT_PERMISSIONS.iter().any(|(res, acts)| *res == r && acts.contains(&a))
}

/// The permissions a client honours: every permission not listed is
/// treated as absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Permissions(Vec<String>);

impl Permissions {
    pub fn new(granted: &[String]) -> Self {
        Self(granted.iter().filter(|p| is_known_permission(p)).cloned().collect())
    }
    pub fn has(&self, p: &str) -> bool {
        self.0.iter().any(|g| g == p)
    }
    /// Any action on `account.<resource>`.
    pub fn any_on(&self, resource: &str) -> bool {
        let prefix = format!("account.{resource}.");
        self.0.iter().any(|g| g.starts_with(&prefix))
    }
}

/// Role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Role {
    #[serde(rename = "OrganizationRoleID")]
    pub id: String,
    /// Empty for predefined roles.
    #[serde(rename = "OrganizationID", default, deserialize_with = "null_string")]
    pub organization_id: String,
    /// `predefined` or `custom`; predefined roles cannot be edited or
    /// deleted.
    #[serde(rename = "Type", default, deserialize_with = "null_string")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "null_string")]
    pub description: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub flags: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub create_time: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub update_time: i64,
}

impl Role {
    pub fn is_custom(&self) -> bool {
        self.kind == "custom"
    }
}

/// A role with its permissions and assignment counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RoleDetails {
    #[serde(default)]
    pub role: Role,
    #[serde(default, deserialize_with = "flex_i64")]
    pub assignment_user_count: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub assignment_group_count: i64,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub permissions: Vec<String>,
}

/// A holder of a role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RoleHolder {
    /// `user` or `group`.
    #[serde(default, deserialize_with = "null_string")]
    pub source: String,
    #[serde(rename = "SourceID", default, deserialize_with = "null_string")]
    pub source_id: String,
    #[serde(default)]
    pub source_display_name: Option<String>,
    #[serde(default)]
    pub source_email: Option<String>,
    #[serde(default)]
    pub source_group_member_count: Option<i64>,
}

/// Permission catalog flags (§D.10).
pub mod catalog_flags {
    /// Holders need organisation-key promotion.
    pub const REQUIRES_ORG_KEY: i64 = 1;
    /// Cannot be placed in a custom role.
    pub const NOT_IN_CUSTOM_ROLE: i64 = 2;
}

/// A permission that may be granted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CatalogEntry {
    #[serde(default, deserialize_with = "null_string")]
    pub permission: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub permission_flags: i64,
}

impl CatalogEntry {
    /// May be offered when building a custom role.
    pub fn allowed_in_custom_role(&self) -> bool {
        self.permission_flags & catalog_flags::NOT_IN_CUSTOM_ROLE == 0
    }
}

/// The definition of a custom role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CustomRole {
    pub name: String,
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

/// `GET /permissions/v1/roles/details` (paged from page 0).
pub async fn role_details(api: &ApiClient) -> Result<Vec<RoleDetails>> {
    crate::manage::fetch_paged(api, Request::get("/permissions/v1/roles/details"), "RoleDetails").await
}

/// `GET /permissions/v1/catalog`.
pub async fn catalog(api: &ApiClient) -> Result<Vec<CatalogEntry>> {
    field_or_default(&get_json(api, Request::get("/permissions/v1/catalog")).await?, "Catalog")
}

/// Reject permissions a custom role may not hold: those outside `catalog`
/// and those with flag 2.
fn check_custom(role: &CustomRole, catalog: &[CatalogEntry]) -> Result<()> {
    for p in &role.permissions {
        if !catalog.iter().any(|c| c.permission == *p && c.allowed_in_custom_role()) {
            return Err(crate::error::Error::Invalid(format!("{p} cannot be placed in a custom role")));
        }
    }
    Ok(())
}

/// `POST /permissions/v1/roles`: create a custom role. Its permissions are
/// checked against the `catalog`.
pub async fn create_role(api: &ApiClient, role: &CustomRole, catalog: &[CatalogEntry]) -> Result<Value> {
    check_custom(role, catalog)?;
    get_json(api, Request::post("/permissions/v1/roles").json(role)).await
}

/// `PUT /permissions/v1/roles/{roleID}`: replace a custom role's name,
/// description and permission set.
pub async fn update_role(api: &ApiClient, role_id: &str, role: &CustomRole, catalog: &[CatalogEntry]) -> Result<Value> {
    check_custom(role, catalog)?;
    get_json(api, Request::put(crate::util::api_path!("/permissions/v1/roles/{}", role_id)).json(role)).await
}

/// `DELETE /permissions/v1/roles/{roleID}`: its assignments end.
pub async fn delete_role(api: &ApiClient, role_id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/permissions/v1/roles/{}", role_id)))
        .await
        .map(|_| ())
}

/// `GET /permissions/v1/roles/{roleID}/role-holders`, paged from page 0.
/// The response key of the list is not documented: the first array among
/// `RoleHolders`, `Holders` and `Items`, else the only array field, is read.
pub async fn role_holders(api: &ApiClient, role_id: &str) -> Result<Vec<RoleHolder>> {
    let base = Request::get(crate::util::api_path!("/permissions/v1/roles/{}/role-holders", role_id));
    let size = crate::config::limits::manage::PAGE_SIZE;
    let mut out = Vec::new();
    for page in 0.. {
        let v = get_json(api, base.clone().query("Page", page).query("PageSize", size)).await?;
        let items = holder_list(&v);
        let n = items.len();
        out.extend(items.into_iter().filter_map(|h| serde_json::from_value(h).ok()));
        let total = v.get("Total").and_then(Value::as_u64).map(|t| t as usize);
        if n < size || total.is_some_and(|t| out.len() >= t) {
            break;
        }
    }
    Ok(out)
}

fn holder_list(v: &Value) -> Vec<Value> {
    let known = ["RoleHolders", "Holders", "Items"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_array));
    let arrays: Vec<&Vec<Value>> = v
        .as_object()
        .map(|o| o.values().filter_map(Value::as_array).collect())
        .unwrap_or_default();
    match (known, arrays.as_slice()) {
        (Some(a), _) => a.clone(),
        (None, [only]) => (*only).clone(),
        _ => Vec::new(),
    }
}

/// Assignment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Assignment {
    #[serde(rename = "OrganizationID", default, deserialize_with = "null_string")]
    pub organization_id: String,
    #[serde(default, deserialize_with = "flex_i64")]
    pub assignment_time: i64,
    #[serde(default)]
    pub role: Role,
    /// `user` or `group`.
    #[serde(default, deserialize_with = "null_string")]
    pub source: String,
    #[serde(rename = "SourceID", default, deserialize_with = "null_string")]
    pub source_id: String,
    #[serde(default)]
    pub source_group_name: Option<String>,
}

/// `GET /permissions/v1/me`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MyPermissions {
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub roles: Vec<Role>,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub permissions: Vec<String>,
    #[serde(rename = "ShowAdminRolesUI", default, deserialize_with = "flex_bool")]
    pub show_admin_roles_ui: bool,
}

impl MyPermissions {
    pub fn effective(&self) -> Permissions {
        Permissions::new(&self.permissions)
    }
}

pub async fn me(api: &ApiClient) -> Result<MyPermissions> {
    Ok(serde_json::from_value(get_json(api, Request::get("/permissions/v1/me")).await?)?)
}

pub async fn roles(api: &ApiClient) -> Result<Vec<Role>> {
    field_or_default(&get_json(api, Request::get("/permissions/v1/roles")).await?, "Roles")
}

/// A member's assignments and organisation-key needs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MemberRoles {
    #[serde(rename = "MemberID", default, deserialize_with = "null_string")]
    pub member_id: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub role_assignments: Vec<Assignment>,
    /// The member must receive organisation-key access (§D.8.3).
    #[serde(default, deserialize_with = "flex_bool")]
    pub requires_org_key_promotion: bool,
    /// The member's copy is no longer needed (`…/org-key-demotions`).
    #[serde(default, deserialize_with = "flex_bool")]
    pub requires_org_key_demotion: bool,
    #[serde(default, deserialize_with = "flex_bool")]
    pub has_scheduled_org_key_demotion: bool,
}

pub async fn member_roles(api: &ApiClient, member_id: &str) -> Result<MemberRoles> {
    let mut r: MemberRoles =
        serde_json::from_value(get_json(api, Request::get(crate::util::api_path!("/permissions/v1/members/{}/roles", member_id))).await?)?;
    r.member_id = member_id.to_string();
    Ok(r)
}

/// `POST /permissions/v1/members/roles` for several members.
pub async fn members_roles(api: &ApiClient, member_ids: &[String]) -> Result<Vec<MemberRoles>> {
    field_or_default(
        &get_json(api, Request::post("/permissions/v1/members/roles").json(json!({ "MemberIDs": member_ids }))).await?,
        "Members",
    )
}

fn add_remove(add: &[String], remove: &[String]) -> Value {
    json!({"Add": add, "Remove": remove})
}

/// `PUT /permissions/v1/members/{id}/roles`. When the member then
/// `requires_org_key_promotion`, the caller MUST share the organisation key
/// (§D.8.3); with `requires_org_key_demotion`, it SHOULD remove the copy.
pub async fn set_member_roles(api: &ApiClient, member_id: &str, add: &[String], remove: &[String]) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/permissions/v1/members/{}/roles", member_id)).json(add_remove(add, remove)))
        .await
        .map(|_| ())
}

pub async fn group_roles(api: &ApiClient, group_id: &str) -> Result<Vec<Assignment>> {
    field_or_default(
        &get_json(api, Request::get(crate::util::api_path!("/permissions/v1/groups/{}/roles", group_id))).await?,
        "RoleAssignments",
    )
}

/// Every group member holds the group's roles.
pub async fn set_group_roles(api: &ApiClient, group_id: &str, add: &[String], remove: &[String]) -> Result<()> {
    get_json(api, Request::put(crate::util::api_path!("/permissions/v1/groups/{}/roles", group_id)).json(add_remove(add, remove)))
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions() {
        assert!(is_known_permission("account.user.create"));
        assert!(is_known_permission("account.activity_log.export"));
        assert!(!is_known_permission("account.activity_log.delete"));
        assert!(is_known_permission("account.user.approve_password_reset"));
        let cat = vec![
            CatalogEntry { permission: "account.user.read".into(), permission_flags: 1 },
            CatalogEntry { permission: "account.domain.read".into(), permission_flags: 2 },
        ];
        let ok = CustomRole { name: "R".into(), description: None, permissions: vec!["account.user.read".into()] };
        assert!(check_custom(&ok, &cat).is_ok());
        let bad = CustomRole { permissions: vec!["account.domain.read".into()], ..ok.clone() };
        assert!(check_custom(&bad, &cat).is_err());
        let h = |v: Value| holder_list(&v).len();
        assert_eq!(h(json!({"Code": 1000, "RoleHolders": [{}, {}], "Total": 2})), 2);
        assert_eq!(h(json!({"Code": 1000, "Whatever": [{}], "Total": 1})), 1);
        assert_eq!(h(json!({"Code": 1000, "A": [{}], "B": [{}]})), 0);
        assert!(!is_known_permission("account.user"));
        assert!(!is_known_permission("pass.user.read"));
        let p = Permissions::new(&["account.domain.read".into(), "account.unknown.read".into(), "x".into()]);
        assert!(p.has("account.domain.read") && !p.has("account.unknown.read"));
        assert!(p.any_on("domain") && !p.any_on("user"));
        let m: MemberRoles = serde_json::from_value(json!({
            "RoleAssignments": [{"OrganizationID": "o", "AssignmentTime": 1, "Role": {"OrganizationRoleID": "r", "Name": "Owner"}, "Source": "group", "SourceID": "g", "SourceGroupName": "Admins"}],
            "RequiresOrgKeyPromotion": true
        }))
        .unwrap();
        assert!(m.requires_org_key_promotion);
        assert_eq!(m.role_assignments[0].role.name, "Owner");
    }
}
