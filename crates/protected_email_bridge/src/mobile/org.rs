//! Optional organisation and business-account endpoints (Appendix D). The
//! wire formats are normative; responses are returned as JSON values
//! except where a typed model helps.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::account::devices::AuthDevice;
use super::wire::flex_i64;
use super::{field, field_or_default, get_bytes, get_json};
use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::Result;

/// Organisation and device enumerations (Appendix C.24).
pub mod enums {
    pub mod member_state {
        pub const DISABLED: i64 = 0;
        pub const ENABLED: i64 = 1;
        pub const INVITED: i64 = 2;
    }
    pub mod org_key_access {
        pub const NO_KEY: i64 = 0;
        pub const ACTIVE: i64 = 1;
        pub const MISSING: i64 = 2;
        pub const PENDING: i64 = 3;
    }
    pub mod unprivatization_state {
        pub const DECLINED: i64 = 0;
        pub const PENDING: i64 = 1;
        pub const READY: i64 = 2;
    }
    pub mod domain_verify_state {
        pub const DEFAULT: i64 = 0;
        pub const EXISTS: i64 = 1;
        pub const GOOD: i64 = 2;
    }
    pub mod sso_type {
        pub const DEFAULT: i64 = 1;
        pub const ACADEMIC_FEDERATION: i64 = 2;
    }
}

// D.1 Organisation

pub async fn organization(api: &ApiClient) -> Result<Value> {
    field(
        &get_json(api, Request::get("/core/v4/organizations")).await?,
        "Organization",
    )
}

pub async fn organization_settings(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/organizations/settings")).await
}

pub async fn organization_logo(api: &ApiClient, logo_id: &str) -> Result<Vec<u8>> {
    get_bytes(
        api,
        Request::get(crate::util::api_path!("/core/v4/organizations/logo/{}", logo_id)),
    )
    .await
}

/// `GET /core/v4/organizations/keys` (§D.8.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OrganizationKeys {
    #[serde(default)]
    pub private_key: Option<String>,
    /// The legacy copy, unlocked with the administrator's key password.
    #[serde(default)]
    pub legacy_private_key: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    /// The organisation token encrypted to the administrator's primary user
    /// key (passwordless) or to an address key (invitation).
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    /// Email of the inviting administrator (invitations).
    #[serde(default)]
    pub signature_address: Option<String>,
    #[serde(rename = "EncryptionAddressID", default)]
    pub encryption_address_id: Option<String>,
    #[serde(default)]
    pub fingerprint_signature: Option<String>,
    #[serde(default)]
    pub fingerprint_signature_address: Option<String>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub access_to_org_key: i64,
    #[serde(default)]
    pub passwordless: Value,
    /// Subsidiaries: the token encrypted to the parent organisation key.
    #[serde(default)]
    pub parent_org_token: Option<String>,
    #[serde(default)]
    pub parent_org_token_signature: Option<String>,
}

impl OrganizationKeys {
    /// The passwordless form (§D.8.1): `Passwordless` is true, or `Token`,
    /// `Signature` and `PrivateKey` are all present.
    pub fn is_passwordless(&self) -> bool {
        super::wire::value_truthy(&self.passwordless)
            || [&self.token, &self.signature, &self.private_key]
                .iter()
                .all(|f| f.as_deref().is_some_and(|s| !s.is_empty()))
    }
}

pub async fn organization_keys(api: &ApiClient) -> Result<OrganizationKeys> {
    Ok(crate::lenient::from_value(
        get_json(api, Request::get("/core/v4/organizations/keys")).await?,
    )?)
}

pub async fn organization_key_signature(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/organizations/keys/signature")).await
}

pub async fn put_organization_key_signature(
    api: &ApiClient,
    signature: &str,
    address_id: &str,
) -> Result<()> {
    get_json(
        api,
        Request::put("/core/v4/organizations/keys/signature")
            .json(json!({"Signature": signature, "AddressID": address_id})),
    )
    .await
    .map(|_| ())
}

// D.2 Members

pub async fn members(api: &ApiClient) -> Result<Vec<Value>> {
    field_or_default(
        &get_json(api, Request::get("/core/v4/members")).await?,
        "Members",
    )
}

/// `GET /core/v4/members/{id}/addresses[?Handles]` (`Handles` is
/// presence-only).
pub async fn member_addresses(
    api: &ApiClient,
    member_id: &str,
    handles: bool,
) -> Result<Vec<Value>> {
    let path = if handles {
        format!("/core/v4/members/{}/addresses?Handles", crate::util::Seg(&member_id))
    } else {
        crate::util::api_path!("/core/v4/members/{}/addresses", member_id)
    };
    field_or_default(&get_json(api, Request::get(path)).await?, "Addresses")
}

// D.3 Unprivatization

pub async fn unprivatization(api: &ApiClient) -> Result<Value> {
    get_json(api, Request::get("/core/v4/members/me/unprivatize")).await
}

pub async fn invite_unprivatization(
    api: &ApiClient,
    member_id: &str,
    data: &str,
    signature: &str,
) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/members/{}/unprivatize", member_id))
            .json(json!({"InvitationData": data, "InvitationSignature": signature})),
    )
    .await
    .map(|_| ())
}

/// Upload member keys for administrator access (body as in D.3).
pub async fn upload_unprivatized_keys(
    api: &ApiClient,
    member_id: &str,
    body: &Value,
) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/members/{}/keys/unprivatize", member_id)).json(body),
    )
    .await
    .map(|_| ())
}

// D.4 Member devices

pub async fn pending_member_devices(api: &ApiClient) -> Result<Vec<AuthDevice>> {
    field_or_default(
        &get_json(api, Request::get("/core/v4/members/devices/pending")).await?,
        "MemberAuthDevices",
    )
}

pub async fn member_devices(api: &ApiClient, member_id: &str) -> Result<Vec<AuthDevice>> {
    field_or_default(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/core/v4/members/{}/devices", member_id)),
        )
        .await?,
        "AuthDevices",
    )
}

pub async fn reset_member_device(
    api: &ApiClient,
    member_id: &str,
    device_id: &str,
    encrypted_secret: &str,
    user_keys: &[Value],
) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/members/{}/devices/reset", member_id))
            .json(json!({"AuthDeviceID": device_id, "EncryptedSecret": encrypted_secret, "UserKeys": user_keys})),
    )
    .await
    .map(|_| ())
}

pub async fn reject_member_device(api: &ApiClient, member_id: &str, device_id: &str) -> Result<()> {
    get_json(
        api,
        Request::put(crate::util::api_path!("/core/v4/members/{}/devices/{}/reject", member_id, device_id)),
    )
    .await
    .map(|_| ())
}

pub async fn delete_member_devices(
    api: &ApiClient,
    member_id: &str,
    device_id: Option<&str>,
) -> Result<()> {
    let path = match device_id {
        Some(d) => crate::util::api_path!("/core/v4/members/{}/devices/{}", member_id, d),
        None => crate::util::api_path!("/core/v4/members/{}/devices", member_id),
    };
    get_json(api, Request::delete(path)).await.map(|_| ())
}

// D.5 Custom domains

pub async fn domains(api: &ApiClient) -> Result<Vec<Value>> {
    field_or_default(
        &get_json(api, Request::get("/core/v4/domains")).await?,
        "Domains",
    )
}

pub async fn domain(api: &ApiClient, id: &str, refresh: bool) -> Result<Value> {
    field(
        &get_json(
            api,
            Request::get(crate::util::api_path!("/core/v4/domains/{}", id)).query("Refresh", u8::from(refresh)),
        )
        .await?,
        "Domain",
    )
}

pub async fn create_domain(
    api: &ApiClient,
    name: &str,
    allowed_for_mail: Option<bool>,
    allowed_for_sso: Option<bool>,
) -> Result<Value> {
    let mut b = json!({ "Name": name });
    if let Some(m) = allowed_for_mail {
        b["AllowedForMail"] = json!(m);
    }
    if let Some(s) = allowed_for_sso {
        b["AllowedForSSO"] = json!(s);
    }
    field(
        &get_json(api, Request::post("/core/v4/domains").json(b)).await?,
        "Domain",
    )
}

pub async fn update_domain_flags(
    api: &ApiClient,
    id: &str,
    allowed_for_mail: Option<bool>,
    allowed_for_sso: Option<bool>,
) -> Result<Value> {
    let mut b = json!({});
    if let Some(m) = allowed_for_mail {
        b["AllowedForMail"] = json!(m);
    }
    if let Some(s) = allowed_for_sso {
        b["AllowedForSSO"] = json!(s);
    }
    field(
        &get_json(
            api,
            Request::put(crate::util::api_path!("/core/v4/domains/{}/flags", id)).json(b),
        )
        .await?,
        "Domain",
    )
}

// D.6 SAML

pub async fn saml_setup(
    api: &ApiClient,
    domain_id: &str,
    sso_url: &str,
    entity_id: &str,
    certificate: &str,
    kind: i64,
) -> Result<Value> {
    field(
        &get_json(
            api,
            Request::post("/core/v4/saml/setup/fields").json(json!({
                "DomainID": domain_id, "SSOURL": sso_url, "SSOEntityID": entity_id, "Certificate": certificate, "Type": kind
            })),
        )
        .await?,
        "SSO",
    )
}

pub async fn switch_member_to_sso(api: &ApiClient, member_id: &str) -> Result<()> {
    get_json(
        api,
        Request::post(crate::util::api_path!("/core/v4/members/{}/saml", member_id)).json(json!({})),
    )
    .await
    .map(|_| ())
}

// D.7 Address settings: see `mobile::core::update_address`.
pub use super::core::update_address;
