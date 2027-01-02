//! Authentication endpoints (§5, §8.1).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::{ApiClient, Request};
use super::types::SessionInfo;
use crate::error::Result;
use crate::util::null_default;

/// FIDO2 options as returned by the Service.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Fido2Info {
    #[serde(default)]
    pub authentication_options: Option<Value>,
    #[serde(default, deserialize_with = "null_default")]
    pub registered_keys: Vec<Value>,
}

/// `2FA` object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TwoFactorInfo {
    /// Bitmask: 1 = TOTP, 2 = FIDO2.
    #[serde(default)]
    pub enabled: i64,
    #[serde(rename = "FIDO2", default)]
    pub fido2: Fido2Info,
}

impl TwoFactorInfo {
    pub fn totp(&self) -> bool {
        self.enabled & 1 != 0
    }
    pub fn fido2(&self) -> bool {
        self.enabled & 2 != 0
    }
    pub fn required(&self) -> bool {
        self.enabled != 0
    }
}

/// `POST /auth/v4/info` response (§5.1.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthInfo {
    pub version: i64,
    pub modulus: String,
    pub server_ephemeral: String,
    #[serde(default, deserialize_with = "null_default")]
    pub salt: String,
    #[serde(rename = "SRPSession")]
    pub srp_session: String,
    /// The canonical username, when the Service supplies it.
    #[serde(default)]
    pub username: Option<String>,
    #[serde(rename = "2FA", default)]
    pub two_factor: TwoFactorInfo,
}

/// `POST /auth/v4` and `/auth/v4/refresh` response (§5.1.6).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthResponse {
    #[serde(rename = "UserID", default)]
    pub user_id: String,
    #[serde(rename = "UID", default)]
    pub uid: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default, deserialize_with = "null_default")]
    pub server_proof: String,
    /// Granted scopes, space separated.
    #[serde(default, deserialize_with = "null_default")]
    pub scope: String,
    /// Granted scopes as an array (either representation may be sent).
    #[serde(default, deserialize_with = "null_default")]
    pub scopes: Vec<String>,
    #[serde(rename = "2FA", default)]
    pub two_factor: TwoFactorInfo,
    /// Legacy parallel field of `2FA.Enabled`.
    #[serde(rename = "TwoFactor", default, deserialize_with = "null_default")]
    pub two_factor_legacy_mask: Option<i64>,
    #[serde(default)]
    pub password_mode: i64,
}

impl AuthResponse {
    /// The granted scopes from `Scopes` or, failing that, `Scope`.
    pub fn scope_list(&self) -> Vec<String> {
        if !self.scopes.is_empty() {
            return self.scopes.clone();
        }
        self.scope.split_whitespace().map(str::to_string).collect()
    }

    /// The second-factor bitmask (1 TOTP, 2 FIDO2, 3 both) from `2FA` or
    /// the legacy `TwoFactor` field.
    pub fn two_factor_mask(&self) -> i64 {
        if self.two_factor.enabled != 0 {
            self.two_factor.enabled
        } else {
            self.two_factor_legacy_mask.unwrap_or(0)
        }
    }
}

/// A second factor already known when the SRP proof is sent, supplied
/// inline in `POST /auth/v4` (§5.1.6).
#[derive(Debug, Clone)]
pub enum InlineSecondFactor {
    Totp(String),
    Fido2(Fido2Assertion),
}

/// FIDO2 assertion submitted in `/auth/v4/2fa` (§5.2.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Fido2Assertion {
    #[serde(rename = "AuthenticationOptions")]
    pub authentication_options: Option<Value>,
    #[serde(rename = "ClientData")]
    pub client_data: String,
    #[serde(rename = "AuthenticatorData")]
    pub authenticator_data: String,
    #[serde(rename = "Signature")]
    pub signature: String,
    #[serde(rename = "CredentialID")]
    pub credential_id: Option<Vec<u8>>,
}

/// `Scopes` (array) or `Scope` (space separated) of a response.
pub fn scopes_of(v: &Value) -> Vec<String> {
    if let Some(a) = v.get("Scopes").and_then(Value::as_array) {
        return a.iter().filter_map(Value::as_str).map(str::to_string).collect();
    }
    v.get("Scope")
        .and_then(Value::as_str)
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

pub(crate) fn empty_fido2() -> Value {
    json!({
        "AuthenticationOptions": null,
        "ClientData": "",
        "AuthenticatorData": "",
        "Signature": "",
        "CredentialID": null
    })
}

impl ApiClient {
    /// `POST /auth/v4/info`.
    pub async fn auth_info(&self, username: &str) -> Result<AuthInfo> {
        let req = Request::post("/auth/v4/info")
            .unauthenticated()
            .json(json!({ "Username": username }));
        self.send_json(self.as_pre_session(req)).await
    }

    /// `POST /auth/v4` (SRP proof). Human verification headers are attached
    /// when present.
    pub async fn auth(
        &self,
        username: &str,
        client_ephemeral: &str,
        client_proof: &str,
        srp_session: &str,
    ) -> Result<AuthResponse> {
        self.auth_with_second_factor(username, client_ephemeral, client_proof, srp_session, None)
            .await
    }

    /// `POST /auth/v4` with a second factor that is already known supplied
    /// inline (`TwoFactorCode` or a populated `FIDO2` assertion), instead
    /// of a separate `POST /auth/v4/2fa` (§5.1.6).
    pub async fn auth_with_second_factor(
        &self,
        username: &str,
        client_ephemeral: &str,
        client_proof: &str,
        srp_session: &str,
        second_factor: Option<&InlineSecondFactor>,
    ) -> Result<AuthResponse> {
        let mut body = json!({
            "Username": username,
            "ClientEphemeral": client_ephemeral,
            "ClientProof": client_proof,
            "SRPSession": srp_session,
            "FIDO2": empty_fido2(),
        });
        match second_factor {
            Some(InlineSecondFactor::Totp(code)) => body["TwoFactorCode"] = json!(code),
            Some(InlineSecondFactor::Fido2(a)) => body["FIDO2"] = serde_json::to_value(a)?,
            None => {}
        }
        let req = Request::post("/auth/v4").unauthenticated().json(body);
        let req = self.with_hv(req).await;
        self.send_json(self.as_pre_session(req)).await
    }

    /// `POST /auth/v4/2fa` with a TOTP code (§5.2.1) → the updated session
    /// scopes.
    pub async fn auth_2fa_totp(&self, code: &str) -> Result<Vec<String>> {
        let v: Value = self
            .send_json(Request::post("/auth/v4/2fa").json(json!({
                "TwoFactorCode": code,
                "FIDO2": empty_fido2(),
            })))
            .await?;
        Ok(scopes_of(&v))
    }

    /// `POST /auth/v4/2fa` with a FIDO2 assertion (§5.2.2) → the updated
    /// session scopes.
    pub async fn auth_2fa_fido2(&self, assertion: &Fido2Assertion) -> Result<Vec<String>> {
        let v: Value = self
            .send_json(Request::post("/auth/v4/2fa").json(json!({ "FIDO2": assertion })))
            .await?;
        Ok(scopes_of(&v))
    }

    /// `DELETE /auth/v4` — revoke the current session (§5.5.2).
    pub async fn logout(&self) -> Result<()> {
        self.send(Request::delete("/auth/v4")).await?;
        self.clear_tokens().await;
        Ok(())
    }

    /// `GET /auth/v4/sessions`.
    pub async fn list_sessions(&self) -> Result<Vec<SessionInfo>> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Sessions", default)]
            sessions: Vec<SessionInfo>,
        }
        Ok(self
            .send_json::<R>(Request::get("/auth/v4/sessions"))
            .await?
            .sessions)
    }

    /// `DELETE /auth/v4/sessions/{uid}`.
    pub async fn revoke_session(&self, uid: &str) -> Result<()> {
        self.send(Request::delete(crate::util::api_path!("/auth/v4/sessions/{}", uid)))
            .await?;
        Ok(())
    }

    /// `DELETE /auth/v4/sessions`: revoke every **other** session of the
    /// account; the calling session is preserved.
    pub async fn revoke_all_sessions(&self) -> Result<()> {
        self.send(Request::delete("/auth/v4/sessions")).await?;
        Ok(())
    }

    /// `GET /auth/v4/modulus` → (Modulus, ModulusID).
    pub async fn auth_modulus(&self) -> Result<(String, String)> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Modulus")]
            modulus: String,
            #[serde(rename = "ModulusID")]
            modulus_id: String,
        }
        let r: R = self.send_json(Request::get("/auth/v4/modulus")).await?;
        Ok((r.modulus, r.modulus_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_and_second_factor_from_either_field() {
        let r: AuthResponse = serde_json::from_value(json!({
            "UID": "u", "Scope": "full self", "TwoFactor": 3, "2FA": {"Enabled": 0}
        }))
        .unwrap();
        assert_eq!(r.scope_list(), vec!["full", "self"]);
        assert_eq!(r.two_factor_mask(), 3);
        let r: AuthResponse = serde_json::from_value(json!({"Scopes": ["a"], "Scope": "b c"})).unwrap();
        assert_eq!(r.scope_list(), vec!["a"]);
        assert_eq!(scopes_of(&json!({"Code": 1000, "Scopes": ["x", "y"]})), vec!["x", "y"]);
    }
}
