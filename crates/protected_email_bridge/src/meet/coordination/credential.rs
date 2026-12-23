//! Member credentials (§21.19.3): SD-CWTs of the credential issuer,
//! presented with a key-binding token.
//!
//! An SD-CWT (draft-ietf-spice-sd-cwt) is a COSE_Sign1 whose payload names
//! hidden claims by digest and whose unprotected header discloses them. A
//! presentation is a second COSE_Sign1 by the holder's key around it.

use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use sha2::{Digest, Sha256};

use super::cbor::Value;
use crate::config::limits::meet::coordination as limits;
use crate::error::{Error, Result};
use crate::util::random_bytes;

/// The credential type of leaf credentials.
pub const CREDENTIAL_TYPE: u16 = 0x0005;

/// Claim labels.
pub mod claim {
    pub const ACCOUNT_ROLE: i64 = -66541;
    pub const PROVIDER: i64 = -66542;
    pub const MEETING: i64 = -67550;
    pub const PARTICIPANT: i64 = -67551;
    pub const SERVICE_ISSUED: i64 = -67552;
    pub const HOST: i64 = -67553;
    pub const CLIENT_TYPE: i64 = -67554;
    /// Labels of earlier credentials.
    pub(super) const LEGACY_MEETING: i64 = -66550;
    pub(super) const LEGACY_PARTICIPANT: i64 = -66551;
    pub(super) const LEGACY_SERVICE_ISSUED: i64 = -66552;
    pub(super) const SUBJECT: i64 = 2;
    pub(super) const AUDIENCE: i64 = 3;
    pub(super) const EXPIRY: i64 = 4;
    pub(super) const ISSUED_AT: i64 = 6;
    pub(super) const CONFIRMATION: i64 = 8;
    pub(super) const NAME: i64 = 170;
}

const COSE_SIGN1: u64 = 18;
const TYPE_SD_CWT: u64 = 293;
const TYPE_KEY_BINDING: u64 = 294;
/// EdDSA, and its fully specified form for Ed25519 (RFC 9864).
const ALGORITHMS: [i64; 2] = [-8, -19];
const SHA_256: i64 = -16;
/// The map key of hidden claims, and the tag of hidden array elements.
const HIDDEN_CLAIMS: Value = Value::Simple(59);
const HIDDEN_ELEMENT: u64 = 60;
/// Disclosures accepted in a token, and how deep they may nest: each can
/// hold the digest of another.
const MAX_DISCLOSURES: usize = 256;
const MAX_DISCLOSED_DEPTH: usize = 32;

fn invalid(why: &str) -> Error {
    Error::Crypto(format!("member credential: {why}"))
}

/// The role of the account behind a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccountRole {
    #[default]
    User,
    OrganisationMember,
    OrganisationAdmin,
    /// Never accepted as a member.
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientType {
    /// Also any value this library does not know.
    #[default]
    Unspecified,
    Account,
    Guest,
    Agent,
}

/// The verified claims of a member.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Claims {
    /// `mimi://<domain>/d/<user>/<device>`.
    pub device_uri: String,
    /// The holder's Ed25519 key, which is also the member's signature key.
    pub holder_key: [u8; 32],
    pub expires_at: Option<i64>,
    pub account_role: AccountRole,
    pub provider: Option<u64>,
    /// The meeting's link name.
    pub meeting: String,
    /// The identity on the media relay.
    pub participant_uuid: String,
    pub service_issued: bool,
    pub host: bool,
    pub client_type: ClientType,
    pub name: Option<String>,
}

impl Claims {
    /// `mimi://<domain>/u/<user>` of the device URI.
    pub fn user_uri(&self) -> Result<String> {
        let mut parts = self.device_uri.strip_prefix("mimi://").unwrap_or_default().split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(domain), Some("d"), Some(user), Some(device), None)
                if !domain.is_empty() && !user.is_empty() && !device.is_empty() =>
            {
                Ok(format!("mimi://{domain}/u/{user}"))
            }
            _ => Err(invalid("the subject is not a device URI")),
        }
    }

    /// The last segment of the device URI: the Service's `DeviceId`.
    pub fn device_id(&self) -> &str {
        self.device_uri.rsplit('/').next().unwrap_or_default()
    }

    pub fn is_agent(&self) -> bool {
        self.client_type == ClientType::Agent
    }

    fn read(c: &Value) -> Result<Self> {
        let either = |a, b| c.get(a).or_else(|| c.get(b));
        let flag = |v: Option<&Value>| v.and_then(Value::as_bool).unwrap_or(false);
        let uuid: [u8; 16] = either(claim::PARTICIPANT, claim::LEGACY_PARTICIPANT)
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| invalid("no participant UUID"))?;
        let claims = Self {
            device_uri: c.get(claim::SUBJECT).and_then(Value::as_text).unwrap_or_default().into(),
            holder_key: c
                .get(claim::CONFIRMATION)
                .and_then(|k| k.get(1))
                .and_then(ed25519_key)
                .ok_or_else(|| invalid("no Ed25519 confirmation key"))?,
            expires_at: match c.get(claim::EXPIRY) {
                None => None,
                Some(v) => Some(v.as_int().ok_or_else(|| invalid("unreadable expiry"))?),
            },
            account_role: match c.get(claim::ACCOUNT_ROLE).map(Value::as_uint) {
                None | Some(Some(0)) => AccountRole::User,
                Some(Some(1)) => AccountRole::OrganisationMember,
                Some(Some(2)) => AccountRole::OrganisationAdmin,
                Some(Some(3)) => AccountRole::Service,
                _ => return Err(invalid("unknown account role")),
            },
            provider: c.get(claim::PROVIDER).and_then(Value::as_uint),
            meeting: either(claim::MEETING, claim::LEGACY_MEETING)
                .and_then(Value::as_text)
                .ok_or_else(|| invalid("no meeting"))?
                .into(),
            participant_uuid: uuid::Uuid::from_bytes(uuid).to_string(),
            service_issued: flag(either(claim::SERVICE_ISSUED, claim::LEGACY_SERVICE_ISSUED)),
            host: flag(c.get(claim::HOST)),
            client_type: match c.get(claim::CLIENT_TYPE).and_then(Value::as_uint) {
                Some(1) => ClientType::Account,
                Some(2) => ClientType::Guest,
                Some(3) => ClientType::Agent,
                _ => ClientType::Unspecified,
            },
            name: c.get(claim::NAME).and_then(Value::as_text).map(Into::into),
        };
        claims.user_uri()?;
        Ok(claims)
    }

    fn check_expiry(&self, now: i64) -> Result<()> {
        match self.expires_at {
            Some(e) if now >= e.saturating_add(limits::CREDENTIAL_LEEWAY_SECS) => Err(invalid("expired")),
            _ => Ok(()),
        }
    }
}

/// The public key of a COSE_Key of type OKP on Ed25519.
fn ed25519_key(k: &Value) -> Option<[u8; 32]> {
    (k.get(1)?.as_int() == Some(1) && k.get(-1)?.as_int() == Some(6)).then_some(())?;
    k.get(-2)?.as_bytes()?.try_into().ok()
}

/// The keys of the credential issuer (`.well-known/cks`).
#[derive(Debug, Clone, Default)]
pub struct IssuerKeys(Vec<(Option<Vec<u8>>, VerifyingKey)>);

impl IssuerKeys {
    /// Read a COSE key set. Keys of other types are passed over.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let set = Value::decode(data)?;
        let keys: Vec<_> = set
            .as_array()
            .unwrap_or(std::slice::from_ref(&set))
            .iter()
            .filter_map(|k| {
                let key = VerifyingKey::from_bytes(&ed25519_key(k)?).ok()?;
                Some((k.get(2).and_then(Value::as_bytes).map(<[u8]>::to_vec), key))
            })
            .collect();
        if keys.is_empty() { Err(invalid("the issuer has no usable key")) } else { Ok(Self(keys)) }
    }
}

/// A COSE_Sign1 taken apart.
struct Sign1<'a> {
    protected: Value,
    unprotected: &'a Value,
    payload: &'a [u8],
    signed: Vec<u8>,
    signature: Signature,
}

/// The `Sig_structure` of RFC 9052 §4.4 without external data.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    Value::Array(vec![
        "Signature1".into(),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.to_vec()),
    ])
    .encode()
}

impl<'a> Sign1<'a> {
    fn read(v: &'a Value, kind: u64) -> Result<Self> {
        let Value::Tag(COSE_SIGN1, inner) = v else {
            return Err(invalid("not a COSE_Sign1"));
        };
        let Some([Value::Bytes(protected), unprotected, Value::Bytes(payload), Value::Bytes(signature)]) = inner.as_array()
        else {
            return Err(invalid("malformed COSE_Sign1"));
        };
        let signed = sig_structure(protected, payload);
        let protected = Value::decode(protected)?;
        if protected.get(16).and_then(Value::as_uint) != Some(kind) {
            return Err(invalid("wrong token type"));
        }
        if !protected.get(1).and_then(Value::as_int).is_some_and(|a| ALGORITHMS.contains(&a)) {
            return Err(invalid("unsupported signature algorithm"));
        }
        let signature = Signature::from_slice(signature).map_err(|_| invalid("malformed signature"))?;
        Ok(Self { protected, unprotected, payload, signed, signature })
    }

    fn verify(&self, key: &VerifyingKey) -> bool {
        key.verify_strict(&self.signed, &self.signature).is_ok()
    }
}

/// Disclosures by digest; each is taken when its place is found.
type Disclosures = HashMap<[u8; 32], (Value, Option<Value>)>;

fn disclosures(header: &Value) -> Result<Disclosures> {
    let bad = || invalid("malformed disclosure");
    let mut out = HashMap::new();
    if header.get(17).and_then(Value::as_array).is_some_and(|a| a.len() > MAX_DISCLOSURES) {
        return Err(bad());
    }
    for d in header.get(17).map(|v| v.as_array().ok_or_else(bad)).transpose()?.unwrap_or_default() {
        let raw = d.as_bytes().ok_or_else(bad)?;
        // `[salt, value, key]` for a claim, `[salt, value]` for an array
        // element, `[salt]` for a decoy.
        let entry = match Value::decode(raw)? {
            Value::Array(a) => a,
            _ => return Err(bad()),
        };
        let mut entry = entry.into_iter().skip(1);
        let Some(value) = entry.next() else { continue };
        let key = entry.next();
        if entry.next().is_some() || out.insert(Sha256::digest(raw).into(), (value, key)).is_some() {
            return Err(bad());
        }
    }
    Ok(out)
}

/// Put the disclosed claims where their digests are.
fn reveal(v: Value, open: &mut Disclosures, depth: usize) -> Result<Value> {
    if depth > MAX_DISCLOSED_DEPTH {
        return Err(invalid("disclosures nest too deep"));
    }
    let mut take = |d: &Value| d.as_bytes().and_then(|b| open.remove(<&[u8; 32]>::try_from(b).ok()?));
    Ok(match v {
        Value::Map(m) => {
            let mut out: Vec<(Value, Value)> = Vec::new();
            let mut found = Vec::new();
            for (k, v) in m {
                if k == HIDDEN_CLAIMS {
                    let digests = v.as_array().ok_or_else(|| invalid("malformed digests"))?;
                    for (value, key) in digests.iter().filter_map(&mut take) {
                        found.push((key.ok_or_else(|| invalid("a disclosed claim has no name"))?, value));
                    }
                } else {
                    out.push((k, v));
                }
            }
            for (k, v) in found {
                if !matches!(k, Value::Uint(_) | Value::Nint(_) | Value::Text(_)) || out.iter().any(|(k2, _)| *k2 == k) {
                    return Err(invalid("a disclosed claim repeats another"));
                }
                out.push((k, v));
            }
            Value::Map(out.into_iter().map(|(k, v)| Ok((k, reveal(v, open, depth + 1)?))).collect::<Result<_>>()?)
        }
        Value::Array(a) => {
            let mut out = Vec::new();
            for v in a {
                match v {
                    Value::Tag(HIDDEN_ELEMENT, d) => {
                        if let Some((value, None)) = take(&d) {
                            out.push(value);
                        }
                    }
                    v => out.push(v),
                }
            }
            Value::Array(out.into_iter().map(|v| reveal(v, open, depth + 1)).collect::<Result<_>>()?)
        }
        v => v,
    })
}

/// Verify an SD-CWT: the issuer's signature and every disclosure.
fn verify_token(token: &Value, issuers: &IssuerKeys) -> Result<Claims> {
    let t = Sign1::read(token, TYPE_SD_CWT)?;
    if t.protected.get(27).is_some_and(|h| h.as_int() != Some(SHA_256)) {
        return Err(invalid("unsupported disclosure hash"));
    }
    let kid = t.protected.get(4).or_else(|| t.unprotected.get(4)).and_then(Value::as_bytes);
    // The key ID is a hint: without a match every key is tried.
    let named = issuers.0.iter().filter(|(k, _)| kid.is_some() && k.as_deref() == kid);
    if !named.chain(&issuers.0).any(|(_, k)| t.verify(k)) {
        return Err(invalid("not signed by the issuer"));
    }
    let mut open = disclosures(t.unprotected)?;
    let claims = reveal(Value::decode(t.payload)?, &mut open, 0)?;
    if !open.is_empty() {
        return Err(invalid("a disclosure matches no digest"));
    }
    Claims::read(&claims)
}

/// The signature key of one join. It is the member's key in the group and
/// the holder key of its credential; it is never stored.
pub struct HolderKey(SigningKey);

impl HolderKey {
    pub fn generate() -> Self {
        let seed = zeroize::Zeroizing::new(<[u8; 32]>::try_from(random_bytes(32)).expect("32 octets"));
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    #[cfg(test)]
    pub fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }

    #[cfg(test)]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    fn sign_raw(&self, data: &[u8]) -> Vec<u8> {
        self.0.sign(data).to_bytes().to_vec()
    }
}

impl Signer for HolderKey {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.sign_raw(payload))
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// The credential of one join: the holder's key and the issued token.
pub struct Credential {
    pub key: HolderKey,
    /// As it was issued.
    token: Vec<u8>,
    pub claims: Claims,
}

impl Credential {
    /// Accept the token issued for `key` in the meeting `link_name`.
    pub fn accept(key: HolderKey, token: &[u8], issuers: &IssuerKeys, link_name: &str, now: i64) -> Result<Self> {
        let claims = verify_token(&Value::decode(token)?, issuers)?;
        claims.check_expiry(now)?;
        if claims.holder_key != key.public() {
            return Err(invalid("issued for another key"));
        }
        if claims.meeting != link_name {
            return Err(invalid("issued for another meeting"));
        }
        Ok(Self { key, token: token.to_vec(), claims })
    }

    /// The credential behind a presentation, for keys given by a vector.
    #[cfg(test)]
    pub fn from_presentation(key: HolderKey, presentation: &[u8], issuers: &IssuerKeys, link: &str) -> Result<Self> {
        let v = Value::decode(presentation)?;
        let token = token_of(&Sign1::read(&v, TYPE_KEY_BINDING)?)?;
        Self::accept(key, &token.encode(), issuers, link, 0)
    }

    /// A presentation revealing every claim.
    pub fn present(&self, audience: &str, now: i64) -> Vec<u8> {
        let expiry = match self.claims.expires_at {
            Some(e) => e - limits::PRESENTATION_MARGIN_SECS,
            None => now + limits::PRESENTATION_LIFETIME_SECS,
        };
        // In the order of the reference client (E.39).
        let protected = Value::Map(vec![
            (Value::Uint(1), ALGORITHMS[0].into()),
            (Value::Uint(16), Value::Uint(TYPE_KEY_BINDING)),
            (Value::Uint(13), Value::Bytes(self.token.clone())),
        ])
        .encode();
        let payload = Value::sorted_map(vec![
            (claim::AUDIENCE.into(), audience.into()),
            (claim::EXPIRY.into(), expiry.into()),
            (claim::ISSUED_AT.into(), now.into()),
        ])
        .encode();
        let signature = self.key.sign_raw(&sig_structure(&protected, &payload));
        Value::Tag(
            COSE_SIGN1,
            Box::new(Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(vec![]),
                Value::Bytes(payload),
                Value::Bytes(signature),
            ])),
        )
        .encode()
    }
}

/// The SD-CWT in a presentation: as a byte string or, as the draft has it, as
/// an item.
fn token_of(p: &Sign1<'_>) -> Result<Value> {
    match p.protected.get(13) {
        Some(Value::Bytes(b)) => Value::decode(b),
        Some(v) => Ok(v.clone()),
        None => Err(invalid("no token")),
    }
}

/// Verify the credential of a leaf with signature key `leaf_key`: the
/// presentation with that key, the token with the issuer's, and that the
/// token confirms the key. `now` is given for clients being added; expiry
/// is not checked for those already in the group. Neither is the audience for
/// anyone: it depends on how the member joined.
pub fn verify_member(
    presentation: &[u8],
    leaf_key: &[u8],
    issuers: &IssuerKeys,
    link_name: &str,
    now: Option<i64>,
) -> Result<Claims> {
    let v = Value::decode(presentation)?;
    let p = Sign1::read(&v, TYPE_KEY_BINDING)?;
    let leaf_key: [u8; 32] = leaf_key.try_into().map_err(|_| invalid("unusable signature key"))?;
    if !p.verify(&VerifyingKey::from_bytes(&leaf_key).map_err(|_| invalid("unusable signature key"))?) {
        return Err(invalid("not signed with the member's key"));
    }
    let claims = verify_token(&token_of(&p)?, issuers)?;
    if claims.holder_key != leaf_key {
        return Err(invalid("the token confirms another key"));
    }
    if claims.meeting != link_name {
        return Err(invalid("issued for another meeting"));
    }
    if claims.account_role == AccountRole::Service {
        return Err(invalid("the Service is never a member"));
    }
    if let Some(now) = now {
        claims.check_expiry(now)?;
        let expiry = Value::decode(p.payload)?.get(claim::EXPIRY).and_then(Value::as_int);
        if expiry.is_none_or(|e| now >= e.saturating_add(limits::CREDENTIAL_LEEWAY_SECS)) {
            return Err(invalid("the presentation expired"));
        }
    }
    Ok(claims)
}

/// An issuer for tests.
#[cfg(test)]
pub(crate) mod test_issuer {
    use super::*;

    pub struct Issuer(pub SigningKey);

    impl Issuer {
        pub fn new() -> Self {
            Self(SigningKey::from_bytes(&random_bytes(32).try_into().unwrap()))
        }

        fn cose_key(key: &[u8]) -> Value {
            Value::Map(vec![
                (Value::Uint(1), Value::Uint(1)),
                (Value::Uint(3), (-8i64).into()),
                ((-1i64).into(), Value::Uint(6)),
                ((-2i64).into(), Value::Bytes(key.to_vec())),
            ])
        }

        pub fn key_set(&self) -> Vec<u8> {
            Value::Array(vec![Self::cose_key(self.0.verifying_key().as_bytes())]).encode()
        }

        /// A token with every claim but the standard ones hidden.
        pub fn issue(&self, holder: &[u8], link: &str, device: &str, expires_at: i64, extra: Vec<(i64, Value)>) -> Vec<u8> {
            let hidden: Vec<Vec<u8>> = extra
                .into_iter()
                .chain([(claim::MEETING, link.into())])
                .map(|(k, v)| Value::Array(vec![Value::Bytes(random_bytes(16)), v, k.into()]).encode())
                .collect();
            let digests = hidden.iter().map(|d| Value::Bytes(Sha256::digest(d).to_vec())).chain([Value::Bytes(random_bytes(32))]);
            let payload = Value::Map(vec![
                (Value::Uint(1), "issuer".into()),
                (Value::Uint(2), device.into()),
                (Value::Uint(4), expires_at.into()),
                (Value::Uint(8), Value::Map(vec![(Value::Uint(1), Self::cose_key(holder))])),
                (HIDDEN_CLAIMS, Value::Array(digests.collect())),
            ])
            .encode();
            let protected = Value::Map(vec![
                (Value::Uint(1), (-8i64).into()),
                (Value::Uint(16), Value::Uint(TYPE_SD_CWT)),
                (Value::Uint(27), SHA_256.into()),
            ])
            .encode();
            let signature = self.0.sign(&sig_structure(&protected, &payload)).to_bytes().to_vec();
            let sd = Value::Map(vec![(Value::Uint(17), Value::Array(hidden.into_iter().map(Value::Bytes).collect()))]);
            Value::Tag(
                COSE_SIGN1,
                Box::new(Value::Array(vec![Value::Bytes(protected), sd, Value::Bytes(payload), Value::Bytes(signature)])),
            )
            .encode()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_issuer::Issuer;
    use super::*;

    const DEVICE: &str = "mimi://x.example/d/alice/dev1";

    fn uuid_claim() -> (i64, Value) {
        (claim::PARTICIPANT, Value::Bytes(vec![7; 16]))
    }

    #[test]
    fn disclosure_digest_of_the_draft() {
        let raw = hex::decode("8350bae611067bb823486797da1ebbb52f836b414243442d3132333435361901f5").unwrap();
        let header = Value::Map(vec![(Value::Uint(17), Value::Array(vec![Value::Bytes(raw)]))]);
        let d = disclosures(&header).unwrap();
        let digest = hex::decode("d9df03da474fcb3c65771748e2e0608cf437504ecc24f450aaeacd40dd552b3f").unwrap();
        assert_eq!(d[digest.as_slice()], ("ABCD-123456".into(), Some(Value::Uint(501))));
    }

    #[test]
    fn issue_present_verify() {
        let issuer = Issuer::new();
        let keys = IssuerKeys::parse(&issuer.key_set()).unwrap();
        let key = HolderKey::generate();
        let public = key.public();
        let token = issuer.issue(&public, "LINK", DEVICE, 1000, vec![uuid_claim(), (claim::HOST, true.into())]);
        assert!(Credential::accept(HolderKey::generate(), &token, &keys, "LINK", 10).is_err(), "another key");
        assert!(Credential::accept(HolderKey(key.0.clone()), &token, &keys, "OTHER", 10).is_err());
        assert!(Credential::accept(HolderKey(key.0.clone()), &token, &keys, "LINK", 1030).is_err(), "expired");
        let other = IssuerKeys::parse(&Issuer::new().key_set()).unwrap();
        assert!(Credential::accept(HolderKey(key.0.clone()), &token, &other, "LINK", 10).is_err());

        let c = Credential::accept(key, &token, &keys, "LINK", 10).unwrap();
        assert!(c.claims.host);
        assert_eq!(c.claims.user_uri().unwrap(), "mimi://x.example/u/alice");
        assert_eq!(c.claims.participant_uuid, "07070707-0707-0707-0707-070707070707");
        let p = c.present("mimi://x.example/r/room", 10);
        assert_eq!(verify_member(&p, &public, &keys, "LINK", Some(10)).unwrap(), c.claims);
        assert!(verify_member(&p, &public, &keys, "OTHER", Some(10)).is_err());
        assert!(verify_member(&p, &[1; 32], &keys, "LINK", Some(10)).is_err());
        assert!(verify_member(&p, &public, &keys, "LINK", Some(1026)).is_err(), "the presentation expires 5 s earlier");
        assert!(verify_member(&p, &public, &keys, "LINK", None).is_ok());
        for i in 0..p.len() {
            let mut bad = p.clone();
            bad[i] ^= 1;
            assert!(verify_member(&bad, &public, &keys, "LINK", Some(10)).is_err(), "octet {i}");
        }
    }

    #[test]
    fn foreign_disclosures_are_refused() {
        let issuer = Issuer::new();
        let keys = IssuerKeys::parse(&issuer.key_set()).unwrap();
        let key = HolderKey::generate();
        let token = issuer.issue(&key.public(), "LINK", DEVICE, 1000, vec![uuid_claim()]);
        let Value::Tag(18, inner) = Value::decode(&token).unwrap() else { panic!() };
        let Value::Array(mut parts) = *inner else { panic!() };
        let Value::Map(h) = &mut parts[1] else { panic!() };
        let Value::Array(d) = &mut h[0].1 else { panic!() };
        // The holder claims to be the host.
        d.push(Value::Bytes(Value::Array(vec![Value::Bytes(vec![0; 16]), true.into(), claim::HOST.into()]).encode()));
        let forged = Value::Tag(18, Box::new(Value::Array(parts))).encode();
        assert!(Credential::accept(key, &forged, &keys, "LINK", 10).is_err());
    }

    #[test]
    fn e39_credential() {
        let spec = include_str!("../../../SPECIFICATION_PROTECTED.md");
        let row = |item: &str| {
            let start = spec.find("### E.39").unwrap();
            let line = spec[start..].lines().find(|l| l.starts_with(&format!("| {item}"))).unwrap();
            hex::decode(line.split('`').rev().nth(1).unwrap()).unwrap()
        };
        let keys = IssuerKeys::parse(&row("Issuer key set")).unwrap();
        let holder = row("Holder public key");
        let key = HolderKey::from_seed(&row("Holder private seed").try_into().unwrap());
        assert_eq!(key.public()[..], holder);
        let c = Credential::accept(key, &row("SD-CWT"), &keys, "AB3DE5GH9K", 1_765_800_000).unwrap();
        let claims = verify_member(&row("Presentation"), &holder, &keys, "AB3DE5GH9K", Some(1_765_800_000)).unwrap();
        assert_eq!(claims, c.claims);
        assert_eq!((claims.device_uri.as_str(), claims.device_id()), ("mimi://example.com/d/alice@example.com/dev1", "dev1"));
        assert_eq!((claims.participant_uuid.as_str(), claims.provider), ("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", Some(32473)));
        assert!(claims.host && !claims.service_issued && claims.client_type == ClientType::Account);
        // Ours differs from the payload on: its expiry is 5 s before the
        // token's, not 1 s, and its length is definite.
        let ours = c.present("", 1_765_800_000);
        assert_eq!(ours[..339], row("Presentation")[..339]);
    }

    #[test]
    fn deep_disclosures_are_refused() {
        let mut open = Disclosures::new();
        let mut inner = Value::Uint(1);
        for _ in 0..10_000 {
            let raw = Value::Array(vec![Value::Bytes(vec![0; 16]), inner.clone()]).encode();
            let digest: [u8; 32] = Sha256::digest(&raw).into();
            open.insert(digest, (inner, None));
            inner = Value::Array(vec![Value::Tag(HIDDEN_ELEMENT, Box::new(Value::Bytes(digest.to_vec())))]);
        }
        assert!(reveal(inner, &mut open, 0).is_err());
    }

    #[test]
    fn service_accounts_are_refused() {
        let issuer = Issuer::new();
        let keys = IssuerKeys::parse(&issuer.key_set()).unwrap();
        let key = HolderKey::generate();
        let public = key.public();
        let token = issuer.issue(&public, "LINK", DEVICE, 1000, vec![uuid_claim(), (claim::ACCOUNT_ROLE, Value::Uint(3))]);
        let c = Credential::accept(key, &token, &keys, "LINK", 10).unwrap();
        assert!(verify_member(&c.present("", 10), &public, &keys, "LINK", Some(10)).is_err());
    }
}
