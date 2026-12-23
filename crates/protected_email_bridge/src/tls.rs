//! Listener TLS (§11.1): a self-signed RSA-2048 certificate for
//! `127.0.0.1`, valid 20 years, regenerated when it expires within 31 days.
//! On Windows it has a narrower profile, so that it can be added to the
//! user's trusted roots; a certificate of the user's own may replace it.
//! Storing the identity (encrypted, and kept across a factory reset) and
//! installing the certificate as trusted belong to the application.
//!
//! TLS parameters: minimum protocol version TLS 1.2 (TLS 1.2 and 1.3 are
//! offered). The server sends a certificate request naming only its own
//! self-signed certificate as acceptable CA, so mail clients answer with
//! no certificate and show no picker; clients without one are accepted,
//! and a presented one is verified against that certificate. One
//! [`ServerConfig`] is shared by the IMAP and SMTP listeners, for both
//! implicit TLS and STARTTLS.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use chrono::{DateTime, Datelike, Months, Utc};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
};
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::limits::{TLS_CERT_RENEW_DAYS, TLS_CERT_VALIDITY_YEARS};

/// Protocol versions offered by the listeners: TLS 1.3 and TLS 1.2 (the
/// minimum, §11.1).
pub static LISTENER_TLS_VERSIONS: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[
    &tokio_rustls::rustls::version::TLS13,
    &tokio_rustls::rustls::version::TLS12,
];
use crate::error::{Error, Result};

/// How long before its creation a Windows certificate starts to be valid,
/// for clients whose clock is behind (§11.1).
const WINDOWS_BACKDATE_SECS: i64 = 49 * 86_400;

fn tls_err(e: impl std::fmt::Display) -> Error {
    Error::Tls(e.to_string())
}

/// The end of a Windows certificate that starts at `not_before` (Unix
/// seconds): 20 years after its creation.
fn windows_not_after(not_before: i64) -> Option<i64> {
    DateTime::from_timestamp(not_before + WINDOWS_BACKDATE_SECS, 0)?
        .checked_add_months(Months::new(12 * TLS_CERT_VALIDITY_YEARS as u32))
        .map(|d| d.timestamp())
}

/// A verifier that requests a client certificate without requiring one,
/// with the listener's own certificate as the only trust anchor (never the
/// platform store).
fn optional_client_verifier(
    own: CertificateDer<'static>,
    provider: Arc<tokio_rustls::rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn tokio_rustls::rustls::server::danger::ClientCertVerifier>> {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(own).map_err(|e| Error::Tls(e.to_string()))?;
    tokio_rustls::rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .allow_unauthenticated()
        .build()
        .map_err(|e| Error::Tls(e.to_string()))
}

/// A certificate and key, plus the expiry needed for renewal checks.
#[derive(Clone, Serialize, Deserialize)]
pub struct TlsIdentity {
    pub cert_der: Vec<u8>,
    /// PKCS #8; a user-supplied key may also be PKCS #1 or SEC 1.
    pub key_pkcs8_der: Vec<u8>,
    pub not_after_unix: i64,
    /// The certificates after `cert_der` in a user-supplied chain.
    #[serde(default)]
    pub chain_der: Vec<Vec<u8>>,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("not_after_unix", &self.not_after_unix)
            .finish_non_exhaustive()
    }
}

impl TlsIdentity {
    /// Generate a new self-signed certificate.
    pub fn generate() -> Result<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(tls_err)?;
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(tls_err)?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "127.0.0.1");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let now = Utc::now();
        let (y, m, d) = (now.year(), now.month() as u8, now.day().min(28) as u8);
        params.not_before = date_time_ymd(y, m, d);
        let end_year = y + TLS_CERT_VALIDITY_YEARS;
        params.not_after = date_time_ymd(end_year, m, d);
        let cert = params.self_signed(&key).map_err(tls_err)?;
        let not_after_unix = chrono::NaiveDate::from_ymd_opt(end_year, m as u32, d as u32)
            .and_then(|nd| nd.and_hms_opt(0, 0, 0))
            .map(|ndt| ndt.and_utc().timestamp())
            .unwrap_or(i64::MAX);
        Ok(Self {
            cert_der: cert.der().to_vec(),
            key_pkcs8_der: key.serialize_der(),
            not_after_unix,
            chain_der: Vec::new(),
        })
    }

    /// Generate the certificate of the Windows profile, which can be added
    /// safely to the user's trusted roots: not a CA, for `127.0.0.1` and
    /// server authentication only. `product_name` is what the system's
    /// trust prompt shows.
    pub fn generate_windows(product_name: &str) -> Result<Self> {
        Self::generate_windows_at(product_name, Utc::now().timestamp())
    }

    fn generate_windows_at(product_name: &str, now: i64) -> Result<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(tls_err)?;
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(tls_err)?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, product_name);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        // `IsCa::ExplicitNoCa` would add a fifth extension, the subject key
        // identifier.
        params.is_ca = IsCa::NoCa;
        let mut constraints = CustomExtension::from_oid_content(&[2, 5, 29, 19], vec![0x30, 0]);
        constraints.set_criticality(true);
        params.custom_extensions = vec![constraints];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let not_before = now - WINDOWS_BACKDATE_SECS;
        let not_after_unix = windows_not_after(not_before).ok_or_else(|| Error::Tls("the clock is out of range".into()))?;
        let at = |t: i64| date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(t.max(0) as u64);
        params.not_before = at(not_before);
        params.not_after = at(not_after_unix);
        let cert = params.self_signed(&key).map_err(tls_err)?;
        Ok(Self {
            cert_der: cert.der().to_vec(),
            key_pkcs8_der: key.serialize_der(),
            not_after_unix,
            chain_der: Vec::new(),
        })
    }

    /// Check the Windows profile of §11.1, the self-signature and that the
    /// key belongs to the certificate, whatever the time. The Gateway MUST
    /// do so before it uses the certificate and before it is installed as
    /// trusted.
    pub fn check_windows_profile(&self, product_name: &str) -> Result<()> {
        let bad = |what: &str| Error::Tls(format!("the Gateway certificate is damaged: {what}"));
        let (rest, cert) = X509Certificate::from_der(&self.cert_der).map_err(|_| bad("unreadable"))?;
        if !rest.is_empty() || !self.chain_der.is_empty() {
            return Err(bad("trailing data"));
        }
        let name = {
            let mut names = cert.subject().iter_attributes();
            let cn = names.next().filter(|a| *a.attr_type() == x509_parser::oid_registry::OID_X509_COMMON_NAME);
            (names.next().is_none()).then(|| cn.and_then(|a| a.as_str().ok())).flatten()
        };
        if name != Some(product_name) || cert.issuer().as_raw() != cert.subject().as_raw() {
            return Err(bad("name"));
        }
        let rsa = match cert.public_key().parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(k)) => k.key_size() == 2048,
            _ => false,
        };
        if !rsa || cert.signature_algorithm.algorithm != x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA {
            return Err(bad("algorithm"));
        }
        let (from, to) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
        if windows_not_after(from) != Some(to) || to != self.not_after_unix {
            return Err(bad("validity period"));
        }
        if !windows_extensions(&cert) {
            return Err(bad("extensions"));
        }
        // With the certificate as the only trust anchor this verifies the
        // self-signature.
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let own = CertificateDer::from(self.cert_der.clone());
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(own.clone()).map_err(|_| bad("unreadable"))?;
        let verifier = tokio_rustls::rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(tls_err)?;
        let valid = std::time::Duration::from_secs(from.max(0) as u64);
        tokio_rustls::rustls::client::danger::ServerCertVerifier::verify_server_cert(
            &*verifier,
            &own,
            &[],
            &IpAddr::V4(Ipv4Addr::LOCALHOST).into(),
            &[],
            tokio_rustls::rustls::pki_types::UnixTime::since_unix_epoch(valid),
        )
        .map_err(|_| bad("signature"))?;
        self.server_config().map(drop).map_err(|_| bad("key"))
    }

    /// The stored Windows identity, checked, or a new one if there is none,
    /// it is damaged, or it expires within 31 days. One that is only
    /// outside its validity period is an error and is kept: the device
    /// clock may be wrong, and a new certificate would lose the trust the
    /// user granted. Store the result apart from the other settings.
    pub fn load_or_generate_windows(existing: Option<TlsIdentity>, product_name: &str) -> Result<Self> {
        Self::load_windows_at(existing, product_name, Utc::now().timestamp())
    }

    fn load_windows_at(existing: Option<TlsIdentity>, product_name: &str, now: i64) -> Result<Self> {
        let Some(id) = existing.filter(|id| id.check_windows_profile(product_name).is_ok()) else {
            return Self::generate_windows_at(product_name, now);
        };
        let not_before = X509Certificate::from_der(&id.cert_der).map_err(tls_err)?.1.validity().not_before.timestamp();
        if now < not_before || now > id.not_after_unix {
            return Err(Error::Tls("the Gateway certificate is not valid at this time: check the device clock".into()));
        }
        if id.expires_soon(now) { Self::generate_windows_at(product_name, now) } else { Ok(id) }
    }

    /// An identity supplied by the user: a PEM certificate, optionally
    /// followed by its chain, and its private key. An error if the listeners
    /// could not use it. It MUST NOT be installed as trusted on Windows
    /// (§11.1).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let mut certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(tls_err)?
            .into_iter()
            .map(|c| c.to_vec());
        let cert_der = certs.next().ok_or_else(|| Error::Tls("no certificate in the PEM file".into()))?;
        let chain_der = certs.collect();
        let not_after_unix = X509Certificate::from_der(&cert_der).map_err(tls_err)?.1.validity().not_after.timestamp();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(tls_err)?;
        let id = Self {
            cert_der,
            key_pkcs8_der: key.secret_der().to_vec(),
            not_after_unix,
            chain_der,
        };
        id.server_config()?;
        Ok(id)
    }

    /// The user's PEM (certificate, key) if it can be loaded, else
    /// `default`.
    pub fn user_supplied_or(pem: Option<(&str, &str)>, default: impl FnOnce() -> Result<Self>) -> Result<Self> {
        match pem.map(|(cert, key)| Self::from_pem(cert, key)) {
            Some(Ok(id)) => Ok(id),
            Some(Err(e)) => {
                tracing::warn!("the supplied certificate cannot be used: {e}");
                default()
            }
            None => default(),
        }
    }

    fn expires_soon(&self, now: i64) -> bool {
        self.not_after_unix - now < TLS_CERT_RENEW_DAYS * 86_400
    }

    /// True if the certificate expires within 31 days.
    pub fn needs_renewal(&self) -> bool {
        self.expires_soon(Utc::now().timestamp())
    }

    /// Return `existing` unless it must be renewed.
    pub fn load_or_generate(existing: Option<TlsIdentity>) -> Result<Self> {
        match existing {
            Some(id) if !id.needs_renewal() => Ok(id),
            _ => Self::generate(),
        }
    }

    /// The shared listener TLS configuration (§11.1): TLS 1.2 minimum;
    /// a client certificate is optional, requested with this certificate as
    /// the only acceptable CA, and verified against it if presented.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        let cert = CertificateDer::from(self.cert_der.clone());
        let key = PrivateKeyDer::try_from(self.key_pkcs8_der.clone()).map_err(tls_err)?;
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let verifier = optional_client_verifier(cert.clone(), provider.clone())?;
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(LISTENER_TLS_VERSIONS)
            .map_err(|e| Error::Tls(e.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(std::iter::once(cert).chain(self.chain_der.iter().cloned().map(Into::into)).collect(), key)
            .map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Arc::new(cfg))
    }

    /// A TLS acceptor over [`server_config`](Self::server_config). Build it
    /// once and hand clones to both listeners so they share one
    /// configuration.
    pub fn acceptor(&self) -> Result<TlsAcceptor> {
        Ok(TlsAcceptor::from(self.server_config()?))
    }

    /// PEM of the certificate (for exporting to clients' trust stores).
    pub fn cert_pem(&self) -> String {
        let b64 = crate::util::b64(&self.cert_der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }
}

/// Exactly the four extensions of the Windows profile (§11.1).
fn windows_extensions(cert: &X509Certificate) -> bool {
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    let exts = cert.extensions();
    let has = |f: &dyn Fn(&ParsedExtension, bool) -> bool| exts.iter().filter(|e| f(e.parsed_extension(), e.critical)).count() == 1;
    exts.len() == 4
        && has(&|e, critical| matches!(e, ParsedExtension::BasicConstraints(b) if critical && !b.ca && b.path_len_constraint.is_none()))
        // Bit 0 is digitalSignature, bit 2 keyEncipherment.
        && has(&|e, critical| matches!(e, ParsedExtension::KeyUsage(k) if critical && k.flags == 0b101))
        && has(&|e, _| {
            matches!(e, ParsedExtension::ExtendedKeyUsage(k) if k.server_auth
                && !(k.any || k.client_auth || k.code_signing || k.email_protection || k.time_stamping || k.ocsp_signing)
                && k.other.is_empty())
        })
        && has(&|e, _| {
            matches!(e, ParsedExtension::SubjectAlternativeName(n)
                if matches!(n.general_names[..], [GeneralName::IPAddress([127, 0, 0, 1])]))
        })
}

/// First free port on 127.0.0.1 at or above `base`, skipping `exclude`.
pub fn first_free_port(base: u16, exclude: Option<u16>) -> Option<u16> {
    (base..=u16::MAX).find(|p| {
        Some(*p) != exclude && std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, *p)).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use tokio_rustls::rustls::pki_types::{ServerName, UnixTime};
    use tokio_rustls::rustls::{
        ClientConfig, DigitallySignedStruct, ProtocolVersion, SignatureScheme,
        SupportedProtocolVersion, version,
    };

    /// The listener certificate is self-signed; accept it for the test.
    #[derive(Debug)]
    struct TrustAll;
    impl ServerCertVerifier for TrustAll {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> std::result::Result<ServerCertVerified, tokio_rustls::rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Handshake with a client limited to `versions`, presenting the
    /// listener's own certificate with `with_cert`. Returns the negotiated
    /// version, or the error.
    async fn handshake(
        id: &TlsIdentity,
        versions: &[&'static SupportedProtocolVersion],
        with_cert: bool,
    ) -> std::io::Result<ProtocolVersion> {
        handshake_with(id, versions, with_cert.then_some(id)).await
    }

    async fn handshake_with(
        id: &TlsIdentity,
        versions: &[&'static SupportedProtocolVersion],
        client_id: Option<&TlsIdentity>,
    ) -> std::io::Result<ProtocolVersion> {
        let acceptor = id.acceptor().unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let b = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustAll));
        let cfg = if let Some(cid) = client_id {
            let client_cert = CertificateDer::from(cid.cert_der.clone());
            let client_key = PrivateKeyDer::try_from(cid.key_pkcs8_der.clone()).unwrap();
            b.with_client_auth_cert(vec![client_cert], client_key).unwrap()
        } else {
            b.with_no_client_auth()
        };
        let connector = TlsConnector::from(Arc::new(cfg));
        let (c, s) = tokio::io::duplex(64 * 1024);
        let name = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let (client, server) = tokio::join!(connector.connect(name, c), acceptor.accept(s));
        let client = client?;
        server?;
        Ok(client.get_ref().1.protocol_version().unwrap())
    }

    #[tokio::test]
    async fn listener_tls_parameters() {
        let id = TlsIdentity::generate().unwrap();
        assert!(!id.needs_renewal());
        assert_eq!(handshake(&id, &[&version::TLS12], false).await.unwrap(), ProtocolVersion::TLSv1_2);
        assert_eq!(handshake(&id, &[&version::TLS13], false).await.unwrap(), ProtocolVersion::TLSv1_3);
        // The request names exactly the listener's own certificate.
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let v = optional_client_verifier(CertificateDer::from(id.cert_der.clone()), provider).unwrap();
        assert_eq!(v.root_hint_subjects().len(), 1);
        assert!(v.offer_client_auth() && !v.client_auth_mandatory());
        // A presented certificate that doesn't chain to it is refused.
        let other = TlsIdentity::generate().unwrap();
        assert!(handshake_with(&id, &[&version::TLS13], Some(&other)).await.is_err());
    }

    #[tokio::test]
    async fn windows_identity() {
        let now = 1_790_000_000;
        let id = TlsIdentity::generate_windows_at("Test Gateway", now).unwrap();
        id.check_windows_profile("Test Gateway").unwrap();
        let (_, cert) = X509Certificate::from_der(&id.cert_der).unwrap();
        assert_eq!(cert.validity().not_before.timestamp(), now - 49 * 86_400);
        assert_eq!(cert.extensions().len(), 4);
        assert_eq!(
            DateTime::from_timestamp(now, 0).unwrap().year() + 20,
            DateTime::from_timestamp(id.not_after_unix, 0).unwrap().year()
        );
        assert_eq!(handshake(&id, &[&version::TLS13], false).await.unwrap(), ProtocolVersion::TLSv1_3);

        let load = |id: &TlsIdentity, now| TlsIdentity::load_windows_at(Some(id.clone()), "Test Gateway", now);
        assert_eq!(load(&id, now + 86_400).unwrap().cert_der, id.cert_der);
        // Outside its validity it is kept; the clock may be wrong.
        assert!(load(&id, now - 50 * 86_400).is_err());
        assert!(load(&id, id.not_after_unix + 1).is_err());
        assert_ne!(load(&id, id.not_after_unix - 86_400).unwrap().cert_der, id.cert_der);
        // Damaged: replaced, even when the clock is wrong too.
        let mut damaged = vec![id.clone(); 4];
        *damaged[0].cert_der.last_mut().unwrap() ^= 1;
        damaged[1].cert_der.truncate(100);
        damaged[2].key_pkcs8_der = TlsIdentity::generate().unwrap().key_pkcs8_der;
        damaged[3] = TlsIdentity::generate().unwrap();
        for d in &damaged {
            assert!(d.check_windows_profile("Test Gateway").is_err());
            assert_ne!(load(d, now).unwrap().cert_der, d.cert_der);
        }
        assert!(id.check_windows_profile("Other").is_err());
        assert_ne!(load(&damaged[0], 0x7000_0000).unwrap().cert_der, damaged[0].cert_der);
    }

    #[test]
    fn user_supplied_certificate() {
        let own = TlsIdentity::generate().unwrap();
        let pem = |label: &str, der: &[u8]| format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", crate::util::b64(der));
        let key = pem("PRIVATE KEY", &own.key_pkcs8_der);
        let issuer = TlsIdentity::generate().unwrap();
        let chain = own.cert_pem() + &issuer.cert_pem();
        let id = TlsIdentity::from_pem(&chain, &key).unwrap();
        assert_eq!((&id.cert_der, id.not_after_unix), (&own.cert_der, own.not_after_unix));
        assert_eq!(id.chain_der, std::slice::from_ref(&issuer.cert_der));
        let or_default = |pem| TlsIdentity::user_supplied_or(pem, || Ok(issuer.clone())).unwrap().cert_der;
        assert_eq!(or_default(Some((&chain, &key))), own.cert_der);
        let other = issuer.cert_pem();
        assert_eq!(or_default(Some((&other, &key))), issuer.cert_der, "another key");
        assert_eq!(or_default(Some(("", &key))), issuer.cert_der);
        assert_eq!(or_default(None), issuer.cert_der);
        // Identities stored before `chain_der` existed.
        let mut stored = serde_json::to_value(&own).unwrap();
        stored.as_object_mut().unwrap().remove("chain_der");
        assert!(serde_json::from_value::<TlsIdentity>(stored).unwrap().chain_der.is_empty());
    }
}
