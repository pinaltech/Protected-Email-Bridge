//! Listener TLS (§11.1): a self-signed RSA-2048 certificate for
//! `127.0.0.1`, valid 20 years, regenerated when it expires within 31 days.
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

use chrono::{Datelike, Utc};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, date_time_ymd,
};
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::config::limits::{TLS_CERT_RENEW_DAYS, TLS_CERT_VALIDITY_YEARS};

/// Protocol versions offered by the listeners: TLS 1.3 and TLS 1.2 (the
/// minimum, §11.1).
pub static LISTENER_TLS_VERSIONS: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[
    &tokio_rustls::rustls::version::TLS13,
    &tokio_rustls::rustls::version::TLS12,
];
use crate::error::{Error, Result};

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
    pub key_pkcs8_der: Vec<u8>,
    pub not_after_unix: i64,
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
        let tls_err = |e: rcgen::Error| Error::Tls(e.to_string());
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
        })
    }

    /// True if the certificate expires within 31 days.
    pub fn needs_renewal(&self) -> bool {
        self.not_after_unix - Utc::now().timestamp() < TLS_CERT_RENEW_DAYS * 86_400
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
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8_der.clone()));
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let verifier = optional_client_verifier(cert.clone(), provider.clone())?;
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(LISTENER_TLS_VERSIONS)
            .map_err(|e| Error::Tls(e.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert], key)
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
            let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cid.key_pkcs8_der.clone()));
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
}
