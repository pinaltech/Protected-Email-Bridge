//! Epoch verification (§17.7.3): the certificate chain up to the roots of
//! `KT_ROOT_CERTIFICATES`, the embedded Signed Certificate Timestamps, the
//! chain hash and the certificate name.

use std::time::Duration;

use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use super::merkle::chain_hash;
use crate::config::KtConfig;
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};

fn fail(why: impl Into<String>) -> Error {
    Error::Crypto(format!("epoch verification failed: {}", why.into()))
}

/// An epoch (§17.7.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Epoch {
    #[serde(rename = "EpochID")]
    pub epoch_id: i64,
    pub tree_hash: String,
    pub chain_hash: String,
    pub prev_chain_hash: String,
    /// PEM chain, leaf first.
    pub certificate: String,
    pub certificate_issuer: i64,
    #[serde(default)]
    pub claimed_time: i64,
    #[serde(default)]
    pub certificate_time: i64,
    #[serde(default)]
    pub domain: String,
}

/// The OID of embedded SCT lists, 1.3.6.1.4.1.11129.2.4.2, DER-encoded.
const SCT_OID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02];

/// The expected longest DNS name of the leaf (§17.7.3 step 4).
pub fn expected_name(
    chain_hash_hex: &str,
    certificate_time: i64,
    epoch_id: i64,
    base_domain: &str,
) -> Result<String> {
    if chain_hash_hex.len() != 64 {
        return Err(fail("ChainHash must have 64 hex digits"));
    }
    Ok(format!(
        "{}.{}.{}.{}.{}.{}",
        &chain_hash_hex[..32],
        &chain_hash_hex[32..],
        certificate_time,
        epoch_id,
        limits::KT_EPOCH_CHAIN_VERSION,
        base_domain
    ))
}

/// Split a PEM chain into DER certificates.
pub fn pem_chain(pem: &str) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for p in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let p = p.map_err(|e| fail(format!("PEM: {e}")))?;
        out.push(p.contents);
    }
    if out.is_empty() {
        return Err(fail("empty certificate chain"));
    }
    Ok(out)
}

// ---- minimal DER helpers ---------------------------------------------------

/// One TLV: (tag, header length, content length).
fn tlv(data: &[u8], pos: usize) -> Result<(u8, usize, usize)> {
    let bad = || fail("malformed DER");
    let tag = *data.get(pos).ok_or_else(bad)?;
    let l0 = *data.get(pos + 1).ok_or_else(bad)? as usize;
    let (hlen, len) = if l0 < 0x80 {
        (2, l0)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return Err(bad());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *data.get(pos + 2 + i).ok_or_else(bad)? as usize;
        }
        (2 + n, len)
    };
    if pos + hlen + len > data.len() {
        return Err(bad());
    }
    Ok((tag, hlen, len))
}

fn children(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (_, h, l) = tlv(data, pos)?;
        out.push(&data[pos..pos + h + l]);
        pos += h + l;
    }
    Ok(out)
}

fn content(el: &[u8]) -> Result<&[u8]> {
    let (_, h, l) = tlv(el, 0)?;
    Ok(&el[h..h + l])
}

fn encode(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(body);
    out
}

/// The TBSCertificate of a certificate with the SCT-list extension
/// removed: the precertificate TBS that SCTs sign (RFC 6962 §3.2).
pub fn precert_tbs(cert_der: &[u8]) -> Result<Vec<u8>> {
    let cert = children(content(cert_der)?)?;
    let tbs = cert
        .first()
        .ok_or_else(|| fail("certificate without TBS"))?;
    let mut fields = Vec::new();
    for f in children(content(tbs)?)? {
        if f[0] == 0xA3 {
            let exts = content(f)?;
            let seq = content(exts)?;
            let mut kept = Vec::new();
            for e in children(seq)? {
                let parts = children(content(e)?)?;
                let oid = parts
                    .first()
                    .map(|o| content(o))
                    .transpose()?
                    .unwrap_or_default();
                if oid != SCT_OID {
                    kept.extend_from_slice(e);
                }
            }
            fields.extend(encode(0xA3, &encode(0x30, &kept)));
        } else {
            fields.extend_from_slice(f);
        }
    }
    Ok(encode(0x30, &fields))
}

/// One embedded SCT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sct {
    pub version: u8,
    pub log_id: [u8; 32],
    pub timestamp: u64,
    pub extensions: Vec<u8>,
    pub hash_alg: u8,
    pub sig_alg: u8,
    pub signature: Vec<u8>,
}

/// Parse the TLS-encoded `SignedCertificateTimestampList`.
pub fn parse_sct_list(list: &[u8]) -> Result<Vec<Sct>> {
    let bad = || fail("malformed SCT list");
    let u16_at = |b: &[u8], i: usize| -> Result<usize> {
        Ok(
            u16::from_be_bytes([*b.get(i).ok_or_else(bad)?, *b.get(i + 1).ok_or_else(bad)?])
                as usize,
        )
    };
    let total = u16_at(list, 0)?;
    let body = list.get(2..2 + total).ok_or_else(bad)?;
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let len = u16_at(body, pos)?;
        let s = body.get(pos + 2..pos + 2 + len).ok_or_else(bad)?;
        pos += 2 + len;
        if s.len() < 1 + 32 + 8 + 2 {
            return Err(bad());
        }
        let version = s[0];
        let log_id: [u8; 32] = s[1..33].try_into().expect("32");
        let timestamp = u64::from_be_bytes(s[33..41].try_into().expect("8"));
        let ext_len = u16_at(s, 41)?;
        let extensions = s.get(43..43 + ext_len).ok_or_else(bad)?.to_vec();
        let p = 43 + ext_len;
        let hash_alg = *s.get(p).ok_or_else(bad)?;
        let sig_alg = *s.get(p + 1).ok_or_else(bad)?;
        let sig_len = u16_at(s, p + 2)?;
        let signature = s.get(p + 4..p + 4 + sig_len).ok_or_else(bad)?.to_vec();
        out.push(Sct {
            version,
            log_id,
            timestamp,
            extensions,
            hash_alg,
            sig_alg,
            signature,
        });
    }
    Ok(out)
}

/// The octets an SCT signs for a precertificate entry.
pub fn sct_signed_data(sct: &Sct, issuer_key_hash: &[u8; 32], tbs: &[u8]) -> Vec<u8> {
    let mut d = vec![sct.version, 0];
    d.extend_from_slice(&sct.timestamp.to_be_bytes());
    d.extend_from_slice(&[0, 1]);
    d.extend_from_slice(issuer_key_hash);
    d.extend_from_slice(&(tbs.len() as u32).to_be_bytes()[1..]);
    d.extend_from_slice(tbs);
    d.extend_from_slice(&(sct.extensions.len() as u16).to_be_bytes());
    d.extend_from_slice(&sct.extensions);
    d
}

/// Verify a signature with a DER `SubjectPublicKeyInfo` (ECDSA P-256 or
/// RSA with SHA-256).
fn verify_with_spki(spki_der: &[u8], message: &[u8], signature: &[u8], sig_alg: u8) -> bool {
    let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(spki_der) else {
        return false;
    };
    let key = spki.subject_public_key.data.as_ref();
    let alg: &dyn SignatureVerificationAlgorithm = match sig_alg {
        3 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        1 => webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
        _ => return false,
    };
    alg.verify_signature(key, message, signature).is_ok()
}

/// The embedded SCT list of a certificate, if any.
fn embedded_scts(cert: &X509Certificate<'_>) -> Result<Vec<Sct>> {
    let ext = cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == "1.3.6.1.4.1.11129.2.4.2")
        .ok_or_else(|| fail("the leaf has no embedded SCTs"))?;
    let v = ext.value;
    // The extension value is an OCTET STRING holding the TLS structure.
    let inner = if v.first() == Some(&0x04) {
        content(v)?
    } else {
        v
    };
    parse_sct_list(inner)
}

/// Verify the SCTs of a leaf against its issuer and `KT_CT_LOGS`; returns
/// the number of distinct log operators with a valid SCT.
pub fn verify_scts(leaf_der: &[u8], issuer_spki_der: &[u8], cfg: &KtConfig) -> Result<usize> {
    let (_, leaf) = X509Certificate::from_der(leaf_der).map_err(|e| fail(format!("leaf: {e}")))?;
    let tbs = precert_tbs(leaf_der)?;
    let key_hash: [u8; 32] = Sha256::digest(issuer_spki_der).into();
    let mut operators: Vec<&str> = Vec::new();
    for sct in embedded_scts(&leaf)? {
        if sct.version != 0 || sct.hash_alg != 4 {
            continue;
        }
        let Some(log) = cfg.ct_logs.iter().find(|l| l.log_id == sct.log_id) else {
            continue;
        };
        let data = sct_signed_data(&sct, &key_hash, &tbs);
        if verify_with_spki(&log.public_key, &data, &sct.signature, sct.sig_alg)
            && !operators.contains(&log.operator.as_str())
        {
            operators.push(&log.operator);
        }
    }
    Ok(operators.len())
}

/// Verify an epoch at time `t` (Unix seconds, §17.7.3 steps 1–5) and
/// return its certificate time (the leaf's `notBefore`).
pub fn verify_epoch(epoch: &Epoch, t: i64, cfg: &KtConfig) -> Result<i64> {
    let chain = pem_chain(&epoch.certificate)?;
    let roots = cfg
        .root_certificates
        .get(&epoch.certificate_issuer)
        .ok_or_else(|| fail("unknown certificate issuer"))?;
    // 1. Path validation from the leaf to one of the selected roots.
    let anchors = roots
        .iter()
        .map(|r| {
            webpki::anchor_from_trusted_cert(&CertificateDer::from(r.as_slice()))
                .map(|a| a.to_owned())
                .map_err(|e| fail(format!("root certificate: {e}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let leaf_der = CertificateDer::from(chain[0].as_slice());
    let ee = webpki::EndEntityCert::try_from(&leaf_der).map_err(|e| fail(format!("leaf: {e}")))?;
    let intermediates: Vec<CertificateDer<'_>> = chain[1..]
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let time = UnixTime::since_unix_epoch(Duration::from_secs(t.max(0) as u64));
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        time,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| fail(format!("certificate chain: {e}")))?;

    // 2. SCTs, against the issuer (the next certificate, or a root).
    let (_, leaf) = X509Certificate::from_der(&chain[0]).map_err(|e| fail(format!("leaf: {e}")))?;
    let issuer_spki = match chain.get(1) {
        Some(der) => X509Certificate::from_der(der)
            .map_err(|e| fail(format!("issuer: {e}")))?
            .1
            .public_key()
            .raw
            .to_vec(),
        None => roots
            .iter()
            .filter_map(|r| X509Certificate::from_der(r).ok().map(|(_, c)| c))
            .find(|c| c.subject().as_raw() == leaf.issuer().as_raw())
            .map(|c| c.public_key().raw.to_vec())
            .ok_or_else(|| fail("issuer certificate not found"))?,
    };
    if verify_scts(&chain[0], &issuer_spki, cfg)? < limits::KT_MIN_CT_OPERATORS {
        return Err(fail("no valid SCT from a known log operator"));
    }

    // 3. Chain hash.
    let prev = hex::decode(&epoch.prev_chain_hash).map_err(|_| fail("PrevChainHash is not hex"))?;
    let tree = hex::decode(&epoch.tree_hash).map_err(|_| fail("TreeHash is not hex"))?;
    let computed = hex::encode(chain_hash(&prev, &tree));
    if !computed.eq_ignore_ascii_case(&epoch.chain_hash) {
        return Err(fail("ChainHash mismatch"));
    }

    // 5. Certificate time.
    let not_before = leaf.validity().not_before.timestamp();

    // 4. The longest DNS name.
    let names: Vec<String> = leaf
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|g| match g {
                    GeneralName::DNSName(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let longest = names
        .iter()
        .max_by_key(|n| n.len())
        .ok_or_else(|| fail("the leaf has no DNS name"))?;
    let expected = expected_name(&computed, not_before, epoch.epoch_id, &cfg.base_domain)?;
    if !longest.eq_ignore_ascii_case(&expected) {
        return Err(fail("certificate name mismatch"));
    }
    Ok(not_before)
}

/// Verify the latest epoch at server time `now`: its certificate time must
/// be at most 72 h old (§17.7.3 "Latest epoch").
pub fn verify_latest(epoch: &Epoch, now: i64, cfg: &KtConfig) -> Result<i64> {
    let ct = verify_epoch(epoch, now, cfg)?;
    if now - ct > limits::KT_MAX_EPOCH_AGE {
        return Err(fail("the latest epoch is too old"));
    }
    Ok(ct)
}

/// Verify a specific epoch: its `ClaimedTime` must be less than 90 days
/// old, and it is verified at `ClaimedTime` (§17.7.3 "A specific epoch").
pub fn verify_specific(epoch: &Epoch, now: i64, cfg: &KtConfig) -> Result<i64> {
    if now - epoch.claimed_time >= limits::KT_CERT_THRESHOLD {
        return Err(fail("the epoch is older than 90 days"));
    }
    verify_epoch(epoch, epoch.claimed_time, cfg)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::CtLog;
    use rcgen::{CertificateParams, CustomExtension, DnType, IsCa, KeyPair, SerialNumber};

    /// Appendix E.9 (certificate name).
    #[test]
    fn appendix_e9_name() {
        assert_eq!(
            expected_name(
                "f2ea4783493000a22c500fac7d607f6ecb41ea8db1282f0eff98ffbd8fcd1041",
                1767225600,
                42,
                "kt.example"
            )
            .unwrap(),
            "f2ea4783493000a22c500fac7d607f6e.cb41ea8db1282f0eff98ffbd8fcd1041.1767225600.42.1.kt.example"
        );
    }

    fn sct_list(log_id: &[u8; 32], ts: u64, sig: &[u8]) -> Vec<u8> {
        let mut s = vec![0u8];
        s.extend_from_slice(log_id);
        s.extend_from_slice(&ts.to_be_bytes());
        s.extend_from_slice(&[0, 0, 4, 3]);
        s.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        s.extend_from_slice(sig);
        let mut item = (s.len() as u16).to_be_bytes().to_vec();
        item.extend(s);
        let mut list = (item.len() as u16).to_be_bytes().to_vec();
        list.extend(item);
        // DER OCTET STRING around the TLS structure.
        encode(0x04, &list)
    }

    /// A test PKI: a root, a leaf for `epoch` with an embedded SCT from one
    /// log, and the matching configuration.
    pub(crate) fn test_epoch(
        epoch_id: i64,
        tree_hash: [u8; 32],
        prev: [u8; 32],
        not_before: i64,
    ) -> (Epoch, KtConfig) {
        let root_key = KeyPair::generate().unwrap();
        let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
        rp.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        rp.distinguished_name
            .push(DnType::CommonName, "KT test root");
        let root = rp.self_signed(&root_key).unwrap();
        let root_issuer = rcgen::Issuer::new(rp, &root_key);

        let ch = hex::encode(chain_hash(&prev, &tree_hash));
        let name = expected_name(&ch, not_before, epoch_id, "kt.example").unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let params = |sct: Vec<u8>| {
            let mut p =
                CertificateParams::new(vec![name.clone(), "short.kt.example".to_string()]).unwrap();
            p.serial_number = Some(SerialNumber::from(vec![1, 2, 3]));
            p.not_before = ::time::OffsetDateTime::from_unix_timestamp(not_before).unwrap();
            p.not_after =
                ::time::OffsetDateTime::from_unix_timestamp(not_before + 90 * 86400).unwrap();
            p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            p.custom_extensions = vec![CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
                sct,
            )];
            p
        };
        let log_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let log_id: [u8; 32] =
            Sha256::digest(rcgen::PublicKeyData::subject_public_key_info(&log_key)).into();
        let draft = params(sct_list(&log_id, 1, &[0u8; 8]))
            .signed_by(&leaf_key, &root_issuer)
            .unwrap();
        let tbs = precert_tbs(draft.der()).unwrap();
        let (_, root_cert) = X509Certificate::from_der(root.der()).unwrap();
        let key_hash: [u8; 32] = Sha256::digest(root_cert.public_key().raw).into();
        let sct = Sct {
            version: 0,
            log_id,
            timestamp: 1,
            extensions: vec![],
            hash_alg: 4,
            sig_alg: 3,
            signature: vec![],
        };
        let sig =
            rcgen::SigningKey::sign(&log_key, &sct_signed_data(&sct, &key_hash, &tbs)).unwrap();
        let leaf = params(sct_list(&log_id, 1, &sig))
            .signed_by(&leaf_key, &root_issuer)
            .unwrap();
        assert_eq!(precert_tbs(leaf.der()).unwrap(), tbs);
        let epoch = Epoch {
            epoch_id,
            tree_hash: hex::encode(tree_hash),
            chain_hash: ch,
            prev_chain_hash: hex::encode(prev),
            certificate: leaf.pem(),
            certificate_issuer: 0,
            claimed_time: not_before,
            certificate_time: not_before,
            domain: "kt.example".into(),
        };
        let mut cfg = KtConfig {
            base_domain: "kt.example".into(),
            ..Default::default()
        };
        cfg.root_certificates.insert(0, vec![root.der().to_vec()]);
        cfg.ct_logs.push(CtLog {
            operator: "op".into(),
            log_id: log_id.to_vec(),
            public_key: rcgen::PublicKeyData::subject_public_key_info(&log_key),
        });
        (epoch, cfg)
    }

    #[test]
    fn epoch_with_sct() {
        let now = crate::util::now_unix();
        let nb = now - 3600;
        let (epoch, cfg) = test_epoch(42, [7u8; 32], [0u8; 32], nb);
        assert_eq!(verify_latest(&epoch, now, &cfg).unwrap(), nb);
        assert_eq!(verify_specific(&epoch, now, &cfg).unwrap(), nb);
        // Too old for a latest epoch.
        assert!(verify_latest(&epoch, now + 80 * 3600, &cfg).is_err());
        // Wrong chain hash.
        let mut e2 = epoch.clone();
        e2.tree_hash = hex::encode([8u8; 32]);
        assert!(verify_epoch(&e2, now, &cfg).is_err());
        // Unknown log.
        let mut c2 = cfg.clone();
        c2.ct_logs[0].log_id = vec![0; 32];
        assert!(verify_epoch(&epoch, now, &c2).is_err());
        // Wrong root set.
        let (_, other) = test_epoch(1, [1u8; 32], [0u8; 32], nb);
        let mut c3 = cfg.clone();
        c3.root_certificates = other.root_certificates.clone();
        assert!(verify_epoch(&epoch, now, &c3).is_err());
        // Wrong epoch ID (name mismatch).
        let mut e3 = epoch.clone();
        e3.epoch_id = 43;
        assert!(verify_epoch(&e3, now, &cfg).is_err());
    }
}
