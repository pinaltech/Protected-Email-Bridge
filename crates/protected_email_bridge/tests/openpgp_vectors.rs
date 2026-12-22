//! Keys, messages and signatures written with rPGP 0.22.1 (throwaway keys)
//! still open: accounts hold keys and mail of every earlier version. Never
//! regenerate `testdata/openpgp_0_22.json` with a newer rPGP.

use std::io::BufReader;

use pgp::composed::SignedPublicKey;
use pgp::packet::{Packet, PacketParser, PacketTrait};
use protected_email_bridge::crypto::{self, KeyRing, SessionKey, UnlockedKey};
use protected_email_bridge::push::DeviceKey;
use protected_email_bridge::util::{b64, b64_decode};
use protected_email_bridge::keyops;
use serde_json::Value;

struct Vectors(Value);

impl Vectors {
    fn load() -> Self {
        Self(serde_json::from_str(include_str!("testdata/openpgp_0_22.json")).unwrap())
    }

    fn passphrase(&self) -> &[u8] {
        text(&self.0, "passphrase").as_bytes()
    }

    fn plaintext(&self) -> &[u8] {
        text(&self.0, "plaintext").as_bytes()
    }

    fn key(&self, name: &str) -> UnlockedKey {
        let vector = self.keys().iter().find(|k| k["name"] == name).unwrap();
        self.unlock(text(vector, "secret_key"))
    }

    fn keys(&self) -> &[Value] {
        self.0["keys"].as_array().unwrap()
    }

    fn unlock(&self, armored: &str) -> UnlockedKey {
        UnlockedKey::unlock(armored, self.passphrase()).unwrap()
    }
}

fn text<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field].as_str().unwrap_or_else(|| panic!("no {field}"))
}

fn strings(v: &Value) -> Vec<String> {
    serde_json::from_value(v.clone()).unwrap()
}

fn assert_only_signs(key: &SignedPublicKey, plain: &[u8], sig: &str) {
    crypto::verify_detached_with(key, plain, sig.as_bytes()).unwrap();
    assert!(crypto::verify_detached_with(key, b"something else", sig.as_bytes()).is_err());
}

#[test]
fn stored_keys_open_and_read_their_mail() {
    let v = Vectors::load();
    for k in v.keys() {
        let name = text(k, "name");
        let armored = text(k, "secret_key");
        assert!(UnlockedKey::unlock(armored, b"wrong").is_err(), "{name}");
        let key = v.unlock(armored);
        let public = key.public_key();
        public.verify_bindings().unwrap();
        assert_eq!(crypto::all_fingerprints(&public), strings(&k["fingerprints"]), "{name}");
        assert_eq!(keyops::sha256_fingerprints(&public), strings(&k["sha256_fingerprints"]), "{name}");
        assert_only_signs(&public, v.plaintext(), text(k, "signature"));

        let ring = KeyRing::new(vec![key]);
        let message = text(k, "message").as_bytes();
        assert_eq!(ring.decrypt_and_verify(message, &[public], None).unwrap(), v.plaintext(), "{name}");
        let (key_packets, data) = crypto::split_message(&crypto::dearmor(message).unwrap()).unwrap();
        let session = ring.decrypt_session_key(&key_packets).unwrap();
        assert_eq!(hex::encode(&*session.key), text(k, "session_key"), "{name}");
        assert_eq!(session.aead, k["aead"].as_bool().unwrap(), "{name}");
        assert_eq!(session.decrypt_data(&data).unwrap(), v.plaintext(), "{name}");
    }
}

#[test]
fn stored_keys_are_written_back_unchanged() {
    let v = Vectors::load();
    for k in v.keys() {
        let name = text(k, "name");
        let armored = text(k, "secret_key");
        let key = v.unlock(armored);
        let relocked = crypto::reprotect_key(armored, v.passphrase(), b"changed");
        if name == "rsa2080" && relocked.is_err() {
            // rPGP 0.23.0 can't write this size (rpgp#987): refused, not corrupted.
            assert!(keyops::unprotected_binary(&key).is_err());
            assert!(keyops::protect(&key.key, v.passphrase(), b"changed").is_err());
            continue;
        }
        let relocked = relocked.unwrap();
        assert_eq!(b64(&*keyops::unprotected_binary(&key).unwrap()), text(k, "unprotected"), "{name}");
        let ring = KeyRing::new(vec![UnlockedKey::unlock(&relocked, b"changed").unwrap()]);
        assert_eq!(ring.decrypt(text(k, "message").as_bytes()).unwrap().data, v.plaintext(), "{name}");
    }
}

#[test]
fn stored_keys_take_new_mail() {
    let v = Vectors::load();
    for k in v.keys() {
        let key = v.unlock(text(k, "secret_key")).with_primary(true);
        let public = key.public_key();
        let ring = KeyRing::new(vec![key]);
        let (message, _) = ring.encrypt_to_self(b"new", true, "").unwrap();
        assert_eq!(ring.decrypt_and_verify(&message, &[public], None).unwrap(), b"new", "{}", text(k, "name"));
    }
}

/// An MPI leaves out leading zero octets, so 1 in 256 RSA ciphertexts is
/// shorter than the modulus.
#[test]
fn short_rsa_ciphertext() {
    let v = Vectors::load();
    let ring = KeyRing::new(vec![v.key("rsa2048")]);
    assert_eq!(ring.decrypt(text(&v.0, "rsa_short_ciphertext").as_bytes()).unwrap().data, v.plaintext());
}

#[test]
fn v3_key_packet_to_an_mlkem_subkey() {
    let v = Vectors::load();
    let ring = KeyRing::new(vec![v.key("v6_mlkem768_mldsa65")]);
    assert_eq!(ring.decrypt(text(&v.0, "v3_key_packet_to_mlkem768").as_bytes()).unwrap().data, v.plaintext());
}

#[test]
fn stored_signatures_verify() {
    let v = Vectors::load();
    let signer = v.key("curve25519").public_key();
    assert_only_signs(&signer, v.plaintext(), text(&v.0, "text_signature"));
    let with_context = text(&v.0, "context_signature").as_bytes();
    let verify = |value| crypto::verify_detached_ctx(std::slice::from_ref(&signer), v.plaintext(), with_context, Some(("context@example.org", value)));
    verify("vector").unwrap();
    assert!(verify("another").is_err());

    let cleartext = text(&v.0, "cleartext_signed");
    let rsa = v.key("rsa2048").public_key();
    assert_eq!(crypto::verify_cleartext(cleartext, &rsa).unwrap(), "c2lnbmVkIG1vZHVsdXM=");
    assert!(crypto::verify_cleartext(cleartext, &signer).is_err());
    assert!(crypto::verify_cleartext(&cleartext.replace("c2ln", "c3ln"), &rsa).is_err());
}

#[test]
fn stored_symmetric_messages_open() {
    let v = Vectors::load();
    let message = text(&v.0, "password_message").as_bytes();
    assert_eq!(crypto::decrypt_with_password(message, v.passphrase()).unwrap(), v.plaintext());
    assert!(crypto::decrypt_with_password(message, b"wrong").is_err());

    let packet = &v.0["password_key_packet"];
    let session = crypto::session_key_from_password(&b64_decode(text(packet, "packet")).unwrap(), v.passphrase()).unwrap();
    assert_eq!(hex::encode(&*session.key), text(packet, "session_key"));

    let aead = &v.0["aead_data"];
    let session = SessionKey {
        aead: true,
        ..SessionKey::from_raw(&hex::decode(text(aead, "session_key")).unwrap(), "aes256").unwrap()
    };
    assert_eq!(session.decrypt_data(&b64_decode(text(aead, "data")).unwrap()).unwrap(), v.plaintext());
}

#[test]
fn stored_device_key_reads_notifications() {
    let v = Vectors::load();
    let stored = text(&v.0["device_key"], "stored");
    let key = DeviceKey::from_storage(stored).unwrap();
    assert_eq!(key.to_storage().unwrap().as_str(), stored);
    assert_eq!(&*key.decrypt(text(&v.0["device_key"], "message")).unwrap(), v.plaintext());
}

#[test]
fn stored_forwarding_still_forwards() {
    let v = Vectors::load();
    let f = &v.0["forwarding"];
    let forwarder = v.key("curve25519");
    let forwardee = v.unlock(text(f, "forwardee_key"));
    assert!(keyops::is_forwarding_key(&forwardee.public_key()));

    let proxy_param = forwarder.key.secret_subkeys[0]
        .key
        .generate_proxy_parameter(&forwardee.key.secret_subkeys[0].key, &forwarder.password(), &forwardee.password())
        .unwrap();
    assert_eq!(hex::encode(proxy_param.as_ref()), text(f, "proxy_param"));

    let (key_packet, data) = crypto::split_message(&crypto::dearmor(text(f, "original").as_bytes()).unwrap()).unwrap();
    let Some(Ok(Packet::PublicKeyEncryptedSessionKey(pkesk))) = PacketParser::new(BufReader::new(&key_packet[..])).next() else {
        panic!("no key packet");
    };
    let mut transformed = Vec::new();
    pkesk
        .forwarding_transform(&forwardee.public_key().public_subkeys[0].key, proxy_param)
        .unwrap()
        .to_writer_with_header(&mut transformed)
        .unwrap();
    transformed.extend_from_slice(&data);
    assert_eq!(transformed, crypto::dearmor(text(f, "transformed").as_bytes()).unwrap());

    let ring = KeyRing::new(vec![forwardee]);
    assert_eq!(ring.decrypt_forwarded(&transformed).unwrap().data, v.plaintext());
}
