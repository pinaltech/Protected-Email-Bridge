//! The pre-shared keys every commit injects (§21.19.4), so that nobody
//! without the meeting password can add a member.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::limits::meet::coordination as limits;
use crate::error::{Error, Result};

const AGENT_PSK_INFO: &[u8] = b"meet:agent-psk";
const AGENT_PSK_ID_PREFIX: &str = "agent-psk-id.";

/// The two external pre-shared keys of a meeting with their PSK IDs.
#[derive(Clone)]
pub struct GroupPsks {
    /// Used unless an agent is involved.
    pub meeting: Zeroizing<[u8; 32]>,
    /// Used when the group contains an agent leaf, or the commit adds or
    /// removes one.
    pub agent: Zeroizing<[u8; 32]>,
    meeting_id: Vec<u8>,
    agent_id: Vec<u8>,
}

impl std::fmt::Debug for GroupPsks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupPsks").finish_non_exhaustive()
    }
}

impl GroupPsks {
    /// Derive both keys from the meeting password. Argon2id: run it off the
    /// async threads.
    pub fn derive(password: &str, link_name: &str) -> Result<Self> {
        let crypto = |e: argon2::Error| Error::Crypto(e.to_string());
        let params = Params::new(limits::PSK_MEMORY_KIB, limits::PSK_PASSES, 1, Some(32)).map_err(crypto)?;
        let salt = &Sha256::digest(link_name.as_bytes())[..16];
        let mut meeting = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), salt, &mut *meeting)
            .map_err(crypto)?;
        let mut agent = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::from_prk(&*meeting)
            .map_err(|e| Error::Crypto(e.to_string()))?
            .expand(AGENT_PSK_INFO, &mut *agent)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(Self {
            meeting,
            agent,
            meeting_id: link_name.as_bytes().to_vec(),
            agent_id: format!("{AGENT_PSK_ID_PREFIX}{link_name}").into_bytes(),
        })
    }

    /// The PSK ID of the meeting key.
    pub fn meeting_id(&self) -> &[u8] {
        &self.meeting_id
    }

    /// The PSK ID of the agent key.
    pub fn agent_id(&self) -> &[u8] {
        &self.agent_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// E.34.
    #[test]
    fn e34_pre_shared_keys() {
        assert_eq!(hex::encode(&Sha256::digest(b"AB3DE5GH9K")[..16]), "c93bbd60a4cca13b7dc413ce724edccb");
        let k = GroupPsks::derive("Q7wErT9yUi0p", "AB3DE5GH9K").unwrap();
        assert_eq!(hex::encode(*k.meeting), "0e11643de6e36d7465dbe1c6b093157cecb42e1f4813f25d1717c6dd2d78af33");
        assert_eq!(hex::encode(*k.agent), "8b8bef4002cb049ec98a384f3f1a4be3edcfcc2ebb1f62c6d7c035a51875ccd5");
        assert_eq!(k.meeting_id(), b"AB3DE5GH9K");
        assert_eq!(k.agent_id(), b"agent-psk-id.AB3DE5GH9K");
        assert_eq!(format!("{k:?}"), "GroupPsks { .. }");
    }
}
