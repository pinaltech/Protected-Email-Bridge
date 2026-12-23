//! Group keys and media encryption (§21.10).
//!
//! The group key agreement (RFC 9420) and its coordination channel are behind
//! [`GroupChannel`]; [`GroupSession`](super::coordination::GroupSession)
//! implements it with the protocol of §21.19. This module holds the
//! client-side rules around them: epoch discipline, the media key ring and
//! seamless rotation.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use zeroize::Zeroizing;

use crate::config::limits::meet as limits;
use crate::error::{Error, Result};
use crate::util::b64_decode;

/// The secret exported from the group at an epoch (exporter label
/// `meet-key`).
#[derive(Clone, PartialEq, Eq)]
pub struct GroupKey {
    pub epoch: u64,
    pub key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for GroupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupKey").field("epoch", &self.epoch).finish_non_exhaustive()
    }
}

impl GroupKey {
    /// The key as delivered by the group component: B64 with its epoch.
    pub fn from_b64(epoch: u64, key_b64: &str) -> Result<Self> {
        let raw = Zeroizing::new(b64_decode(key_b64)?);
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("a group key has 32 octets".into()))?;
        Ok(Self { epoch, key: Zeroizing::new(key) })
    }

    /// The media key index of the epoch: *e* mod 256. Every frame carries
    /// it, so frames of the previous epoch stay readable in a transition.
    pub fn key_index(&self) -> u8 {
        (self.epoch % limits::MEDIA_KEY_SLOTS) as u8
    }
}

/// What a group join presents (§21.9 step 7).
#[derive(Clone)]
pub struct JoinParams<'a> {
    pub link_name: &'a str,
    pub access_token: &'a str,
    pub password: &'a str,
    /// The session UID, when authenticated.
    pub session_uid: Option<&'a str>,
    /// Admission came through the waiting room (§21.13.3).
    pub via_waiting_room: bool,
    /// The meeting's waiting room is on: a group created by this join
    /// starts with it (§21.19.8).
    pub waiting_room: bool,
    /// The breakout room to join, by name: its group goes by that name
    /// instead of `link_name` (§21.20.4).
    pub breakout_room: Option<&'a str>,
}

/// The coordination channel and group of one meeting.
pub trait GroupChannel: Send + Sync {
    /// Join (or, after admission from the waiting room, continue with) the
    /// meeting's group; the result is the current epoch's key. The channel
    /// applies the 10 s peer-connection timeout.
    fn join<'a>(&'a self, params: JoinParams<'a>) -> BoxFuture<'a, Result<GroupKey>>;
    /// The current group key (the 5-second safety poll).
    fn current_key(&self) -> BoxFuture<'_, Result<GroupKey>>;
    /// Encrypt an application message (the `message` of a data envelope).
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    /// Decrypt an application message → (authenticated sender UUID,
    /// plaintext).
    fn open(&self, ciphertext: &[u8]) -> Result<(String, Vec<u8>)>;
    /// The complete list of participant UUIDs (local and remote) connected
    /// on the media relay and whether an agent is present, on every join or
    /// leave and every 10 s, so that departed participants are removed.
    fn connected<'a>(&'a self, participant_uuids: &'a [String], agent_present: bool) -> BoxFuture<'a, Result<()>>;
    /// Leave the group for good: with the waiting room on, only a host lets
    /// the user back in.
    fn leave(&self) -> BoxFuture<'_, Result<()>>;
    /// Leave the main room's group to enter a breakout room (§21.20.4): the
    /// user stays on the participant list and can return without a host.
    fn leave_for_breakout(&self) -> BoxFuture<'_, Result<()>>;
    /// The verification code (§21.10.1): 64 hexadecimal digits that change
    /// with every epoch, compared out of band to detect a man in the middle.
    fn display_code(&self) -> Option<String>;
}

/// Join the group within the overall join timeout (20 s).
pub async fn join_group(group: &dyn GroupChannel, params: JoinParams<'_>) -> Result<GroupKey> {
    match tokio::time::timeout(limits::JOIN_TIMEOUT, group.join(params)).await {
        Ok(r) => r,
        Err(_) => Err(Error::Network("joining the meeting group timed out".into())),
    }
}

/// Media-relay disconnect reasons after which a client MUST NOT re-join
/// automatically (§21.9).
pub const TERMINAL_DISCONNECTS: [&str; 5] =
    ["ROOM_DELETED", "PARTICIPANT_REMOVED", "DUPLICATE_IDENTITY", "ROOM_CLOSED", "CLIENT_INITIATED"];

/// What to do after a media-relay disconnection (or a reconnect stalled
/// for 60 s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterDisconnect {
    /// Do not re-join.
    Stop,
    /// Re-read the meeting information, then re-run §21.9 steps 5–10.
    Rejoin,
    /// The waiting room applies to any new access token: go back through
    /// it instead of re-joining directly.
    WaitingRoom,
}

/// Decide after a disconnection with `reason`; `waiting_room` and
/// `manages_waiting_room` come from the meeting information.
pub fn after_disconnect(reason: &str, waiting_room: bool, manages_waiting_room: bool) -> AfterDisconnect {
    if TERMINAL_DISCONNECTS.contains(&reason) {
        AfterDisconnect::Stop
    } else if waiting_room && !manages_waiting_room {
        AfterDisconnect::WaitingRoom
    } else {
        AfterDisconnect::Rejoin
    }
}

/// What a participant does at `ExpirationTime` on the Service clock
/// (§21.15): a host or admin ends the meeting for everyone (§21.10.4),
/// others leave locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtExpiry {
    EndForEveryone,
    Leave,
}

pub fn at_expiry(host_or_admin: bool) -> AtExpiry {
    if host_or_admin { AtExpiry::EndForEveryone } else { AtExpiry::Leave }
}

/// What to do with a key the group delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochStep {
    /// The next epoch: install it.
    Next,
    /// Already applied (the safety poll found nothing new).
    Same,
}

/// Epoch discipline (§21.10.1, §24 item 83): epochs increase by exactly 1.
/// A lower epoch or a gap means the group state is out of sync and the
/// client re-joins (§21.9 from step 7), unless stored messages close the gap
/// (§21.19.10).
#[derive(Debug, Clone, Default)]
pub struct EpochTracker {
    last: Option<u64>,
}

impl EpochTracker {
    pub fn last(&self) -> Option<u64> {
        self.last
    }

    /// Check `epoch` and record it when it is the next one.
    pub fn accept(&mut self, epoch: u64) -> Result<EpochStep> {
        match self.last {
            None => {
                self.last = Some(epoch);
                Ok(EpochStep::Next)
            }
            Some(l) if epoch == l => Ok(EpochStep::Same),
            Some(l) if Some(epoch) == l.checked_add(1) => {
                self.last = Some(epoch);
                Ok(EpochStep::Next)
            }
            Some(l) => Err(Error::Invalid(format!(
                "group epoch {epoch} after {l}: the group state is out of sync, re-join"
            ))),
        }
    }

    /// Forget the state (after leaving or before re-joining).
    pub fn reset(&mut self) {
        self.last = None;
    }
}

/// How to install a media key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    /// Import the 32 octets of *G*ₑ at this key index (the frame key is
    /// derived by the media stack with PBKDF2, ratcheting disabled, no
    /// failure limit).
    Import(u8),
    /// The key for this (epoch, index) is already held: re-activate it.
    Reactivate(u8),
}

/// The media key ring of 256 slots (§21.10.2).
#[derive(Debug, Default)]
pub struct MediaKeys {
    imported: BTreeSet<(u64, u8)>,
}

impl MediaKeys {
    /// A key MUST NOT be re-imported for an (epoch, index) pair it holds.
    pub fn install(&mut self, key: &GroupKey) -> Install {
        let pair = (key.epoch, key.key_index());
        if self.imported.contains(&pair) {
            return Install::Reactivate(pair.1);
        }
        // A slot is reused 256 epochs later: forget what it held before.
        self.imported.retain(|(_, i)| *i != pair.1);
        self.imported.insert(pair);
        Install::Import(pair.1)
    }

    pub fn clear(&mut self) {
        self.imported.clear();
    }
}

/// Seamless rotation (RECOMMENDED, §21.10.2): a new key is used for
/// decryption at once, but encryption switches to it only 3 s after the
/// latest key change and never more than 5 s after the first pending one,
/// so slower participants have it first. Of several keys arriving during
/// the delay only the newest is switched to. Without a previous key (first
/// join) the switch is immediate.
#[derive(Debug, Default)]
pub struct Rotation {
    /// The epoch frames are encrypted with.
    sending: Option<u64>,
    /// (newest pending epoch, first change, latest change).
    pending: Option<(u64, Instant, Instant)>,
}

impl Rotation {
    pub fn sending(&self) -> Option<u64> {
        self.sending
    }

    /// Note a new epoch at `now`. Returns the epoch to encrypt with when it
    /// changes at once.
    pub fn key_changed(&mut self, epoch: u64, now: Instant) -> Option<u64> {
        if self.sending.is_none() {
            self.sending = Some(epoch);
            return self.sending;
        }
        self.pending = Some(match self.pending {
            Some((_, first, _)) => (epoch, first, now),
            None => (epoch, now, now),
        });
        None
    }

    /// When the pending switch is due.
    pub fn due(&self) -> Option<Instant> {
        self.pending
            .map(|(_, first, latest)| (latest + limits::ROTATION_DELAY).min(first + limits::ROTATION_MAX_DELAY))
    }

    /// Switch if due at `now`; returns the new encryption epoch.
    pub fn poll(&mut self, now: Instant) -> Option<u64> {
        let due = self.due()?;
        if now < due {
            return None;
        }
        let (epoch, _, _) = self.pending.take()?;
        self.sending = Some(epoch);
        self.sending
    }

    /// The time left until the switch, for a timer.
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        self.due().map(|d| d.saturating_duration_since(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_and_keys() {
        let mut t = EpochTracker::default();
        assert_eq!(t.accept(7).unwrap(), EpochStep::Next);
        assert_eq!(t.accept(7).unwrap(), EpochStep::Same);
        assert_eq!(t.accept(8).unwrap(), EpochStep::Next);
        assert!(t.accept(10).is_err(), "a gap");
        assert!(t.accept(6).is_err(), "a lower epoch");
        let k = GroupKey::from_b64(300, &crate::util::b64([0x11u8; 32])).unwrap();
        assert_eq!(k.key_index(), 44);
        let mut m = MediaKeys::default();
        assert_eq!(m.install(&k), Install::Import(44));
        assert_eq!(m.install(&k), Install::Reactivate(44));
        let later = GroupKey { epoch: 556, ..k.clone() };
        assert_eq!(m.install(&later), Install::Import(44));
        assert!(GroupKey::from_b64(1, &crate::util::b64([1u8; 31])).is_err());
    }

    #[test]
    fn disconnects() {
        assert_eq!(after_disconnect("ROOM_DELETED", false, false), AfterDisconnect::Stop);
        assert_eq!(after_disconnect("SIGNAL_CLOSE", true, false), AfterDisconnect::WaitingRoom);
        assert_eq!(after_disconnect("SIGNAL_CLOSE", true, true), AfterDisconnect::Rejoin);
        assert_eq!(at_expiry(true), AtExpiry::EndForEveryone);
    }

    #[test]
    fn seamless_rotation() {
        let t0 = Instant::now();
        let mut r = Rotation::default();
        assert_eq!(r.key_changed(1, t0), Some(1), "first join switches at once");
        assert_eq!(r.key_changed(2, t0), None);
        assert_eq!(r.poll(t0 + Duration::from_secs(2)), None);
        assert_eq!(r.key_changed(3, t0 + Duration::from_secs(2)), None);
        assert_eq!(r.key_changed(4, t0 + Duration::from_secs(4)), None);
        // 3 s after the latest change would be t0+7 s; the cap is t0+5 s.
        assert_eq!(r.due(), Some(t0 + Duration::from_secs(5)));
        assert_eq!(r.poll(t0 + Duration::from_secs(5)), Some(4), "only the newest");
        assert_eq!(r.sending(), Some(4));
        assert_eq!(r.poll(t0 + Duration::from_secs(9)), None);
    }
}
