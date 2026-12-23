//! The group coordination protocol (§21.19): the meeting's RFC 9420 group and
//! the service that relays its messages.
//!
//! * [`session`] — [`GroupSession`], the group of one meeting as a
//!   [`GroupChannel`](super::group::GroupChannel): joining, the channel,
//!   commit arbitration, removals, the state check, the waiting room and
//!   agents.
//! * [`service`] — requests to the coordination service and the channel's
//!   handshake (§21.19.1, §21.19.2).
//! * [`mls`] — the group itself, without I/O: creating, joining, checking
//!   and making commits (§21.19.5, §21.19.8–§21.19.10).
//! * [`credential`] — SD-CWT member credentials and their presentations
//!   (§21.19.3).
//! * [`psk`] — the keys derived from the meeting password (§21.19.4).
//! * [`policy`] — participant list, policy templates and what each role may
//!   do (§21.19.9, Appendix C.71).
//! * [`arbitration`] — who commits, and when (§21.19.10).
//! * [`frame`] — channel frames, heartbeats and text commands (§21.19.6,
//!   §21.19.7).
//! * [`content`] — the plaintext of application messages and chat content
//!   (§21.19.15).
//! * [`cbor`] — the CBOR codec of credentials and chat content.

pub mod arbitration;
pub mod cbor;
pub mod content;
pub mod credential;
pub mod frame;
pub mod mls;
pub mod policy;
pub mod psk;
pub mod service;
pub mod session;
pub(crate) mod wire;

pub use session::{ChatMessage, ChatReceived, GroupEvent, GroupSession, JoinRequest};
