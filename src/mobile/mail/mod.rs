//! The mail domain of the Mobile Client (§16.5–§16.10).
//!
//! * [`model`] — the data model and the mail replica (§16.5).
//! * [`api`] — every mail-domain endpoint (§16.6).
//! * [`sync`] — initialisation, change-log processing, refresh, back-fill,
//!   paging and search (§16.7), and the event-loop wiring.
//! * [`local`] — optimistic local mutations and counters (§16.8).
//! * [`read`] — decryption, PGP/MIME, verification (§16.9.1–5).
//! * [`headers`] — Service encryption headers (§16.9.6).
//! * [`images`] — image proxy, tracker lookup and sender logos (§16.9.7–8).
//! * [`compose`] — drafts, the public-key attachment, replies (§16.10.1–3).
//! * [`send`] — attachments, preferences, packages, submission (§16.10.4–9).
//! * [`ops`] — high-level mailbox operations (§16.8, §16.9.1, §16.10.3).

pub mod api;
pub mod compose;
pub mod headers;
pub mod images;
pub mod local;
pub mod model;
pub mod ops;
pub mod read;
pub mod send;
pub mod sync;
