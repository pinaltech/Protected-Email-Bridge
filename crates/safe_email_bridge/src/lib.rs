//! # safe_email_bridge
//!
//! A client library for the end-to-end encrypted mail, calendar, contacts and
//! storage service protocol (`SPECIFICATION_SAFE.md`), with a local gateway
//! that bridges it to IMAP and SMTP mail clients.
//!
//! Modules (spec sections in brackets; the crate README has the full table):
//!
//! * [`account`]: gateway passwords, persisted account state, the encrypted state store
//! * [`auth`]: salt, sessions, second factors, post-login checks, persistent sessions, logout, password change,
//!   KDF migration, recovery codes, external mailboxes (§8)
//! * [`blob`]: blob access tokens, chunk encryption, uploads with server fallback, downloads, blob elements (§10)
//! * [`billing`]: the customer, plans, prices, payment data, invoices, gift cards and referrals
//! * [`calendar`]: event IDs, UIDs, the event model, alarm triggers, iCalendar export and import, recurrence
//!   expansion, birthdays, sending invitations; calendars, events, alarms and received invitations in `store`
//!   (§13, §17.4)
//! * [`config`]: gateway settings and limits
//! * [`contacts`]: the contact model, vCard export/import, the user's contacts and contact-list groups (§14)
//! * [`crypto`]: ciphertext versions 0–3, key wrapping, AEAD sub-keys, password KDFs, key MACs,
//!   RSA, X25519, ML-KEM-1024, the hybrid KEM, Ed25519 identity signatures, LZ4, MurmurHash3, TOTP (§7, §4.6, §8.4)
//! * [`drive`]: files and folders; public share links: share keys, passwords, link format, create, update,
//!   delete, open and download (§15)
//! * [`encoding`]: B64 / B64URL / B64EXT and length-prefixed byte arrays (§1.5, §4.2, §7.8.3)
//! * [`entities`]: load-and-decrypt, create with the active scheme, update with KDF-nonce assignment (§5, §7.5)
//! * [`entity`]: instances, attribute encryption bound to type and path, patch lists (§4.3–§4.6, §5.4, §7.5, §7.6)
//! * [`events`]: event-channel URL, message parsing, batch bookkeeping, close-code policy, WebSocket connection (§9)
//! * [`gateway`]: per-account runtime (mailboxes, IMAP sets, literals) and the gateway façade (§11.1, §8.6)
//! * [`groups`]: user-area groups (calendar, template, contact list), invitations, acceptance, membership removal
//!   (§13.1, §14.3, §14.5)
//! * [`ids`]: generated, custom, aggregate, mail-set-entry, key-version, root-instance and session IDs (§4.2, §5.7, §8.3)
//! * [`clients`]: one session's clients, owned and shareable across tasks
//! * [`imap`]: the IMAP server: mailboxes over mail sets, local state, admission, command semantics, the IMAP4rev1 front-end
//! * [`import`]: importing messages into a mailbox (§12.5)
//! * [`keys`]: user group key, memberships, admin-encrypted and former group keys, key pairs,
//!   session-key resolution, identity keys and key verification (§7.2, §7.7, §7.8, §7.9)
//! * [`literal`]: RFC 5322 literals for IMAP clients (§12.6)
//! * [`mail`]: mailbox, mail sets, mails, details, attachments, state changes, folders, inbox rules,
//!   conversations, phishing markers, `.eml` export, drafts and sending, mailbox settings, inbox processing
//!   (§11, §12.6)
//! * [`manage`]: sessions, second factors, aliases, the primary address, account deletion, password resets, counters
//!   (§8, §11.14, §18)
//! * [`migration`]: mailbox migration from another provider, server-delegated or client-driven over IMAP,
//!   the Gmail API and Microsoft Graph (§12.4)
//! * [`mime`]: a byte-preserving MIME model, encodings and the message fingerprint
//! * [`model`]: type models, the built-in Appendix C catalogue and the server schema document (§4.1, §6.3, App. C)
//! * [`register`]: account registration and the key material of new users
//! * [`push`]: push identifier registration, SSE lines and back-off, missed notifications, alarm-notification
//!   decryption (§17)
//! * [`rest`]: the HTTP transport (headers, simple requests, `_body`, suspension, server time, size limits),
//!   persistence operations and service invocation (§3, §5, §6.1)
//! * [`rotation`]: key rotation of user, admin, team, customer and user-area groups, group key updates,
//!   recovery-code re-encryption and instance-key sharing (§7.10)
//! * [`smtp`]: the SMTP submission server, MIME normalisation, duplicate suppression and the send pipeline
//! * [`sync`]: initial sync and the event loop driving the gateway's IMAP state (§9)
//! * [`templates`]: template groups, e-mail templates and the knowledge base (§16.1)
//! * [`tls`]: the listener certificate and TLS configuration

pub mod account;
pub mod auth;
pub mod billing;
pub mod blob;
pub mod calendar;
pub mod clients;
pub mod config;
pub mod contacts;
pub mod crypto;
mod dates;
pub mod drive;
pub mod encoding;
pub mod entities;
pub mod entity;
pub mod events;
pub mod gateway;
pub mod groups;
mod error;
pub mod ids;
pub mod imap;
pub mod import;
pub mod keys;
pub mod literal;
pub mod mail;
pub mod manage;
pub mod migration;
pub mod mime;
pub mod model;
pub mod push;
pub mod register;
pub mod rest;
pub mod rotation;
pub mod smtp;
pub mod sync;
pub mod templates;
pub mod tls;

pub use error::{Error, ErrorAction, Result, StatusError, StatusKind};
