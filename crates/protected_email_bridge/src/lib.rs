//! # protected_email_bridge
//!
//! A library implementation of the *Local Encrypted-Mail Gateway* functional
//! specification (`SPECIFICATION_PROTECTED.md`). It bridges an end-to-end encrypted
//! mail Service (reached through its HTTPS/JSON API) to standard mail
//! clients:
//!
//! * [`api`] — the authenticated API client: transport, retries, token
//!   refresh, connectivity, every endpoint of §8 and the data model of §7.
//! * [`srp`] / [`auth`] — SRP-6a login, second factors, human verification,
//!   session lifecycle (§5).
//! * [`keys`] / [`crypto`] — key salts, salted passphrases, key ring
//!   unlocking and the OpenPGP lifecycle (§6, §9).
//! * [`literal`] — RFC 5322 literal synthesis from Service messages (§11.8).
//! * [`imap`] — the IMAP mailbox model, local state and command-to-API
//!   mapping (§11).
//! * [`sync`] — initial synchronisation and the event loop (§12).
//! * [`smtp`] — the SMTP submission server and pipeline (§13).
//! * [`account`] — gateway passwords, address modes and persisted state (§10).
//! * [`push`] — the mobile push-notification client profile (§14).
//! * [`mobile`] — the mobile calendar, contacts and event-synchronisation
//!   profile (§15), the mobile mail client profile (§16) and the optional
//!   organisation endpoints (Appendix D).
//! * [`manage`] — the account, key and mail-management client profile:
//!   scopes and re-authentication, the change-notification channel,
//!   account security and recovery, key management with signed key lists,
//!   Key Transparency, filters, forwarding, session extensions and forks,
//!   device-bound sessions, delegated access, organisation membership,
//!   billing and more (§17), and organisation administration
//!   (Appendix D).
//! * [`pass`] — the password-manager client profile: vaults, folders,
//!   items, sharing, synchronisation, files, secure links, aliases,
//!   monitoring and access tokens (§18).
//! * [`calendar`] — the calendar client profile: calendars, members,
//!   settings and keys, the event part model and its cryptography,
//!   recurrence, the batched synchronisation endpoint, editing semantics,
//!   alarms, iTIP invitations, sharing, public links, subscribed and holiday
//!   calendars, availability, import and export, booking pages, video
//!   conferencing and the calendar change logs (§19).
//! * [`drive`] — the file-storage client profile: volumes, shares and the
//!   node key tree, encrypted names, hash keys and lookup hashes, folders,
//!   rename, move, copy and trash, draft-based block upload with verifier
//!   tokens and signed manifests, verified download, revisions, sharing
//!   with users and external invitations, password-protected public links
//!   with SRP, bookmarks, devices, photos and albums, document nodes, the
//!   per-volume change feed, settings and maintenance (§20).
//! * [`meet`] — the video-meeting client profile: meeting records and
//!   their link-derived secrets, creating and managing meetings, joining
//!   with the link grant, the MLS group and its coordination service,
//!   group-keyed media, in-meeting messages and the whiteboard, chat
//!   attachments, moderation, the meeting change log and the calendar and
//!   booking integration (§21).
//! * [`assistant`] — the AI assistant client profile: requests encrypted to
//!   the model backend, their event stream, tools, resumable jobs, the
//!   encrypted storage of conversations, dictation, usage and the developer
//!   API (§22).
//! * [`translate`] — the translation client profile over it: usage labels,
//!   text, image and document requests, checked answers and refinements
//!   (§23).
//! * [`keyops`] — key-level OpenPGP operations shared by both (key
//!   versions, fingerprints, reformatting, v6 keys, forwardee keys).

pub mod account;
pub mod api;
pub mod assistant;
pub mod auth;
pub mod calendar;
pub mod config;
pub mod crypto;
mod dates;
pub mod drive;
pub mod error;
pub mod fingerprint;
pub mod gateway;
pub mod imap;
pub mod import;
pub mod keyops;
pub mod keys;
pub mod lenient;
pub mod literal;
pub mod manage;
pub mod meet;
pub mod mime;
pub mod mobile;
pub mod pass;
pub mod push;
pub mod smtp;
pub mod srp;
pub mod sync;
pub mod tls;
pub mod translate;
pub mod util;

pub use error::{Error, Result};
