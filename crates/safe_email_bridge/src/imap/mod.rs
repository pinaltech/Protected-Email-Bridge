//! The gateway's IMAP server: mailboxes over mail sets, local state with
//! UIDs and change notifications, admission control, the command-to-API
//! mapping (`backend`), and the IMAP4rev1 front-end (`server`) with its wire
//! syntax, message structure and search.

pub mod admission;
pub mod backend;
pub mod mailbox;
pub mod search;
pub mod server;
pub mod store;
pub mod structure;
pub mod wire;
