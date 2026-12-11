//! The gateway's IMAP backend: mailboxes over mail sets, local state with
//! UIDs and change notifications, admission control, and the command-to-API
//! mapping. The IMAP wire protocol (parser and renderer) is left to a front-end.

pub mod admission;
pub mod backend;
pub mod mailbox;
pub mod store;
