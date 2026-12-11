//! The gateway's SMTP submission server: MIME parsing and normalisation,
//! duplicate suppression, and the pipeline from a submitted message to a sent mail.

pub mod dedup;
pub mod parse;
pub mod pipeline;
pub mod server;
