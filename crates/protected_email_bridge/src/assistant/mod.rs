//! The AI Assistant Client profile (§22).
//!
//! * [`crypt`] — request encryption to the pinned backend key (§22.4), and
//!   the AES-256-GCM form shared with the storage.
//! * [`request`] — completion requests: messages, images, targets, tools
//!   (§22.5, §22.7).
//! * [`stream`] — the event stream, decrypted and checked, collected into an
//!   [`Answer`](stream::Answer) (§22.6).
//! * [`client`] — [`AssistantClient`]: completions, titles and questions,
//!   client-tool rounds, resumable jobs, early answers (§22.5, §22.7, §22.8).
//! * [`keys`] — the master key, the keys under it and associated data
//!   (§22.9.1–§22.9.4).
//! * [`storage`] — [`AssistantStorage`]: spaces, conversations, messages,
//!   assets, settings and skills, their synchronisation and errors (§22.9.5,
//!   §22.10).
//! * [`dictation`] — speech to text over a WebSocket (§22.11).
//! * [`usage`] — models, limits, usage and credit rules (§22.12).
//! * [`developer`] — the developer API and its keys (§22.13).
//! * [`feedback`] — feedback, sent outside the encrypted channel (§22.14).
//! * [`errors`] — what a failure means and what to do (§22.15).
//! * [`mail`] — the mail writing assistant and the scam check (§17.18.6).
//!
//! The model backend decrypts requests in order to answer: they MUST NOT be
//! described as end-to-end encrypted between users (§24 item 86). Stored
//! conversations are under the user's own keys. Text from mail, files, tools
//! and the web is untrusted ([`request::delimited`]), and so is what the
//! model answers (§24 item 87).

/// `Debug` that names only the given fields: the others hold what the user
/// wrote or the model answered, which must not reach a log.
macro_rules! redacted {
    ($t:ident { $($field:ident),* $(,)? }) => {
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($t))$(.field(stringify!($field), &self.$field))*.finish_non_exhaustive()
            }
        }
    };
}
pub(crate) use redacted;

pub mod client;
pub mod crypt;
pub mod developer;
pub mod dictation;
pub mod errors;
pub mod feedback;
pub mod keys;
pub mod mail;
pub mod request;
pub mod storage;
pub mod stream;
pub mod usage;

pub use client::AssistantClient;
pub use storage::AssistantStorage;
