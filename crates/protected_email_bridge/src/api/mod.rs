//! Remote API client (§4, §8).

pub mod auth;
pub mod backoff;
pub mod client;
pub mod contacts;
pub mod core;
pub mod mail;
pub mod observe;
pub mod pinning;
mod presession;
pub mod push;
pub mod types;
pub(crate) mod websocket;

pub use client::{
    ApiClient, ClientOptions, FormPart, HumanVerification, HumanVerificationChallenge,
    HumanVerifier, LocaleProvider, Route, RouteRecovery, SessionTokens, SolvedVerification,
};
pub use observe::{ConnectionInfo, ConnectionObserver};
pub use presession::{SignInStep, SignInTrace};
pub use types::*;
