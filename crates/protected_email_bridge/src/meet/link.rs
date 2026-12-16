//! Meeting links and passwords (§21.5).
//!
//! The password travels only in the URL fragment and is the root of every
//! meeting secret: it MUST NOT be sent to the Service, logged or reported
//! (§22 item 79). [`MeetingLink`] therefore redacts it in `Debug`.

use std::fmt;

use zeroize::Zeroizing;

use crate::config::limits::meet as limits;
use crate::error::{Error, Result};

fn alnum(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A fresh meeting password *P*: 12 characters from `A–Z a–z 0–9`.
pub fn generate_password() -> Zeroizing<String> {
    Zeroizing::new(crate::util::random_alnum(limits::PASSWORD_CHARS))
}

/// A parsed meeting link: the public link name and the password.
#[derive(Clone, PartialEq, Eq)]
pub struct MeetingLink {
    pub link_name: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for MeetingLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeetingLink").field("link_name", &self.link_name).finish_non_exhaustive()
    }
}

impl MeetingLink {
    /// Check the exact length and character set of both parts.
    pub fn new(link_name: &str, password: &str) -> Result<Self> {
        let password = password.split('_').next().unwrap_or_default();
        if !alnum(link_name, limits::LINK_NAME_CHARS) {
            return Err(Error::Invalid("a meeting link name has 10 characters from A–Z a–z 0–9".into()));
        }
        if !alnum(password, limits::PASSWORD_CHARS) {
            return Err(Error::Invalid("a meeting password has 12 characters from A–Z a–z 0–9".into()));
        }
        Ok(Self {
            link_name: link_name.to_string(),
            password: Zeroizing::new(password.to_string()),
        })
    }

    /// Parse `<origin>/join/id-<LinkName>#pwd-<P>` (or the guest form
    /// `/guest/join/…`): split at `#`, take the last path segment after
    /// `id-` and the fragment after `pwd-`. A stored password may carry a
    /// suffix after `_`; only the part before it is *P*.
    pub fn parse(link: &str) -> Result<Self> {
        let (path, fragment) = link
            .split_once('#')
            .ok_or_else(|| Error::Invalid("a meeting link needs a #pwd- fragment".into()))?;
        let path = path.split('?').next().unwrap_or_default().trim_end_matches('/');
        let last = path.rsplit('/').next().unwrap_or_default();
        let name = last
            .strip_prefix("id-")
            .ok_or_else(|| Error::Invalid("a meeting link ends in id-<link name>".into()))?;
        let pass = fragment
            .strip_prefix("pwd-")
            .ok_or_else(|| Error::Invalid("a meeting link fragment starts with pwd-".into()))?;
        Self::new(name, pass)
    }

    /// The link on `MEET_APP_BASE_URL`.
    pub fn url(&self, meet_app_base_url: &str) -> Zeroizing<String> {
        self.url_for(meet_app_base_url, false)
    }

    /// The link form for the session: `/join/…` with an authenticated
    /// session, the guest form `/guest/join/…` without one. Both denote
    /// the same meeting.
    pub fn url_for(&self, meet_app_base_url: &str, guest: bool) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}/{}join/id-{}#pwd-{}",
            meet_app_base_url.trim_end_matches('/'),
            if guest { "guest/" } else { "" },
            self.link_name,
            self.password.as_str()
        ))
    }
}

/// Rewrite a deep link `<scheme>://<host><path><query><fragment>` to
/// `https://<host><path><query><fragment>`, accepted only when its host is
/// the host of `MEET_APP_BASE_URL` (§21.5).
pub fn from_deep_link(link: &str, scheme: &str, meet_app_base_url: &str) -> Result<String> {
    let rest = link
        .strip_prefix(scheme)
        .and_then(|r| r.strip_prefix("://"))
        .filter(|_| !scheme.is_empty())
        .ok_or_else(|| Error::Invalid("not a meeting deep link".into()))?;
    let https = format!("https://{rest}");
    let host = |u: &str| url::Url::parse(u).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    match (host(&https), host(meet_app_base_url)) {
        (Some(a), Some(b)) if a == b => Ok(https),
        _ => Err(Error::Invalid("the deep link is not on the meeting origin".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix E.31.
    #[test]
    fn appendix_e31() {
        let l = MeetingLink::parse("https://meet.example/join/id-Ab3dE5gH9k#pwd-Q7wErT9yUi0p").unwrap();
        assert_eq!((l.link_name.as_str(), l.password.as_str()), ("Ab3dE5gH9k", "Q7wErT9yUi0p"));
        assert_eq!(l.url("https://meet.example/").as_str(), "https://meet.example/join/id-Ab3dE5gH9k#pwd-Q7wErT9yUi0p");
        for bad in [
            "https://meet.example/join/id-Ab3dE5gH9k#pwd-Q7wErT9y",
            "https://meet.example/join/Ab3dE5gH9k#pwd-Q7wErT9yUi0p",
            "https://meet.example/join/id-Ab3dE5gH9!#pwd-Q7wErT9yUi0p",
        ] {
            assert!(MeetingLink::parse(bad).is_err(), "{bad}");
        }
        let g = MeetingLink::parse("https://meet.example/guest/join/id-Ab3dE5gH9k#pwd-Q7wErT9yUi0p_x").unwrap();
        assert_eq!(g, l);
        assert!(!format!("{l:?}").contains("Q7wErT9yUi0p"));
        let p = generate_password();
        assert!(MeetingLink::new("Ab3dE5gH9k", &p).is_ok());
        assert_eq!(
            l.url_for("https://meet.example", true).as_str(),
            "https://meet.example/guest/join/id-Ab3dE5gH9k#pwd-Q7wErT9yUi0p"
        );
        let d = from_deep_link("meetapp://meet.example/join/id-Ab3dE5gH9k#pwd-Q7wErT9yUi0p", "meetapp", "https://meet.example").unwrap();
        assert_eq!(MeetingLink::parse(&d).unwrap(), l);
        assert!(from_deep_link("meetapp://evil.example/join/id-Ab3dE5gH9k#pwd-Q7wErT9yUi0p", "meetapp", "https://meet.example").is_err());
    }
}
