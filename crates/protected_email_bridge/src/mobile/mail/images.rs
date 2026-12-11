//! The image proxy, tracker lookup (§16.9.7) and sender logos (§16.9.8).

use std::collections::BTreeMap;

use super::api as mapi;
use super::model::*;
use crate::config::limits::mobile as limits;
use crate::error::{Error, Result};
use crate::mobile::session::MobileSession;

/// The proxied form of a URL: `http` is upgraded to `https`.
pub fn proxied_url(url: &str) -> String {
    let t = url.trim();
    if t.len() >= 7 && t[..7].eq_ignore_ascii_case("http://") {
        format!("https://{}", &t[7..])
    } else {
        t.to_string()
    }
}

/// Fetch a remote resource through the Service proxy
/// (`GET /core/v4/images?Url=…&DryRun=0`). An empty body means the
/// resource could not be fetched.
pub async fn fetch_via_proxy(session: &MobileSession, url: &str) -> Result<mapi::ProxiedImage> {
    let img = mapi::proxy_image(&session.api, &proxied_url(url), false).await?;
    if img.data.is_empty() {
        return Err(Error::NotFound(
            "the proxy could not fetch the resource".into(),
        ));
    }
    Ok(img)
}

/// Whether remote resources are to be fetched through the proxy
/// (`ImageProxy` bit value 2).
pub fn proxy_enabled(session: &MobileSession) -> bool {
    session.mail_settings().image_proxy_enabled()
}

/// Tracker lookup for the remote URLs of a message (`DryRun=1`): URL →
/// provider for every URL the Service identifies as a tracker. As in the
/// reference profile, the lookup runs only with the proxy enabled, and the
/// result is cached per message for 3 days.
pub async fn tracker_lookup(
    session: &MobileSession,
    message_id: &str,
    urls: &[String],
) -> Result<BTreeMap<String, String>> {
    let now = session.now();
    if let Some(r) = session
        .replica
        .read(|s| s.mail.trackers.get(message_id).cloned())
        && now - r.checked_at < limits::TRACKER_RECHECK.as_secs() as i64
    {
        return Ok(r.trackers);
    }
    if !proxy_enabled(session) {
        return Ok(BTreeMap::new());
    }
    let mut trackers = BTreeMap::new();
    for u in urls {
        let img = mapi::proxy_image(&session.api, &proxied_url(u), true).await?;
        if let Some(p) = img.tracker_provider {
            trackers.insert(u.clone(), p);
        }
    }
    let result = TrackerResult {
        checked_at: now,
        trackers: trackers.clone(),
    };
    session.replica.transaction(|s| {
        s.mail
            .trackers
            .insert(message_id.to_string(), result.clone());
        Ok(())
    })?;
    Ok(trackers)
}

/// Whether a logo is expected to be requested for `sender`
/// (`DisplaySenderImage` set and `HideSenderImages` not set).
pub fn logo_expected(sender: &Sender, settings: &MailSettings) -> bool {
    sender.display_sender_image && !settings.hide_sender_images
}

/// `GET /core/v4/images/logo` for a sender, passing its `BimiSelector`.
pub async fn sender_logo(session: &MobileSession, sender: &Sender, dark: bool) -> Result<Vec<u8>> {
    let r = mapi::LogoRequest {
        address: Some(sender.address.clone()),
        bimi_selector: sender.bimi_selector.clone(),
        dark,
        ..Default::default()
    };
    mapi::sender_logo(&session.api, &r).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls_and_logos() {
        assert_eq!(proxied_url("HTTP://x.org/a.png"), "https://x.org/a.png");
        assert_eq!(proxied_url("https://x.org/a.png"), "https://x.org/a.png");
        let s = Sender {
            display_sender_image: true,
            ..Default::default()
        };
        let mut st = MailSettings::default();
        assert!(logo_expected(&s, &st));
        st.hide_sender_images = true;
        assert!(!logo_expected(&s, &st));
    }
}
