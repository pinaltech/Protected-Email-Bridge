//! Dictation (§22.11, §23.5.5): encrypted audio out, encrypted text back,
//! over a WebSocket.

use std::collections::BTreeMap;

use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use super::AssistantClient;
use super::crypt::RequestKey;
use crate::api::observe::Watch;
use crate::api::websocket::{self, Socket};
use crate::config::limits::assistant as limits;
use crate::error::{Error, Result};

/// Languages that can be named; without one it is detected.
pub const LANGUAGES: [&str; 30] = [
    "zh", "en", "yue", "ar", "de", "fr", "es", "pt", "id", "it", "ko", "ru", "th", "vi", "ja", "tr", "hi", "ms", "nl",
    "sv", "da", "fi", "pl", "cs", "fil", "fa", "el", "hu", "mk", "ro",
];

const MESSAGE_MAX: usize = 1024 * 1024;

/// The whole text of each segment so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Transcript(BTreeMap<i64, String>);

impl Transcript {
    pub fn text(&self) -> String {
        self.0.values().map(String::as_str).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ")
    }

    /// Take a server message; `true` when the text changed. Segments that
    /// arrive unencrypted, or do not decrypt, are ignored.
    fn take(&mut self, v: &Value, k: &RequestKey) -> bool {
        if v["type"] != "transcription.segment" || v["encrypted"] != true {
            return false;
        }
        let (Some(id), Some(text)) = (v["segment_id"].as_i64(), v["text"].as_str()) else { return false };
        match k.open_text(text) {
            Ok(t) => self.0.insert(id, t.clone()) != Some(t),
            Err(_) => false,
        }
    }
}

/// Whether samples count as silence, which SHOULD NOT be sent: stop 2 s after
/// the level falls below this, with a commit at the start of the pause.
pub fn is_silent(samples: &[i16]) -> bool {
    let sum: f32 = samples.iter().map(|s| (f32::from(*s) / 32768.0).powi(2)).sum();
    samples.is_empty() || (sum / samples.len() as f32).sqrt() < limits::DICTATION_SILENCE_RMS
}

/// A running dictation. Release the microphone when it ends.
pub struct Dictation {
    socket: Socket,
    key: RequestKey,
    transcript: Transcript,
}

impl AssistantClient {
    /// Start a dictation on `host`: [`AssistantConfig::realtime_host`] or, for
    /// the translation client, `translate_realtime_host`. Nothing is ever sent
    /// unencrypted.
    ///
    /// [`AssistantConfig::realtime_host`]: crate::config::AssistantConfig::realtime_host
    pub async fn dictate(&self, host: &str, language: Option<&str>) -> Result<Dictation> {
        if language.is_some_and(|l| !LANGUAGES.contains(&l)) {
            return Err(Error::Invalid("dictation does not know this language".into()));
        }
        let key = self.request_key()?;
        let base = if cfg!(test) && host.starts_with("http://") { host.to_string() } else { format!("https://{host}") };
        let url = format!("{base}/api/ai/v1/realtime");
        let http = websocket::client_builder(&self.api, &base)
            .http1_only()
            .connect_timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(websocket::network)?;
        let mut r = http.get(&url);
        // The session is identified by its cookies alone.
        if let Some(c) = self.api.cookies_for(&url) {
            r = r.header(reqwest::header::COOKIE, c);
        }
        let watch = self.api.connection_observer().map(|o| Watch::new(o, false));
        let mut d = Dictation {
            socket: websocket::upgrade(r, watch.as_ref(), MESSAGE_MAX, |_| ()).await?,
            key,
            transcript: Transcript::default(),
        };
        let mut open = json!({ "type": "session.update", "lumo": {
            "request_key": d.key.wrapped(), "request_id": d.key.id(), "encrypted": true } });
        if let Some(l) = language {
            open["session"] = json!({ "input_audio_transcription": { "language": l } });
        }
        d.send(open).await?;
        Ok(d)
    }
}

impl Dictation {
    async fn send(&mut self, v: Value) -> Result<()> {
        self.socket.send(Message::Text(v.to_string().into())).await.map_err(|e| Error::Network(e.to_string()))
    }

    /// Send mono samples at **16 000 Hz**: the backend does not resample, and
    /// another rate gives an empty transcript.
    pub async fn audio(&mut self, samples: &[i16]) -> Result<()> {
        let pcm: Vec<u8> = samples.iter().flat_map(|s| s.to_le_bytes()).collect();
        let data = self.key.seal(&pcm)?;
        self.send(json!({ "type": "input_audio_buffer.append",
            "audio": { "format": "wav", "data": data, "encrypted": true } }))
            .await
    }

    /// Have what was sent transcribed: about once a second, and at the start
    /// of a pause. `last` ends the dictation; then read the rest of the text.
    pub async fn commit(&mut self, last: bool) -> Result<()> {
        self.send(json!({ "type": "input_audio_buffer.commit", "final": last })).await
    }

    /// Wait until the text changes and return it whole; `None` at the end.
    /// Safe to cancel, so it can be raced with recording.
    pub async fn next(&mut self) -> Option<Result<String>> {
        while let Some(m) = self.socket.next().await {
            let text = match m {
                Ok(Message::Text(t)) => t,
                Ok(Message::Close(_)) => return None,
                Ok(_) => continue,
                Err(e) => return Some(Err(Error::Network(e.to_string()))),
            };
            let v: Value = serde_json::from_str(text.as_str()).unwrap_or_default();
            if v["type"] == "error" {
                let message = v["message"].as_str().unwrap_or("the dictation failed");
                let idle = message.to_lowercase().contains("inactiv");
                return (!idle).then(|| Err(Error::Other(message.into())));
            }
            if self.transcript.take(&v, &self.key) {
                return Some(Ok(self.transcript.text()));
            }
        }
        None
    }

    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    pub async fn close(mut self) {
        let _ = self.socket.close(None).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::stream::tests::{key, respond};
    use super::*;

    #[test]
    fn segments_replace_each_other() {
        let k = key();
        let mut t = Transcript::default();
        let segment = |id: i64, text: &str| json!({"type": "transcription.segment", "segment_id": id,
            "text": respond(&k, text), "encrypted": true});
        assert!(t.take(&segment(2, "world"), &k) && t.take(&segment(1, "hel"), &k) && t.take(&segment(1, "hello"), &k));
        assert!(!t.take(&segment(1, "hello"), &k), "unchanged");
        let clear = json!({"type": "transcription.segment", "segment_id": 1, "text": "forged"});
        assert!(!t.take(&clear, &k));
        assert_eq!(t.text(), "hello world");
        assert!(is_silent(&[0; 100]) && is_silent(&[]) && !is_silent(&[3000, -3000]));
    }

    #[tokio::test]
    async fn over_a_socket() {
        let (cfg, ring) = super::super::crypt::tests::backend();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            let mut read = async || {
                let m = ws.next().await.unwrap().unwrap();
                serde_json::from_str::<Value>(m.to_text().unwrap()).unwrap()
            };
            let (open, audio, commit) = (read().await, read().await, read().await);
            assert_eq!(open["session"]["input_audio_transcription"]["language"], "fr");
            let raw = ring.decrypt(&crate::util::b64_decode(open["lumo"]["request_key"].as_str().unwrap()).unwrap()).unwrap();
            let k = RequestKey::restore(
                zeroize::Zeroizing::new(raw.data.try_into().unwrap()), open["lumo"]["request_id"].as_str().unwrap(), "");
            let aad = format!("lumo.request.{}.turn", k.id());
            let data = crate::util::b64_decode(audio["audio"]["data"].as_str().unwrap()).unwrap();
            let pcm = super::super::crypt::open(&k.export(), &data, aad.as_bytes()).unwrap();
            assert_eq!(pcm, [1, 0, 0xff, 0xff]);
            assert_eq!(commit["final"], true);
            let s = json!({"type": "transcription.segment", "segment_id": 0, "text": respond(&k, "bonjour"), "encrypted": true});
            ws.send(Message::Text(s.to_string().into())).await.unwrap();
            ws.send(Message::Text(r#"{"type":"error","message":"closed for inactivity"}"#.into())).await.unwrap();
        });
        let api = crate::push::test_support::client(&base).await;
        let c = AssistantClient::new(api, Arc::new(cfg));
        assert!(c.dictate(&base, Some("xx")).await.is_err());
        let mut d = c.dictate(&base, Some("fr")).await.unwrap();
        d.audio(&[1, -1]).await.unwrap();
        d.commit(true).await.unwrap();
        assert_eq!(d.next().await.unwrap().unwrap(), "bonjour");
        assert!(d.next().await.is_none());
        server.await.unwrap();
    }
}
