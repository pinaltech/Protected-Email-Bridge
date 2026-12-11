//! The anti-abuse challenge payload (§16.4.2). Device information is
//! personal data: it is only sent with anonymous-session, login and
//! sign-up requests and MUST NOT be logged.

use serde::Serialize;
use serde_json::{Map, Value, json};

/// Device information of a frame.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DeviceInfo {
    #[serde(rename = "appLang")]
    pub app_lang: String,
    pub timezone: String,
    #[serde(rename = "timezoneOffset")]
    pub timezone_offset: i64,
    #[serde(rename = "deviceName")]
    pub device_name: String,
    #[serde(rename = "deviceBrand")]
    pub device_brand: String,
    #[serde(rename = "deviceCodename")]
    pub device_codename: String,
    pub uuid: String,
    #[serde(rename = "regionCode")]
    pub region_code: String,
    #[serde(rename = "isJailbreak")]
    pub is_jailbreak: bool,
    #[serde(rename = "preferredContentSize")]
    pub preferred_content_size: String,
    #[serde(rename = "storageCapacity")]
    pub storage_capacity: f64,
    #[serde(rename = "isDarkmodeOn")]
    pub is_darkmode_on: bool,
    pub keyboards: Vec<String>,
}

/// Behaviour of one input field.
#[derive(Debug, Clone, Default)]
pub struct Behaviour {
    /// `username` or `recovery`.
    pub field: String,
    /// Seconds of each focus session.
    pub time: Vec<i64>,
    /// Number of taps.
    pub click: i64,
    pub copy: Vec<String>,
    pub paste: Vec<String>,
    /// Typed characters.
    pub keydown: Vec<String>,
}

/// The frame format version.
pub const FRAME_VERSION: &str = "2.2.0";

fn frame(device: &DeviceInfo, behaviour: Option<&Behaviour>) -> Value {
    let mut v = serde_json::to_value(device).unwrap_or_else(|_| json!({}));
    let m = v.as_object_mut().expect("object");
    m.insert("v".into(), json!(FRAME_VERSION));
    if let Some(b) = behaviour {
        let suffix = {
            let mut c = b.field.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        };
        m.insert("frame".into(), json!({ "name": b.field }));
        m.insert(format!("time{suffix}"), json!(b.time));
        m.insert(format!("click{suffix}"), json!(b.click));
        m.insert(format!("copy{suffix}"), json!(b.copy));
        m.insert(format!("paste{suffix}"), json!(b.paste));
        m.insert(format!("keydown{suffix}"), json!(b.keydown));
    }
    v
}

/// Build the payload: `<product>-v4-challenge-<n>` → frame. Without
/// behaviour data a single device-information frame is sent; otherwise
/// one frame per input field.
pub fn payload(product: &str, device: &DeviceInfo, behaviour: &[Behaviour]) -> Value {
    let mut m = Map::new();
    if behaviour.is_empty() {
        m.insert(format!("{product}-v4-challenge-0"), frame(device, None));
    } else {
        for (i, b) in behaviour.iter().enumerate() {
            m.insert(
                format!("{product}-v4-challenge-{i}"),
                frame(device, Some(b)),
            );
        }
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames() {
        let d = DeviceInfo {
            app_lang: "en".into(),
            ..Default::default()
        };
        let p = payload("mail", &d, &[]);
        let f = &p["mail-v4-challenge-0"];
        assert_eq!(f["v"], "2.2.0");
        assert!(f.get("frame").is_none() && f.get("timeUsername").is_none());
        let b = Behaviour {
            field: "username".into(),
            time: vec![3, 1],
            click: 2,
            keydown: vec!["a".into()],
            ..Default::default()
        };
        let r = Behaviour {
            field: "recovery".into(),
            ..Default::default()
        };
        let p = payload("mail", &d, &[b, r]);
        assert_eq!(p["mail-v4-challenge-0"]["frame"]["name"], "username");
        assert_eq!(p["mail-v4-challenge-0"]["timeUsername"], json!([3, 1]));
        assert_eq!(p["mail-v4-challenge-0"]["clickUsername"], 2);
        assert_eq!(p["mail-v4-challenge-1"]["frame"]["name"], "recovery");
        assert!(p["mail-v4-challenge-1"].get("keydownRecovery").is_some());
    }
}
