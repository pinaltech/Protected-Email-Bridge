//! Extended attributes (§20.4.7): building, and parsing with the
//! tolerance rules (wrong-typed members ignored, invalid JSON ignored,
//! non-positive block sizes ignored, historical unordered block sizes).

use chrono::{DateTime, FixedOffset, SecondsFormat, TimeZone, Utc};
use serde_json::{Map, Value, json};

use crate::config::limits::drive as limits;

/// `Media`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Media {
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub duration: Option<f64>,
}

/// `Location`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Location {
    pub latitude: f64,
    pub longitude: f64,
}

/// `Camera.SubjectCoordinates`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubjectCoordinates {
    pub top: i64,
    pub left: i64,
    pub bottom: i64,
    pub right: i64,
}

impl SubjectCoordinates {
    /// A point (x, y).
    pub fn point(x: i64, y: i64) -> Self {
        Self {
            top: y,
            bottom: y,
            left: x,
            right: x,
        }
    }
    /// A circle (x, y, d): a square of half-side ⌊d/2⌋.
    pub fn circle(x: i64, y: i64, d: i64) -> Self {
        let h = d.div_euclid(2);
        Self {
            top: y - h,
            bottom: y + h,
            left: x - h,
            right: x + h,
        }
    }
    /// A rectangle (x, y, w, h) centred on (x, y): half-sides ⌊w/2⌋, ⌊h/2⌋.
    pub fn rectangle(x: i64, y: i64, w: i64, h: i64) -> Self {
        let (hw, hh) = (w.div_euclid(2), h.div_euclid(2));
        Self {
            top: y - hh,
            bottom: y + hh,
            left: x - hw,
            right: x + hw,
        }
    }
}

/// `Camera`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Camera {
    /// ISO 8601, with the source offset if known (§20.4.7).
    pub capture_time: Option<String>,
    pub device: Option<String>,
    pub orientation: Option<i64>,
    pub subject_coordinates: Option<SubjectCoordinates>,
}

/// Parsed (or to-be-written) extended attributes. Every member is a claim
/// by the uploader.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct XAttr {
    /// `Common.ModificationTime` as Unix seconds.
    pub modification_time: Option<i64>,
    /// The UTC offset `ModificationTime` keeps, in seconds east; `None` for
    /// the form with `Z`. For an upload set it in `UploadParams::extra`.
    pub modification_offset: Option<i32>,
    /// `Common.Size`.
    pub size: Option<u64>,
    /// `Common.BlockSizes`, in index order (None when ignored).
    pub block_sizes: Option<Vec<u64>>,
    /// `Common.Digests.SHA1`, lower-case hex.
    pub sha1: Option<String>,
    pub media: Option<Media>,
    pub location: Option<Location>,
    pub camera: Option<Camera>,
    /// Other top-level members (platform-specific), preserved.
    pub extra: Map<String, Value>,
}

/// Format Unix seconds as `2025-03-01T10:20:30.000Z`.
pub fn iso_utc(ts: i64) -> Option<String> {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|d| d.to_rfc3339_opts(SecondsFormat::Millis, true))
}

/// The largest UTC offset of a modification time: 14 h.
const MAX_OFFSET_SECS: i32 = 14 * 3600;

/// Format a modification time (§20.4.7), with the UTC offset if one of
/// whole minutes is known. `None` for a time that cannot be written.
fn format_modification_time(ts: i64, offset: Option<i32>) -> Option<String> {
    let utc = Utc.timestamp_opt(ts, 0).single()?;
    let s = match offset {
        Some(o) if o % 60 == 0 && o.abs() <= MAX_OFFSET_SECS => {
            utc.with_timezone(&FixedOffset::east_opt(o)?).to_rfc3339_opts(SecondsFormat::Secs, false)
        }
        _ => iso_utc(ts)?,
    };
    // Years beyond four digits have another form.
    parse_modification_time(&s).map(|_| s)
}

/// Read a modification time → (Unix seconds, UTC offset unless `Z`).
/// Anything but the two forms of §20.4.7 is invalid.
fn parse_modification_time(s: &str) -> Option<(i64, Option<i32>)> {
    let (date, rest) = s.split_at_checked(19)?;
    let digits = |i: usize| !matches!(i, 4 | 7 | 10 | 13 | 16);
    let shape = date.bytes().enumerate().all(|(i, b)| b.is_ascii_digit() == digits(i)) && date.as_bytes()[10] == b'T';
    let zone = match rest.strip_prefix('.') {
        Some(f) => {
            let n = f.bytes().take_while(u8::is_ascii_digit).count();
            (1..=7).contains(&n).then(|| &f[n..])?
        }
        None => rest,
    };
    let d = DateTime::parse_from_rfc3339(s).ok()?;
    let offset = d.offset().local_minus_utc();
    if !shape || (zone != "Z" && zone.len() != 6) || offset.abs() > MAX_OFFSET_SECS {
        return None;
    }
    Some((d.timestamp(), (zone != "Z").then_some(offset)))
}

impl XAttr {
    /// The XAttr of a folder (§20.4.7).
    pub fn folder(modification_time: Option<i64>) -> Self {
        Self {
            modification_time,
            ..Default::default()
        }
    }

    /// Serialise. `Common` is always present; platform-specific members
    /// are never placed in it.
    pub fn to_json(&self) -> Value {
        let mut common = Map::new();
        if let Some(t) = self.modification_time.and_then(|t| format_modification_time(t, self.modification_offset)) {
            common.insert("ModificationTime".into(), Value::String(t));
        }
        if let Some(s) = self.size {
            common.insert("Size".into(), json!(s));
        }
        if let Some(b) = &self.block_sizes {
            common.insert("BlockSizes".into(), json!(b));
        }
        if let Some(h) = &self.sha1 {
            common.insert("Digests".into(), json!({ "SHA1": h }));
        }
        let mut out = self.extra.clone();
        out.insert("Common".into(), Value::Object(common));
        if let Some(m) = &self.media {
            let mut o = Map::new();
            if let Some(w) = m.width {
                o.insert("Width".into(), json!(w));
            }
            if let Some(h) = m.height {
                o.insert("Height".into(), json!(h));
            }
            if let Some(d) = m.duration {
                o.insert("Duration".into(), json!(d));
            }
            out.insert("Media".into(), Value::Object(o));
        }
        if let Some(l) = &self.location {
            out.insert(
                "Location".into(),
                json!({ "Latitude": l.latitude, "Longitude": l.longitude }),
            );
        }
        if let Some(c) = &self.camera {
            let mut o = Map::new();
            if let Some(t) = &c.capture_time {
                o.insert("CaptureTime".into(), json!(t));
            }
            if let Some(d) = &c.device {
                o.insert("Device".into(), json!(d));
            }
            if let Some(r) = c.orientation {
                o.insert("Orientation".into(), json!(r));
            }
            if let Some(s) = c.subject_coordinates {
                o.insert(
                    "SubjectCoordinates".into(),
                    json!({ "Top": s.top, "Left": s.left, "Bottom": s.bottom, "Right": s.right }),
                );
            }
            out.insert("Camera".into(), Value::Object(o));
        }
        Value::Object(out)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.to_json()).unwrap_or_default()
    }

    /// Parse with the reader rules of §20.4.7. Invalid JSON yields `None`
    /// (the file remains usable). `created` is the node's creation time,
    /// used for the historical block-size ordering rule.
    pub fn parse(data: &[u8], created: Option<i64>) -> Option<Self> {
        let v: Value = serde_json::from_slice(data).ok()?;
        let obj = v.as_object()?;
        let mut x = XAttr::default();
        if let Some(c) = obj.get("Common").and_then(Value::as_object) {
            if let Some((t, offset)) = c.get("ModificationTime").and_then(Value::as_str).and_then(parse_modification_time) {
                (x.modification_time, x.modification_offset) = (Some(t), offset);
            }
            x.size = c.get("Size").and_then(Value::as_u64);
            x.block_sizes = c.get("BlockSizes").and_then(Value::as_array).and_then(|a| {
                let mut out = Vec::with_capacity(a.len());
                for e in a {
                    match e.as_i64() {
                        Some(n) if n > 0 => out.push(n as u64),
                        _ => return None,
                    }
                }
                if created.is_some_and(|t| t < limits::UNORDERED_BLOCK_SIZES_BEFORE) {
                    out.sort_by(|a, b| b.cmp(a));
                }
                Some(out)
            });
            x.sha1 = c
                .get("Digests")
                .and_then(Value::as_object)
                .and_then(|d| d.get("SHA1"))
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
        }
        if let Some(m) = obj.get("Media").and_then(Value::as_object) {
            x.media = Some(Media {
                width: m.get("Width").and_then(Value::as_i64),
                height: m.get("Height").and_then(Value::as_i64),
                duration: m.get("Duration").and_then(Value::as_f64),
            });
        }
        if let Some(l) = obj.get("Location").and_then(Value::as_object)
            && let (Some(lat), Some(lon)) = (
                l.get("Latitude").and_then(Value::as_f64),
                l.get("Longitude").and_then(Value::as_f64),
            )
        {
            x.location = Some(Location {
                latitude: lat,
                longitude: lon,
            });
        }
        if let Some(c) = obj.get("Camera").and_then(Value::as_object) {
            let sc = c
                .get("SubjectCoordinates")
                .and_then(Value::as_object)
                .and_then(|s| {
                    Some(SubjectCoordinates {
                        top: s.get("Top")?.as_i64()?,
                        left: s.get("Left")?.as_i64()?,
                        bottom: s.get("Bottom")?.as_i64()?,
                        right: s.get("Right")?.as_i64()?,
                    })
                });
            x.camera = Some(Camera {
                capture_time: c
                    .get("CaptureTime")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                device: c.get("Device").and_then(Value::as_str).map(str::to_string),
                orientation: c.get("Orientation").and_then(Value::as_i64),
                subject_coordinates: sc,
            });
        }
        for (k, val) in obj {
            if !matches!(k.as_str(), "Common" | "Media" | "Location" | "Camera") {
                x.extra.insert(k.clone(), val.clone());
            }
        }
        Some(x)
    }

    /// The start offset of each block for random access (§20.13.5): from
    /// `BlockSizes` when known, else assuming 4 MiB blocks.
    pub fn block_offset(&self, index: usize) -> u64 {
        match &self.block_sizes {
            Some(b) => b.iter().take(index.saturating_sub(1)).sum(),
            None => (index.saturating_sub(1) * limits::BLOCK_SIZE) as u64,
        }
    }
}

/// The plaintext block sizes of a file of `size` octets: 4 MiB blocks, the
/// last one shorter; an empty file has none.
pub fn block_sizes(size: u64) -> Vec<u64> {
    let bs = limits::BLOCK_SIZE as u64;
    let mut out = Vec::new();
    let mut rest = size;
    while rest > 0 {
        let n = rest.min(bs);
        out.push(n);
        rest -= n;
    }
    out
}

/// `IntendedUploadSize`: the size rounded down to 100 000 octets when
/// greater than 100 000, else null (§20.12.2).
pub fn intended_upload_size(size: Option<u64>) -> Option<u64> {
    let p = limits::UPLOAD_SIZE_PRECISION;
    size.filter(|s| *s > p).map(|s| s / p * p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tolerance() {
        let x = XAttr {
            modification_time: Some(1_740_824_430),
            size: Some(10_485_765),
            block_sizes: Some(block_sizes(10_485_765)),
            sha1: Some("ab".repeat(20)),
            ..Default::default()
        };
        let j = x.to_json();
        assert_eq!(j["Common"]["ModificationTime"], "2025-03-01T10:20:30.000Z");
        let p = XAttr::parse(&x.to_bytes(), Some(1_800_000_000)).unwrap();
        assert_eq!(p, x);
        assert!(XAttr::parse(b"not json", None).is_none());
        // Wrong types are ignored member by member.
        let p = XAttr::parse(br#"{"Common":{"Size":"x","BlockSizes":[1,0]}}"#, None).unwrap();
        assert_eq!(p.size, None);
        assert_eq!(p.block_sizes, None);
        // Historical unordered block sizes are sorted descending.
        let p = XAttr::parse(
            br#"{"Common":{"BlockSizes":[5,4194304]}}"#,
            Some(1_600_000_000),
        )
        .unwrap();
        assert_eq!(p.block_sizes, Some(vec![4_194_304, 5]));
        assert_eq!(p.block_offset(2), 4_194_304);
    }

    #[test]
    fn subject_coordinates() {
        assert_eq!(
            SubjectCoordinates::circle(100, 50, 21),
            SubjectCoordinates {
                top: 40,
                bottom: 60,
                left: 90,
                right: 110
            }
        );
        assert_eq!(
            SubjectCoordinates::rectangle(10, 10, 4, 6),
            SubjectCoordinates {
                top: 7,
                bottom: 13,
                left: 8,
                right: 12
            }
        );
    }

    #[test]
    fn modification_times() {
        let read = |s: &str| XAttr::parse(json!({"Common": {"ModificationTime": s, "Size": 1}}).to_string().as_bytes(), None).unwrap();
        let x = read("2026-10-21T09:55:00+08:00");
        assert_eq!((x.modification_time, x.modification_offset), (Some(1_792_547_700), Some(8 * 3600)));
        assert_eq!(x.to_json()["Common"]["ModificationTime"], "2026-10-21T09:55:00+08:00");
        let x = read("2026-10-21T01:55:00.1234567Z");
        assert_eq!((x.modification_time, x.modification_offset), (Some(1_792_547_700), None));
        assert_eq!(x.to_json()["Common"]["ModificationTime"], "2026-10-21T01:55:00.000Z");
        for ok in ["2026-10-21T09:55:00-14:00", "2026-10-21T09:55:00.5+00:00"] {
            assert!(read(ok).modification_offset.is_some(), "{ok}");
        }
        for bad in [
            "", "2026-10-21", "2026-10-21T09:55Z", "2026-10-21 09:55:00Z", "2026-10-21t09:55:00z", "2026-10-21T09:55:00",
            "2026-10-21T09:55:00.12345678Z", "2026-10-21T09:55:00.Z", "2026-10-21T09:55:00+14:01", "2026-10-21T09:55:00+0800",
            "2026-13-21T09:55:00Z", "+12026-10-21T09:55:00Z", "2026-10-21T09:55:0\u{e9}Z",
        ] {
            let x = read(bad);
            assert_eq!((x.modification_time, x.size), (None, Some(1)), "{bad}");
        }
        let write = |t, offset| XAttr { modification_time: Some(t), modification_offset: offset, ..Default::default() }.to_json()["Common"]["ModificationTime"].clone();
        assert_eq!(write(0, Some(-90 * 60)), "1969-12-31T22:30:00-01:30");
        assert_eq!(write(0, Some(15 * 3600)), "1970-01-01T00:00:00.000Z");
        assert_eq!(write(i64::MAX, None), Value::Null);
        assert_eq!(write(400_000_000_000, None), Value::Null);
    }
}
