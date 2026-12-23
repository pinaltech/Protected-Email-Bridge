//! Dashboard widgets of the organisation (§D.13), for its owner.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::error::{Error, Result};
use crate::mobile::get_json;
use crate::mobile::wire::{flex_bool, flex_i64, null_string};

/// A dashboard widget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Widget {
    ActiveUsers,
    SeatUtilisation,
    PhishingAttempts,
    ThreatsBlocked,
}

impl Widget {
    fn path(self) -> &'static str {
        match self {
            Self::ActiveUsers => "/console/v1/widgets/active_users",
            Self::SeatUtilisation => "/console/v1/widgets/seat_utilisation",
            Self::PhishingAttempts => "/console/v1/inbox/widgets/phishing_attempts",
            Self::ThreatsBlocked => "/console/v1/vpn/widgets/threats_blocked",
        }
    }
}

/// The size of a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Day,
    Week,
    Month,
}

impl Resolution {
    fn name(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }

    /// Length in days (a month counts 30) and the most buckets of a query.
    fn limits(self) -> (i64, i64) {
        match self {
            Self::Day => (1, 90),
            Self::Week => (7, 52),
            Self::Month => (30, 24),
        }
    }
}

/// The period of a widget: `from` and `to` are starts of a bucket in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub resolution: Resolution,
}

impl Period {
    fn request(&self, path: String, compare: bool) -> Result<Request> {
        let (days, max) = self.resolution.limits();
        let max = if compare { max / 2 } else { max };
        let length = (self.to - self.from).num_seconds();
        if length < 0 || length > max * days * 86_400 {
            return Err(Error::Invalid(format!("a widget covers at most {max} buckets")));
        }
        let iso = |t: DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Secs, true);
        Ok(Request::get(path)
            .query("From", iso(self.from))
            .query("To", iso(self.to))
            .query("Resolution", self.resolution.name()))
    }
}

/// A widget's content.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WidgetData {
    #[serde(default, deserialize_with = "null_string")]
    pub widget: String,
    /// The product, for widgets of one.
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default, deserialize_with = "null_string")]
    pub resolution: String,
    #[serde(default)]
    pub period: Value,
    /// `ok`, `empty`, `stale` or `error`.
    #[serde(default, deserialize_with = "null_string")]
    pub state: String,
    #[serde(default)]
    pub updated_at: Value,
    #[serde(default)]
    pub data: Option<Content>,
    #[serde(default)]
    pub comparison: Option<Comparison>,
    #[serde(default)]
    pub threshold: Option<Threshold>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Content {
    /// The figure to show large.
    #[serde(default)]
    pub hero: Option<Hero>,
    #[serde(default)]
    pub body: Body,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Hero {
    #[serde(default)]
    pub value: Option<f64>,
    #[serde(default, deserialize_with = "null_string")]
    pub label: String,
    #[serde(default, deserialize_with = "null_string")]
    pub unit: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(tag = "Type")]
pub enum Body {
    #[serde(rename = "timeSeries")]
    TimeSeries {
        #[serde(rename = "Series")]
        series: Vec<Series>,
    },
    #[serde(rename = "breakdown")]
    Breakdown {
        #[serde(rename = "Segments")]
        segments: Vec<Segment>,
        #[serde(rename = "Total", default)]
        total: Option<f64>,
    },
    /// A form this version does not know.
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Series {
    #[serde(default, deserialize_with = "null_string")]
    pub name: String,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub points: Vec<Point>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Point {
    #[serde(default)]
    pub time: Value,
    #[serde(default)]
    pub value: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Segment {
    #[serde(default, deserialize_with = "null_string")]
    pub key: String,
    #[serde(default, deserialize_with = "null_string")]
    pub label: String,
    #[serde(default)]
    pub value: Option<f64>,
    #[serde(default)]
    pub percentage: Option<f64>,
    #[serde(default)]
    pub meta: Value,
}

/// Against the period before, with `compare`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Comparison {
    #[serde(default)]
    pub previous_value: Option<f64>,
    #[serde(default)]
    pub delta: Option<f64>,
    #[serde(default)]
    pub delta_pct: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Threshold {
    #[serde(default)]
    pub value: Option<f64>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub higher_is_better: bool,
}

/// Which rows behind a widget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailsQuery {
    /// From 1.
    pub page: u32,
    /// At most 100.
    pub page_size: u32,
    pub sort_key: Option<String>,
    pub descending: bool,
}

impl Default for DetailsQuery {
    fn default() -> Self {
        Self { page: 1, page_size: 25, sort_key: None, descending: false }
    }
}

/// A column of the rows behind a widget.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Column {
    #[serde(default, deserialize_with = "null_string")]
    pub key: String,
    #[serde(default, deserialize_with = "null_string")]
    pub label: String,
}

/// One page of the rows behind a widget.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Details {
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub columns: Vec<Column>,
    /// By column key.
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub rows: Vec<Map<String, Value>>,
    #[serde(default, deserialize_with = "flex_i64")]
    pub total_rows: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub page: i64,
    #[serde(default, deserialize_with = "flex_i64")]
    pub page_size: i64,
}

/// A widget; `compare` adds the change against the period before. HTTP 404
/// means that the widget is unknown or switched off, 403 that the caller is
/// not the owner or the product not included.
pub async fn widget(api: &ApiClient, widget: Widget, period: &Period, compare: bool) -> Result<WidgetData> {
    let mut r = period.request(widget.path().into(), compare)?;
    if compare {
        r = r.query("Compare", 1);
    }
    Ok(serde_json::from_value(get_json(api, r).await?)?)
}

/// The rows behind a widget.
pub async fn details(api: &ApiClient, widget: Widget, period: &Period, q: &DetailsQuery) -> Result<Details> {
    if q.page == 0 || !(1..=100).contains(&q.page_size) {
        return Err(Error::Invalid("pages start at 1 and have 1 to 100 rows".into()));
    }
    let mut r = period
        .request(format!("{}/details", widget.path()), false)?
        .query("Page", q.page)
        .query("PageSize", q.page_size);
    if let Some(k) = &q.sort_key {
        r = r.query("SortKey", k).query("SortDirection", if q.descending { "desc" } else { "asc" });
    }
    Ok(serde_json::from_value(get_json(api, r).await?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::test_support;
    use serde_json::json;

    fn period(days: i64, resolution: Resolution) -> Period {
        let from = DateTime::from_timestamp(1_790_812_800, 0).unwrap();
        Period { from, to: from + chrono::Duration::days(days), resolution }
    }

    #[tokio::test]
    async fn widgets_and_details() {
        let stub = test_support::start(std::sync::Arc::new(|s| {
            let v = if s.path.contains("/details") {
                json!({"Code": 1000, "Columns": [{"Key": "user", "Label": "User"}], "Rows": [{"user": "a"}], "TotalRows": 1, "Page": 2, "PageSize": 25})
            } else if s.path.contains("/inbox/") {
                json!({"Code": 1000, "State": "ok", "Data": {"Hero": null, "Body": {"Type": "breakdown", "Segments": [{"Key": "k", "Value": 2, "Percentage": 50.0}], "Total": 4}}, "Threshold": {"Value": 1, "HigherIsBetter": false}})
            } else if s.path.contains("/vpn/") {
                json!({"Code": 1000, "State": "ok", "Data": {"Body": {"Type": "map", "Regions": []}}})
            } else if s.path.contains("seat") {
                json!({"Code": 1000, "State": "empty", "Source": null, "Data": null, "Comparison": null, "Threshold": null})
            } else {
                json!({"Code": 1000, "Widget": "active_users", "State": "ok", "Data": {"Hero": {"Value": 5, "Label": "l", "Unit": "u"},
                    "Body": {"Type": "timeSeries", "Series": [{"Name": "n", "Points": [{"Time": "2026-10-01T00:00:00Z", "Value": 3}]}]}},
                    "Comparison": {"PreviousValue": 4, "Delta": 1, "DeltaPct": 25}})
            };
            (200, v.to_string())
        }))
        .await;
        let api = test_support::client(&stub.base).await;
        let path = || stub.seen.lock().unwrap().last().unwrap().path.clone();
        let week = period(7, Resolution::Day);

        let w = widget(&api, Widget::ActiveUsers, &week, true).await.unwrap();
        assert_eq!(
            path(),
            "/console/v1/widgets/active_users?From=2026-10-01T00%3A00%3A00Z&To=2026-10-08T00%3A00%3A00Z&Resolution=day&Compare=1"
        );
        let data = w.data.unwrap();
        assert_eq!(data.hero.unwrap().value, Some(5.0));
        assert!(matches!(&data.body, Body::TimeSeries { series } if series[0].points[0].value == Some(3.0)));
        assert_eq!(w.comparison.unwrap().delta_pct, Some(25.0));
        let w = widget(&api, Widget::PhishingAttempts, &week, false).await.unwrap();
        assert!(matches!(w.data.unwrap().body, Body::Breakdown { segments, total: Some(4.0) } if segments[0].key == "k"));
        assert_eq!(widget(&api, Widget::ThreatsBlocked, &week, false).await.unwrap().data.unwrap().body, Body::Unknown);
        assert_eq!(widget(&api, Widget::SeatUtilisation, &week, false).await.unwrap().state, "empty");

        let q = DetailsQuery { page: 2, sort_key: Some("user".into()), descending: true, ..Default::default() };
        let d = details(&api, Widget::ThreatsBlocked, &week, &q).await.unwrap();
        assert_eq!((d.rows[0]["user"].as_str(), d.total_rows), (Some("a"), 1));
        assert!(path().starts_with("/console/v1/vpn/widgets/threats_blocked/details?"));
        assert!(path().ends_with("&Page=2&PageSize=25&SortKey=user&SortDirection=desc"));
        assert!(details(&api, Widget::ActiveUsers, &week, &DetailsQuery { page: 0, ..q }).await.is_err());
    }

    #[test]
    fn period_limits() {
        for (resolution, days) in [(Resolution::Day, 90), (Resolution::Week, 364), (Resolution::Month, 720)] {
            assert!(period(days, resolution).request(String::new(), false).is_ok());
            assert!(period(days + 1, resolution).request(String::new(), false).is_err());
            assert!(period(days, resolution).request(String::new(), true).is_err());
            assert!(period(days / 2, resolution).request(String::new(), true).is_ok());
        }
        assert!(period(-1, Resolution::Day).request(String::new(), false).is_err());
    }
}
