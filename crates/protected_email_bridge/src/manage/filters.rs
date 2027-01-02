//! Mail filters (§17.11): the filter object and endpoints, the simple
//! model, tree construction, reading filters back, and applying filters to
//! existing mail.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::error::{Error, Result};
use crate::mobile::get_json;

/// A filter (§17.11.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Filter {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// 0 disabled, 1 enabled.
    #[serde(default)]
    pub status: i64,
    #[serde(default)]
    pub priority: i64,
    /// 1 or 2; new filters use 2.
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub simple: Option<Value>,
    #[serde(default)]
    pub tree: Option<Value>,
    #[serde(default)]
    pub sieve: String,
}

/// `{"value", "label"}`. The label is free display text: present and
/// non-empty, otherwise ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Labelled {
    pub value: String,
    pub label: String,
}

impl Labelled {
    pub fn new(value: &str) -> Self {
        Self {
            value: value.to_string(),
            label: value.to_string(),
        }
    }
}

/// One condition of the simple model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Condition {
    /// `subject`, `sender`, `recipient` or `attachments`.
    #[serde(rename = "Type")]
    pub kind: Labelled,
    /// A comparator of Appendix C.31.
    pub comparator: Labelled,
    #[serde(default)]
    pub values: Vec<String>,
}

/// `Mark` actions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Mark {
    pub read: bool,
    pub starred: bool,
}

/// A redirect action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Redirect {
    pub address: String,
    #[serde(default)]
    pub copy: bool,
}

/// Actions of the simple model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Actions {
    /// Folder or label paths, or `archive`, `inbox`, `spam`, `trash`.
    pub file_into: Vec<String>,
    pub mark: Mark,
    #[serde(default)]
    pub vacation: String,
    #[serde(default)]
    pub redirects: Vec<Redirect>,
}

/// The simple model (§17.11.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SimpleFilter {
    /// `all` or `any`.
    pub operator: Labelled,
    pub conditions: Vec<Condition>,
    pub actions: Actions,
}

/// The comparators of Appendix C.31.
pub const COMPARATORS: [&str; 5] = ["contains", "is", "starts", "ends", "matches"];

/// Split a comparator into (positive comparator, negated).
pub fn split_comparator(c: &str) -> Option<(&str, bool)> {
    let (pos, neg) = match c.strip_prefix('!') {
        Some(p) => (p, true),
        None => (c, false),
    };
    COMPARATORS.contains(&pos).then_some((pos, neg))
}

/// Validate a simple filter given as JSON (§17.11.2): `Operator`,
/// `Conditions` and `Actions` present, every condition with `Values` and a
/// known comparator, `FileInto` an array, both `Mark` members present.
pub fn validate_simple(v: &Value) -> Result<SimpleFilter> {
    let bad = |w: &str| Error::Invalid(format!("invalid simple filter: {w}"));
    let actions = v.get("Actions").ok_or_else(|| bad("no Actions"))?;
    if !actions.get("FileInto").is_some_and(Value::is_array) {
        return Err(bad("FileInto must be an array"));
    }
    let mark = actions.get("Mark").ok_or_else(|| bad("no Mark"))?;
    if mark.get("Read").is_none() || mark.get("Starred").is_none() {
        return Err(bad("Mark must have Read and Starred"));
    }
    let conds = v
        .get("Conditions")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("no Conditions"))?;
    for c in conds {
        if !c.get("Values").is_some_and(Value::is_array) {
            return Err(bad("a condition without Values"));
        }
    }
    let f: SimpleFilter = crate::lenient::from_value(v.clone()).map_err(|e| bad(&e.to_string()))?;
    if !matches!(f.operator.value.as_str(), "all" | "any") {
        return Err(bad("Operator must be all or any"));
    }
    for c in &f.conditions {
        if split_comparator(&c.comparator.value).is_none() {
            return Err(bad("unknown comparator"));
        }
        if !matches!(
            c.kind.value.as_str(),
            "subject" | "sender" | "recipient" | "attachments"
        ) {
            return Err(bad("unknown condition type"));
        }
    }
    Ok(f)
}

/// The value escaping of `starts` / `ends` (§17.11.3, Appendix E.11):
/// prefix every `*` and `?` with `\`, then double every `\`.
pub fn escape_wildcards(v: &str) -> String {
    let mut s = String::new();
    for c in v.chars() {
        if c == '*' || c == '?' {
            s.push('\\');
        }
        s.push(c);
    }
    s.replace('\\', "\\\\")
}

fn unescape_wildcards(v: &str) -> String {
    let s = v.replace("\\\\", "\\");
    s.replace("\\*", "*").replace("\\?", "?")
}

fn is_var_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.'
}

/// Whether a string contains a Sieve variable reference `${name}`.
pub fn has_variable(s: &str) -> bool {
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == '$' && b[i + 1] == '{' {
            let mut j = i + 2;
            while j < b.len() && is_var_char(b[j]) {
                j += 1;
            }
            if j > i + 2 && j < b.len() && b[j] == '}' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Variable escaping (§17.11.3): a string containing `${name}` becomes a
/// `VariableString` with each `${name}` replaced by `${dollar}{name}`;
/// other strings are unchanged.
pub fn escape_variables(s: &str) -> Value {
    if !has_variable(s) {
        return json!(s);
    }
    let b: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '$' && i + 1 < b.len() && b[i + 1] == '{' {
            let mut j = i + 2;
            while j < b.len() && is_var_char(b[j]) {
                j += 1;
            }
            if j > i + 2 && j < b.len() && b[j] == '}' {
                out.push_str("${dollar}{");
                out.extend(&b[i + 2..j]);
                out.push('}');
                i = j + 1;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    json!({"Value": out, "Type": "VariableString"})
}

fn unescape_variables(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) if o.get("Type").and_then(Value::as_str) == Some("VariableString") => {
            Some(o.get("Value")?.as_str()?.replace("${dollar}{", "${"))
        }
        _ => None,
    }
}

fn condition_values(c: &Condition) -> Vec<String> {
    let pos = split_comparator(&c.comparator.value)
        .map(|(p, _)| p)
        .unwrap_or("contains");
    c.values
        .iter()
        .map(|v| match pos {
            "starts" => format!("{}*", escape_wildcards(v)),
            "ends" => format!("*{}", escape_wildcards(v)),
            _ => v.clone(),
        })
        .collect()
}

fn test_node(c: &Condition) -> Value {
    let (pos, neg) = split_comparator(&c.comparator.value).unwrap_or(("contains", false));
    let m = match pos {
        "is" => "Is",
        "contains" => "Contains",
        _ => "Matches",
    };
    let keys: Vec<Value> = condition_values(c)
        .iter()
        .map(|v| escape_variables(v))
        .collect();
    let t = match c.kind.value.as_str() {
        "sender" | "recipient" => {
            let headers: Vec<&str> = if c.kind.value == "sender" {
                vec!["From"]
            } else {
                vec!["To", "Cc", "Bcc"]
            };
            json!({"Headers": headers, "Keys": keys, "Match": {"Type": m}, "Format": {"Type": "UnicodeCaseMap"}, "Type": "Address", "AddressPart": {"Type": "All"}})
        }
        "subject" => {
            json!({"Headers": ["Subject"], "Keys": keys, "Match": {"Type": m}, "Format": {"Type": "UnicodeCaseMap"}, "Type": "Header"})
        }
        _ => json!({"Headers": ["X-Attached"], "Type": "Exists"}),
    };
    if neg {
        json!({"Test": t, "Type": "Not"})
    } else {
        t
    }
}

fn uses_variables(f: &SimpleFilter) -> bool {
    f.conditions
        .iter()
        .flat_map(condition_values)
        .any(|v| has_variable(&v))
        || f.actions.file_into.iter().any(|v| has_variable(v))
        || has_variable(&f.actions.vacation)
}

/// Build the tree of a simple filter (§17.11.3, Appendix E.12).
/// `spam_env` is `SIEVE_SPAM_ENV`.
pub fn build_tree(f: &SimpleFilter, version: i64, spam_env: &str) -> Value {
    let mut nodes = Vec::new();
    let vacation = !f.actions.vacation.is_empty();
    if version >= 2 {
        nodes.push(json!({"List": ["include", "environment", "variables", "relational", "comparator-i;ascii-numeric", "spamtest"], "Type": "Require"}));
    }
    let mut req = vec!["fileinto", "imap4flags"];
    if vacation {
        req.push("vacation");
    }
    nodes.push(json!({"List": req, "Type": "Require"}));
    if version >= 2 {
        nodes.push(json!({"Text": "# Generated: Do not run this script on spam messages", "Type": "Comment"}));
        nodes.push(json!({
            "If": {"Tests": [
                {"Name": spam_env, "Keys": ["*"], "Format": null, "Match": {"Type": "Matches"}, "Type": "Environment"},
                {"Value": {"Value": "${1}", "Type": "VariableString"}, "Flags": [], "Format": {"Type": "ASCIINumeric"},
                 "Match": {"Comparator": "ge", "Type": "GreaterEqualsValue"}, "Type": "SpamTest"}],
                "Type": "AllOf"},
            "Then": [{"Type": "Return"}],
            "Type": "If"
        }));
        if uses_variables(f) {
            nodes.push(json!({"Name": "dollar", "Value": "$", "Flags": [], "Type": "Set"}));
        }
    }
    let kind = if f.operator.value == "any" {
        "or"
    } else {
        "and"
    };
    let mut text = format!("/**\r\n * @type {kind}");
    for c in &f.conditions {
        let comparator = if c.kind.value == "attachments" {
            let neg = split_comparator(&c.comparator.value).is_some_and(|(_, n)| n);
            if neg { "!default" } else { "default" }.to_string()
        } else {
            let (pos, neg) = split_comparator(&c.comparator.value).unwrap_or(("contains", false));
            if neg {
                format!("!{pos}")
            } else {
                pos.to_string()
            }
        };
        text.push_str(&format!("\r\n * @comparator {comparator}"));
    }
    text.push_str("\r\n */");
    nodes.push(json!({"Text": text, "Type": "Comment"}));
    let tests: Vec<Value> = f.conditions.iter().map(test_node).collect();
    let mut then = Vec::new();
    for name in &f.actions.file_into {
        then.push(json!({"Name": escape_variables(name), "Type": "FileInto"}));
    }
    let m = f.actions.mark;
    if m.read || m.starred {
        let mut flags = Vec::new();
        if m.read {
            flags.push("\\Seen");
        }
        if m.starred {
            flags.push("\\Flagged");
        }
        then.push(json!({"Flags": flags, "Type": "AddFlag"}));
        then.push(json!({"Type": "Keep"}));
    }
    if vacation {
        then.push(json!({
            "Message": escape_variables(&f.actions.vacation),
            "Args": {"MIMEType": "text/html"},
            "Type": if version >= 2 { "Vacation" } else { "Vacation\\Vacation" },
        }));
    }
    for r in &f.actions.redirects {
        then.push(json!({"Address": r.address, "Type": "Redirect"}));
    }
    nodes.push(json!({
        "If": {"Tests": tests, "Type": if f.operator.value == "any" { "AnyOf" } else { "AllOf" }},
        "Then": then,
        "Type": "If",
    }));
    Value::Array(nodes)
}

fn node_type(n: &Value) -> &str {
    n.get("Type").and_then(Value::as_str).unwrap_or_default()
}

/// Convert a tree back to the simple model, if its shape allows.
pub fn tree_to_simple(tree: &Value) -> Option<SimpleFilter> {
    let nodes = tree.as_array()?;
    let comparators: Vec<String> = nodes
        .iter()
        .filter(|n| node_type(n) == "Comment")
        .filter_map(|n| n.get("Text")?.as_str())
        .filter(|t| t.contains("@type"))
        .flat_map(|t| {
            t.lines()
                .filter_map(|l| {
                    l.trim()
                        .strip_prefix("* @comparator ")
                        .map(|c| c.trim().to_string())
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let main = nodes.iter().rev().find(|n| node_type(n) == "If")?;
    let iff = main.get("If")?;
    let op = match iff.get("Type")?.as_str()? {
        "AnyOf" => "any",
        "AllOf" => "all",
        _ => return None,
    };
    let mut conditions = Vec::new();
    for (i, t) in iff.get("Tests")?.as_array()?.iter().enumerate() {
        let (t, neg) = if node_type(t) == "Not" {
            (t.get("Test")?, true)
        } else {
            (t, false)
        };
        let kind = match node_type(t) {
            "Exists" => "attachments",
            "Header" => "subject",
            "Address" => {
                let h = t.get("Headers")?.as_array()?;
                if h.len() == 1 { "sender" } else { "recipient" }
            }
            _ => return None,
        };
        let (positive, values) = if kind == "attachments" {
            ("contains".to_string(), Vec::new())
        } else {
            let m = t.pointer("/Match/Type")?.as_str()?;
            let keys: Vec<String> = t
                .get("Keys")?
                .as_array()?
                .iter()
                .map(unescape_variables)
                .collect::<Option<_>>()?;
            let hinted = comparators
                .get(i)
                .map(|c| c.trim_start_matches('!').to_string());
            let positive = match (m, hinted.as_deref()) {
                ("Is", _) => "is",
                ("Contains", _) => "contains",
                ("Matches", Some("starts")) => "starts",
                ("Matches", Some("ends")) => "ends",
                ("Matches", _) => "matches",
                _ => return None,
            };
            let values = keys
                .iter()
                .map(|k| match positive {
                    "starts" => k.strip_suffix('*').map(unescape_wildcards),
                    "ends" => k.strip_prefix('*').map(unescape_wildcards),
                    _ => Some(k.clone()),
                })
                .collect::<Option<Vec<_>>>()?;
            (positive.to_string(), values)
        };
        let cmp = if neg {
            format!("!{positive}")
        } else {
            positive
        };
        conditions.push(Condition {
            kind: Labelled::new(kind),
            comparator: Labelled::new(&cmp),
            values,
        });
    }
    let mut actions = Actions::default();
    for a in main.get("Then")?.as_array()? {
        match node_type(a) {
            "FileInto" => actions.file_into.push(unescape_variables(a.get("Name")?)?),
            "AddFlag" => {
                for f in a.get("Flags")?.as_array()? {
                    match f.as_str()? {
                        "\\Seen" => actions.mark.read = true,
                        "\\Flagged" => actions.mark.starred = true,
                        _ => return None,
                    }
                }
            }
            "Keep" => {}
            "Vacation" | "Vacation\\Vacation" => {
                actions.vacation = unescape_variables(a.get("Message")?)?
            }
            "Redirect" => actions.redirects.push(Redirect {
                address: a.get("Address")?.as_str()?.to_string(),
                copy: false,
            }),
            _ => return None,
        }
    }
    Some(SimpleFilter {
        operator: Labelled::new(op),
        conditions,
        actions,
    })
}

fn without_comments(tree: &Value) -> Vec<Value> {
    tree.as_array()
        .map(|a| {
            a.iter()
                .filter(|n| node_type(n) != "Comment")
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a stored filter can be shown in simple form (§17.11.3 "Reading
/// filters back"): converting its tree to simple form and back reproduces
/// the stored tree, ignoring comments. Otherwise it is an advanced filter.
pub fn simple_form(filter: &Filter, spam_env: &str) -> Option<SimpleFilter> {
    let tree = filter.tree.as_ref()?;
    let simple = tree_to_simple(tree)?;
    let rebuilt = build_tree(&simple, filter.version.max(1), spam_env);
    (without_comments(&rebuilt) == without_comments(tree)).then_some(simple)
}

/// The body of a create or update request for a simple filter: `Simple`
/// and `Tree`, `Version` 2.
pub fn simple_filter_body(
    name: &str,
    enabled: bool,
    simple: &SimpleFilter,
    spam_env: &str,
) -> Value {
    json!({
        "Name": name,
        "Status": u8::from(enabled),
        "Version": limits::FILTER_VERSION,
        "Simple": simple,
        "Tree": build_tree(simple, limits::FILTER_VERSION, spam_env),
    })
}

/// `GET /mail/v4/filters`.
pub async fn list(api: &ApiClient) -> Result<Vec<Filter>> {
    let v = get_json(api, Request::get("/mail/v4/filters")).await?;
    crate::mobile::field_or_default(&v, "Filters")
}

/// `GET /mail/v4/filters/{id}`.
pub async fn get(api: &ApiClient, id: &str) -> Result<Filter> {
    let v = get_json(api, Request::get(crate::util::api_path!("/mail/v4/filters/{}", id))).await?;
    crate::mobile::field(&v, "Filter")
}

/// The automatic source of a filter created when the user moved or
/// labelled messages from a sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterSource {
    AutoLabel,
    AutoFolder,
}

/// `POST /mail/v4/filters` with a body from [`simple_filter_body`] or
/// [`advanced_filter_body`].
pub async fn create(api: &ApiClient, body: &Value, source: Option<FilterSource>) -> Result<Filter> {
    let mut r = Request::post("/mail/v4/filters").json(body);
    if let Some(s) = source {
        r = r.query(
            "Source",
            if s == FilterSource::AutoLabel {
                "AutoLabel"
            } else {
                "AutoFolder"
            },
        );
    }
    let v = get_json(api, r).await?;
    crate::mobile::field(&v, "Filter")
}

/// `PUT /mail/v4/filters/{id}`.
pub async fn update(api: &ApiClient, id: &str, body: &Value) -> Result<Filter> {
    let v = get_json(
        api,
        Request::put(crate::util::api_path!("/mail/v4/filters/{}", id)).json(body),
    )
    .await?;
    crate::mobile::field(&v, "Filter")
}

/// `PUT /mail/v4/filters/{id}/enable|disable`.
pub async fn set_enabled(api: &ApiClient, id: &str, enabled: bool) -> Result<()> {
    let p = if enabled { "enable" } else { "disable" };
    get_json(api, Request::put(crate::util::api_path!("/mail/v4/filters/{}/{}", id, p)))
        .await
        .map(|_| ())
}

/// `DELETE /mail/v4/filters/{id}`.
pub async fn delete(api: &ApiClient, id: &str) -> Result<()> {
    get_json(api, Request::delete(crate::util::api_path!("/mail/v4/filters/{}", id)))
        .await
        .map(|_| ())
}

/// `PUT /mail/v4/filters/order`: `Priority` by position.
pub async fn order(api: &ApiClient, ids: &[String]) -> Result<()> {
    get_json(
        api,
        Request::put("/mail/v4/filters/order").json(json!({"FilterIDs": ids})),
    )
    .await
    .map(|_| ())
}

/// A position in a Sieve script (0-based line and character).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct SievePosition {
    #[serde(default)]
    pub line: i64,
    #[serde(default)]
    pub ch: i64,
}

/// One issue of a Sieve check:
/// `{"from": {"line", "ch"}, "to"?, "message"?, "severity"?}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct SieveIssue {
    #[serde(default)]
    pub from: SievePosition,
    #[serde(default)]
    pub to: Option<SievePosition>,
    #[serde(default, deserialize_with = "crate::util::null_default")]
    pub message: String,
    #[serde(default)]
    pub severity: Option<String>,
}

/// `PUT /mail/v4/filters/check`; an empty list means the script is valid.
pub async fn check(api: &ApiClient, sieve: &str, version: i64) -> Result<Vec<SieveIssue>> {
    let v = get_json(
        api,
        Request::put("/mail/v4/filters/check").json(json!({"Sieve": sieve, "Version": version})),
    )
    .await?;
    crate::mobile::field_or_default(&v, "Issues")
}

/// The body of an advanced filter: `Sieve` only, after a successful check.
pub async fn advanced_filter_body(
    api: &ApiClient,
    name: &str,
    enabled: bool,
    sieve: &str,
) -> Result<Value> {
    let issues = check(api, sieve, limits::FILTER_VERSION).await?;
    if let Some(i) = issues.first() {
        return Err(Error::Invalid(format!(
            "Sieve error at {}:{}: {}",
            i.from.line + 1,
            i.from.ch + 1,
            i.message
        )));
    }
    Ok(
        json!({"Name": name, "Status": u8::from(enabled), "Version": limits::FILTER_VERSION, "Sieve": sieve}),
    )
}

/// What `apply-filters` runs (§17.11.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyWhat {
    Filters(Vec<String>),
    AllFilters,
    Sieve {
        script: String,
        version: i64,
    },
    /// Sender allow, block and spam lists (§16.5.8).
    Lists {
        allow: bool,
        block: bool,
        spam: bool,
    },
}

/// `POST /mail/v4/messages/apply-filters` over `label_ids` (all mail if
/// `None`). The job runs asynchronously; results arrive through the change
/// log.
pub async fn apply(api: &ApiClient, what: &ApplyWhat, label_ids: Option<&[String]>) -> Result<()> {
    let mut body = Map::new();
    body.insert(
        "SearchContext".into(),
        label_ids.map_or(Value::Null, |l| json!({"LabelIDs": l})),
    );
    let (mut all, mut ids, mut sieve, mut version) = (0, Vec::new(), Value::Null, Value::Null);
    let (mut allow, mut block, mut spam) = (0, 0, 0);
    match what {
        ApplyWhat::Filters(f) => ids = f.clone(),
        ApplyWhat::AllFilters => all = 1,
        ApplyWhat::Sieve { script, version: v } => {
            sieve = json!(script);
            version = json!(v);
        }
        ApplyWhat::Lists {
            allow: a,
            block: b,
            spam: s,
        } => {
            allow = u8::from(*a);
            block = u8::from(*b);
            spam = u8::from(*s);
        }
    }
    body.insert("Version".into(), version);
    body.insert("Sieve".into(), sieve);
    body.insert("AllFilters".into(), json!(all));
    body.insert("FilterIDs".into(), json!(ids));
    body.insert("AllowList".into(), json!(allow));
    body.insert("BlockList".into(), json!(block));
    body.insert("SpamList".into(), json!(spam));
    get_json(
        api,
        Request::post("/mail/v4/messages/apply-filters").json(Value::Object(body)),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simple(kind: &str, cmp: &str, values: &[&str]) -> SimpleFilter {
        SimpleFilter {
            operator: Labelled::new("all"),
            conditions: vec![Condition {
                kind: Labelled::new(kind),
                comparator: Labelled::new(cmp),
                values: values.iter().map(|s| s.to_string()).collect(),
            }],
            actions: Actions {
                file_into: vec!["archive".into()],
                mark: Mark {
                    read: true,
                    starred: false,
                },
                ..Default::default()
            },
        }
    }

    /// Appendix E.11.
    #[test]
    fn appendix_e11() {
        let c = |cmp: &str, v: &str| {
            condition_values(&simple("subject", cmp, &[v]).conditions[0]).remove(0)
        };
        assert_eq!(c("starts", "50%*off?"), "50%\\\\*off\\\\?*");
        assert_eq!(c("ends", "report"), "*report");
        assert_eq!(
            escape_variables("invoice ${id}"),
            json!({"Value": "invoice ${dollar}{id}", "Type": "VariableString"})
        );
        let tree = build_tree(
            &simple("subject", "contains", &["invoice ${id}"]),
            2,
            "spam",
        );
        assert!(
            tree.as_array()
                .unwrap()
                .iter()
                .any(|n| node_type(n) == "Set")
        );
        let tree = build_tree(&simple("subject", "contains", &["plain"]), 2, "spam");
        assert!(
            !tree
                .as_array()
                .unwrap()
                .iter()
                .any(|n| node_type(n) == "Set")
        );
        assert!(!has_variable("${}") && !has_variable("$ {x}") && has_variable("a${b.c_1}"));
    }

    /// Appendix E.12.
    #[test]
    fn appendix_e12() {
        let f = simple("sender", "contains", &["news@example.com"]);
        let expected: Value = serde_json::from_str(r##"[
  {"List": ["include","environment","variables","relational","comparator-i;ascii-numeric","spamtest"], "Type": "Require"},
  {"List": ["fileinto","imap4flags"], "Type": "Require"},
  {"Text": "# Generated: Do not run this script on spam messages", "Type": "Comment"},
  {"If": {"Tests": [
      {"Name": "<SIEVE_SPAM_ENV>", "Keys": ["*"], "Format": null, "Match": {"Type": "Matches"}, "Type": "Environment"},
      {"Value": {"Value": "${1}", "Type": "VariableString"}, "Flags": [], "Format": {"Type": "ASCIINumeric"},
       "Match": {"Comparator": "ge", "Type": "GreaterEqualsValue"}, "Type": "SpamTest"}],
    "Type": "AllOf"},
   "Then": [{"Type": "Return"}], "Type": "If"},
  {"Text": "/**\r\n * @type and\r\n * @comparator contains\r\n */", "Type": "Comment"},
  {"If": {"Tests": [
      {"Headers": ["From"], "Keys": ["news@example.com"], "Match": {"Type": "Contains"},
       "Format": {"Type": "UnicodeCaseMap"}, "Type": "Address", "AddressPart": {"Type": "All"}}],
    "Type": "AllOf"},
   "Then": [{"Name": "archive", "Type": "FileInto"}, {"Flags": ["\\Seen"], "Type": "AddFlag"}, {"Type": "Keep"}],
   "Type": "If"}
]"##).unwrap();
        assert_eq!(build_tree(&f, 2, "<SIEVE_SPAM_ENV>"), expected);
    }

    #[test]
    fn read_back() {
        for (kind, cmp, vals) in [
            ("sender", "contains", vec!["a@b"]),
            ("recipient", "!is", vec!["x", "y"]),
            ("subject", "starts", vec!["50%*off?"]),
            ("subject", "!ends", vec!["${x} report"]),
            ("subject", "matches", vec!["*a?"]),
            ("attachments", "contains", vec![]),
        ] {
            let mut f = simple(kind, cmp, &vals);
            f.actions.vacation = "<p>away</p>".into();
            f.actions.redirects = vec![Redirect {
                address: "r@x".into(),
                copy: false,
            }];
            f.actions.mark.starred = true;
            let filter = Filter {
                version: 2,
                tree: Some(build_tree(&f, 2, "env")),
                ..Default::default()
            };
            assert_eq!(simple_form(&filter, "env"), Some(f), "{kind} {cmp}");
        }
        // A hand-made tree that the simple model cannot reproduce.
        let mut tree = build_tree(&simple("sender", "is", &["a"]), 2, "env");
        tree.as_array_mut()
            .unwrap()
            .push(json!({"Type": "Discard"}));
        let filter = Filter {
            version: 2,
            tree: Some(tree),
            ..Default::default()
        };
        assert!(simple_form(&filter, "env").is_none());
    }

    #[test]
    fn validation() {
        let f = simple("sender", "!contains", &["x"]);
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(validate_simple(&v).unwrap(), f);
        let mut bad = v.clone();
        bad["Conditions"][0]["Comparator"]["value"] = json!("near");
        assert!(validate_simple(&bad).is_err());
        let mut bad = v.clone();
        bad["Actions"]["Mark"]
            .as_object_mut()
            .unwrap()
            .remove("Starred");
        assert!(validate_simple(&bad).is_err());
        let mut bad = v;
        bad["Actions"]["FileInto"] = json!("archive");
        assert!(validate_simple(&bad).is_err());
    }

    #[test]
    fn sieve_issue_shape() {
        let v = serde_json::json!({"Issues": [{"from": {"line": 2, "ch": 4}, "to": {"line": 2, "ch": 9}, "message": "bad", "severity": "error"}]});
        let i: Vec<SieveIssue> = crate::mobile::field_or_default(&v, "Issues").unwrap();
        assert_eq!(i[0].from, SievePosition { line: 2, ch: 4 });
        assert_eq!(i[0].to.unwrap().ch, 9);
        assert_eq!(i[0].severity.as_deref(), Some("error"));
    }
}
