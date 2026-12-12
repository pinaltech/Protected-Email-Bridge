//! A small HTML tag scanner: enough to sanitise signatures (§11.15) and to
//! find elements by attribute with their matching end tags. It does not
//! build a tree; malformed nesting is handled by counting same-name tags.

/// One tag in a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Byte range of the tag itself.
    pub start: usize,
    pub end: usize,
    /// Lower-cased name.
    pub name: String,
    pub closing: bool,
    pub self_closing: bool,
    /// Attributes, names lower-cased, values unquoted.
    pub attrs: Vec<(String, Option<String>)>,
}

impl Tag {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_deref().unwrap_or(""))
    }

    pub fn has_attr(&self, name: &str) -> bool {
        self.attrs.iter().any(|(n, _)| n == name)
    }
}

fn parse_attrs(s: &str) -> Vec<(String, Option<String>)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if start == i {
            i += 1;
            continue;
        }
        let name = s[start..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let value = if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                let vs = i + 1;
                let ve = s[vs..].find(q as char).map(|p| vs + p).unwrap_or(b.len());
                i = (ve + 1).min(b.len());
                s[vs..ve].to_string()
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                s[vs..i].to_string()
            };
            out.push((name, Some(value)));
        } else {
            out.push((name, None));
        }
    }
    out
}

/// Every tag of `html` in order. Comments, doctypes and processing
/// instructions are skipped; the content of `script` and `style` is not
/// scanned for tags.
pub fn tags(html: &str) -> Vec<Tag> {
    let mut out = Vec::new();
    let mut i = 0;
    let b = html.as_bytes();
    while let Some(p) = html[i..].find('<').map(|p| i + p) {
        if html[p..].starts_with("<!--") {
            i = html[p..].find("-->").map(|e| p + e + 3).unwrap_or(b.len());
            continue;
        }
        let next = b.get(p + 1).copied().unwrap_or(0);
        if next == b'!' || next == b'?' {
            i = html[p..].find('>').map(|e| p + e + 1).unwrap_or(b.len());
            continue;
        }
        let closing = next == b'/';
        let ns = p + 1 + usize::from(closing);
        if !b.get(ns).is_some_and(u8::is_ascii_alphabetic) {
            i = p + 1;
            continue;
        }
        let mut ne = ns;
        while ne < b.len() && (b[ne].is_ascii_alphanumeric() || b[ne] == b'-') {
            ne += 1;
        }
        // The tag ends at the first `>` outside quotes.
        let mut q: Option<u8> = None;
        let mut e = ne;
        while e < b.len() {
            match (q, b[e]) {
                (None, b'"' | b'\'') => q = Some(b[e]),
                (Some(c), x) if c == x => q = None,
                (None, b'>') => break,
                _ => {}
            }
            e += 1;
        }
        let end = (e + 1).min(b.len());
        let inner = &html[ne..e.min(b.len())];
        let name = html[ns..ne].to_ascii_lowercase();
        out.push(Tag { start: p, end, self_closing: inner.trim_end().ends_with('/'), attrs: if closing { Vec::new() } else { parse_attrs(inner) }, name: name.clone(), closing });
        i = end;
        if !closing && (name == "script" || name == "style") {
            let close = format!("</{name}");
            i = html[i..].to_ascii_lowercase().find(&close).map(|c| i + c).unwrap_or(b.len());
        }
    }
    out
}

/// The byte range of the element whose start tag is `tags[open]`, through its matching end tag.
pub fn element_range(tags: &[Tag], open: usize, len: usize) -> std::ops::Range<usize> {
    let name = &tags[open].name;
    let mut depth = 0;
    for t in &tags[open..] {
        if &t.name != name || t.self_closing {
            continue;
        }
        if t.closing {
            depth -= 1;
            if depth == 0 {
                return tags[open].start..t.end;
            }
        } else {
            depth += 1;
        }
    }
    tags[open].start..len
}

const DROPPED: [&str; 9] = ["script", "style", "iframe", "object", "embed", "frame", "frameset", "applet", "noscript"];
const VOID_DROPPED: [&str; 4] = ["base", "meta", "link", "form"];

fn safe_url(v: &str) -> bool {
    let compact: String = v.chars().filter(|c| !c.is_whitespace() && !c.is_control()).collect::<String>().to_ascii_lowercase();
    !(compact.starts_with("javascript:") || compact.starts_with("vbscript:") || (compact.starts_with("data:") && !compact.starts_with("data:image/")))
}

fn escape_attr(v: &str) -> String {
    v.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Removes active content and keeps the rest, external images included:
/// scripts, styles, frames, plugins, forms, `on…` handlers and script URLs
/// go; markup and remote content stay (§11.15 allows external content).
pub fn sanitize(html: &str) -> String {
    let all = tags(html);
    let mut out = String::with_capacity(html.len());
    let mut pos = 0;
    let mut skip_until: Option<usize> = None;
    for (i, t) in all.iter().enumerate() {
        if skip_until.is_some_and(|e| t.start < e) {
            continue;
        }
        if let Some(e) = skip_until.take() {
            pos = pos.max(e);
        }
        out.push_str(&html[pos..t.start]);
        pos = t.end;
        if DROPPED.contains(&t.name.as_str()) {
            if !t.closing && !t.self_closing {
                let r = element_range(&all, i, html.len());
                skip_until = Some(r.end);
                pos = r.end;
            }
            continue;
        }
        if VOID_DROPPED.contains(&t.name.as_str()) {
            continue;
        }
        if t.closing {
            out.push_str(&format!("</{}>", t.name));
            continue;
        }
        out.push('<');
        out.push_str(&t.name);
        for (n, v) in &t.attrs {
            if n.starts_with("on") || n == "srcdoc" || n == "formaction" {
                continue;
            }
            match v {
                Some(v) if matches!(n.as_str(), "href" | "src" | "action" | "background" | "poster" | "xlink:href") && !safe_url(v) => {}
                Some(v) if n == "style" && v.to_ascii_lowercase().contains("expression(") => {}
                Some(v) => out.push_str(&format!(" {n}=\"{}\"", escape_attr(v))),
                None => out.push_str(&format!(" {n}")),
            }
        }
        out.push_str(if t.self_closing { " />" } else { ">" });
    }
    if let Some(e) = skip_until {
        pos = pos.max(e);
    }
    out.push_str(&html[pos.min(html.len())..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_and_sanitises() {
        let t = tags(r#"<div class="a b" data-x='1>2'><br/><!-- <p> --><script>if (a<b) {}</script></div>"#);
        assert_eq!(t.iter().map(|t| (t.name.as_str(), t.closing)).collect::<Vec<_>>(), [("div", false), ("br", false), ("script", false), ("script", true), ("div", true)]);
        assert_eq!(t[0].attr("data-x"), Some("1>2"));
        assert!(t[1].self_closing);
        let html = r#"<p onclick="x()">Hi <a href=" javascript:alert(1)">l</a><a href="https://ex.test">ok</a><img src="https://ex.test/a.png"><script>bad()</script><style>p{}</style><iframe src="x"><b>in</b></iframe><img src="data:text/html,x"></p>"#;
        assert_eq!(sanitize(html), r#"<p>Hi <a>l</a><a href="https://ex.test">ok</a><img src="https://ex.test/a.png"><img></p>"#);
        let nested = "<div><div>a</div>b</div>c";
        let t = tags(nested);
        assert_eq!(&nested[element_range(&t, 0, nested.len())], "<div><div>a</div>b</div>");
    }
}
