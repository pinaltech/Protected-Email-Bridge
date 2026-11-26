//! HTML-to-text conversion for the `text/plain` bodies of send packages
//! (§16.10.6: "the HTML body converted to text"; links and images not
//! decorated).

/// Decode the common named and numeric HTML character references.
pub fn html_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[..rest.len().min(12)].find(';');
        let decoded = end.and_then(|e| {
            let ent = &rest[1..e];
            let c = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
                _ => None,
            };
            c.map(|c| (c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Convert HTML to plain text: block elements and `<br>` become line
/// breaks, `<b>`/`<strong>` become `*…*`, scripts, styles and the head are
/// dropped, source whitespace is collapsed and character references are
/// decoded.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    let bytes = html.as_bytes();
    let mut skip_until: Option<&'static str> = None;
    while i < html.len() {
        if bytes[i] == b'<' {
            let Some(end) = html[i..].find('>') else {
                out.push_str(&html_unescape(&html[i..]));
                break;
            };
            let tag = &html[i + 1..i + end];
            i += end + 1;
            let closing = tag.starts_with('/');
            let name: String = tag
                .trim_start_matches('/')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            if let Some(stop) = skip_until {
                if closing && name == stop {
                    skip_until = None;
                }
                continue;
            }
            match name.as_str() {
                "script" if !closing => skip_until = Some("script"),
                "style" if !closing => skip_until = Some("style"),
                "head" if !closing => skip_until = Some("head"),
                "br" => out.push('\n'),
                "b" | "strong" => out.push('*'),
                "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                | "blockquote" | "ul" | "ol" | "table" | "pre"
                    if !out.is_empty() && !out.ends_with('\n') =>
                {
                    out.push('\n');
                }
                _ => {}
            }
            continue;
        }
        let next = html[i..].find('<').map(|n| i + n).unwrap_or(html.len());
        if skip_until.is_none() {
            let mut last_ws = out.ends_with(' ') || out.ends_with('\n') || out.is_empty();
            for c in html_unescape(&html[i..next]).chars() {
                if c.is_whitespace() && c != '\u{a0}' {
                    if !last_ws {
                        out.push(' ');
                        last_ws = true;
                    }
                } else {
                    out.push(if c == '\u{a0}' { ' ' } else { c });
                    last_ws = false;
                }
            }
        }
        i = next;
    }
    out.lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_conversions() {
        assert_eq!(html_to_text("<b>Bob</b>"), "*Bob*");
        assert_eq!(
            html_to_text("<div>a</div><div>b<br>c &amp; d</div>"),
            "a\nb\nc & d"
        );
        assert_eq!(html_to_text("<style>x{}</style><p>Hi</p>"), "Hi");
        assert_eq!(
            html_unescape("&lt;a&gt; &#65;&#x42; &bogus"),
            "<a> AB &bogus"
        );
    }
}
