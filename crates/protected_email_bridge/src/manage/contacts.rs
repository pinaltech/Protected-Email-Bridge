//! Contact extensions (§17.17): group membership, export and bulk deletion.

use serde::Deserialize;
use serde_json::json;

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::KeyRing;
use crate::error::Result;
use crate::mobile::contacts::{Card, cards, vcard};
use crate::mobile::get_json;

/// `PUT /contacts/v4/contacts/label`: add every email of the contacts to a
/// contact group.
pub async fn add_contacts_to_group(
    api: &ApiClient,
    group_id: &str,
    contact_ids: &[String],
) -> Result<()> {
    get_json(
        api,
        Request::put("/contacts/v4/contacts/label")
            .json(json!({"LabelID": group_id, "ContactIDs": contact_ids})),
    )
    .await
    .map(|_| ())
}

/// `PUT /contacts/v4/contacts/emails/label|unlabel`: add or remove specific
/// contact emails.
pub async fn set_emails_in_group(
    api: &ApiClient,
    group_id: &str,
    email_ids: &[String],
    member: bool,
) -> Result<()> {
    let p = if member { "label" } else { "unlabel" };
    get_json(
        api,
        Request::put(crate::util::api_path!("/contacts/v4/contacts/emails/{}", p))
            .json(json!({"LabelID": group_id, "ContactEmailIDs": email_ids})),
    )
    .await
    .map(|_| ())
}

/// `DELETE /contacts/v4/contacts`: delete every contact.
pub async fn delete_all(api: &ApiClient) -> Result<()> {
    get_json(api, Request::delete("/contacts/v4/contacts"))
        .await
        .map(|_| ())
}

#[derive(Deserialize)]
struct ExportEntry {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Cards", default)]
    cards: Vec<Card>,
}

/// Render a vCard as text (CRLF line endings, `VERSION:4.0` first).
pub fn render_vcard(card: &vcard::VCard) -> String {
    let mut out = String::from("BEGIN:VCARD\r\nVERSION:4.0\r\n");
    for p in &card.properties {
        if matches!(p.name.as_str(), "BEGIN" | "END" | "VERSION") {
            continue;
        }
        if let Some(g) = &p.group {
            out.push_str(g);
            out.push('.');
        }
        out.push_str(&p.name);
        for (k, vals) in &p.params {
            out.push(';');
            out.push_str(k);
            out.push('=');
            let joined = vals
                .iter()
                .map(|v| {
                    if v.contains([',', ';', ':']) {
                        format!("\"{v}\"")
                    } else {
                        v.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&joined);
        }
        out.push(':');
        out.push_str(&p.value);
        out.push_str("\r\n");
    }
    out.push_str("END:VCARD\r\n");
    out
}

/// Export every contact (or the members of `group_id`): pages of at most
/// 50, each contact's cards decrypted and verified (§15.4.5) and merged
/// into one vCard. Contacts whose cards cannot be read are skipped and
/// their IDs returned separately.
pub async fn export(
    api: &ApiClient,
    user_ring: &KeyRing,
    group_id: Option<&str>,
) -> Result<(Vec<(String, String)>, Vec<String>)> {
    let mut out = Vec::new();
    let mut failed = Vec::new();
    let mut page = 0;
    loop {
        let mut r = Request::get("/contacts/v4/contacts/export")
            .query("Page", page)
            .query("PageSize", limits::CONTACT_EXPORT_PAGE);
        if let Some(g) = group_id {
            r = r.query("LabelID", g);
        }
        let v = get_json(api, r).await?;
        let entries: Vec<ExportEntry> = crate::mobile::field_or_default(&v, "Contacts")?;
        let n = entries.len();
        for e in entries {
            let mut parsed = Vec::new();
            let mut ok = true;
            for c in &e.cards {
                match cards::read(c, user_ring) {
                    Ok(t) => parsed.extend(vcard::parse(&t.text)),
                    Err(_) => ok = false,
                }
            }
            match vcard::merge(&parsed) {
                Ok(m) if ok => out.push((e.id, render_vcard(&m))),
                _ => failed.push(e.id),
            }
        }
        if n < limits::CONTACT_EXPORT_PAGE {
            break;
        }
        page += 1;
    }
    Ok((out, failed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendering() {
        let cards = vcard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Alice\r\nitem1.EMAIL;TYPE=work,home:a@x\r\nEND:VCARD\r\n",
        );
        let text = render_vcard(&cards[0]);
        assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert!(text.contains("FN:Alice\r\n"));
        assert!(text.contains("item1.EMAIL;TYPE=work,home:a@x\r\n"));
        assert_eq!(vcard::parse(&text)[0].first("FN").unwrap().text(), "Alice");
    }
}
