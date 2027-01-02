//! Full contact management (§17.17): creating and updating contacts,
//! vCard normalisation and the cryptographic card split, key pinning and
//! encryption preferences, re-signing and dropping undecryptable cards,
//! group membership, import, export, merging and bulk deletion.

use std::collections::{BTreeMap, BTreeSet};

use pgp::composed::SignedPublicKey;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::ApiClient;
use crate::api::client::Request;
use crate::config::limits::manage as limits;
use crate::crypto::{self, KeyRing};
use crate::error::{Error, Result};
use crate::mobile::contacts::cards::card_type;
use crate::mobile::contacts::vcard::{Property, VCard};
use crate::mobile::contacts::{Card, ContactEmail, ContactFull, cards, vcard};
use crate::mobile::get_json;
use crate::util::b64;

/// The value prefix of a pinned key (`KEY` property).
pub const KEY_PREFIX: &str = "data:application/pgp-keys;base64,";

/// Properties of the signed card (type 2); everything else but
/// `CATEGORIES` goes into the encrypted and signed card (type 3).
pub const SIGNED_PROPERTIES: &[&str] = &[
    "VERSION",
    "PRODID",
    "FN",
    "UID",
    "EMAIL",
    "KEY",
    "X-PM-MIMETYPE",
    "X-PM-ENCRYPT",
    "X-PM-ENCRYPT-UNTRUSTED",
    "X-PM-SIGN",
    "X-PM-SCHEME",
    "X-PM-TLS",
];

/// Properties whose `PREF` is renumbered 1, 2, … (`KEY` per email group).
const PREF_PROPERTIES: &[&str] = &["FN", "EMAIL", "TEL", "ADR", "KEY", "PHOTO"];

fn property(group: Option<&str>, name: &str, params: Vec<(String, Vec<String>)>, value: &str) -> Property {
    Property {
        group: group.map(str::to_string),
        name: name.to_string(),
        params,
        value: value.to_string(),
    }
}

fn set_param(p: &mut Property, name: &str, value: &str) {
    p.params.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    p.params.push((name.to_string(), vec![value.to_string()]));
}

fn keep(p: &Property) -> bool {
    match p.name.as_str() {
        "ADR" => p.components().iter().flatten().any(|c| !c.trim().is_empty()),
        _ => !p.text().trim().is_empty(),
    }
}

fn free_group(used: &BTreeSet<String>) -> String {
    (1..).map(|i| format!("item{i}")).find(|g| !used.contains(g)).expect("unbounded")
}

/// Normalise a vCard before writing it (§17.17.2 steps 1–3): drop empty
/// properties, split multi-valued `CATEGORIES`, renumber `PREF` on `FN`,
/// `EMAIL`, `TEL`, `ADR`, `PHOTO` (and `KEY` per email group), give every
/// `EMAIL` a group, bound the name lengths and ensure `FN` and `UID`
/// (`<CONTACT_UID_PREFIX><UUIDv4>`).
pub fn normalise(card: &VCard, uid_prefix: &str) -> VCard {
    let mut props: Vec<Property> = Vec::new();
    for p in &card.properties {
        if matches!(p.name.as_str(), "BEGIN" | "END" | "VERSION") || !keep(p) {
            continue;
        }
        if p.name == "CATEGORIES" {
            for c in p.list() {
                props.push(property(p.group.as_deref(), "CATEGORIES", p.params.clone(), &vcard::escape(&c)));
            }
            continue;
        }
        props.push(p.clone());
    }
    let mut used: BTreeSet<String> = props.iter().filter_map(|p| p.group.clone()).collect();
    for p in props.iter_mut().filter(|p| p.name == "EMAIL" && p.group.is_none()) {
        let g = free_group(&used);
        used.insert(g.clone());
        p.group = Some(g);
    }
    for name in PREF_PROPERTIES {
        let scopes: BTreeSet<Option<String>> = props
            .iter()
            .filter(|p| p.name == *name)
            .map(|p| if *name == "KEY" { p.group.clone() } else { None })
            .collect();
        for scope in scopes {
            let mut idx: Vec<usize> = (0..props.len())
                .filter(|&i| props[i].name == *name && (*name != "KEY" || props[i].group == scope))
                .collect();
            idx.sort_by_key(|&i| props[i].pref().unwrap_or(i64::MAX));
            for (n, i) in idx.into_iter().enumerate() {
                set_param(&mut props[i], "PREF", &(n + 1).to_string());
            }
        }
    }
    let truncate = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    for p in props.iter_mut() {
        match p.name.as_str() {
            "FN" if p.text().chars().count() > limits::CONTACT_NAME_MAX => {
                p.value = vcard::escape(&truncate(&p.text(), limits::CONTACT_NAME_MAX));
            }
            "N" => {
                let mut c = p.components();
                for part in c.iter_mut().take(2).flatten() {
                    *part = truncate(part, limits::CONTACT_NAME_PART_MAX);
                }
                p.value = c
                    .iter()
                    .map(|vals| vals.iter().map(|v| vcard::escape(v)).collect::<Vec<_>>().join(","))
                    .collect::<Vec<_>>()
                    .join(";");
            }
            _ => {}
        }
    }
    if !props.iter().any(|p| p.name == "FN") {
        let n = props.iter().find(|p| p.name == "N").map(|p| p.components()).unwrap_or_default();
        let part = |i: usize| n.get(i).map(|v| v.join(" ")).unwrap_or_default();
        let given_family = format!("{} {}", part(1), part(0)).trim().to_string();
        let name = if !given_family.is_empty() {
            given_family
        } else if let Some(e) = props.iter().find(|p| p.name == "EMAIL") {
            e.text()
        } else {
            "Unknown".to_string()
        };
        props.insert(0, property(None, "FN", vec![("PREF".into(), vec!["1".into()])], &vcard::escape(&name)));
    }
    if !props.iter().any(|p| p.name == "UID") {
        let uid = format!("{uid_prefix}{}", uuid::Uuid::new_v4());
        props.push(property(None, "UID", Vec::new(), &uid));
    }
    VCard { properties: props }
}

fn card_of(props: Vec<Property>) -> String {
    render_vcard(&VCard { properties: props })
}

/// Split a normalised vCard into its cards (§17.17.2): a clear card (type
/// 0) when there are categories, the signed card (type 2) always, and the
/// encrypted and signed card (type 3) when anything else remains. Signed
/// with, and encrypted to, the primary user key.
pub fn split(card: &VCard, user_ring: &KeyRing) -> Result<Vec<Card>> {
    let prodid: Vec<Property> = card.get("PRODID").cloned().collect();
    let categories: Vec<Property> = card.get("CATEGORIES").cloned().collect();
    let signed: Vec<Property> = card
        .properties
        .iter()
        .filter(|p| SIGNED_PROPERTIES.contains(&p.name.as_str()) && p.name != "VERSION")
        .cloned()
        .collect();
    let rest: Vec<Property> = card
        .properties
        .iter()
        .filter(|p| {
            !SIGNED_PROPERTIES.contains(&p.name.as_str()) && !matches!(p.name.as_str(), "CATEGORIES" | "BEGIN" | "END")
        })
        .cloned()
        .collect();
    let mut out = Vec::new();
    if !categories.is_empty() {
        out.push(Card {
            kind: card_type::CLEAR,
            data: card_of([prodid.clone(), categories].concat()),
            signature: None,
        });
    }
    out.push(cards::signed(&card_of(signed), user_ring)?);
    if !rest.is_empty() {
        out.push(cards::encrypted_signed(&card_of(rest), user_ring)?);
    }
    Ok(out)
}

/// The `KEY` value of a pinned public key.
pub fn key_value(key: &SignedPublicKey) -> Result<String> {
    Ok(format!("{KEY_PREFIX}{}", b64(pgp::ser::Serialize::to_bytes(key)?)))
}

fn check_pinnable(key: &SignedPublicKey, v6_allowed: bool) -> Result<()> {
    if crate::keyops::key_version(key) == 6 && !v6_allowed {
        return Err(Error::NotAllowed("v6 keys are pinned only with SupportPgpV6Keys".into()));
    }
    Ok(())
}

/// The cards of a new contact that pins `key` for `email` (§17.17.3):
/// `FN`, `UID`, `item1.EMAIL`, `item1.KEY;PREF=1`, and for an external
/// recipient `item1.X-PM-ENCRYPT:true` and `item1.X-PM-SIGN:true`.
/// `v6_allowed` is `UserSettings.Flags.SupportPgpV6Keys`.
pub fn pin_new_contact(
    email: &str,
    name: Option<&str>,
    key: &SignedPublicKey,
    external: bool,
    user_ring: &KeyRing,
    uid_prefix: &str,
    v6_allowed: bool,
) -> Result<Vec<Card>> {
    check_pinnable(key, v6_allowed)?;
    let g = Some("item1");
    let mut props = vec![
        property(None, "FN", Vec::new(), &vcard::escape(name.filter(|n| !n.trim().is_empty()).unwrap_or(email))),
        property(None, "UID", Vec::new(), &format!("{uid_prefix}{}", uuid::Uuid::new_v4())),
        property(g, "EMAIL", Vec::new(), &vcard::escape(email)),
        property(g, "KEY", vec![("PREF".into(), vec!["1".into()])], &key_value(key)?),
    ];
    if external {
        props.push(property(g, "X-PM-ENCRYPT", Vec::new(), "true"));
        props.push(property(g, "X-PM-SIGN", Vec::new(), "true"));
    }
    Ok(vec![cards::signed(&card_of(props), user_ring)?])
}

/// The verified signed card of a contact and its position among `cards`.
fn signed_card(cards_in: &[Card], user_ring: &KeyRing) -> Result<(usize, VCard)> {
    let i = cards_in
        .iter()
        .position(|c| c.kind == card_type::SIGNED)
        .ok_or_else(|| Error::NotFound("the contact has no signed card".into()))?;
    let text = cards::read(&cards_in[i], user_ring)?.text;
    let card = vcard::parse(&text)
        .into_iter()
        .next()
        .ok_or_else(|| Error::Invalid("the signed card holds no vCard".into()))?;
    Ok((i, card))
}

/// The group of the `EMAIL` property matching `email` (`same` compares,
/// for example canonical internal addresses and lower-cased external ones),
/// giving the property a group if it has none.
fn email_group(card: &mut VCard, email: &str, same: &dyn Fn(&str, &str) -> bool) -> Result<String> {
    let used: BTreeSet<String> = card.properties.iter().filter_map(|p| p.group.clone()).collect();
    let p = card
        .properties
        .iter_mut()
        .find(|p| p.name == "EMAIL" && same(&p.text(), email))
        .ok_or_else(|| Error::NotFound(format!("{email} is not in the contact")))?;
    Ok(p.group.get_or_insert_with(|| free_group(&used)).clone())
}

fn replace_signed(cards_in: &[Card], i: usize, card: &VCard, user_ring: &KeyRing) -> Result<Vec<Card>> {
    let mut out = cards_in.to_vec();
    out[i] = cards::signed(&render_vcard(card), user_ring)?;
    Ok(out)
}

/// Pin `key` for `email` on an existing contact (§17.17.3): the verified
/// signed card gets the key at `PREF=1` in the email's group, the group's
/// other keys move down by one, and the card is re-signed; the other cards
/// are kept. Save the result with [`update_contact`].
pub fn pin_on_existing(
    cards_in: &[Card],
    email: &str,
    key: &SignedPublicKey,
    user_ring: &KeyRing,
    v6_allowed: bool,
    same: &dyn Fn(&str, &str) -> bool,
) -> Result<Vec<Card>> {
    check_pinnable(key, v6_allowed)?;
    let (i, mut card) = signed_card(cards_in, user_ring)?;
    let g = email_group(&mut card, email, same)?;
    for p in card.properties.iter_mut().filter(|p| p.name == "KEY" && p.group.as_deref() == Some(g.as_str())) {
        let n = p.pref().unwrap_or(1) + 1;
        set_param(p, "PREF", &n.to_string());
    }
    let at = card
        .properties
        .iter()
        .position(|p| p.name == "EMAIL" && p.group.as_deref() == Some(g.as_str()))
        .map_or(card.properties.len(), |i| i + 1);
    card.properties.insert(
        at,
        property(Some(&g), "KEY", vec![("PREF".into(), vec!["1".into()])], &key_value(key)?),
    );
    replace_signed(cards_in, i, &card, user_ring)
}

/// Set an external contact's encryption preference for `email`
/// (§17.17.3): `X-PM-ENCRYPT` when the email has pinned keys, else
/// `X-PM-ENCRYPT-UNTRUSTED` (Service or WKD keys only).
pub fn set_external_encryption(
    cards_in: &[Card],
    email: &str,
    encrypt: bool,
    user_ring: &KeyRing,
    same: &dyn Fn(&str, &str) -> bool,
) -> Result<Vec<Card>> {
    let (i, mut card) = signed_card(cards_in, user_ring)?;
    let g = email_group(&mut card, email, same)?;
    let in_group = |p: &Property| p.group.as_deref() == Some(g.as_str());
    let pinned = card.properties.iter().any(|p| p.name == "KEY" && in_group(p));
    let name = if pinned { "X-PM-ENCRYPT" } else { "X-PM-ENCRYPT-UNTRUSTED" };
    card.properties.retain(|p| !(p.name == name && in_group(p)));
    card.properties.push(property(Some(&g), name, Vec::new(), if encrypt { "true" } else { "false" }));
    replace_signed(cards_in, i, &card, user_ring)
}

/// After key changes: if the signed card does not verify with the current
/// user keys, re-sign it with the primary user key (§17.17.3). `None` when
/// nothing changed.
pub fn resign_if_needed(cards_in: &[Card], user_ring: &KeyRing) -> Result<Option<Vec<Card>>> {
    let Some(i) = cards_in.iter().position(|c| c.kind == card_type::SIGNED) else {
        return Ok(None);
    };
    if cards::read(&cards_in[i], user_ring).is_ok() {
        return Ok(None);
    }
    let mut out = cards_in.to_vec();
    out[i] = cards::signed(&cards_in[i].data, user_ring)?;
    Ok(Some(out))
}

/// After a password reset or a user-key deletion: drop type-1 and type-3
/// cards encrypted only to unavailable user keys and re-sign the signed
/// card with the primary user key (§17.17.3). `None` when nothing is
/// dropped.
pub fn drop_undecryptable(cards_in: &[Card], user_ring: &KeyRing) -> Result<Option<Vec<Card>>> {
    let keys = user_ring.public_keys();
    let encrypted = |c: &Card| matches!(c.kind, card_type::ENCRYPTED | card_type::ENCRYPTED_SIGNED);
    if !cards_in.iter().any(|c| encrypted(c) && !crypto::encrypted_to_any(c.data.as_bytes(), &keys)) {
        return Ok(None);
    }
    let mut out: Vec<Card> = cards_in
        .iter()
        .filter(|c| !encrypted(c) || crypto::encrypted_to_any(c.data.as_bytes(), &keys))
        .cloned()
        .collect();
    for c in out.iter_mut().filter(|c| c.kind == card_type::SIGNED) {
        *c = cards::signed(&c.data, user_ring)?;
    }
    Ok(Some(out))
}

// ---------------------------------------------------------------------------
// Endpoints (§17.17.1)
// ---------------------------------------------------------------------------

/// One answer of `POST /contacts/v4/contacts`, by request index.
#[derive(Debug, Clone, Default)]
pub struct Created {
    pub index: usize,
    pub code: i64,
    pub contact: Option<ContactFull>,
    pub error: Option<String>,
}

impl Created {
    pub fn ok(&self) -> bool {
        self.code == 1000
    }
}

/// Options of `POST /contacts/v4/contacts`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CreateOptions {
    /// Overwrite a contact with the same email or UID (import and merge);
    /// without it a conflict answers 2500.
    pub overwrite: bool,
    /// Process `CATEGORIES` of the clear card.
    pub labels: bool,
    /// Part of a batch import.
    pub import: bool,
}

/// `POST /contacts/v4/contacts`: one contact per entry of `contacts` (its
/// cards); a multi-status answer by index.
pub async fn create_contacts(api: &ApiClient, contacts: &[Vec<Card>], opts: CreateOptions) -> Result<Vec<Created>> {
    let mut body = json!({
        "Contacts": contacts.iter().map(|c| json!({ "Cards": c })).collect::<Vec<_>>(),
        "Overwrite": u8::from(opts.overwrite),
        "Labels": u8::from(opts.labels),
    });
    if opts.import {
        body["Import"] = json!(1);
    }
    let v = get_json(api, Request::post("/contacts/v4/contacts").json(body)).await?;
    let responses: Vec<Value> = crate::mobile::field_or_default(&v, "Responses")?;
    Ok(responses
        .iter()
        .map(|r| {
            let resp = r.get("Response").cloned().unwrap_or_default();
            Created {
                index: r.get("Index").and_then(Value::as_u64).unwrap_or_default() as usize,
                code: resp.get("Code").and_then(Value::as_i64).unwrap_or_default(),
                contact: resp.get("Contact").and_then(|c| crate::lenient::from_value(c.clone()).ok()),
                error: resp.get("Error").and_then(Value::as_str).map(str::to_string),
            }
        })
        .collect())
}

/// `PUT /contacts/v4/contacts/{contactID}`: replace the contact's cards.
pub async fn update_contact(api: &ApiClient, contact_id: &str, cards_new: &[Card]) -> Result<Option<ContactFull>> {
    let v = get_json(
        api,
        Request::put(crate::util::api_path!("/contacts/v4/contacts/{}", contact_id)).json(json!({ "Cards": cards_new })),
    )
    .await?;
    Ok(v.get("Contact").and_then(|c| crate::lenient::from_value(c.clone()).ok()))
}

/// `GET /contacts/v4/contacts/emails/{contactEmailID}`.
pub async fn contact_email(api: &ApiClient, id: &str) -> Result<ContactEmail> {
    crate::mobile::field(
        &get_json(api, Request::get(crate::util::api_path!("/contacts/v4/contacts/emails/{}", id))).await?,
        "ContactEmail",
    )
}

/// Create a contact from a vCard: normalised, split into cards and
/// submitted (`Labels` when it has categories).
pub async fn create_contact(api: &ApiClient, card: &VCard, user_ring: &KeyRing, uid_prefix: &str) -> Result<Created> {
    let n = normalise(card, uid_prefix);
    let labels = n.first("CATEGORIES").is_some();
    let created = create_contacts(api, &[split(&n, user_ring)?], CreateOptions { labels, ..Default::default() }).await?;
    created.into_iter().next().ok_or_else(|| Error::Invalid("no answer for the contact".into()))
}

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
/// 50, 100 ms apart, deduplicated by contact ID (a page may list a contact
/// once per email), each contact's cards decrypted and verified (§15.4.5)
/// and merged into one vCard. Contacts whose cards cannot be read are
/// skipped and their IDs returned separately.
pub async fn export(
    api: &ApiClient,
    user_ring: &KeyRing,
    group_id: Option<&str>,
) -> Result<(Vec<(String, String)>, Vec<String>)> {
    let mut out = Vec::new();
    let mut failed = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut page = 0;
    loop {
        if page > 0 {
            tokio::time::sleep(limits::CONTACT_EXPORT_INTERVAL).await;
        }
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
            if !seen.insert(e.id.clone()) {
                continue;
            }
            match vcard_of(&e.cards, user_ring) {
                Some(m) => out.push((e.id, render_vcard(&m))),
                None => failed.push(e.id),
            }
        }
        if n < limits::CONTACT_EXPORT_PAGE {
            break;
        }
        page += 1;
    }
    Ok((out, failed))
}

fn vcard_of(cards_in: &[Card], user_ring: &KeyRing) -> Option<VCard> {
    let mut parsed = Vec::new();
    for c in cards_in {
        parsed.extend(vcard::parse(&cards::read(c, user_ring).ok()?.text));
    }
    vcard::merge(&parsed).ok()
}

/// Export an explicit selection of at most 300 contacts, each fetched on
/// its own.
pub async fn export_selected(api: &ApiClient, user_ring: &KeyRing, ids: &[String]) -> Result<(Vec<(String, String)>, Vec<String>)> {
    if ids.len() > limits::CONTACT_EXPORT_SINGLE_MAX {
        return Err(Error::Limit("export larger selections page by page".into()));
    }
    let (mut out, mut failed) = (Vec::new(), Vec::new());
    for id in ids {
        let c = crate::mobile::contacts::get_contact(api, id).await?;
        match vcard_of(&c.cards, user_ring) {
            Some(m) => out.push((id.clone(), render_vcard(&m))),
            None => failed.push(id.clone()),
        }
    }
    Ok((out, failed))
}

// ---------------------------------------------------------------------------
// Import and merge (§17.17.4)
// ---------------------------------------------------------------------------

/// The outcome of an import.
#[derive(Debug, Default)]
pub struct ImportReport {
    /// Created contact IDs.
    pub created: Vec<String>,
    /// (position in the file, error) of the contacts that failed.
    pub failed: Vec<(usize, String)>,
}

/// Import vCard 3.0 or 4.0 text (≤ 10 MiB, ≤ 100 000 contacts; vCard 2.1
/// is rejected): each contact normalised and split, 10 per request with
/// `Import` and `Overwrite`, 10 requests at a time with at least 1 112 ms
/// between groups. Categories are then assigned to contact groups (found
/// by name, or created with `group_color`): grouped categories to the
/// emails of their group, ungrouped ones to the whole contact.
pub async fn import(
    api: &ApiClient,
    user_ring: &KeyRing,
    text: &str,
    uid_prefix: &str,
    group_color: &str,
) -> Result<ImportReport> {
    if text.len() > limits::CONTACT_IMPORT_MAX_BYTES {
        return Err(Error::Limit("a contact import file has at most 10 MiB".into()));
    }
    if text.lines().any(|l| l.trim().eq_ignore_ascii_case("VERSION:2.1")) {
        return Err(Error::Invalid("vCard 2.1 is not supported".into()));
    }
    let parsed = vcard::parse(text);
    if parsed.len() > limits::CONTACT_IMPORT_MAX_CONTACTS {
        return Err(Error::Limit("at most 100 000 contacts per import".into()));
    }
    let normalised: Vec<VCard> = parsed.iter().map(|c| normalise(c, uid_prefix)).collect();
    let mut report = ImportReport::default();
    let mut created: Vec<(usize, ContactFull)> = Vec::new();
    let batches: Vec<Vec<usize>> = (0..normalised.len())
        .collect::<Vec<_>>()
        .chunks(limits::CONTACT_IMPORT_BATCH)
        .map(<[usize]>::to_vec)
        .collect();
    for (gi, group) in batches.chunks(limits::CONTACT_IMPORT_CONCURRENCY).enumerate() {
        if gi > 0 {
            tokio::time::sleep(limits::CONTACT_IMPORT_GROUP_INTERVAL).await;
        }
        let requests = group.iter().map(|batch| {
            let prepared: Result<Vec<Vec<Card>>> = batch.iter().map(|&i| split(&normalised[i], user_ring)).collect();
            let labels = batch.iter().any(|&i| normalised[i].first("CATEGORIES").is_some());
            async move {
                let cards_all = prepared?;
                let opts = CreateOptions { overwrite: true, labels, import: true };
                Ok::<_, Error>((batch, create_contacts(api, &cards_all, opts).await?))
            }
        });
        for r in futures::future::join_all(requests).await {
            let (batch, answers) = r?;
            for a in answers {
                let Some(&pos) = batch.get(a.index) else { continue };
                match (a.ok(), a.contact) {
                    (true, Some(c)) => {
                        report.created.push(c.basic.id.clone());
                        created.push((pos, c));
                    }
                    (true, None) => {}
                    (false, _) => report.failed.push((pos, a.error.unwrap_or_else(|| format!("code {}", a.code)))),
                }
            }
        }
    }
    assign_categories(api, &normalised, &created, group_color).await?;
    Ok(report)
}

async fn assign_categories(
    api: &ApiClient,
    cards_in: &[VCard],
    created: &[(usize, ContactFull)],
    color: &str,
) -> Result<()> {
    use crate::mobile::contacts::{create_group, list_groups};
    let mut groups: BTreeMap<String, String> =
        list_groups(api).await?.into_iter().map(|g| (g.name, g.id)).collect();
    // group name → (whole contacts, contact email IDs)
    let mut wanted: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for (pos, contact) in created {
        let card = &cards_in[*pos];
        for c in card.get("CATEGORIES") {
            let name = c.text();
            let entry = wanted.entry(name).or_default();
            match &c.group {
                None => entry.0.push(contact.basic.id.clone()),
                Some(g) => {
                    let emails: Vec<String> = card
                        .get("EMAIL")
                        .filter(|e| e.group.as_deref() == Some(g.as_str()))
                        .map(|e| e.text().to_lowercase())
                        .collect();
                    entry.1.extend(
                        contact
                            .contact_emails
                            .iter()
                            .filter(|ce| emails.contains(&ce.email.to_lowercase()))
                            .map(|ce| ce.id.clone()),
                    );
                }
            }
        }
    }
    for (name, (contacts, emails)) in wanted {
        if contacts.is_empty() && emails.is_empty() {
            continue;
        }
        let id = match groups.get(&name) {
            Some(id) => id.clone(),
            None => {
                let g = create_group(api, &name, color).await?;
                groups.insert(name, g.id.clone());
                g.id
            }
        };
        if !contacts.is_empty() {
            add_contacts_to_group(api, &id, &contacts).await?;
        }
        if !emails.is_empty() {
            set_emails_in_group(api, &id, &emails, true).await?;
        }
    }
    Ok(())
}

/// Merge contacts (§17.17.4): their decrypted vCards are merged locally
/// (single-instance properties from the first contact, the others joined
/// with distinct email groups), submitted with `Overwrite`, and the
/// superseded contacts deleted. Returns the merged contact's ID.
pub async fn merge_contacts(api: &ApiClient, contacts: &[ContactFull], user_ring: &KeyRing, uid_prefix: &str) -> Result<String> {
    const SINGLE: &[&str] = &["FN", "N", "UID", "BDAY", "ANNIVERSARY", "GENDER", "PRODID", "REV", "KIND"];
    let mut merged = VCard::default();
    let mut used: BTreeSet<String> = BTreeSet::new();
    for c in contacts {
        let card = vcard_of(&c.cards, user_ring)
            .ok_or_else(|| Error::Crypto(format!("contact {} cannot be read", c.basic.id)))?;
        let mut renamed: BTreeMap<String, String> = BTreeMap::new();
        for p in card.properties {
            if SINGLE.contains(&p.name.as_str()) && merged.first(&p.name).is_some() {
                continue;
            }
            if merged.properties.iter().any(|q| q.name == p.name && q.value == p.value && q.group.is_none() && p.group.is_none()) {
                continue;
            }
            let mut p = p;
            if let Some(g) = p.group.take() {
                let new = renamed
                    .entry(g)
                    .or_insert_with(|| {
                        let f = free_group(&used);
                        used.insert(f.clone());
                        f
                    })
                    .clone();
                p.group = Some(new);
            }
            merged.properties.push(p);
        }
    }
    let n = normalise(&merged, uid_prefix);
    let labels = n.first("CATEGORIES").is_some();
    let created = create_contacts(
        api,
        &[split(&n, user_ring)?],
        CreateOptions { overwrite: true, labels, import: false },
    )
    .await?;
    let id = created
        .into_iter()
        .find(Created::ok)
        .and_then(|c| c.contact)
        .map(|c| c.basic.id)
        .ok_or_else(|| Error::Invalid("the merged contact was not created".into()))?;
    let superseded: Vec<String> = contacts.iter().map(|c| c.basic.id.clone()).filter(|i| *i != id).collect();
    if !superseded.is_empty() {
        crate::mobile::contacts::delete_contacts(api, &superseded).await?;
    }
    Ok(id)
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

    fn ring() -> KeyRing {
        let k = crypto::generate_key("u <u@x>", b"pw").unwrap();
        KeyRing::new(vec![crypto::UnlockedKey::unlock(&k, b"pw").unwrap()])
    }

    #[test]
    fn normalise_and_split() {
        let c = &vcard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nN:Example;Alice;;;\r\nEMAIL;PREF=5:b@x\r\nEMAIL;PREF=2:a@x\r\nTEL:\r\n\
CATEGORIES:Friends,Work\r\nNOTE:hi\r\nX-PM-SIGN:true\r\nEND:VCARD\r\n",
        )[0];
        let n = normalise(c, "pfx-");
        assert_eq!(n.first("FN").unwrap().text(), "Alice Example");
        assert!(n.first("UID").unwrap().text().starts_with("pfx-"));
        assert!(n.first("TEL").is_none());
        assert_eq!(n.get("CATEGORIES").count(), 2);
        let emails: Vec<(String, String, Option<String>)> =
            n.get("EMAIL").map(|e| (e.text(), e.param("PREF")[0].to_string(), e.group.clone())).collect();
        assert_eq!(emails[0], ("b@x".into(), "2".into(), Some("item1".into())));
        assert_eq!(emails[1], ("a@x".into(), "1".into(), Some("item2".into())));
        let r = ring();
        let cs = split(&n, &r).unwrap();
        assert_eq!(cs.iter().map(|c| c.kind).collect::<Vec<_>>(), [0, 2, 3]);
        assert!(cs[0].signature.is_none() && cs[0].data.contains("CATEGORIES:Friends"));
        assert!(cs[1].data.contains("X-PM-SIGN:true") && !cs[1].data.contains("NOTE"));
        let enc = cards::read(&cs[2], &r).unwrap().text;
        assert!(enc.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n") && enc.contains("NOTE:hi") && enc.contains("N:Example"));
        assert_eq!(vcard_of(&cs, &r).unwrap().first("NOTE").unwrap().text(), "hi");
    }

    #[test]
    fn pinning_and_maintenance() {
        let r = ring();
        let key = crypto::parse_secret_key(crypto::generate_key("b <b@x>", b"k").unwrap().as_bytes())
            .unwrap()
            .to_public_key();
        let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        let cs = pin_new_contact("b@x", None, &key, true, &r, "p-", false).unwrap();
        let t = cards::read(&cs[0], &r).unwrap().text;
        assert!(t.contains("item1.KEY;PREF=1:data:application/pgp-keys;base64,") && t.contains("item1.X-PM-ENCRYPT:true"));
        let key2 = crypto::parse_secret_key(crypto::generate_key("b <b@x>", b"k").unwrap().as_bytes())
            .unwrap()
            .to_public_key();
        let cs2 = pin_on_existing(&cs, "B@X", &key2, &r, false, &same).unwrap();
        let card = vcard::parse(&cards::read(&cs2[0], &r).unwrap().text).remove(0);
        let prefs: Vec<(String, String)> = card
            .get("KEY")
            .map(|k| (k.param("PREF")[0].to_string(), k.value.clone()))
            .collect();
        assert_eq!(prefs[0].0, "1");
        assert_eq!(prefs[0].1, key_value(&key2).unwrap());
        assert_eq!(prefs[1].0, "2");
        let cs3 = set_external_encryption(&cs2, "b@x", false, &r, &same).unwrap();
        assert!(cards::read(&cs3[0], &r).unwrap().text.contains("item1.X-PM-ENCRYPT:false"));
        // A card signed by a key no longer held is re-signed; one encrypted
        // to it is dropped.
        let old = ring();
        let mut stale = split(&normalise(&vcard::parse("BEGIN:VCARD\r\nFN:A\r\nNOTE:n\r\nEND:VCARD\r\n")[0], "p-"), &old).unwrap();
        assert!(resign_if_needed(&stale, &r).unwrap().is_some());
        let kept = drop_undecryptable(&stale, &r).unwrap().unwrap();
        assert_eq!(kept.iter().map(|c| c.kind).collect::<Vec<_>>(), [2]);
        assert!(cards::read(&kept[0], &r).is_ok());
        stale.retain(|c| c.kind == 2);
        assert!(drop_undecryptable(&stale, &r).unwrap().is_none());
    }
}
