//! A client-driven migration of one folder (§12.4 steps 1–6): the folder is
//! examined, its present UIDs compared with those the service already
//! imported (by source ID), new messages fetched and imported into the
//! folder's sync state, vanished ones deleted, and UIDVALIDITY, UIDNEXT and
//! HIGHESTMODSEQ kept on the folder state. A changed UIDVALIDITY starts the
//! folder over.

use std::collections::{BTreeSet, HashSet};

use super::FolderState;
use super::source::{Examined, ImapSource, SourceMailbox, SourceMessage};
use crate::clients::Clients;
use crate::config::limits::IMPORT_REQUEST_CAP;
use crate::entity::Entity;
use crate::ids::IdTuple;
use crate::import::{ImportMessage, MigrationSource};
use crate::mail::{MailState, Mailbox, reply_type};
use crate::Result;

/// What one folder run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderReport {
    pub examined: Examined,
    pub imported: usize,
    pub deleted: usize,
    /// UIDVALIDITY changed: the earlier imports could not be matched.
    pub restarted: bool,
    /// Messages that could not be read or imported: UID and why.
    pub failed: Vec<(u32, String)>,
}

/// The state and flags of a migrated message (§12.4 step 5).
pub fn mapped(message: &SourceMessage, special_use: Option<&str>) -> (MailState, bool, u64) {
    let has = |f: &str| message.flags.iter().any(|x| x.eq_ignore_ascii_case(f));
    let label = |l: &str| message.labels.iter().any(|x| x.eq_ignore_ascii_case(l));
    let state = match special_use {
        Some(s) if s.eq_ignore_ascii_case("\\Sent") => MailState::Sent,
        Some(s) if s.eq_ignore_ascii_case("\\Drafts") => MailState::Draft,
        _ if label("\\Sent") => MailState::Sent,
        _ if label("\\Draft") || has("\\Draft") => MailState::Draft,
        _ => MailState::Received,
    };
    (state, !has("\\Seen"), reply_type(has("\\Answered"), has("$Forwarded")))
}

/// Migrates one folder from `source` into the folder sync state `state` (registered with
/// [`MigrationClient::add_client_folder`](super::MigrationClient::add_client_folder)).
/// The service imports asynchronously (§12.5), so a message counts as
/// imported only once it is in the imported mails list: run a folder again
/// only after the previous run's imports were processed, or they are sent twice.
pub async fn sync_folder(clients: &Clients, mailbox: &Mailbox, source: &mut ImapSource, folder: &SourceMailbox, state: &FolderState) -> Result<FolderReport> {
    let examined = source.examine(folder).await?;
    let restarted = state.uid_validity.is_some_and(|v| Some(v) != examined.uid_validity);
    let present: BTreeSet<u32> = source.uids(examined.exists).await?.into_iter().collect();
    let importer = clients.importer();
    let previous = match (&state.imported_mails, restarted) {
        (Some(list), false) => importer.imported_migration_mails(list).await?,
        _ => Vec::new(),
    };
    let known: HashSet<u32> = previous.iter().filter_map(|m| m.source_id.parse().ok()).collect();
    let new: Vec<u32> = present.iter().copied().filter(|u| !known.contains(u)).collect();
    let mut report = FolderReport { examined: examined.clone(), restarted, ..Default::default() };

    let mut batch: Vec<Entity> = Vec::new();
    let mut size = 0;
    for chunk in new.chunks(super::source::FETCH_BATCH) {
        for m in source.fetch(chunk).await? {
            let parsed = match crate::smtp::parse::parse_message(&m.raw, true) {
                Ok(p) => p,
                Err(e) => {
                    report.failed.push((m.uid, e.to_string()));
                    continue;
                }
            };
            let (mail_state, unread, reply) = mapped(&m, folder.special_use.as_deref());
            let received_ms = m.internal_date.map(|s| s * 1000).unwrap_or_else(|| parsed.root.header.get("Date").and_then(|d| crate::mime::parse_date(&d)).map(|d| d.timestamp_millis()).unwrap_or(0));
            let mut message = ImportMessage::new(parsed, mail_state, unread, reply, received_ms);
            message.migration = Some(MigrationSource { source_id: m.uid.to_string(), imap_uid: Some(m.uid), mod_seq: m.mod_seq });
            let record = match importer.record(&mailbox.mail_group, &message, &[]).await {
                Ok(r) => r,
                Err(e) => {
                    report.failed.push((m.uid, e.to_string()));
                    continue;
                }
            };
            let len = serde_json::to_string(&record.0).map(|s| s.len()).unwrap_or(0);
            if len > IMPORT_REQUEST_CAP {
                report.failed.push((m.uid, "too large to import".into()));
                continue;
            }
            if size + len > IMPORT_REQUEST_CAP && !batch.is_empty() {
                report.imported += batch.len();
                importer.post_migrated(&state.id, std::mem::take(&mut batch)).await?;
                size = 0;
            }
            size += len;
            batch.push(record);
        }
    }
    if !batch.is_empty() {
        report.imported += batch.len();
        importer.post_migrated(&state.id, batch).await?;
    }

    // Imported before and gone from the provider: delete them here too (§12.4 step 3).
    let entry_model = clients.entities.models().require(clients.rest().mail_namespace(), 1450)?.clone();
    let mut gone = Vec::new();
    for m in previous.iter().filter(|m| m.source_id.parse::<u32>().is_ok_and(|u| !present.contains(&u))) {
        match clients.rest().load(&entry_model, Some(&m.entry.list_id), &m.entry.element_id).await {
            Ok(entry) => gone.extend(entry.single_ref_tuple(1456)),
            Err(e) if e.status() == Some(404) => {}
            Err(e) => return Err(e),
        }
    }
    if !gone.is_empty() {
        clients.mail().delete_mails(&gone, None).await?;
        report.deleted = gone.len();
    }

    keep_progress(clients, &state.id, &examined).await?;
    Ok(report)
}

/// Writes UIDVALIDITY, UIDNEXT and HIGHESTMODSEQ to the folder state (§12.4 step 6).
async fn keep_progress(clients: &Clients, id: &IdTuple, e: &Examined) -> Result<()> {
    let model = clients.entities.models().require(clients.rest().mail_namespace(), 1895)?.clone();
    let wire = clients.rest().load(&model, Some(&id.list_id), &id.element_id).await?;
    let mut plain = clients.entities.decrypt(&model, &wire).await?.entity;
    plain.set_opt_str(1976, e.uid_validity.map(|v| v.to_string())).set_opt_str(1977, e.uid_next.map(|v| v.to_string())).set_opt_str(1978, e.highest_mod_seq.map(|v| v.to_string()));
    clients.entities.update(&model, &wire, &plain).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use crate::crypto::AesKey;
    use crate::crypto::sym::wrap_key;
    use crate::encoding::b64;
    use crate::entity::codec::{EncryptionKey, encrypt_instance};
    use crate::ids::{MailSetEntryId, generated_id};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::Method;
    use crate::rest::stub::{StubHttp, crud, json_response, record};

    /// A provider's IMAP server answering a fixed conversation.
    async fn provider(conn: tokio::io::DuplexStream) -> Vec<String> {
        let (rd, mut wr) = tokio::io::split(conn);
        let mut rd = BufReader::new(rd);
        let mut seen = Vec::new();
        wr.write_all(b"* OK ready\r\n").await.unwrap();
        let mail = |subject: &str| format!("Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nFrom: Bob <bob@example.net>\r\nTo: carol@example.net\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x>\r\n\r\nbody of {subject}\r\n");
        loop {
            let mut line = String::new();
            if rd.read_line(&mut line).await.unwrap() == 0 {
                return seen;
            }
            let (tag, cmd) = line.trim_end().split_once(' ').unwrap();
            seen.push(cmd.to_string());
            let reply = match cmd.split(' ').next().unwrap() {
                "CAPABILITY" => "* CAPABILITY IMAP4rev1 SPECIAL-USE CONDSTORE AUTH=PLAIN\r\n".to_string(),
                "LOGIN" => String::new(),
                "LIST" => "* LIST (\\HasNoChildren) \"/\" INBOX\r\n* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Items\"\r\n* LIST (\\Noselect) \"/\" \"&AOk-t&AOk-\"\r\n".to_string(),
                "EXAMINE" => "* 3 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n* OK [UIDNEXT 13] ok\r\n* OK [HIGHESTMODSEQ 99] ok\r\n".to_string(),
                "FETCH" => "* 1 FETCH (UID 10)\r\n* 2 FETCH (UID 11)\r\n* 3 FETCH (UID 12)\r\n".to_string(),
                "UID" => {
                    let mut out = String::new();
                    for (n, (uid, subject, flags)) in [(11, "eleven", "\\Seen \\Answered"), (12, "twelve", "")].iter().enumerate() {
                        if cmd.contains(&uid.to_string()) || cmd.contains("11:12") {
                            let m = mail(subject);
                            out.push_str(&format!("* {} FETCH (UID {uid} MODSEQ (5) FLAGS ({flags}) INTERNALDATE \"14-Nov-2023 22:13:20 +0000\" RFC822.SIZE {} RFC822 {{{}}}\r\n{m})\r\n", n + 2, m.len(), m.len()));
                        }
                    }
                    out
                }
                "LOGOUT" => "* BYE\r\n".to_string(),
                _ => return seen,
            };
            wr.write_all(format!("{reply}{tag} OK done\r\n").as_bytes()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_folder_is_imported_and_kept_in_step() {
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(provider(server_side));
        let mut source = ImapSource::over(client_side).await.unwrap();
        assert!(source.has_capability("SPECIAL-USE"));
        source.login("carol", "pw \"quoted\"").await.unwrap();
        let boxes = source.list().await.unwrap();
        assert_eq!(boxes.iter().map(|b| (b.name.as_str(), b.special_use.as_deref(), b.selectable)).collect::<Vec<_>>(), [("INBOX", Some("\\Inbox"), true), ("Sent Items", Some("\\Sent"), true), ("été", None, false)]);

        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = crate::entities::EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let clients = Clients { entities: Arc::new(entities), blobs: Arc::new(crate::blob::BlobClient::new(rest)) };
        let mailbox = Mailbox { mail_group: "MG".into(), group_root: Entity::new(), mailbox: Entity::new(), mail_sets_list: "SETS".into(), mail_details_drafts_list: None, current_mail_bag: Some("ML".into()) };

        // UID 10 was imported before and is still there; UID 9 was imported and is gone.
        let entry = |n: u32| MailSetEntryId::encode(1_700_000_000_000, &generated_id(1_700_000_000_000, n, 0)).unwrap();
        let imported = json!([
            {"1875": ["IM", "a"], "1879": "10", "1881": "<ten@x>", "1882": [["EI", entry(10)]]},
            {"1875": ["IM", "b"], "1879": "9", "1881": "<nine@x>", "1882": [["EI", entry(9)]]}
        ]);
        stub.on(Method::Get, "/rest/tutanota/importedmigrationmail/IM", move |_| json_response(imported.clone()));
        let e9 = entry(9);
        stub.on(Method::Get, &format!("/rest/tutanota/mailsetentry/EI/{e9}"), |_| json_response(json!({"1452": ["EI", "x"], "1456": [["ML", "M9"]]})));
        let posted = record(&stub, Method::Post, "/rest/tutanota/importmailservice", Value::Null);
        let deleted = record(&stub, Method::Delete, "/rest/tutanota/mailservice", Value::Null);
        let states = crud(&stub, &models, "tutanota", 1895, Some("FS"));
        let sk = AesKey::generate();
        let plain = Entity::new().with(1897, json!(["FS", "F1"])).with(1900, "MG").with(1901, b64(wrap_key(&mk, &sk))).with(1904, "Sent Items").with(1908, "0").with(1976, "7").with(1909, json!(["IM"]));
        states.lock().unwrap().insert("F1".into(), encrypt_instance(&models, models.require("tutanota", 1895).unwrap(), &plain, Some(&EncryptionKey::CbcSession(sk))).unwrap().into_value());
        let state = FolderState { id: IdTuple::new("FS", "F1"), path: "Sent Items".into(), special_use: Some("\\Sent".into()), status: None, uid_validity: Some(7), uid_next: None, highest_mod_seq: None, target: None, imported_mails: Some("IM".into()) };

        let report = sync_folder(&clients, &mailbox, &mut source, &boxes[1], &state).await.unwrap();
        assert_eq!((report.imported, report.deleted, report.restarted, report.failed.clone()), (2, 1, false, vec![]));
        let body = crate::rest::stub::last(&posted);
        assert_eq!(body["1964"], json!([["FS", "F1"]]));
        let records: Vec<Value> = body["2216"].as_array().unwrap().iter().map(|w| serde_json::from_str(w["730"].as_str().unwrap()).unwrap()).collect();
        assert_eq!(records.iter().map(|r| r["2215"][0]["2196"].as_str().unwrap()).collect::<Vec<_>>(), ["11", "12"]);
        assert_eq!(records[0]["2215"][0]["2197"], "5");
        assert_eq!(crate::rest::stub::last(&deleted)["421"], json!([["ML", "M9"]]));
        let kept = states.lock().unwrap()["F1"].clone();
        assert_eq!((kept["1977"].as_str(), kept["1978"].as_str()), (Some("13"), Some("99")));
        source.logout().await.unwrap();
        let commands = server.await.unwrap();
        assert!(commands.iter().any(|c| c.starts_with("EXAMINE \"Sent Items\" (CONDSTORE)")), "{commands:?}");
        assert!(commands.iter().any(|c| c == "UID FETCH 11:12 (UID RFC822 FLAGS INTERNALDATE RFC822.SIZE MODSEQ)"), "{commands:?}");
        assert!(commands.iter().any(|c| c == "LOGIN \"carol\" \"pw \\\"quoted\\\"\""), "{commands:?}");
    }

    #[tokio::test]
    async fn tls_trusts_the_accounts_own_certificate() {
        let identity = crate::tls::TlsIdentity::generate().unwrap();
        let acceptor = identity.acceptor().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(tls) = acceptor.accept(tcp).await else { continue };
                let (rd, mut wr) = tokio::io::split(tls);
                let mut rd = BufReader::new(rd);
                wr.write_all(b"* OK ready\r\n").await.unwrap();
                let mut line = String::new();
                while rd.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let tag = line.split(' ').next().unwrap().to_string();
                    wr.write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n").as_bytes()).await.unwrap();
                    line.clear();
                }
            }
        });
        #[derive(Default)]
        struct Seen(std::sync::Mutex<Vec<String>>);
        impl crate::rest::transport::ConnectionObserver for Seen {
            fn connected(&self, i: &crate::rest::transport::ConnectionInfo) {
                self.0.lock().unwrap().push(format!("{} {}", i.version.clone().unwrap_or_default(), i.cipher.is_some()));
            }
            fn failed(&self, _: &str, _: u16, e: &str) {
                self.0.lock().unwrap().push(format!("failed {e}"));
            }
        }
        let seen = Arc::new(Seen::default());
        let transport = crate::rest::transport::TransportOptions { observer: Some(seen.clone()), ..Default::default() };
        let mut account = super::super::ImapAccount { host: "127.0.0.1".into(), port, username: "u".into(), password: Default::default(), use_tls: true, ignore_certificate_errors: false, custom_certificate: None };
        assert!(ImapSource::connect(&transport, &account, super::super::source::Security::ImplicitTls).await.is_err(), "a self-signed certificate is refused");
        account.custom_certificate = Some(identity.cert_der.clone());
        let source = ImapSource::connect(&transport, &account, super::super::source::Security::ImplicitTls).await.unwrap();
        assert!(source.has_capability("IMAP4rev1"));
        let seen = seen.0.lock().unwrap().clone();
        assert!(seen[0].starts_with("failed ") && seen[1] == "TLS 1.3 true", "{seen:?}");
    }

    #[test]
    fn flags_and_folders_map_to_state() {
        let m = |flags: &[&str], labels: &[&str]| SourceMessage { uid: 1, flags: flags.iter().map(|s| s.to_string()).collect(), internal_date: None, mod_seq: None, labels: labels.iter().map(|s| s.to_string()).collect(), raw: vec![] };
        assert_eq!(mapped(&m(&["\\Seen"], &[]), Some("\\Sent")), (MailState::Sent, false, 0));
        assert_eq!(mapped(&m(&["\\Answered", "$Forwarded"], &[]), None), (MailState::Received, true, 3));
        assert_eq!(mapped(&m(&[], &["\\Draft"]), Some("\\All")), (MailState::Draft, true, 0));
    }
}
