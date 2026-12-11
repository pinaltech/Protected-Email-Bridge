//! Sending invitations, replies and cancellations (§13.7): a mail with the
//! iCalendar method set and the `.ics` file (§13.8) attached, sent
//! confidentially when every recipient is an internal user (§11.9).

use super::ics::{export, invitation_file_name};
use super::{Attendee, AttendeeStatus, CalendarEvent};
use crate::ids::IdTuple;
use crate::mail::send::{ConversationType, DraftContent, NewAttachment, Recipient, SendOptions, SentMail, all_internal};
use crate::mail::{MailAddress, MailClient, MailDetails};
use crate::{Error, Result};

/// iCalendar methods of invitation mails (Appendix A.26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationMethod {
    Request = 2,
    Reply = 3,
    Cancel = 5,
}

/// The mail around an invitation file.
#[derive(Debug, Clone)]
pub struct InvitationMail {
    pub sender: Recipient,
    pub subject: String,
    /// HTML or plain text shown to recipients whose client ignores the file.
    pub body: String,
    /// `PRODID` of the file (§13.8).
    pub prodid: String,
    pub language: String,
}

fn recipient(a: &Attendee) -> Recipient {
    Recipient::new(a.name.clone(), a.address.clone())
}

impl MailClient<'_> {
    /// Sends one invitation mail from `mail_group` to `recipients`. Returns the sent mail.
    pub async fn send_calendar_mail(&self, mail_group: &str, mail: &InvitationMail, events: &[CalendarEvent], method: InvitationMethod, recipients: &[Recipient]) -> Result<SentMail> {
        if recipients.is_empty() {
            return Err(Error::invalid("an invitation needs recipients"));
        }
        let now = self.entities.rest().clock().now_ms();
        let ics = export(events, method as u64, &mail.prodid, now);
        let method_name = super::ics::method_name(method as u64);
        let addresses: Vec<String> = recipients.iter().map(|r| r.address.clone()).collect();
        let confidential = all_internal(self.entities.rest(), &addresses).await?;
        let content = DraftContent {
            sender: mail.sender.clone(),
            to: recipients.to_vec(),
            subject: mail.subject.clone(),
            body: mail.body.clone(),
            confidential,
            method: method as u64,
            added_attachments: vec![NewAttachment { name: invitation_file_name(method as u64, now), mime_type: format!("text/calendar; method={method_name}"), content_id: None, data: ics.into_bytes() }],
            ..Default::default()
        };
        let draft: IdTuple = self.create_draft(mail_group, &content, ConversationType::New, None).await?;
        let details = MailDetails { to: recipients.iter().map(|r| MailAddress { name: r.name.clone(), address: r.address.clone(), contact: None }).collect(), ..Default::default() };
        self.send_draft(&draft, &details, &SendOptions { language: mail.language.clone(), ..Default::default() }).await
    }

    /// The organizer invites every attendee except itself (REQUEST).
    pub async fn send_invitation(&self, mail_group: &str, mail: &InvitationMail, event: &CalendarEvent) -> Result<SentMail> {
        let organizer = event.organizer.as_ref().map(|o| o.address.to_lowercase());
        let to: Vec<Recipient> = event.attendees.iter().filter(|a| Some(a.address.to_lowercase()) != organizer).map(recipient).collect();
        self.send_calendar_mail(mail_group, mail, std::slice::from_ref(event), InvitationMethod::Request, &to).await
    }

    /// The organizer cancels the event (or an occurrence, with a recurrence ID) for every attendee (CANCEL).
    pub async fn send_cancellation(&self, mail_group: &str, mail: &InvitationMail, event: &CalendarEvent) -> Result<SentMail> {
        let organizer = event.organizer.as_ref().map(|o| o.address.to_lowercase());
        let to: Vec<Recipient> = event.attendees.iter().filter(|a| Some(a.address.to_lowercase()) != organizer).map(recipient).collect();
        self.send_calendar_mail(mail_group, mail, std::slice::from_ref(event), InvitationMethod::Cancel, &to).await
    }

    /// An attendee answers the organizer (REPLY): the file lists only the
    /// answering attendee with its new status.
    pub async fn send_reply(&self, mail_group: &str, mail: &InvitationMail, event: &CalendarEvent, attendee_address: &str, status: AttendeeStatus) -> Result<SentMail> {
        let organizer = event.organizer.as_ref().ok_or_else(|| Error::invalid("the event has no organizer to reply to"))?;
        let me = event.attendees.iter().find(|a| a.address.eq_ignore_ascii_case(attendee_address)).ok_or_else(|| Error::invalid("not an attendee of this event"))?;
        let mut reply = event.clone();
        reply.attendees = vec![Attendee { status, ..me.clone() }];
        reply.alarms.clear();
        self.send_calendar_mail(mail_group, mail, &[reply], InvitationMethod::Reply, &[recipient(organizer)]).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::*;
    use crate::blob::BlobClient;
    use crate::crypto::AesKey;
    use crate::crypto::sym::{Legacy, decrypt_bytes, unwrap_key, wrap_key};
    use crate::entities::EntityClient;
    use crate::entity::Entity;
    use crate::entity::codec::{KeyMaterial, decrypt_instance};
    use crate::keys::KeyChain;
    use crate::keys::tests::{membership_json, rest};
    use crate::rest::http::{HttpResponse, Method};
    use crate::rest::stub::{StubHttp, transfer_to_target};

    fn json_response(v: Value) -> HttpResponse {
        HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
    }

    #[tokio::test]
    async fn invitation_reply_and_cancellation_mails() {
        let stub = StubHttp::new();
        let (pk, ugk, mk) = (AesKey::generate(), AesKey::generate(), AesKey::generate());
        let user = Entity::from_wire(json!({"86": "U", "95": [membership_json("UG", &wrap_key(&pk, &ugk), 0, 0, 0)], "96": [membership_json("MG", &wrap_key(&ugk, &mk), 0, 0, 5)]})).unwrap();
        let rest = rest(&stub);
        let models = rest.models().clone();
        let entities = EntityClient::new(Arc::new(KeyChain::new(rest.clone(), &user, &pk).unwrap()));
        let blobs = BlobClient::new(rest);
        stub.on(Method::Get, "/rest/sys/publickeyservice", |_| HttpResponse::new(404, ""));
        stub.on(Method::Post, "/rest/storage/blobaccesstokenservice", |_| json_response(json!({"82": "0", "161": [{"158": "i", "159": "TOK", "192": "99999999999999", "209": "1", "160": [{"155": "s", "156": "https://blob.test"}]}]})));
        let uploaded = Arc::new(Mutex::new(Vec::new()));
        let u2 = uploaded.clone();
        stub.on(Method::Post, "/rest/storage/blobservice", move |req| {
            u2.lock().unwrap().push(req.body.clone().unwrap());
            json_response(json!({"126": "0", "127": "REF"}))
        });
        let drafts = Arc::new(Mutex::new(Vec::<Value>::new()));
        let d2 = drafts.clone();
        stub.on(Method::Post, "/rest/tutanota/draftservice", move |req| {
            d2.lock().unwrap().push(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap());
            json_response(json!({"517": "0", "518": [["ML", "D"]]}))
        });
        let sk = AesKey::generate();
        let draft = crate::entity::codec::encrypt_instance(&models, models.require("tutanota", 97).unwrap(), &Entity::new().with(99, json!(["ML", "D"])).with(105, "x").with(587, "MG").with(102, crate::encoding::b64(wrap_key(&mk, &sk))), Some(&crate::entity::codec::EncryptionKey::CbcSession(sk))).unwrap().into_value();
        stub.on(Method::Get, "/rest/tutanota/mail/ML/D", move |_| json_response(draft.clone()));
        stub.on(Method::Get, "/rest/tutanota/file/ML", |_| json_response(json!([])));
        stub.on(Method::Post, "/rest/tutanota/senddraftservice", |_| json_response(json!({"558": "0", "559": "<i@x>", "560": "0", "561": [], "562": [["ML", "S"]]})));

        let client = MailClient::new(&entities, &blobs);
        let me = Attendee { name: "Me".into(), address: "me@example.org".into(), status: AttendeeStatus::Accepted };
        let bob = Attendee { name: "Bob".into(), address: "bob@example.net".into(), status: AttendeeStatus::NeedsAction };
        let event = CalendarEvent { uid: Some("u1@x".into()), summary: "Planning".into(), start_ms: 1_700_000_000_000, end_ms: 1_700_003_600_000, organizer: Some(me.clone()), attendees: vec![me.clone(), bob.clone()], ..Default::default() };
        let mail = InvitationMail { sender: Recipient::new("Me", "me@example.org"), subject: "Invitation: Planning".into(), body: "You are invited".into(), prodid: "-//test//EN".into(), language: "en".into() };

        assert_eq!(client.send_invitation("MG", &mail, &event).await.unwrap().message_id, "<i@x>");
        let body = drafts.lock().unwrap()[0].clone();
        let data = &body["515"][0];
        let mail_ta = transfer_to_target(&models, models.require("tutanota", 2058).unwrap(), &Entity::from_wire(data["2069"][0].clone()).unwrap());
        assert_ne!(mail_ta.str(1120), Some("2"), "the method is encrypted");
        let msk = unwrap_key(&mk, &mail_ta.bytes(102).unwrap().unwrap(), Legacy::Reject).unwrap();
        let decrypted = decrypt_instance(&models, models.require("tutanota", 97).unwrap(), &mail_ta, &KeyMaterial::session(msk));
        assert_eq!((decrypted.entity.str(1120), decrypted.entity.str(426)), (Some("2"), Some("0")));
        let file_ta = Entity::from_wire(data["506"][0]["494"][0]["2068"][0].clone()).unwrap();
        let file = transfer_to_target(&models, models.require("tutanota", 2021).unwrap(), &file_ta);
        let fsk = unwrap_key(&mk, &file.bytes(18).unwrap().unwrap(), Legacy::Reject).unwrap();
        let file = decrypt_instance(&models, models.require("tutanota", 13).unwrap(), &file, &KeyMaterial::session(fsk.clone()));
        assert!(file.entity.string(21).starts_with("request-"));
        assert_eq!(file.entity.str(23), Some("text/calendar; method=REQUEST"));
        let ics = String::from_utf8(decrypt_bytes(&fsk, &uploaded.lock().unwrap()[0], Legacy::Reject).unwrap()).unwrap();
        let parsed = super::super::ics::parse(&ics).unwrap();
        assert_eq!((parsed.method.as_deref(), parsed.events[0].uid.as_deref()), (Some("REQUEST"), Some("u1@x")));
        assert_eq!(parsed.events[0].attendees.len(), 2);

        client.send_reply("MG", &mail, &event, "bob@example.net", AttendeeStatus::Declined).await.unwrap();
        let ics = String::from_utf8(decrypt_bytes(&fsk_of(&models, &mk, &drafts.lock().unwrap()[1]), &uploaded.lock().unwrap()[1], Legacy::Reject).unwrap()).unwrap();
        let parsed = super::super::ics::parse(&ics).unwrap();
        assert_eq!(parsed.method.as_deref(), Some("REPLY"));
        assert_eq!(parsed.events[0].attendees, vec![Attendee { status: AttendeeStatus::Declined, ..bob.clone() }]);
        client.send_cancellation("MG", &mail, &event).await.unwrap();
        assert!(client.send_reply("MG", &mail, &event, "stranger@example.net", AttendeeStatus::Accepted).await.is_err());
    }

    fn fsk_of(models: &crate::model::TypeModels, mk: &AesKey, draft: &Value) -> AesKey {
        let file_ta = Entity::from_wire(draft["515"][0]["506"][0]["494"][0]["2068"][0].clone()).unwrap();
        let file = transfer_to_target(models, models.require("tutanota", 2021).unwrap(), &file_ta);
        unwrap_key(mk, &file.bytes(18).unwrap().unwrap(), Legacy::Reject).unwrap()
    }
}
