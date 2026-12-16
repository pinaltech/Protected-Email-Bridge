//! Meetings for calendar events and booking pages (§21.17).

use zeroize::Zeroizing;

use super::model::{Schedule, meeting_type};
use super::{MeetClient, MeetingLink, NewMeeting, OpenedMeeting, api};
use crate::calendar::booking::BookingMeeting;
use crate::calendar::external::{Conference, provider};
use crate::error::Result;

/// A meeting attached to a calendar event: the conference properties to
/// write (provider 2; the URL goes only into the encrypted part) and
/// `VideoConferencingData.MeetEncryptedTitle` for the event write.
pub struct EventMeeting {
    pub opened: OpenedMeeting,
    pub conference: Conference,
    pub encrypted_title: String,
}

impl MeetClient {
    /// Create the meeting of a calendar event: `Type` 2, the
    /// hosted-calendar flag, the event title as name.
    pub async fn meeting_for_event(&self, title: &str, schedule: Schedule, organiser_email: &str) -> Result<EventMeeting> {
        let opened = self
            .create_meeting(&NewMeeting {
                name: title.to_string(),
                kind: meeting_type::SCHEDULED,
                schedule: Some(Schedule { rrule: None, ..schedule }),
                hosted_calendar: true,
                ..Default::default()
            })
            .await?;
        Ok(self.event_meeting(opened, organiser_email))
    }

    fn event_meeting(&self, opened: OpenedMeeting, organiser_email: &str) -> EventMeeting {
        let conference = Conference {
            id: opened.link.link_name.clone(),
            provider: provider::OPERATOR,
            url: opened.url(&self.cfg).to_string(),
            password: None,
            host: Some(organiser_email.to_string()),
        };
        EventMeeting {
            encrypted_title: opened.meeting.meeting_name.clone(),
            conference,
            opened,
        }
    }

    /// Attach an existing meeting from its link: read it by link name and
    /// check that the link's password decrypts its session key.
    pub async fn attach_existing(&self, link: &str, organiser_email: &str) -> Result<EventMeeting> {
        let link = MeetingLink::parse(link)?;
        let meeting = api::by_link(&self.api, &link.link_name).await?;
        let opened = self.open_with_password(&meeting, &link.password)?;
        Ok(self.event_meeting(opened, organiser_email))
    }

    /// The `VideoConferencingData.MeetEncryptedTitle` of an event whose
    /// title changed: the new title under the meeting's metadata key. The
    /// organiser's Calendar Client sends it in the event update and the
    /// Service updates the meeting record; it does not rename or
    /// reschedule the meeting itself.
    pub fn encrypted_title(&self, opened: &OpenedMeeting, title: &str) -> Result<String> {
        let km = self.metadata_key(&opened.session_key)?;
        self.encrypt_name(&km, title)
    }

    /// The meeting a booking visitor creates when the page asks for a
    /// conference link: Scheduled, named `<page summary> (<visitor
    /// name>)`, without `AddressID` or escrow, with the hosted-calendar
    /// flag, over the slot in the slot's zone. Pass the result to
    /// `CalendarClient::book_slot_with`: the link goes into the event's
    /// `LOCATION` and the link name into `MeetingLinkName`.
    pub async fn meeting_for_booking(
        &self,
        page_summary: &str,
        visitor_name: &str,
        slot: &crate::calendar::booking::Slot,
    ) -> Result<BookingMeeting> {
        let opened = self
            .create_meeting(&NewMeeting {
                name: format!("{page_summary} ({visitor_name})"),
                kind: meeting_type::SCHEDULED,
                schedule: Some(Schedule::from_unix(slot.start_time, slot.end_time, &slot.timezone, None)),
                hosted_calendar: true,
                unowned: true,
                ..Default::default()
            })
            .await?;
        let link: Zeroizing<String> = opened.url(&self.cfg);
        Ok(BookingMeeting {
            link: link.to_string(),
            link_name: opened.link.link_name,
        })
    }
}
