//! One signed-in account's clients, owned and cheap to clone, for
//! applications that keep a session across threads and tasks. The
//! per-area clients borrow from it for the length of a call.

use std::sync::Arc;

use crate::auth::Session;
use crate::blob::BlobClient;
use crate::calendar::store::CalendarClient;
use crate::contacts::book::ContactClient;
use crate::contacts::lists::ContactListClient;
use crate::drive::files::DriveClient;
use crate::entities::EntityClient;
use crate::groups::GroupClient;
use crate::import::Importer;
use crate::keys::KeyChain;
use crate::mail::MailClient;
use crate::manage::AccountManager;
use crate::migration::MigrationClient;
use crate::rest::RestClient;

/// The entity and blob clients of one session (both `Send + Sync`).
#[derive(Clone)]
pub struct Clients {
    pub entities: Arc<EntityClient>,
    pub blobs: Arc<BlobClient>,
}

impl Clients {
    /// The clients of a session, sharing its keys.
    pub fn of(session: &Session) -> Self {
        let entities = EntityClient::new(session.keys().clone());
        entities.set_aead(session.entities().aead());
        Clients { entities: Arc::new(entities), blobs: Arc::new(BlobClient::new(session.rest().clone())) }
    }

    pub fn rest(&self) -> &Arc<RestClient> {
        self.entities.rest()
    }

    pub fn keys(&self) -> &Arc<KeyChain> {
        self.entities.keys()
    }

    pub fn mail(&self) -> MailClient<'_> {
        MailClient::new(&self.entities, &self.blobs)
    }

    pub fn calendar(&self) -> CalendarClient<'_> {
        CalendarClient::new(&self.entities, &self.blobs)
    }

    pub fn contacts(&self) -> ContactClient<'_> {
        ContactClient::new(&self.entities)
    }

    pub fn contact_lists(&self) -> ContactListClient<'_> {
        ContactListClient::new(&self.entities)
    }

    pub fn drive(&self) -> DriveClient<'_> {
        DriveClient::new(&self.entities, &self.blobs)
    }

    pub fn groups(&self) -> GroupClient<'_> {
        GroupClient::new(&self.entities)
    }

    pub fn importer(&self) -> Importer<'_> {
        Importer::new(&self.entities, &self.blobs)
    }

    pub fn account(&self) -> AccountManager<'_> {
        AccountManager::new(&self.entities)
    }

    pub fn migration(&self) -> MigrationClient<'_> {
        MigrationClient::new(&self.entities)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawnable<F: std::future::Future + Send + 'static>(_: F) {}

    /// Calls through owned clients can move to another task.
    #[test]
    fn calls_are_send_and_static() {
        fn check(c: Clients) {
            spawnable(async move {
                let ids = [crate::ids::IdTuple::new("L", "E")];
                let _ = c.mail().set_unread(&ids, false).await;
                let _ = c.contacts().contacts().await;
                let _ = c.calendar().root("G").await;
            });
        }
        let _ = check;
    }
}
