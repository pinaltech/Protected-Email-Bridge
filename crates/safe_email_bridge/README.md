# safe_email_bridge

A Rust library (edition 2024, `rust-version = "1.98"`) implementing the client
side of the end-to-end encrypted mail, calendar, contacts and storage service
protocol described in `SPECIFICATION_SAFE.md`, and a local gateway that
bridges it to standard mail clients: an IMAP server and an SMTP submission
server on the loopback interface. The service itself offers neither (§12.1);
the gateway maps them onto mail sets, drafts and sending, and the importer.

## Modules

| Module | Spec | Contents |
|---|---|---|
| `drive` | §15 | Share secrets (BLAKE3 share key, wrapped file session key, password salt, Argon2id password key, verifier, owner-encrypted password), link fragments and links, link parsing, share creation, anonymous opening with the access-token and verifier headers; share updates (password and expiration, secrets re-derived from the share record), deletion, and anonymous downloads through `drivefilesharetokenservice` with the access token on blob requests; `files`: `DriveClient` (§15.1, §15.2): initialisation, the drive group root, folders and files with their session keys, folder listing through file refs, uploads (drive-file archive, file transfer aggregate in session-key mode), folder creation, renames re-using the item's key material, moves (per source list, 50 per call, not into the trash or a moved folder; optionally renaming in the same request), content replaced (`replace_content`: a new file of the same name, the old one trashed and deleted, since §15.2 has no content update), copies with names encrypted under each item's session key, trash and restore (50 per call), deletion, downloads, sharing a file with the file group key of its owner key version |
| `encoding` | §1.5, §4.2, §7.8.3 | B64, B64URL, the sortable B64EXT alphabet, length-prefixed byte arrays |
| `error` | §3.6 | `Error`, `StatusKind` per status, and `Error::action` (`ErrorAction`: offline, retry later, sign in again, account unusable, update the client, gone, limit reached, check recipients, fail) with `retry_after` |
| `events` | §9 | Event-channel URL (model versions, client version, user, token, phishing-marker resume, `groupsToLastEventBatchIds`); parsing of `entityUpdate` (entity updates with embedded instances, blob instances and patch lists), `unreadCounterUpdate`, `phishingMarkers`, `leaderStatus`, `operationStatusUpdate`, `initialSyncWorkEstimate`, `initialSyncDone`, unknown types; the application-types hash carried by messages; `SyncState` (synthetic start IDs at server-now − 5 s, last batch per group, 44-day out-of-sync check); close-code policy with randomised reconnect delays; `EventConnection` over tokio-tungstenite with rustls (ring, or aws-lc with the `aws-lc` feature); `EventConnection::connect_with` over the transport's connector and observer; `catch_up` fetches the batches missed since a `SyncState` (open, read until `initialSyncDone`, close) for clients that sync on demand, and `EventBatch::mail_changes` sorts a batch into changed and deleted mails, added and removed mail-set entries and changed mail sets; `OperationTracker` follows drive copies and deletions to success or failure (the gateway's synchroniser feeds `AccountContext::operations`) |
| `groups` | §13.1, §14.3, §14.5 | `GroupClient`: user-area groups (calendar, template, contact list) created with a fresh group key wrapped with the user group key, group root and group info session keys (the latter wrapped with the customer group key) and the name encrypted with the group info session key, and deleted (calendars by group root); invitations (invitation session key over the shared group key, group and inviter names; bucket key encrypted to each invitee through `mail::send::internal_recipient_key_data`; inviter and shared group info session and instance keys wrapped with the shared group key), received invitations from the user group root, acceptance, declining, membership removal |
| `ids` | §4.2, §5.7, §8.3 | Generated IDs (layout, synthetic IDs from timestamps), custom IDs, aggregate IDs, mail-set entry IDs, key-version IDs, root-instance IDs, session IDs from access tokens, `IdTuple` |
| `account` | — | Gateway password (16 random octets, B64URL display, constant-time check), persisted account state (persistent session §8.6, last event batch per group and sync time §9.3/§9.4), password archive keyed by SHA-256 of the primary address, client authentication, `EncryptedFileStore` (AES-256-GCM files, atomic writes) |
| `config` | — | `GatewaySettings` (listener security, ALL mailbox visibility, recovery mailbox name, language for sent mail, import wait, event origin) and gateway limits |
| `gateway` | §11.1, §8.6 | `AccountContext`: one IMAP mailbox set per mailbox (mail group) with its addresses from the group info (primary and enabled aliases), mail sets mapped to IMAP mailboxes, mails applied with their folder and labels while keeping local flags, literals built on demand; `Gateway`: signing sessions in, resuming persistent sessions, client authentication across accounts |
| `imap` | §11.2, §11.6, §12.5 | `mailbox`: names (system sets by kind, `Folders/…` following parents, `Labels/…`), special-use attributes, flags, visibility, UIDVALIDITY, modified UTF-7; `store`: local state with UIDs, `\Deleted`/`\Recent`, membership and change notifications; `admission`: connection rate limit, per-client session caps, login throttle; `backend`: LIST, STATUS, FETCH literals, STORE (`\Seen` and the reply type to the service, other flags local), COPY/MOVE (labels added or removed, folders moved), EXPUNGE (labels removed, Trash and Drafts deleted, other folders moved to Trash), APPEND (drafts, imports, re-APPEND and sent-copy recognition, a recovery mailbox for rejected messages), CREATE/RENAME/DELETE of folders and labels; `server`: the IMAP4rev1 front-end (RFC 3501 with IDLE, ID, MOVE, UNSELECT, NAMESPACE, LITERAL+, SASL-IR, SPECIAL-USE, ENABLE; UTF-8 mailbox names accepted unquoted; STARTTLS or implicit TLS; LOGIN and AUTHENTICATE PLAIN with the gateway password), per-session sequence numbers with untagged EXISTS/EXPUNGE/FETCH updates from the store's notifications, `\Recent` owned by the first session, admission control applied; `wire`: command and literal reading, tokens, sequence sets, dates; `structure`: section byte ranges, ENVELOPE, BODY/BODYSTRUCTURE; `search`: SEARCH keys over flags, dates, headers, text and size |
| `import` | §12.5 | `Importer`: import state for the target folder, import records with the imported mail and details transfer aggregates (instance-key mode under AEAD, session-key mode otherwise), uploaded attachments with deduplication records (attachments imported before are referenced, not uploaded again), labels and threading headers, string-wrapped posting with the 8 MiB limit, polling the state for the new mail |
| `literal` | §12.6 | RFC 5322 literals from mail, details and attachments (stored headers reused), placeholders for mails that cannot be decrypted, and the gateway's local-ID header where asked for (`None` for other clients) |
| `manage` | §8.4, §8.7–§8.9, §11.14, §18 | `AccountManager`: sessions from the user's authentication data and closing them, second factors listed (a security key's credential ID and relying party with it), TOTP added after checking a code, a security key added from its registration (`add_webauthn`: credential ID, relying party, uncompressed P-256 public key, counter -1), removed; alias quota, adding, disabling and re-enabling aliases, the primary address; shared mailboxes created (new group key under the admin key, a post-quantum key pair, encrypted name) and deleted or restored; account deletion with the auth verifier, address take-over, administrator password resets (user group key through the admin-encrypted key, Argon2id); counters read per column or row and written; administrators (§8.11.6): users created with their keys, recovery code and identity key, shared mailboxes (group-info key under the customer key, identity key under the admin key), users deactivated or restored, memberships added and removed; domains (§18.5): custom domains with their DNS check and catch-all mailbox, the TXT verification record, address availability, white-label domains with the session key encrypted to the system administrator and the certificate under it, and the customer server properties |
| `migration` | §12.4 | `MigrationClient`: server-delegated migration (the IMAP account registered with its configuration in an encrypted sync-state transfer aggregate, source folders with special use and target mail set, status changes and postponement, deletion) and client-driven migration (`Provider` codes, credentials with a password or OAuth token stored for the user, a mailbox migration postponed until now with the IMAP configuration for other providers, its folders, folder status by PATCH, status with the postponement re-using the state's key, deletion; transfer aggregates in instance-key mode with a wrapped session key), the stored special-use strings, the OAuth client secret, and reading the accounts' and folders' progress; `source`: an IMAP client for the provider (implicit TLS or STARTTLS over the transport's connector, the platform verifier, the account's own certificate or none where the user said so, LOGIN or XOAUTH2, LIST with special use, read-only EXAMINE with CONDSTORE, UIDs in batches of 2,500, messages by UID ranges in batches of 125 with MODSEQ and Gmail labels); `run::sync_folder`: one folder compared with the service's imported migration mails by source ID, new messages imported with their UID and MODSEQ (state from the folder's special use, unread and reply type from flags), vanished ones deleted, UIDVALIDITY, UIDNEXT and HIGHESTMODSEQ kept on the folder state, a changed UIDVALIDITY starting over; `oauth`: domain presets (provider, fetch method, OAuth settings for Google and Microsoft, IMAP hosts), PKCE (S256), OpenID discovery, the authorisation URL, the code exchange and refresh |
| `mime` | — | An order- and byte-preserving MIME tree (headers, multipart, RFC 2231 parameters), RFC 2047 words, quoted-printable and Base64, charsets, address lists, dates, and the message fingerprint used for duplicate suppression; `html`: a tag scanner, element ranges and a sanitiser |
| `rotation` | §7.10 | `KeyRotation`: pending rotation records and the processing order by rollout (admin or user group first, then one batch for team, customer and user-area groups, then user reload, instance-key sharing and re-sent invitations; 401/423 abort for a later login); new keys with a PQ key pair signed by the group's identity key; the user group rotation as user (admin public key MAC checked, new key published to the admin group's public key with a key MAC) and as admin (distribution key pair, sender authentication, admin key MAC); single-admin rotations with MACs for every other user; multi-admin rotations (publish a distribution key pair, wait, or perform and distribute the new admin key); team and customer groups with member and admin copies; user-area groups with asymmetric updates for members, removal of deleted members, re-issued invitations; applying received group key updates; recovery-code re-encryption; instance-key sharing with former instance keys and symmetric or asymmetric permissions. `Session::rotate_keys` runs it from the session's rollouts, and the gateway runs the login's `RotationJob` once the event channel reports `initialSyncDone` (§7.10.1); group invitations first share the instance keys of both group infos (§7.10.9); `KeyChain` applies the user group key distribution and reads user keys published to the admin group (§7.10.10, §7.10.11); `sync` applies both kinds of update as their events arrive |
| `smtp` | §11.7–§11.9, §12.2 | `server`: EHLO, STARTTLS or implicit TLS, AUTH PLAIN/LOGIN, MAIL/RCPT, DATA and BDAT with size caps; `parse`: charset normalisation, inline image content IDs, attachments and bodies; `dedup`: suppression of repeated submissions and failure throttling; `pipeline`: sender checked against the mailbox's addresses, envelope-only recipients as Bcc, threading from `In-Reply-To`/forwarded IDs, a draft then the send, confidential when every recipient is internal and otherwise with the session key disclosed for the server's MIME rendering |
| `sync` | §9, §11.2 | `Synchroniser`: initial sync of mail sets and every folder's mails, entity updates for mails, mail sets and mail-set entries applied to the IMAP state, batch bookkeeping persisted per group, the out-of-sync reset, reconnects by close code, inbox processing while the server names the gateway the leader, schema refresh on a new announced hash, and the login's key rotations after `initialSyncDone` |
| `templates` | §16.1 | `TemplateClient`: template groups (user-area groups, shareable through `groups`), e-mail templates with per-language contents and knowledge-base entries with keywords, read, created, changed and deleted |
| `tls` | — | Self-signed ECDSA P-256 listener certificate for 127.0.0.1 (ring cannot generate RSA keys), renewal, the shared listener TLS configuration (TLS 1.2 minimum, no client certificates) |
| `auth` | §8 | Salt retrieval with address normalisation; session creation with `B64URL(AV)` (persistent sessions register an access key); second factors: challenge parsing, polling with connection retries, TOTP and WebAuthn submission, cancellation; post-login initialisation (user reload, verifier check with session deletion on mismatch, user group key, rollouts → AEAD scheme); bcrypt → Argon2id migration; persistent-session resume from the session record's access key; logout; password change; verifier tokens; recovery code creation, display and password reset (legacy fixed-IV unwrap); second-factor reset; external-mailbox links and login with the latest-salt-hash check |
| `billing` | §18.1–§18.4 | `BillingClient`: the customer, customer info and accounting info (its key through the public bucket permission), plan limits, the plan catalogue, current and change prices, plan switches (refusals by precondition, Appendix A.68), renewal, termination and revocation with survey data, app-store subscriptions, payment data encrypted with the accounting info's key (§18.3's exception) with 3-D Secure and PayPal, invoice data, gift cards (created under the admin key, `GiftCardLink`, previewed and redeemed with the link's key, options, deletion) and referral codes |
| `blob` | §10 | Write and read access tokens (instance- or archive-scoped) cached until server-clock expiry; per-chunk v1 encryption of ≤ 10 MiB chunks; single uploads with `blobHash`, multi-blob upload body; server fallback on connection errors, 404 and 500; new token and full re-upload / re-download on 403; download body parsing with hash checks and reassembly in reference order; blob element reads (§10.7); blob references; extra query parameters for share-link access |
| `calendar` | §13, §17.4 | Event IDs from randomly shifted start times, short-event range bounds, long/short classification, UIDs, hashed UIDs and UID-index IDs, `CalendarEvent` / `RepeatRule` / `Attendee` with their {M}#933 entity encoding, alarm triggers; `ics`: VCALENDAR export (UTC, `TZID` local and all-day times, RRULE with the UNTIL rules, EXDATE, VALARM, ORGANIZER/ATTENDEE, escaping, folding), invitation file names, import (unfolding, TZID conversion, DURATION, RRULE, EXDATE, VALARM triggers, participants; VTODO/VJOURNAL/VFREEBUSY ignored, sub-daily frequencies dropped); `rrule`: RRULE parsing and expansion (BYDAY with ordinals, BYMONTHDAY, BYMONTH, BYYEARDAY, BYWEEKNO, BYSETPOS, BYHOUR/MINUTE, WKST, COUNT, UNTIL, DST-aware local times, a 2100 bound for open series), `occurrences` of an event in a window with the exclusive end and excluded dates, alarm fire times of repeating events, virtual birthday events (§13.9); `invite`: REQUEST, REPLY (only the answering attendee) and CANCEL mails with the method set and the `.ics` attached, confidential when every recipient is internal; `store`: `CalendarClient` (§13.1, §13.2, §13.5–§13.7, §17.4): calendar creation and deletion as user-area groups, the calendar group root, short events by ID range filtered by decrypted times, long events, single events, UID-index lookups, event creation (UID assignment, shifted IDs in the short or long list), in-place updates that keep the key material and other users' alarm references, delete-and-create when the start moves or the event changes between short and long, the user's alarms rebuilt as notifications for a newly registered device (`local_alarms`), deletion; alarms through `alarmservice` (a notification session key wrapped with the user group key and for every enabled push identifier, alarm notification and user alarm info transfer aggregates, the repeat rule copy; DELETE notifications and removal of the user's alarm infos on update and delete); received calendar updates of a mailbox, their `.ics` file, and REQUEST (create or update by UID and sequence, marked pending), REPLY (only the answering attendee's status) and CANCEL (event with its altered instances, or one occurrence as an excluded date), then deleting the update |
| `contacts` | §14.1–§14.4, §13.9 | `Contact` (names and phonetic names, company, role, comment, birthday, typed mail addresses, phones, addresses, websites, social IDs, custom dates, relationships, messenger handles, pronouns, the pre-shared password for external secure mail; the photo reference always written empty, §14.2) with its {M}#64 encoding; vCard 3.0 export (escaping, 75-octet folding) and 2.1/3.0/4.0 import (also IMPP, RELATED, PRONOUNS); `lists`: `ContactListClient` for contact-list groups (§14.3): creation and deletion as user-area groups, the group root, entries read, added, changed and removed (addresses encrypted); share them through `groups`; `book`: `ContactClient` over the contact group's contact list (read, create, vCard import, update, delete) and birthday events |
| `clients` | | `Clients`: a session's entity and blob clients behind `Arc`, cloneable and `Send + Sync`, handing out the mail, calendar, contacts, contact-list, drive, group, import, account and migration clients per call; their futures are `Send + 'static` with the `Clients` moved in |
| `crypto` | §7, §4.6, §8.4, §11.12, §15.3 | `AesKey`; ciphertext versions 0–3 and key wrapping (`sym`); BLAKE3 instance keys and AEAD sub-keys, bcrypt/Argon2id passphrase keys and verifiers, key MACs, the user distribution key, drive share keys (`kdf`); RSA-2048 key encoding and OAEP (`rsa`); X25519, ML-KEM-1024 encodings and the hybrid KEM (`pq`); Ed25519 identity keys and public-key signatures (`identity`); LZ4 raw blocks (`lz4`); MurmurHash3 (`murmur`); TOTP and Base32 (`totp`) |
| `entities` | §5, §7.5.1, §7.5.3 | `EntityClient`: load / range / load-multiple with key resolution and decryption; new-instance key material for the active scheme (session key wrapped with the current owner group key, or KDF nonce and instance key); create; update with patches, using the instance key under AEAD and asking `updatekdfnonceservice` for a nonce when missing |
| `entity` | §4.3–§4.6, §5.4, §7.5–§7.7.7 | `Entity` (instance JSON keyed by attribute IDs, `__proto__` rejection, network-debugging keys, typed accessors); `codec`: encryption and decryption of every value type (LZ4 for compressed strings) with cipher versions 1/2/3, key-derivation contexts and attribute-path associated data, transfer aggregates as instances of their target type with maps-to IDs, the `1290→1298` / `1297/→1305/` canonicalisation, type defaults and error marking for undecryptable values, the repeat-rule end-value fix-up; `patch`: patch computation (values, reference lists, aggregates with recursion, add/remove and replace on reorder), patch-list encoding and application to cached instances |
| `push` | §17.1, §17.3, §17.4 | Push identifier registration (always with its own session key, which the device keeps for alarm notifications), disabling and removal; SSE line parsing (heartbeats, heartbeat timeout, notification), reconnect back-off, the SSE request, missed notifications (`userIds`, `lastProcessedNotificationId`, 404 = nothing pending), alarm-notification decryption on a device (notification session key from the push identifier's key, then decryption as an aggregate of a notification with the `1714/<id>/` path); `SseClient`: the SSE subscription over the HTTPS transport, the announced heartbeat timeout, the missed notification fetched per `notification` line with the last processed ID kept, reconnection with back-off, and `SseEnd::Unauthorised` on 401/403 |
| `register` | §8.11 | Registration: the signup token, the time-lock puzzle (fetched and solved), address availability, the captcha (auth token at once, or a clock challenge answered as `HH:MM`; refusals told apart), the system administrator's key, fresh version-0 keys for the user, admin, customer, mail, contact and file groups with PQ key pairs for the first three, the customer account (user data, internal group data, the accounting-info key for the admin and the system administrator, the recovery code), then a temporary login and the identity key; the same key material serves administrators' new users (`manage`) |
| `rest` | §3, §5, §6.1 | `HttpClient` trait (bundled `HttpsClient`: reqwest over rustls with the platform verifier; ring provider, or aws-lc with the `aws-lc` feature), `RestClient`: `accessToken`/`v`/`dv`/`cv`/`cp`/`Client-Name`/`Network-Debugging` headers, simple requests with query parameters, `_body` for GET services, suspension on 429/503 with `Retry-After`/`Suspension-Time` (wait and replay, or fail), server clock from `Date`, `app-types-hash` tracking, request-size limits, binary timeouts, status errors with `Error-Id`/`Precondition`; load, range, load-multiple (batches of 100), create, create-multiple (413 halving, single creates with fresh keys at ≤ 20), PATCH, delete, delete-multiple, root instances; `transport`: `TransportOptions` (a reqwest `Proxy` for HTTPS, a `TcpConnector` for the event channel and the SSE stream, a connect timeout, the application's `User-Agent` for HTTPS, the SSE stream and the event channel's handshake) and a `ConnectionObserver` told each server's TLS version, cipher suite (HTTPS only with the `tls-cipher` feature and a patched reqwest) and certificate, throttled to changes or once a minute, and TLS failures (`RestClient::with_options`); `HttpsClient::open_stream` for bodies read as they arrive |
| `keys` | §7.2, §7.7, §7.8.1, §7.8.2, §7.8.5, §7.9 | `KeyChain`: user group key from the passphrase key, memberships (`Membership`, group types), group keys via membership or admin-encrypted keys (also chained, as for external users), former-key resolution (range read plus fill-in by ID), group key pairs at any version with caching; `pairs`: key-pair decryption with the RSA-only-at-version-0 and AES-256-for-PQ rules, public keys from key pairs and the public-key service, encrypting a key to a recipient (hybrid or RSA-OAEP) and decrypting it; `resolve` (§7.7): session keys from owner-encrypted keys, bucket keys (public-key with the sender's X25519 key, or group-key encrypted through the admin chain), the update-session-keys service with encryption auth status and key verification state (retried once on 423), symmetric / public / external permissions and bucket permissions (the leader persists a symmetric shortcut for public ones, §7.7.4), instance keys via permissions with former instance keys, public-key-encrypted service responses; `identity`: identity key creation and upload (§8.11.5: skipped when the group has one; private key under the encrypting group's key, public key MAC, signatures over the current and every former key pair), identity key lookup, `TrustDatabase` (manual or trust on first use, untrust), the §7.9.3 verification table (`verify_with`: no key and unsigned accepted, no key and signed refused, a known key checks the signature; the system sender address has none), `Fingerprint` (display groups, QR payload), the own fingerprint after its MAC checks out, QR scanning with its four results, and accepting a changed key; the key chain holds the trust database and verifies every recipient key it encrypts to (`KeyChain::verified_public_keys`): mail sends, group and calendar invitations, and user-area rotation updates fail or drop the recipient with `Error::KeyVerification`; inbox processing stores the "secure" verification state for manually verified senders. The gateway persists it in `PersistedAccount::trust` |
| `mail` | §11, §12.6, §7.8.6, §7.8.7 | `MailClient`: mailbox via the mail group's root instance, mail sets, newest-first folder listing (entries range-read in reverse, mails loaded per list), typed `Mail` / `MailSet` / `MailDetails` / `Attachment`, mail details from the MailDetails archive (blob elements) or draft details, attachments with session keys from the bucket key or owner key, attachment download, read/unread, the reply type (answered/forwarded) and the list-unsubscribe flag patched, move (grouped per list), move to a system folder, delete, labels, spam/phishing reports, folder create (mail-set transfer aggregate), rename, move, delete; labels created, changed and deleted (`managelabelservice`), one-click unsubscribe; bulk-export mode with the `mailExportToken` header (§11.15); `rules`: inbox-rule conditions (addresses, bare domains, `/pattern/flags` regular expressions, envelope sender, contains, attachments) and ordered evaluation; `phishing`: MurmurHash3 markers, marker updates and the suspicion score; `export`: `.eml` rendering with reused or synthesised headers; `send`: draft creation and update (mail, details-blob and file transfer aggregates under the mail session key, attachment uploads, the 1 MiB body limit), recipient public-key lookup, sending (raw keys for non-confidential mail; bucket key, hybrid or RSA encryption per internal recipient, sender key version, the `4` auth status, duplicated send parameters for confidential mail), unknown recipients failing the send, the plaintext sender name for external recipients' notification, unschedule/undo; `external`: secure external recipients (§11.10: Argon2id password key with a fresh salt, the external user found through the group root's references or created with its group, mailbox and group-info keys, the bucket key under the external mail group key) and the symmetric key data of an external user's replies, both used by `send`; `message_ids`: the local Message-ID index the spec asks for in place of a server lookup (§11.16: from decrypted headers, conversation entries and sends, seeded from a folder's conversation lists, threads resolved by `In-Reply-To` and `References`); `conversations`: conversation entries of a mail's conversation list (Message-ID, type, previous entry, mail), the thread's mails loaded per mail list in entry order, `resolveconversationsservice`; `signatures`: signature types and default custom signatures, custom signatures (create, change, delete), the user's company signature values, the company template through the customer group root (created, changed by PATCH, deleted), and rendering (§11.15): the signature for new mails or replies, the company template's placeholders filled and the result sanitised (`mime::html`: scripts, frames, handlers and script URLs removed, external content kept), new draft bodies, and replacing or removing the signature in a draft outside quoted blocks, given the deployment's `SignatureMarkers`; `settings`: mail-account properties (default sender, plaintext and confidentiality defaults, signature types, legacy inbox rules), sender names per address, the out-of-office notification, expanded inbox rules created, changed, deleted and ordered; `spam` (§11.11.1): FarmHash `Fingerprint64` (checked against the C++ reference at every length path), pre-processing, tokens, the mail and server vectors and their compressed encodings, the decision procedure, and the reference model (`model::SpamModel`: dense 16-16-16-1, Adam on binary cross-entropy, the class-balance threshold, serialisable weights); `inbox`: encryption-auth status (hybrid sender check against the sender or system sender key, RSA and RSA-despite-PQ, AES), session keys stored through the update service, the spam decision procedure with an optional model, the first matching enabled rule applied where §11.11.1 lets rules apply (move, label, mark read; classifier types 20 and 21), `processinboxservice` in batches of 50 with both encrypted feature vectors, the client spam training data read (newest first, per class) with the modified-records index, and missing records populated for the last 90 days |
| `model` | §4.1, §6.3, §6.4, App. C | Type models (kinds, value types, cardinalities, associations, transfer-aggregate mappings, system attributes; numbers and booleans as JSON values or strings), the built-in catalogue generated from Appendix C with `{M}` replaced by the deployment's mail namespace, the schema-distribution document and its hash, and the "client too old" compatibility checks (`schema`). `RestClient::refresh_schema` refetches the document when `app-types-hash` or a WebSocket message announces a new hash (coalesced, ≥ 1 s apart); `install_server_schema` takes a persisted copy |

## Usage sketch

```rust,ignore
use std::sync::Arc;
use safe_email_bridge::{account::EncryptedFileStore, auth, config::*, gateway::Gateway,
    imap::server::ImapServer, rest::{ClientConfig, RestClient}, smtp::server::SmtpServer, sync::Synchroniser,
    tls::TlsIdentity};

let rest = Arc::new(RestClient::new(ClientConfig::new("https://api.example.org", "tutanota", "1.0.0"))?);
let store = Arc::new(EncryptedFileStore::new("state", key_from_os_keychain)?);
let gw = Gateway::new(GatewaySettings::default(), store)?;

// Sign in (§8) with a persistent session, then hand it to the gateway.
let pending = auth::login(rest.clone(), "alice@example.org", "password", "desktop-gateway", true).await?;
if pending.needs_second_factor() { pending.submit_totp("123456").await?; }
let session = pending.finish(Some("password")).await?;
let account = gw.add_session(&session, "alice@example.org").await?;
println!("Gateway password: {}", account.gateway_password()?.display());

// Keep the IMAP state in step (§9) and process the inbox as leader (§11.11).
Synchroniser::new(account.clone()).start();

// SMTP submission on 127.0.0.1:1025.
let tls = TlsIdentity::generate()?.acceptor()?;
tokio::spawn(SmtpServer { auth: gw.clone(), tls: tls.clone(), security: ListenerSecurity::StartTls }.serve(1025));

// IMAP on 127.0.0.1:1143, sharing the TLS identity.
tokio::spawn(ImapServer::new(gw.clone(), tls, ListenerSecurity::StartTls).serve(1143));
```

## Not included

The generic layers (`rest`, `entity`, `entities`, `keys`) can read and write
any type of Appendix C; the items below have no dedicated API yet.

* Server schemas (§6.3) are fetched and checked but not used for decoding:
  requests carry the client's schema versions, so responses use the built-in
  Appendix C models. An incompatible server schema is reported
  (`RestClient::schema_incompatibilities`, logged by `sync`), not acted on. The
  gateway keeps the schema in memory; persisting it is up to the embedder.
* Key rotation (§7.10): identity keys themselves are never rotated (the spec
  defines no identity key rotation; new key pairs are signed with the existing
  identity key); multi-admin distribution
  MACs use the receiving admin's key version, as §7.10.5 recommends, so they
  fail against reference receivers whose version differs.
* Identity keys for RSA-only key pairs (§8.11.5 asks for an X25519 key pair
  to be added first, without naming the request); `create_identity_key`
  refuses them.
* The encryption-auth status needs `GatewaySettings::system_sender_address` (a
  deployment constant) for non-confidential hybrid mail; without it the status is
  left undecided.
* Spam classification (§11.11.1): the gateway passes no contacts or operator
  addresses and runs no model, so it keeps the server's decision unless the
  procedure's other steps move a mail; embedders pass a trained
  `SpamModel` in `InboxContext`. The date and Bitcoin patterns of the
  pre-processing are this crate's reading of the spec's prose.
* Client-driven migration (§12.4): Google and Microsoft are read through the
  Gmail API and Microsoft Graph, which are not implemented (their accounts can
  only be migrated over IMAP with XOAUTH2); Gmail labels are read but not
  turned into local labels; QRESYNC is not used (UIDs are compared instead).
  Imports are processed asynchronously, so `sync_folder` must not run again on
  a folder before its previous imports appear in the imported mails list.
* Deduplicated imported attachments (§12.5): the spec names the "attachment
  hash" without its algorithm; `import::attachment_hash` uses Base64 of the
  content's SHA-256, so files imported by other clients may not be recognised.
* Signatures (§11.15): the "default" signature's text is the caller's, and
  the IMAP/SMTP gateway adds none (mail clients add their own).
* External recipients (§11.10): the spec does not say which group root holds
  the external user references; `mail::external` loads the group root
  (sys#110) with the sender's user group ID as its element ID.
* Calendar: the server links new user alarm infos into the event (§17.4,
  inferred from the reference client); on an update `store` also deletes the
  user's old alarm infos itself, which the server would otherwise do.
  Recurrence expansion stops at 2100.
* Contact photos: not part of this protocol version (§14.2).
* Notes and tasks: §16.2 defines no such types.
* Telemetry, usage tests, news, translations and the remaining
  administrative services of §18's table (audit log, partner and survey
  services) have no dedicated API; rendering invoices (PDF, e-invoices) is
  client-side and not part of the protocol. Client-local storage (§19,
  informative).
* **IMAP extensions.** No UIDPLUS (see APPEND below; `APPENDUID` and `COPYUID`
  are still sent when known, and `UID EXPUNGE` works), CONDSTORE/QRESYNC,
  LIST-EXTENDED (its `RETURN` options are ignored), COMPRESS or IMAP4rev2.
* **Gateway semantics the service imposes.** A mail is in exactly one folder, so
  COPY into a folder moves it (the source loses it when the service's update
  arrives), and EXPUNGE outside Trash and Drafts moves to Trash. The service has
  no starred state: `\Flagged` and keywords are local. `\Answered` and
  `$Forwarded` are the mail's reply type, set on the service (§7.6).
  APPEND answers without a UID when the import is not processed within
  `GatewaySettings::import_wait`; the mail then arrives through sync, which is
  why the IMAP server does not advertise UIDPLUS (RFC 4315). File imports carry
  no source ID, so the UID cannot be matched up later.
* **Gateway sending.** Mail to any recipient without public keys is sent
  non-confidentially (the server renders it, §12.2), unless
  `GatewaySettings::external_passwords_from_contacts` is set and every such
  recipient has a contact with a pre-shared password: then it goes to
  password-protected external mailboxes (§11.10).
* **Address modes.** Each mailbox (mail group) is one IMAP account for all its
  addresses; there is no combined view of several mailboxes.
* OpenPGP and SRP: not part of this protocol (§12.1).

By default TLS uses rustls with the ring provider, which lacks hybrid
post-quantum key exchange. The `aws-lc` feature switches to the aws-lc
provider, which prefers X25519MLKEM768; it is off by default because aws-lc-sys
does not link on every build host. The transport is pluggable through
`rest::http::HttpClient`.

## Testing

```sh
cargo test --locked -p safe_email_bridge
cargo clippy --all-targets --locked -p safe_email_bridge --features aws-lc -- -D warnings
```

Unit tests sit next to the code (test vectors from RFC 6238, RFC 7748, RFC 8032
and MurmurHash3; an ML-KEM-1024 key pair, ciphertext and hybrid message
written with ml-kem 0.2; layout checks for every ciphertext version). Stub-service tests
(`rest::stub::StubHttp`, an in-process router) cover the REST client, key
resolution, authentication, blobs, mailbox reading (`src/mail/tests.rs`),
drafts and sending (`src/mail/send.rs`), conversations, groups and sharing,
contact-list groups, calendar storage (`src/calendar/store/tests.rs`: events,
alarms decrypted the way a device does, updates, the UID index and
invitations against a stateful stub) and drive files and folders
(`src/drive/files/tests.rs`: uploads, listing, renames, moves, copies, trash,
and a share opened and downloaded anonymously), and the gateway
(`src/gateway/tests.rs`: sync, LIST/STATUS/FETCH, STORE, COPY/MOVE/EXPUNGE,
CREATE, APPEND through the importer with the record decrypted, drafts,
re-APPEND, the recovery mailbox, events, SMTP submission with duplicate and
sent-copy recognition, an SMTP session, and an IMAP session over the wire:
LOGIN, LIST, STATUS, SELECT, FETCH with sections, ENVELOPE and BODYSTRUCTURE,
SEARCH, STORE, UID MOVE, APPEND with a non-synchronising literal, IDLE and
EXPUNGE), and account and mailbox
management (`src/manage/tests.rs`: sessions, TOTP enrolment, aliases,
counters, an administrator password reset, push identifiers, mailbox settings,
inbox rules, and inbox processing with a hybrid-authenticated mail), and key
rotation (`src/rotation/tests.rs`: each rotation type checked by the receiving
side's code where there is one: an administrator reads a user's published key,
the other admin accepts a multi-admin distribution, a member applies an
asymmetric update; recovery codes, instance-key sharing and the user group key
distribution).
`tests/catalogue.rs`
checks that `src/model/catalogue.json` is exactly what Appendix C describes;
after a spec change regenerate it with
`SAFE_REGENERATE_CATALOGUE=1 cargo test -p safe_email_bridge --test catalogue`.
