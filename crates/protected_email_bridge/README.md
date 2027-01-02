# protected_email_bridge

A Rust library (edition 2024, `rust-version = "1.98"`) that implements the
*Local Encrypted-Mail Gateway* described in `SPECIFICATION_PROTECTED.md`. It connects an
end-to-end encrypted mail Service's HTTPS/JSON API to standard mail clients.

## Modules

| Module | Spec | Contents |
|---|---|---|
| `api` | §4, §7, §8 | Transport (path parameters encoded as single segments, dot segments rejected, headers, retry/Retry-After, 401 → refresh, connectivity, clock sync), SPKI certificate pinning, back-off, every endpoint, data model; connection observers (`observe`: each server's TLS version, certificate and, with the `tls-cipher` feature and a reqwest that reports it, cipher suite, and TLS failures, for the API and file-storage clients, throttled per server); human-verification challenges with the destinations of sign-in approval (`SessionVerificationDestinations`); an application's fixed `User-Agent` (`ClientOptions::user_agent`, in place of the mail client's identity; file storage, the notifier and the TLS report send it too; `DohResolver`, `LeakChecker` and `StaticAssets` take one with `with_user_agent`) |
| `srp`, `auth` | §5 | SRP-6a (password versions 0–4, modulus verification, parameter validation, constant-time arithmetic for `a`/`x`/`S`), TOTP/FIDO2, human verification, resume; for web clients (`web-…`) the session before the sign-in (`POST /auth/v4/sessions`), replaced once on a 401, given up where the sign-in fails (`end_sign_in_session`), and its trace for an application's log |
| `lenient` | | One rule for the Service's answers: read strictly, and only where that fails, a `null`, number or text is read as the field's type; ids, tokens, keys, what says how mail is signed or encrypted, and lists, maps and objects stay strict; shown lists leave out and count an unreadable entry |
| `keys`, `crypto` | §6, §9, §17.6.2 | Salted key passphrases, user/address key rings (primary flags kept: mail, attachments and the attached public key are signed with the primary v4 key; the Gateway encrypts to the first key, while full clients encrypt drafts, draft attachments, sent copies and mailed invitations to the primary v6 key when there is one, with a v6 PKESK and SEIPD v2), decrypt/encrypt/sign, session keys and password-encrypted session keys, packet splitting, armor, signer and recipient attribution by key ID; what a message may decompress to is limited (`crypto::MAX_DECOMPRESSED`), and what its body and attachments come to together (`literal::MAX_MESSAGE`), past which it fails with `Error::DecompressedTooLarge` |
| `literal` | §11.8 | RFC 5322 literal synthesis, including PGP/MIME, decryption-failure and build-failure placeholders (RFC 822 date, HTML-escaped subject and error); a message's body and attachments share that limit |
| `import` | §9.6 | Per-part and full PGP/MIME import encryption |
| `imap` | §11 | Mailbox model, modified UTF-7, UIDVALIDITY, local state with change notifications, admission control, command→API backend (STORE/COPY/MOVE/EXPUNGE/APPEND/CREATE/RENAME/DELETE/FETCH; MOVE and EXPUNGE leave folders to the Service with `GatewaySettings::exclusive_folder_moves`) |
| `sync` | §12 | Initial sync (resumable, batched, adaptive concurrency) and the event loop |
| `smtp` | §13 | SMTP server (STARTTLS/implicit TLS, AUTH PLAIN/LOGIN, DATA/BDAT), MIME normalisation, parent resolution, drafts, attachments, send preferences, packages, dedup, throttling, error mapping; `pipeline::submit_checked` asks the caller about each recipient's chosen key, and where it is from (`prefs::KeySource`), before anything is encrypted to it |
| `account`, `gateway` | §10 | Gateway passwords, address modes, AES-GCM-encrypted state store, account runtime, gateway façade |
| `push` | §14 | Mobile push-notification client profile: device key (Ed25519 with a Curve25519 subkey whose ECDH KDF is SHA-512/AES-256, unlocked, B64 in a `SecureStore`), device registration (`POST /core/v4/devices`, background `Registrar` with 9100 deferral and network retry), envelope decryption, `email`/`open_url` payloads handed to a `NotificationHandler`, quick actions with a versioned durable queue (immediate bounded attempt, local apply/revert, deferred send), notification-originated message/conversation resolution from fresh server state, and an Android cloud-messaging transport (`push::fcm`) built on [`fcm_receiver_rs`](https://github.com/agusibrahim/fcm_receiver.rs) |
| `tls` | §11.1 | Self-signed RSA-2048 listener certificate; shared listener TLS config (TLS 1.2 minimum; a client certificate is requested with the listener's own certificate as the only acceptable CA, optional, and verified against it when presented); on Windows a non-CA profile for the user's trusted roots, checked with its self-signature before use; a user-supplied PEM certificate with fallback to the default |
| `mobile` | §15, §16, App. D | Mobile Client profiles, independent of the Gateway: an encrypted-at-rest transactional replica with structurally shared collections (`coll`) and incremental persistence: each commit writes only the changed records, appended as an encrypted frame to a compacting log (`store`, `session`), domain-split change logs with per-domain cursors, topological polling, per-event fetch caches and subscriber retries (`events`), core/contacts/mail subscribers and the unified legacy log, contacts (replica, full sync, Upsert rule, card crypto, vCard parse/merge, pinned keys and preferences, deletion, groups, canonicalisation), calendar (bootstrap cache, calendar-key unlock/creation, event payload encryption, key-packet upgrade, materialisation, an iCalendar reader/writer), invitations and reminders (identification, retrieval pipeline, offline degradation, summary, organizer, attendees, relation, cancellation, recency, answerability, RSVP planning, alarm policy, execution and the iTIP reply via direct send), notes, the mobile transport (client identifier, anonymous sessions, query encoding, inline human verification, cookies and locale headers, alternative routing over DNS-over-HTTPS with a separate pin set, re-racing the servers automatically after a network failure), the account lifecycle (login state machine, anti-abuse payload, first-login key setup, temporary passwords, QR sign-in, forking, password change, sign-up, sign-out, session import, device-bound sessions, SSO, security keys, user keys), the mail domain (data model incl. the soft-deleted label 40, retention and third-party-registration flags, every endpoint, initialisation, change-log processing with the dependency phase, refresh, back-fill, paging, search, expiry, the offline action model with rebase, revert and rollback items, decryption with recorded failures, PGP/MIME, signature verification, Service encryption headers, the image proxy, tracker lookup and sender logos, drafts and the public-key attachment, replies and forwards, attachments, send preferences with the recipient key order preferring trusted, primary and v6 keys, packages incl. password-protected mail (no `Signature` for PGP/MIME recipients), the outgoing MIME body, scheduled/undoable send), payments and organisation endpoints |
| `manage` | §17, App. D | Management Client profile: paged collections, missing-scope handling and the re-authentication procedure (SRP, second factor, SSO; `Manager`), explicit elevation and locking, password-hash upgrade, ownership verification without a browser (`OwnershipVerifier` as a `HumanVerifier`), the change-notification channel (SSE parser, WebSocket frame decoding, subscription, Fibonacci reconnection), account security settings, TOTP enrolment, security keys (bounded by `2FA.MaxRegisteredKeys`), recovery email/phone, authentication log, password reminder, account deletion, account recovery (methods, ownership-code reset with new keys and the administrator-restore method, BIP-39 recovery phrase, phrase sign-in and re-authentication, recovery secret and file, device-recovery coverage, session-based recovery, username reminder), key management (key and address flags, v4/v6 primary rules, signed key lists signed with the `key-transparency.key-list` context by the primary v4 and v6 keys, address-key creation and import, primary/flag/active/encryption changes, deletion, token re-wrapping after user-key rotation, user- and address-key reactivation, migration, legacy format upgrade, the post-quantum opt-in (`KeyManager::enable_post_quantum`: refused during delegated access, v6 primary user key, lenient token re-wrap, passwordless organisation key, recovery file and delegated-access grants) and the forwardings it breaks; `KeyManager`), Key Transparency (`kt`: epoch certificate chains against `KT_ROOT_CERTIFICATES` with embedded SCTs verified against `KT_CT_LOGS`, chain hash and certificate name, ECVRF-EDWARDS25519-SHA512-TAI, sparse Merkle proofs, encrypted pending commitments, outbound verification and recipient key selection, checks of keys to recover, verified epochs and the self-audit), address (incl. SSO login changes and custom-domain/external type conversion with adjusted key flags), label and mail-setting management with the auto-responder, filters (simple model, tree construction, read-back, Sieve check, apply), forwarding (external, and end-to-end encrypted through proxy re-encryption with forwardee keys and proxy instances; acceptance), message operations, newsletter subscriptions, SMTP tokens, the recipient side of password-protected messages, full contact management (`contacts`: create and update, vCard normalisation and the clear/signed/encrypted card split with `CONTACT_UID_PREFIX`, key pinning, encryption preferences, re-signing and dropping undecryptable cards, vCard import with batching and category groups, deduplicated export, merging), optional account services (breach alerts, retention rules, organisation sender rules, bring-your-own-email), the mail importer with continuous sync, external-provider OAuth tokens, organisation migration and joining-link storage (`importer`), the AI writing assistant with resumable SSE completions (`ai`), session extensions (`session`: `/core/v4/auth` path aliases, claimed-address login, single-sign-on completion, token-based sessions, the session inventory with `AccessType`, child revocation, persisted session secrets with AES-256-GCM blob versions 1–3 and Argon2id offline keys, the anti-abuse payload, third-party application authorisation, cookie-based session transport (`/auth/v4/cookies`) and web anonymous sessions, ephemeral hand-off sessions through `AuthOptions` on password, SSO, sign-up, recovery-phrase and managed-member sign-in and fork pulls), sign-in approval from another session (`approval`: status polling schedule, pending requests, approve and deny), session forks (`fork`: child client identifiers, fork secrets and challenges, Crockford user codes and transfer strings, encrypted fork payloads, push/pull with `x-pm-fork-secret` and the `Session-Id` cookie, the redirect flow with `/authorize` requests, delivery fragments, redirect-URL validation and the `LocalID` slot rule, the extension, user-code, companion and self-downgrade flows), device-bound session cryptography (`devices`: device secret, confirmation codes v1/v2, activation tokens, activation by another device, recovery devices, association errors), delegated access (`delegated`: emergency and recovery contacts, grants signed with `account.key-token.delegated`, emergency sign-in, social recovery keeping the original token signature), organisation membership and policies (`membership`: invitations, several organisations, joining links), billing (`billing`: plans, billing address, subscriptions with `AutoRenew`, price checks, payment tokens with approval polling, payment methods, invoices, credits, entitlements), referrals and trials, ancillary endpoints, the account entities of the core change log with read preconditions, sign-in approvals included (`account_events`), the complete sign-in, sign-up and session profile (`signin`: session lifecycle, human verification, password sign-in with legacy-version and claimed-address fallbacks, second factor and its loss, routing, unlocking, finalisation, single sign-on with device-bound sessions and backup passwords, address and key setup, managed-member reset, ephemeral variants; `signup`: hosted, external and bring-your-own-email sign-up, verification modes, invitations, the post-creation sequence, organisation set-up, invited-member activation; `password`: key payloads, password modes and changes), and organisation administration (`org`, Appendix D: organisation and settings (incl. `AdminOptionalForPasswordChange`), members and member tokens, member address order, administrator key setup, acting as a member, unprivatization, member devices, custom domains (DNS lookup, external-address flag, SSO-only conversion and its reverse), SAML and SCIM, organisation keys (legacy and passwordless unlocking, activations and invitations, creation, rotation, migration, identity signatures, key reset), groups with proxy re-encryption and group owners, roles and permissions (role details, custom roles checked against the permission catalog, role holders read defensively), service accounts, managed subsidiaries, activity logs and VPN business telemetry); the event stream on a host of its own with the API as fallback; the mail-import trial; product check, landing pages, round-trip secret and sign-out with return (`fork::SignOut`) of session forks; the first address of a managed administrator; subdomain claims, custom-role rules and dashboard widgets (`org::console`); `lookup::verified_keys_recorded` and `forwarding::internal_keys_recorded` keep a key list that is not in the log yet for the next audit |
| `pass` | §18 | Vault Client profile (`VaultClient` over a `KeySource`): AES-256-GCM with associated-data tags, a protobuf codec preserving unknown fields with the vault/folder/item/file-metadata/audit formats, access and plan, extra password (SRP), PIN lock, share keys (user and group shares with signature checks, inactive shares), vaults, members, duplicate-access selection, key rotation and pending keys, folders (parents-first opening, moves re-wrapping one key, plan limits), items (key hierarchy, revisions with 300001/300002 retry, moves between folders and vaults, trash, history, pins, flags, import), invitations (existing users with `CTX_INVITE_EXISTING_USER`, new users with signed `<email>\|<key>` bodies, promotion, preview, acceptance, group invitations), initial sync and the user change log (plus the legacy per-share log), file attachments (chunked v2 encryption, linking, download, restore), secure links, aliases (custom/random/with login, contacts, mailboxes, domains, alias sync), breach monitoring and the k-anonymity leaked-password check, personal access tokens with read or write vault grants and audit records, organisation policies and branding, the reused-password capability, notifications, and the optional static assets and desktop update manifests (`assets`); expiry and hidden sensitive content of members; item views kept until reported (`reads`); import of pending aliases |
| `calendar` | §19 | Calendar Client profile (`CalendarClient` over a `MobileSession`, `CalendarConfig` for the new deployment constants): calendar types, classification, members, permissions and settings; calendar user settings; the v2 bootstrap with per-calendar key caches and invalidation; calendar-key generation (Curve25519, user ID `Calendar key`), set-up data, unlocking with the passphrase session key, reactivation of inactive keys and reset; the event part model (property placement, part serialisation without a trailing CRLF, attendee parts with clear answers, organizer, attendee tokens, new, hash and "this and future" UIDs); event cryptography (shared and calendar session keys, create/update/move key modes, the attendee calendar-switch case, author verification with the legacy text-mode retry, key packets for added Service-user attendees, RSVP comments signed with `calendar.rsvp.comment.<UID>` and re-encrypted with their original signatures, re-wrapping auto-added invitations); window, UID and ID queries with attendee completion, materialisation, the self relation and edit rights; client-side recurrence expansion with the supported and consistency checks, `WKST` reduction, rule equality and subsets; the batched synchronisation endpoint (create, linked create, update, delete); `SEQUENCE`, `DTSTAMP` and breaking changes, recurring scopes ("this", "this and future", "all" with its three modes and single-edit propagation), deletion with `EXDATE`s, cancelled-occurrence content and attendee single-edit deletion; alarms (timed and all-day triggers, VALARM conversion, de-duplication, the alarm schedule with DST correction); organizer invitations (what to send, the placeholder flow, REQUEST/CANCEL/REPLY objects with VTIMEZONEs, direct-send mail with `data ‖ key packets ‖ signature` attachments, processing replies with party-crasher checks); attendee invitations (parsing, locating, state, accepting incl. internal invitations as linked creates, changing answers, applying updates and cancellations); calendar sharing with `calendar.sharing.invite` signatures; public links; subscribed and holiday calendars; availability; iCalendar import (file checks, normalisation, batched submission with 429 back-off) and export; booking pages (HKDF-derived UID and password, `BookingUID` and signature contexts in standard Base64 with URL-safe Base64 only in the public paths, contexts verified from the served `BookingUID`, owner pages by server ID keeping a verified `EncryptedSecret`, signed content, slots and calendar key, binary calendar keys in the public view, booking a slot with the visitor's time zone and an optional meeting); video-conference properties with `CALENDAR_CONF_SEPARATOR` blocks; the per-calendar, calendar-domain and legacy calendar change logs; time-zone mapping; bookings refused because the address belongs to another account, and encrypted visitor input during a sign-in |
| `drive` | §20 | File-Storage Client profile (`DriveClient` over a `MobileSession`, or anonymous for public-link visitors; `DriveConfig` for the new deployment constants): the transport profile (`FILE_API_BASE_URL`, honest `external-…` identification, `Language`/`Accept` headers, success codes 1000–1002, the retry table with 429 and 5xx circuit breakers, offline handling, 15 metadata requests in flight, storage requests without session headers over HTTPS only, pinned to `DriveConfig::storage_tls_pins` for hosts in `storage_pinned_domains` with mismatches reported to the session's pin-failure hook, the `/drive/unauth/…` rewrite of link sessions); the data model and every enumeration (volumes, shares, node details and the legacy ExtendedLink, revisions, blocks, thumbnails, devices, share URLs, members, invitations, multi-status and conflict details); every endpoint of §20.5; the key tree (node and share keys with user ID `Drive key`, AEAD-preferring file keys, SEIPD v2/GCM content with version-6 PKESKs, passphrases with preserved session keys, embedded-signature names re-encrypted with their session key, hash keys, lookup and content hashes, content keys with the historical verification fallbacks, compressed XAttr, `EncSignature`, manifests, verifier tokens, verification results and tolerances, verification keys by e-mail); bootstrap and volume creation, share unlocking, locked-volume restore; tree reading with batched details, parent-key resolution (shares, memberships, album copies), context shares and signers (including the anonymous identity); folders, rename, move (with adoption of anonymous nodes), copy, trash, restore, deletion; uploads (draft files and revisions with own-draft conflict recovery, 4 MiB blocks with self-check and verifier tokens, batched storage URLs with refresh on 404 and parallelism reduced after client or storage timeouts (408, 499, 504), small single-request uploads (`(size + thumbnails) × 1.1 < 131 072`) sent once, content-key signatures over the session key or the key packet, integrity checks, commit with ambiguous-failure resolution by node or revision, cleanup, available names); downloads (paged block lists, ordered parallel blocks, hash and manifest verification, SHA-1 check, thumbnails by revision ID in batches of 150, malware checks) and revisions; sharing (standard shares with key packets, invitations signed with `drive.share-member.inviter`, acceptance signed with `drive.share-member.member`, external invitations and their verified conversion, members, unsharing, listings); public links (generated and custom passwords, SKESK with the salted share-password key, SRP verifiers, updates, SRP opening with server-proof check and re-handshake on 401, the shared tree, editor links, bookmarks); devices; the photo volume, de-duplication with draft, active and removed matches, tags, favourites and albums (batches of 10 links with related photos); document nodes; volume event feeds with Fibonacci back-off and the core trigger; settings, entitlements, activity ping, recently accessed items, abuse reports, maintenance migrations and organisation volumes; the endpoints of encrypted search extracts (`search`); the optional `x-pm-drive-sdk-version` header; modification times with their UTC offset |
| `meet` | §21 | Meeting Client profile (`MeetClient` over a `MobileSession`, or a guest on an anonymous session; `MeetConfig` for the deployment constants): the data model and enumerations; every endpoint; links (parsing, the guest form, deep links on `MEET_DEEP_LINK_SCHEME`) and passwords; the session key under a bcrypt passphrase (cached per join), the HKDF metadata key with AES-256-GCM names and display names, the password escrow signed with `MEET_CTX_PASSWORD`, SRP verifiers; creating instant, personal, scheduled, recurring and permanent meetings, rotating the personal link, listing, renaming, rescheduling, deleting, feedback; joining (link grant by SRP with server-proof check, meeting information, media access token, waiting-room hand-off reusing the token, group join with the 20 s timeout), participants, re-join decisions and expiry on the Service clock; host permissions, remote muting, locking, ending and the pre-meeting waiting room; the group coordination protocol (`coordination::GroupSession`, `CoordinationConfig`): SD-CWT credentials with key-binding tokens, password-derived pre-shared keys, the RFC 9420 group (openmls) with every commit checked against credentials, key and room policy before it is applied, joining by external commit or proposal, the WebSocket channel with heartbeats, acknowledgements and reconnection, ranked commit arbitration, host role, removals and leaving, the state check, waiting-room requests, admission and in-call switching, captions-agent admission, chat content with event identifiers; the `GroupChannel` interface with epoch discipline, the 256-slot media key ring and seamless rotation; breakout rooms (`meet::breakout`, `BreakoutConfig`): sessions, encrypted labels and announcements with replay checks, changing rooms and returning; data envelopes with sender binding, retry schedules, the server-only `room_deleted` topic, chat text and mentions, participant attributes, transcription-agent checks; the whiteboard key, envelope, event sanitising and receiver with its epoch window and queue; chat attachments through file storage (chat folder, 7-day viewer links, withdrawal, clean-up); the meeting change log; meetings for calendar events and booking pages |
| `assistant` | §22, §17.18.6 | Assistant Client profile (`AssistantClient` over an account or anonymous session, `AssistantStorage` over a `MobileSession`; `AssistantConfig` for the deployment constants): requests encrypted under a per-call key to the pinned backend key, strict or lenient reading of the event stream, completeness by `[DONE]`, server and client tools with bounded rounds, images and markers, titles and suggested questions, citations, resumable jobs with sealed records, early answers; the master key (envelopes under user or address keys, choice of the primary one, creation, starting over after a reset), AES-KW and HKDF keys, associated data, spaces, conversations, message trees, files, settings and skills with lost responses recovered by tag and key migration, the initial pull and the change log; dictation over a WebSocket; models, limits, usage and top-up rules; the developer API and its keys; feedback; failure classification; the mail writing assistant and the scam check |
| `translate` | §23 | Translation Client profile over `assistant`: plans, usage labels, languages and custom names, options, text and image translation with the detected language, removal of invisible characters, delimited data; splitting of plain-text documents, texts of laid-out documents in batches with glossary, context, placeholder checks and repetition, image lines and cut-outs, shortening, comments; variations, word look-up and rewriting; feedback and retry delays |
| `keyops` | §17.6, §17.12.4 | Key versions, `SHA256Fingerprints` over the fingerprint preimage (0x99/0x9B framing), reformatting with new user IDs and self-signatures, v6 key generation (post-quantum or Curve25519 profile), unprotected key export for recovery files, forwardee keys with replaced-fingerprint KDF parameters and proxy parameters |

## Usage sketch

```rust,ignore
use std::sync::Arc;
use protected_email_bridge::{account::EncryptedFileStore, auth, config::*, gateway::Gateway,
    smtp::SmtpServer, sync::Synchroniser, tls::TlsIdentity};

let cfg = DeploymentConfig { /* operator-provided constants (§3.1) */ };
let store = Arc::new(EncryptedFileStore::new("state", key_from_os_keychain)?);
let gw = Gateway::new(cfg, LocalArtifacts::default(), GatewaySettings::default(), store);

// Login (§5).
let client = gw.new_client()?;
let mut pending = auth::login(&client, "user@example.org", b"password", None,
                              |id| gw.is_connected_user(id)).await?;
if pending.needs_second_factor() { pending.submit_totp("123456").await?; }
let logged = pending.finish(None).await?;
let account = gw.add_login(client, "user@example.org", logged).await?;
println!("Gateway password: {}", account.gateway_password()?.display());

// Sync and events (§12).
Synchroniser::new(account.clone(), None).start();

// SMTP (§13).
let tls = TlsIdentity::generate()?.acceptor()?;
tokio::spawn(SmtpServer { auth: gw.clone(), tls, security: ListenerSecurity::StartTls }.serve(1025));

// Push notifications (§14). Use the OS keychain for the SecureStore, and
// set `app_platform: Some("android".into())` in the DeploymentConfig.
use protected_email_bridge::push::{NotificationClient, fcm::FcmConfig};
let push = NotificationClient::new(gw.clone(), secure_store, None)?;
push.start_registration(None);
let _fcm = push.start_fcm(FcmConfig::new(api_key, app_id, project_id), handler)?;
// Envelopes wait until stored accounts are resumed (instead of gw.resume_all()):
push.resume_accounts().await?;
// On user interaction:
push.quick_action(&user_id, QuickAction::MoveToArchive, &message_id, Some(remaining)).await?;
let resolved = push.resolve_message(&user_id, &message_id).await?;

// IMAP: a protocol front-end calls `gw.imap_login(user, pass)` and then the
// returned `ImapBackend` methods for each command.
```

### Mobile Client (§15, §16)

```rust,ignore
use protected_email_bridge::mobile::{self, account::{LoginFlow, LoginState, open_session},
    mail::{sync, read, ops, compose, send}, transport};

let mcfg = Arc::new(MobileConfig { platform: "android".into(), product: "mail".into(),
    version: "7.0.0".into(), /* deployment constants of §3.1 */ ..Default::default() });
let routing = Arc::new(transport::AltRouting::new(mcfg.clone())?);
let api = transport::mobile_client_with(deployment.clone(), &mcfg, Some(locale), Some(verifier), Some(routing))?;
transport::anonymous_session(&api, None).await?;

let mut login = LoginFlow::new(api.clone(), &mcfg);
let mut state = login.submit_credentials("user", b"password", None, |_| false).await?;
if state == LoginState::WantSecondFactor { state = login.submit_totp("123456").await?; }
let logged_in = login.take_result().expect("complete");
// Keep `logged_in.record` in the secure credential store.
let session = open_session(api, mcfg, logged_in, Some(Arc::new(encrypted_file_store)))?;

sync::initialise(&session).await?;            // §16.7.1
let events = sync::event_loop(&session)?;     // core, contacts, mail feeds
events.poll().await?;                         // on foreground, timer or push
mobile::actions::process(&session).await?;    // pending actions while online

let body = read::get_body(&session, &message_id, None).await?;
ops::move_to(&session, Target::Messages, &[message_id], "6", false)?;
```

### Management Client (§17)

```rust,ignore
use protected_email_bridge::manage::{self, Manager, keys::{KeyManager, active_keys}, kt::{KtClient, audit::SelfAudit,
    pending::{PendingCommitments, MemoryCommitmentStore}}, recovery::RecoveryPhrase};

let m = Manager::new(api.clone(), Arc::new(management_config), "user", Some(prompt)); // prompt: impl ReauthPrompt
let km = KeyManager::new(m.clone(), None);
let keys = active_keys(&address, &user_ring, &salted_passphrase);
km.create_address_key(&address, &keys, &user_ring, 4, None, None).await?;  // signed key list included

let phrase = RecoveryPhrase::generate()?;                                    // show phrase.phrase() once
manage::recovery::set_recovery_phrase(&m, &phrase, &user_keys, false).await?;

let kt = KtClient::new(api.clone(), Arc::new(management_config.kt.clone()));
let pending = PendingCommitments::new(Arc::new(MemoryCommitmentStore::default()), &user_id);
let report = SelfAudit { kt: &kt, pending: &pending, user_ring: &user_ring, notation: &cfg.sig_context_notation }
    .run(&addresses_with_active_keys).await?;
```

### Vault Client (§18)

```rust,ignore
use protected_email_bridge::pass::{VaultClient, content::{Item, ItemContent, Login}};

let vault = VaultClient::new(api.clone(), Arc::new(pass_config), session.clone()); // MobileSession is a KeySource
vault.initial_sync(&primary_address_id).await?;
let share_id = vault.with_state(|s| s.shares.keys().next().cloned()).unwrap();
let item = vault.create_item(&share_id, None, &Item::new("Example", "", ItemContent::Login(Login::default()))).await?;
let link = vault.create_link(&share_id, &item.revision.item_id, 3600, Some(1)).await?;
vault.poll(&primary_address_id).await?;                                       // the user change log
```

### Calendar Client (§19)

```rust,ignore
use protected_email_bridge::calendar::{CalendarClient, edit::Personal, ical, lifecycle::NewCalendar, itip};

let cal = Arc::new(CalendarClient::new(session.clone(), Arc::new(calendar_config))); // MobileSession + CalendarConfig
let c = cal.create_calendar(NewCalendar { name: "Work".into(), color: "#4040FF".into(), display: true,
    address_id: address.id.clone(), ..Default::default() }).await?;
let v = ical::parse("BEGIN:VEVENT\r\nDTSTART:20300101T100000Z\r\nDTEND:20300101T110000Z\r\nSUMMARY:Review\r\nATTENDEE:mailto:bob@example.org\r\nEND:VEVENT")?;
let saved = cal.create_event(&c.id, &v, Personal::default()).await?;      // placeholder, REQUEST, update
for e in cal.window(&c.id, start, end, "Europe/Zurich", false).await? {
    let m = cal.materialise(&e).await?;                                    // decrypted VEVENT, alarms, verification
}
let inv = itip::parse_invitation(&itip::ParseInput { /* received text/calendar */ })?;
let located = cal.locate(&inv).await?;
```

### Meeting Client (§21)

```rust,ignore
use protected_email_bridge::meet::{MeetClient, MeetingLink, NewMeeting, coordination::GroupSession, meeting_type, join::Joining};

let meet = MeetClient::new(session.clone(), Arc::new(meet_config));          // or MeetClient::guest(api, cfg)
let m = meet.create_meeting(&NewMeeting { name: "Standup".into(), kind: meeting_type::INSTANT, ..Default::default() }).await?;
let url = m.url(&meet.cfg);                                                  // the password stays in the fragment
let link = MeetingLink::parse(&url)?;
let group = GroupSession::new(meet.api.clone(), Arc::new(coordination_config))?;
let mut events = group.events();                                             // new keys, join requests, OutOfSync, …
let joined = match meet.join(&link, "Alice", &group, false).await? {
    Joining::Waiting { opened, access } => meet.wait_for_admission(&link, opened, access, &group).await?,
    ready => ready,
};
// Joining::Ready { access, key, .. }: install key, enable frame encryption, connect with access;
// then report who is on the media relay with group.connected(…) every 10 s.
```

### Assistant and Translation Clients (§22, §23)

```rust,ignore
use protected_email_bridge::assistant::{AssistantClient, request::{ChatMessage, Completion, Role, model}};
use protected_email_bridge::translate::{Kind, TranslateClient, TranslationJob, text::{Direction, Language, Options}};

let ai = AssistantClient::new(session.api.clone(), Arc::new(assistant_config));
let key = ai.request_key()?;                                                 // one per call
let mut answer = ai.complete(&Completion::new(model::LITE, vec![ChatMessage::new(Role::User, "Hello")]), &key, None).await?;
while let Some(event) = answer.next().await { /* show it; an error ends the answer */ }

let job = TranslationJob::new(Kind::Text);                                   // keep it while the text is edited
let to = Direction::to(Language::parse("fr")?);
let t = TranslateClient::new(ai).translate(&job, "Good morning", &to, &Options::default(), |_partial| ()).await?;
```

### File-Storage Client (§20)

```rust,ignore
use protected_email_bridge::drive::{DriveClient, upload::UploadParams};

let drive = DriveClient::new(session.clone(), Arc::new(drive_config))?.with_client_uid(install_id);
let root = drive.main_root().await?;                                       // creates the volume if needed
let vol = root.volume_id.clone();
let docs = drive.create_folder(&vol, root.node.link_id(), "Documents", None).await?;
let params = UploadParams { name: "report.pdf".into(), size: Some(len), ..Default::default() };
let up = drive.upload_file(&vol, &docs, &params, file).await?;             // any AsyncRead
let (bytes, report) = drive.download(&vol, &up.link_id, None).await?;      // report.manifest: Verification
let link = drive.create_public_link(&vol, &docs, 4, None, None).await?;    // link.link = URL with password
let visitor = DriveClient::anonymous(api, cfg)?.open_public_link(&link.link, None).await?;
let mut sub = drive.subscribe(&vol, true).await?.unwrap();
drive.poll(&mut sub).await?;                                               // invalidates changed nodes
```

## Not included

* **IMAP wire protocol.** There is no IMAP command parser or response
  renderer (FETCH/BODYSTRUCTURE/SEARCH/IDLE framing). The mailbox model,
  local state, change notifications and command semantics are implemented in
  `imap::backend::ImapBackend`, ready to plug into a front-end.
* **Push provider details.** `fcm_receiver_rs` is blocking and its socket
  read cannot be interrupted, so `FcmPushProvider::stop` takes effect when
  the current connection ends. Only the Android cloud-messaging transport
  (environment 4) is built in; other environments are supported by feeding
  `NotificationClient::set_registration_record` and `run` yourself.
* **Push redelivery.** Processed deliveries are remembered as ciphertext
  hashes (28 days, at most 512) in the `SecureStore`, so messages the
  Push Provider redelivers after a restart are skipped. This needs a
  persistent `SecureStore`; the bundled `MemorySecureStore` is not.
* **Push local store.** Conversations and the set of drafts with unsaved
  local changes are kept in memory (`AccountContext::push`); messages are stored in the
  IMAP mailbox set without bodies, which are built on demand.
* Key self-signatures made at key generation use the local clock; every
  data signature (detached, inline, signed key lists, verified epochs,
  tokens) uses the Service-synchronised time (`crypto::signature_time`).
* **Platform steps.** The application completes human verification on the
  Service page (`HumanVerifier`) and performs the WebAuthn authenticator
  call (`Fido2Request`, `account::settings::RegistrationRequest`). The SSO
  hand-back after the identity provider is not specified (§16.4.13 step 2),
  so only the redirect extraction is implemented.
* **Drafts.** Subject, recipients and body of drafts (including replies and
  forwards) are supplied by the application; the library handles the
  draft's protocol fields, encryption, attachments and sending.
* **Change notifications** run over Server-Sent Events or a WebSocket
  (`manage::notifier::Transport`). The WebSocket follows the client's current
  route (pins, route headers, DNS overrides). The route's pins also apply to
  `EVENT_NOTIFIER_BASE_URL`; if they do not match, the API path is used.
* **Gateway certificate.** Storing the identity encrypted, keeping it across a
  factory reset and installing it as trusted belong to the application.
* **Group keys** are unlocked through the primary user key (owners, with
  the `account.key-token.address` context) or the organisation key
  (administrators); legacy organisation keys protected by the salted
  passphrase need `manage::groups::unlock_organization_key` with that
  passphrase. Organisation-administered key migration is out of scope
  (§17.6.8).
* **Key Transparency** results reach the §16 send preferences once a
  `KtContext` is installed on the session
  (`MobileSession::set_key_transparency`). In enforced mode with `KT` = 1 a
  failed verification blocks encryption to the key until its fingerprint is
  trusted, like a pinned-key mismatch; in log-only mode it is only logged.
  `FileCommitmentStore` keeps pending commitments across restarts.
* **Vault key rotation** (`VaultClient::rotate_vault_key`) follows the
  schema; the reference client never initiates rotations, so its exact
  member-key format is unverified.
* **Calendar text and colours.** Invitation subjects and bodies follow the
  RECOMMENDED English structure of §19.13.6; localisation by
  `InviteLocale` is left to the application. Event colours are passed
  through unchanged (no mapping to a palette on import), and the
  provider-specific `DTSTAMP` workaround of §19.14.1 step 8 is not applied.
* **File storage.** Thumbnail synthesis, EXIF/XMP parsing for capture
  times and photo tags, media-type detection, local caches and the search
  index are left to the application (`UploadParams` carries their results).
  The real-time collaboration protocol of document nodes and the
  next-generation `/drive/v3/…` model are not implemented (§20.5.14,
  §20.19). Uploads stream from any `AsyncRead` with at most 15 encrypted
  blocks buffered; downloads write to any `AsyncWrite` and report the
  manifest result instead of failing, so the caller decides (§20.13.4).
  Storage requests follow the session's proxy but not its alternative route
  (`ApiClient::set_route`): the reference clients reroute only the API
  host, and nothing specifies relays for storage hosts.
* **Calendar recurrence** supports `DAILY` to `YEARLY` rules with every
  `BY*` part; sub-daily frequencies are rejected as unsupported. `BYWEEKNO`
  considers the days of the calendar year only.

* **Meetings.** The media relay, frame encryption, caption display and the
  whiteboard scene belong to the application. Of the coordination protocol,
  what §21.19.18 leaves open is not guessed: attachments in chat content are
  read as unknown content, the library never switches a generation 2 policy
  to *host absent*, and it creates generation 1 groups (a Service that
  refuses them answers 426). Telemetry (§21.19.16) is not sent. The
  application decides whether an agent is let in
  (`GroupSession::admit_agent`), and joins again on `GroupEvent::OutOfSync`,
  which needs a new media access token. The group cannot keep out a removed
  guest while another guest is in it, as all guests are one user (§21.19.11):
  the application should offer to lock the meeting.
  Captions are not requested in breakout rooms. Meetings of calendar
  events are updated by the calendar event write (`MeetEncryptedTitle`), as
  the Service synchronises the record.
* **Assistant and translation.** What §22.16 leaves open is not guessed: the
  developer translation API is not implemented. The library does not summarise long conversations, run
  schedules or render model-written HTML, and leaves the local search index
  and the store of resumable-job records to the application
  (`assistant::client::JobRecord` seals them). Text extraction from PDF and
  Office files, image preparation and typesetting belong to the
  application, and so does noticing that a document came back in another
  language than asked for; answers that slipped to neighbouring texts are
  only recognised when the source text came back unchanged. Instructions are
  the library's own wording, not the reference client's.
* **Post-quantum keys.** The Gateway keeps the first-key rule for drafts,
  attachments, imports and sent copies (§17.6.2): the reference Gateway
  cannot use v6 keys. The opt-in's token re-wrap produces v3 PKESKs to the
  composite ML-KEM subkey: rPGP reads them, other clients have not been
  tested. In the recipient key order, "trusted" means pinned; Key
  Transparency results are per address, not per key.
* **Deployment constants** (`MEET_*`, `ASSISTANT_*`, `CALENDAR_CONF_SEPARATOR`,
  `CONTACT_UID_PREFIX`, …) are supplied by the application through the
  config structs; the library holds no values. An empty
  `calendar_conf_separator` writes the delimiter of earlier versions.
* **Encrypted search and crypto version 2.** The search-extract endpoints
  carry the user search key and extract payloads as opaque values: their
  wrapping belongs to a search module outside the specification, and a
  client without one MUST NOT write extracts. Hybrid folder keys and the
  `/drive/v3/…` endpoints of node crypto version 2 are not implemented
  (§20.27); nodes that do not decrypt stay listed as degraded.
* **Contacts.** Import reads vCard 3.0 and 4.0; CSV import is left to the
  application. Separately tracked `ContactEmails` and the filter and
  forwarding collections of the mail change log are not applied (both are
  for clients that keep those models).

## Testing

```
cargo test --locked -p protected_email_bridge
```

The unit tests cover the protocol logic, including the Appendix E test
vectors (SRP proofs and verifier, salted key passphrase, alternative-routing
name, QR transfer strings, recipient-encryption headers, send packages,
recovery phrases, Key Transparency hashing, pending-commitment pseudonyms,
filter escaping and trees, auto-responder times, the TOTP URI, item
encoding and encryption, new-user invitation bodies, secure links and
access-token credentials, the leaked-password lookup, attendee tokens, hash
and "this and future" calendar UIDs, public calendar links, all-day
notification triggers, file-storage lookup and content hashes, verifier
tokens, manifests, external-invitation payloads and size rounding, meeting
links, the whiteboard envelope, group pre-shared keys, committer order, group
frames and chat content, the policy templates of Appendix C.71, and
assistant keys and content; the meeting metadata vector runs in
full when `MEET_INFO_METADATA_KEY`, `MEET_AAD_METADATA` and
`MEET_AAD_DISPLAY_NAME` are set in the environment, and otherwise only its
constant-independent parts). Key Transparency
epoch verification is tested against a generated root, leaf and CT log;
the VRF against proofs from a test prover; encrypted forwarding by
transforming a real key packet with the proxy parameter. `src/mobile/tests.rs` runs
the Mobile Client against a stub Service (change logs, the action queue and
rollback items, inline human verification, incremental persistence, route
recovery, decryption-failure recording, and the full invitation pipeline
with an RSVP), and `src/calendar/tests.rs` runs the Calendar Client
against a stub Service (calendar creation and key set-up, event round
trips, the organizer placeholder and invitation flow with CANCEL on
delete, and accepting an internal invitation as a linked create with an
internal REPLY), and `src/drive/tests.rs` runs the File-Storage Client
against a stateful stub Service with binary storage (volume creation,
folders and conflicts, a two-block AEAD upload with verifier tokens checked
by the stub, download with manifest verification, thumbnails, rename and
move, a standard share with a signed invitation, trash and the event feed,
and a public link created with an SRP verifier, opened anonymously through
a real SRP exchange and read through the rewritten link-session paths),
and `src/meet/tests.rs` runs the Meeting Client against a stub Service (a
guest creates an instant meeting; another guest gets the link grant through
a real SRP exchange, reads the encrypted name, joins and sees the encrypted
display names, and the password never reaches the Service).
`src/meet/coordination/mls.rs` tests the meeting group between clients in
memory (commits and proposals out of order, wrong passwords, forbidden
changes, stale leaves) and opens the reference group of Appendix E.40, and `src/meet/coordination/session/tests.rs` runs
whole sessions against a stub coordination service over HTTP and WebSocket
(joining by commit and by proposal, conflicts, leaving, removal, the waiting
room, the state check).
`tests/crypto_roundtrip.rs` runs real OpenPGP round-trips
with generated Ed25519/Curve25519 keys. `tests/openpgp_vectors.rs` opens
keys, messages, signatures and a forwarding written with rPGP 0.22 (RSA,
Curve25519, P-256, v6 and ML-KEM keys, all throwaway) and writes the keys
back unchanged. Nothing has
been run against a live Service, because that needs the deployment
constants.
