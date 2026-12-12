# Local Encrypted-Mail Gateway — Functional Specification

```
Document:   Functional Specification (Informational)
Status:     Draft
Category:   Protocol / Product Requirements
```

## Abstract

This document specifies the externally observable behaviour of a **Local
Encrypted-Mail Gateway** (hereafter "the Gateway"). The Gateway runs on an end
user's machine and lets standard mail clients reach an end-to-end encrypted
mail service. Toward the mail client it acts as an IMAP4rev1 server and an
SMTP submission server, both bound to the loopback interface. Toward the remote
service it acts as an authenticated HTTPS/JSON API client. All OpenPGP
encryption, decryption, signing and key handling happen locally.

The document covers:

* the remote API transport, its endpoints and payloads,
* the SRP-based authentication protocol and its second factors,
* key derivation, key unlocking, and the OpenPGP message lifecycle,
* the IMAP server: capabilities, mailbox model, flag semantics, and how each
  command maps onto API operations,
* initial synchronisation and incremental event processing,
* the SMTP server: extensions, the submission pipeline, recipient
  encryption-preference resolution, and error reporting,
* the mobile push-notification client profile: device-key generation and
  storage, device registration, the end-to-end encrypted push envelope and
  its decryption, notification payload types, notification quick actions,
  and notification-originated synchronisation (§14),
* the mobile calendar, contacts and event-synchronisation client profile:
  domain-split change logs, the contact replica and the contact-card
  cryptographic lifecycle, calendar-key unlocking and event payload
  encryption, invitation and reminder handling with RSVP answering, and the
  handling of contact and event notes (§15),
* the mobile mail client profile: the login state machine, first-login key
  setup, QR-code sign-in and session forking, password change, the
  conversation and message replica and its change-log processing, offline
  mailbox actions, message decryption, signature verification and Service
  encryption headers, and draft, attachment, package and
  password-protected-mail construction for sending, alternative routing,
  device-bound sessions and single sign-on, and in-app subscription
  purchase (§16),
* the account, key and mail-management client profile: re-authentication
  scopes and the change-notification channel, account security settings,
  account recovery (ownership-code reset, recovery phrase, recovery file and
  session-based recovery), the full key-management lifecycle with signed key
  lists, Key Transparency verification and self-audit, address, label,
  mail-setting, filter and forwarding management (including proxy
  re-encryption), further message operations, newsletter subscriptions, SMTP
  submission tokens, recipient-side access to password-protected messages,
  bring-your-own-email addresses, mail import and external-provider OAuth, and
  optional AI writing assistance (§17),
  together with session extensions (claimed-address and single-sign-on
  completion, persisted session secrets, general session forks, challenge
  iframes and third-party/partner authorisation), device-bound session
  cryptography, delegated access through emergency and recovery contacts,
  organisation membership and joining links, billing, payment tokens, invoices
  and entitlements, referrals, the account entities of the core change log,
  and the complete sign-in, sign-up, human-verification and password-mode
  procedures (§17.19–§17.28),
* the password-manager client profile: the vault, folder and item key
  hierarchy with AES-256-GCM and associated-data tags, the binary content
  formats of vaults, folders and items, sharing with users, new users and
  groups, change-log synchronisation, file attachments, secure links,
  aliases, breach monitoring and leaked-password checks, personal access
  tokens, PIN lock and extra password, and organisation policies (§18),
* the calendar client profile: calendar types, members, permissions and
  settings; calendar-key generation, unlocking, reactivation and reset; the
  split of events into signed, encrypted and clear parts and their OpenPGP
  lifecycle; window and UID queries and client-side recurrence expansion;
  the batched event synchronisation endpoint; sequence, timestamp and
  recurring-event editing and deletion semantics; alarms; sending,
  answering and applying iTIP invitations (including invitations between
  users of the Service and encrypted RSVP comments); calendar sharing,
  public links, subscribed and holiday calendars, availability lookups,
  iCalendar import and export, booking pages, video-conference properties
  and the calendar change logs (§19),
* the file-storage client profile: volumes, root and standard shares, the
  node key tree with per-node passphrases, encrypted names, folder hash keys
  and lookup hashes; the complete endpoint reference with payloads; folder
  creation, rename, move, copy, trash and deletion; draft-based block upload
  with verification tokens, single-request small uploads, signed manifests
  and encrypted extended attributes; block download with integrity and
  manifest verification; revisions and thumbnails; sharing with users
  (invitations, external invitations and their conversion, members);
  password-protected public links with SRP access, anonymous editing and
  bookmarks; devices; the photo volume, de-duplication, tags, favourites and
  albums; document nodes; the per-volume change feed; settings, abuse
  reporting and maintenance migrations (§20),
* optional organisation and business-account endpoints (Appendix D):
  organisation settings, member creation and management, member keys and
  acting as a member, administrator key access, member devices, custom
  domains, single sign-on and directory provisioning, the organisation-key
  lifecycle (legacy and passwordless), groups with proxy re-encryption and
  group owners, organisation roles and permissions, service accounts,
  managed subsidiaries and activity logs,
* test vectors for SRP, key passphrases, alternative routing, QR sign-in,
  MIME bodies, encryption headers, send packages, recovery phrases,
  Key Transparency hashing, filter trees, auto-responder times, and
  password-manager item encoding, encryption and links, attendee tokens,
  calendar UIDs and public calendar links, and file-storage lookup hashes,
  content hashes, verification tokens, manifests, external-invitation
  payloads and size rounding (Appendix E).

## Table of Contents

1.  Introduction
2.  Conventions and Terminology
3.  Deployment Constants and Local Artifacts
4.  Remote API Transport
5.  Authentication and Session Management
6.  Keys, Passphrases and Key Unlocking
7.  Remote Data Model
8.  Remote API Endpoint Reference
9.  OpenPGP Lifecycle
10. Local Credentials, Accounts and Address Modes
11. IMAP Server
12. Synchronisation and Event Processing
13. SMTP Submission Server
14. Mobile Push-Notification Client Profile
15. Mobile Calendar, Contacts and Event-Synchronisation Client Profile
16. Mobile Mail Client Profile
17. Account, Key and Mail-Management Client Profile
18. Password-Manager Client Profile
19. Calendar Client Profile
20. File-Storage Client Profile
21. Security Considerations
22. Appendix A — Message Fingerprint Algorithm
23. Appendix B — Default Values and Limits
24. Appendix C — Status and Error Code Tables
25. Appendix D — Organisation and Business-Account Endpoints (Optional)
26. Appendix E — Test Vectors

---

## 1. Introduction

### 1.1 Purpose

The remote mail service stores all message bodies and attachments encrypted
with OpenPGP keys that only the user can unlock. Standard mail clients cannot
use such a service directly. The Gateway closes this gap. It:

1. authenticates to the service on the user's behalf and unlocks the user's
   private keys locally,
2. downloads, decrypts and rebuilds every message as a standard RFC 5322 /
   MIME literal,
3. serves those literals over IMAP and maps IMAP mutations (flags, copies,
   moves, deletions, appends, mailbox management) onto service API calls,
4. accepts outgoing mail over SMTP, decides per recipient how the message must
   be encrypted and/or signed, and submits it through the service API.

### 1.2 Scope

In scope: every behaviour a compatible re-implementation needs, whether a
client or the remote service can observe it.

Out of scope: user-interface flows, update mechanisms, crash reporting,
telemetry semantics, OS keychain integration, and the internal layout of local
storage. These appear only where they affect protocol behaviour.

### 1.3 Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" are to be interpreted as
described in RFC 2119 and RFC 8174.

---

## 2. Conventions and Terminology

| Term | Meaning |
|---|---|
| **Gateway** | The local software specified here. |
| **Service** | The remote encrypted-mail provider, reached through its HTTPS API. |
| **Client** | Any IMAP or SMTP mail user agent that connects to the Gateway. |
| **Account** | One authenticated Service user. The Gateway MAY serve several Accounts at once. |
| **Address** | One email address owned by an Account. An Account has one or more Addresses, each with its own key ring. |
| **Label** | A Service-side tag. Labels have one of four types (§7.3). Folders, user labels and system mailboxes are all Labels. |
| **Mailbox** | An IMAP mailbox the Gateway exposes. Most Mailboxes correspond to exactly one Label. |
| **Literal** | A complete RFC 5322 message octet stream as served over IMAP. |
| **User key ring** | The Account-level OpenPGP private keys. |
| **Address key ring** | The OpenPGP private keys of one Address. |
| **Salted key passphrase** | The secret derived from the user's mailbox password that unlocks the User key ring (§6.2). |
| **Gateway password** | A random secret the Gateway generates. Clients use it, instead of the Service password, to authenticate over IMAP and SMTP (§10.1). |
| **Event** | One entry in the Service's change log, used for incremental sync (§12.2). |
| **Notification Client** | A mobile mail application that receives end-to-end encrypted push notifications from the Service (§14). |
| **Push Provider** | The operating-system vendor's push relay (for example, a mobile cloud-messaging service). It carries notifications from the Service to the device but MUST NOT be able to read them. |
| **Device token** | The opaque address the Push Provider issues to one application installation. |
| **Device key** | A device-local OpenPGP key pair. Its public half is registered with the Service and used to encrypt push notifications to the device (§14.2). |
| **Calendar Client** | An API client that implements the complete calendar profile of §19. Further terms are defined in §19.2. |
| **File-Storage Client** | An API client that implements the file-storage profile of §20: encrypted files, folders, sharing, public links, devices and photos. Further terms are defined in §20.2. |
| **Mobile Client** | A mobile mail application that keeps a local replica of contacts and reads calendar data (§15), and keeps a local replica of mail (§16). Further terms specific to these profiles are defined in §15.2 and §16.2. |
| **LE(x)** | The fixed-length little-endian byte encoding of integer *x*. |
| **B64** | Standard Base64 (RFC 4648 §4) with padding, unless stated otherwise. |
| **B64URL-NP** | URL-safe Base64 (RFC 4648 §5) without padding. |

All JSON property names in this document are case-sensitive and appear exactly
as they go on the wire. Unless stated otherwise, JSON booleans are encoded as
the integers `0` (false) and `1` (true). This document calls that encoding
**IntBool**.

---

## 3. Deployment Constants and Local Artifacts

### 3.1 Deployment Constants

Several values are fixed by the Service operator and MUST be configured for
interoperability. This specification refers to them by symbolic name and does
not reproduce their values.

| Symbol | Description |
|---|---|
| `API_BASE_URL` | Absolute HTTPS base URL of the Service API. All endpoint paths in §8 are relative to it. |
| `MODULUS_SIGNING_KEY` | An armored OpenPGP public key (Ed25519 primary key with a Curve25519 encryption subkey). The Service uses it to clear-sign SRP moduli (§5.1.2). The Gateway MUST pin it. |
| `SRP_SALT_SUFFIX` | A fixed 6-octet ASCII string appended to the decoded SRP salt in password-hash versions 3 and 4 (§5.1.3). |
| `REFRESH_REDIRECT_URI` | A fixed absolute URI sent in the token-refresh request (§5.5.1). |
| `APP_PRODUCT_TOKEN` | Product identifier embedded in the application-version header (§4.2). |
| `PUSH_APP_PRODUCT_TOKEN`, `PUSH_APP_VERSION`, `PUSH_APP_PLATFORM` | OPTIONAL. The product identifier, version and platform of the application-version header sent with device registration (§14.3.2, §14.8). Each one not configured is the one sent with every other request. |
| `API_TLS_PINS` | OPTIONAL set of SubjectPublicKeyInfo SHA-256 pins for the API endpoints and their proxies (§4.10). |
| `SERVICE_MAIL_DOMAINS` | The set of mail domains hosted by the Service. Addresses in these domains use the Service canonicalisation scheme (§15.4.10). |
| `ICAL_PRODID` | The iCalendar `PRODID` value that identifies the implementation in the iCalendar objects it produces (§15.6.15, §19.7.2, §19.13.4). It has the form `-//<vendor>//<client> <version>//EN`. |
| `PROP_HOSTED_FLAG` | The JSON property name of the IntBool that says an address is hosted by the Service. It appears on ContactEmail (§15.4.1), on message Sender and Recipient objects (§16.5.3) and in public-key responses (§16.6.12). |
| `PROP_HOSTED_MX_FLAG` | The JSON property name of the boolean that says a domain's MX records point to the Service (§16.5.9, §16.6.12). |
| `PROP_ALIAS_SERVICE_FLAG` | The JSON property name of the IntBool on a message Sender that says the sender is a forwarding alias of the operator's alias service (§16.5.3). |
| `PROP_BRAND_FOOTER`, `PROP_BRAND_FOOTER_REFERRAL`, `PROP_BRAND_FOOTER_CONTENT` | The JSON property names of the mail settings that enable the operator footer and its referral link on outgoing mail, and carry its rendered HTML content (§16.5.7). |
| `FLAG_NO_HOSTED_ADDRESS` | The name of the user flag that says the account has no address hosted by the Service (§16.4.1, §16.5.10). |
| `QUOTE_CLASS` | The HTML class the Service's clients put on quoted previous messages (§16.9.7, §16.10.2). |
| `SIGNATURE_BLOCK_CLASS` | The HTML class of the block that holds the user signature in a draft (§16.10.1). |
| `API_DOMAIN` | The DNS domain under which the API hosts live (§16.3.8). |
| `ALT_ROUTING_DOMAIN` | The DNS domain of alternative-routing names (§16.3.8). |
| `API_TLS_PINS_ALT` | SubjectPublicKeyInfo SHA-256 pins for alternative-routing hosts (§16.3.8). |
| `INTENT_HOSTED` | The value of `Intent` in the info request that asks for the Service's own password login (§16.4.13). |
| `MOBILE_FOOTER_SIGNATURE` | The operator footer appended to drafts written on the mobile platform when the branded-footer setting is enabled (§16.10.1). |
| `PROP_INTERNAL_INVITE_FLAG` | The JSON property name of the IntBool on a calendar event that says the event is an invitation between two Service users (§15.5.1, §19.3.8). |
| `PROP_ADDED_INTERNAL_ATTENDEES` | The JSON property name of the list of `{Email, AddressKeyPacket}` objects by which an organizer gives newly invited Service users access to an event (§19.8.5, §19.10). |
| `ICAL_INTERNAL_REPLY_PROP` | The name of the boolean iCalendar `VEVENT` property (in the `X-PM-` namespace) that marks a REPLY sent between two Service users (§19.13.4, §19.14.1). |
| `CALENDAR_UID_DOMAIN` | The domain appended after `@` to the `UID` of events created by a Calendar Client (§19.7.6). |
| `CALENDAR_PUBLIC_LINK_BASE_URL` | Absolute HTTPS base URL under which public calendar feeds are served (§19.16.2). |
| `BOOKING_PAGE_BASE_URL` | Absolute HTTPS base URL of the public booking pages (§19.22.1). |
| `BOOKING_CONFERENCE_FLAG_KEY` | The JSON key, in the encrypted booking-page content, of the boolean that asks for a generated conference link (§19.22.2). |
| `SIG_CONTEXT_NOTATION` | The OpenPGP notation name that carries a signature context (§17.6.3). |
| `TOTP_ISSUER` | The issuer label placed in TOTP enrolment URIs (§17.4.3). |
| `SIEVE_SPAM_ENV` | The Sieve `environment` item name through which the Service exposes its spam threshold to filters (§17.11.3). |
| `SERVICE_SMTP_HOST` | Host name of the Service's own SMTP submission server for token-authenticated clients (§17.15). |
| `KT_VRF_PUBLIC_KEY` | The 32-octet Ed25519 public key of the Key Transparency VRF (§17.7.4). |
| `KT_BASE_DOMAIN` | The DNS domain under which epoch certificates are issued (§17.7.3). |
| `KT_ROOT_CERTIFICATES` | Trusted root certificates for epoch certificate chains, grouped by issuer code (§17.7.3). |
| `KT_CT_LOGS` | Certificate Transparency log operators, log IDs and log public keys used to verify SCTs (§17.7.3). |
| `KT_EXEMPT_DOMAINS` | Mail domains for which an absent signed key list is not proof-checked (§17.7.7). |
| `AAD_FOLDER_KEY`, `AAD_FOLDER_CONTENT` | Associated-data strings for folder keys and folder content (§18.4.1). |
| `AAD_FILE_METADATA_V2` | Associated-data string for file metadata, encryption version 2 (§18.4.1). |
| `AAD_FILE_DATA_V2` | Associated-data template for file chunks, encryption version 2. It contains the literal substrings `{chunkIndex}` and `{totalChunks}`, which are replaced by decimal integers (§18.11). |
| `AAD_ACTION_PAYLOAD` | Associated-data string for access-token audit payloads (§18.15). |
| `CTX_INVITE_EXISTING_USER`, `CTX_INVITE_NEW_USER` | Signature-context values (§17.6.3) for invitation keys and new-user invitation signatures (§18.9). |
| `PROP_MONITOR_HOSTED` | The JSON property name of the boolean that enables breach monitoring for the account's hosted addresses (§18.3.2, §18.14). |
| `PAT_PRODUCT` | The product identifier of the password manager in personal-access-token requests (§18.15). |
| `PROP_PAT_AGENT_FLAG` | The JSON property name, inside a personal access token's `Flags`, of the boolean that marks tokens used by automated agents (§18.15). |
| `CREDENTIAL_CHECK_BASE_URL` | HTTPS base URL of the k-anonymity leaked-password corpus (§18.14.2). |
| `TLS_REPORT_URL` | OPTIONAL HTTPS URL to which TLS certificate-pinning violation reports are submitted (§4.10). |
| `PASS_STATIC_BASE_URL` | OPTIONAL HTTPS base URL hosting static password-manager assets, desktop update manifests, and agent instructions (§18.17). |
| `FILE_API_BASE_URL` | OPTIONAL absolute HTTPS base URL of the file-storage API (§20.3.1). Defaults to `API_BASE_URL`. |
| `FILE_PRODUCT_TOKEN` | Product token of the file-storage product, used in the application-version header of third-party file-storage clients (§20.3.2). |
| `FILE_PUBLIC_LINK_BASE_URL` | Absolute HTTPS base URL of file-storage public links; a link is `<base>/urls/<token>#<password>` (§20.16.1). |
| `API_ACCEPT_MEDIA_TYPE` | OPTIONAL vendor media type sent in the `Accept` header of file-storage requests (§20.3.1). |
| `DOC_MEDIA_TYPE`, `SHEET_MEDIA_TYPE` | Media types of collaborative document and spreadsheet nodes (§20.19). |
| `EMPTY_FOLDER_PLACEHOLDER_NAME` | File name of the zero-length placeholder some clients create to preserve empty folders (§20.12.12). |

### 3.2 Local Artifacts

The following identifiers are visible only between the Gateway and its Clients.
The Service never interprets them. An implementation MAY choose any values,
but MUST use them consistently. Recommended neutral names are shown.

| Symbol | Recommended value | Purpose |
|---|---|---|
| `HDR_INTERNAL_ID` | `X-Gw-Internal-Id` | Carries the Service message ID in served literals (§11.8.2). |
| `HDR_EXTERNAL_ID` | `X-Gw-External-Id` | Carries the original RFC 5322 Message-ID (§11.8.2). |
| `HDR_SERVER_DATE` | `X-Gw-Date` | Carries the Service's receive time (§11.8.2). |
| `HDR_LOCAL_ID` | `X-Gw-Local-Id` | Carries the IMAP server's local message identity (§11.10). |
| `INTERNAL_ID_DOMAIN` | `internal.invalid` | Pseudo-domain used to synthesise Message-IDs and References from Service message IDs (§11.8.2, §13.6). |
| `RECOVERY_MAILBOX` | `Recovered Messages` | Mailbox that holds APPENDed messages the Service rejected (§11.11). |

---

## 4. Remote API Transport

### 4.1 General

1. Every request MUST use HTTPS to `API_BASE_URL` + *path*. Each `{…}`
   parameter of a path is one segment: a client MUST percent-encode at least
   the controls, space, `"`, `#`, `%`, `/`, `<`, `>`, `?`, `\`, `^`, `` ` ``,
   `{`, `|` and `}` in it (Base64 `=`, `+`, `-` and `_` MAY stay literal), and
   MUST NOT send a path with a `.` or `..` segment, percent-encoded or not.
   IDs and tokens can come from links and messages, and an unencoded one
   could address a different endpoint with the session's credentials.
2. Request and response bodies are JSON (`application/json`), except where
   §8 specifies `multipart/form-data` or raw binary.
3. A successful JSON response carries `"Code": 1000` (single-item success) or
   `"Code": 1001` (multi-status: per-item results appear in a `Responses`
   array). HTTP status 200 accompanies success.
4. Any HTTP status ≥ 400 is an error. The body SHOULD be decoded as an
   **API Error object** (§4.4).

### 4.2 Request Headers

| Header | When | Value |
|---|---|---|
| `x-pm-appversion` | Every request | `<platform>-<APP_PRODUCT_TOKEN>@<semver>`. `<platform>` is one of `linux`, `macos`, `windows`: the platform the Client runs on, unless the embedding application names another. The Service rejects missing or unsupported values with error code 5001 or 5003. |
| `User-Agent` | Every request | `<client>/<version> (<os>)`. `<client>/<version>` is the name and version of the most recent mail client seen (from the IMAP `ID` command, §11.4.3), or `NoClient/0.0.1` if none has been seen. Spaces in the client version are folded as `A (B)` → `A-B`. When an SMTP session authenticates while the agent is still the default, `UnknownClient/0.0.1` is substituted. Identification strings from note-taking agents MUST be ignored. |
| `x-pm-uid` | Every authenticated request | The session UID (§5.1.6). |
| `Authorization` | Every authenticated request | `Bearer <AccessToken>`. |
| `x-pm-human-verification-token` | When retrying after a human-verification challenge (§5.3) | The verification token. |
| `x-pm-human-verification-token-type` | Same as above | Comma-separated list of verification methods. |
| `X-HTTP-Method-Override` | Message listing (§8.6) | `GET`. Sent on a `POST` whose body carries the filter. |
| `x-pm-fork-secret` | Pulling a fork that was pushed with a fork challenge (§17.19.7.5) | The fork secret (64 lower-case hex characters). Sent on that request only. |
| `x-enforce-unauthsession` | Creating an anonymous session from a browser (§17.19.11) | `true`. |
| `x-pm-locale` | Every request, where the account locale is known (§16.3.9) | The locale chosen in the account settings. |
| `x-pm-product` | Subscription and product purchase requests (§17.24.6) | Product identifier string for checkout attribution. |
| `X-PM-Payment-Info-Token` | Username availability checks during paid sign-up (§16.4.8, §17.28.7) | Opaque payment-info token. |
| `x-lumo-resume-token` | Resumable AI completion requests and job control (§17.18.6) | Opaque resumption token for a server-side completion job. |
| `Priority` | Metrics submission (§8.12) | `u=6`. |

### 4.3 Clock Synchronisation

On every response, the Gateway SHOULD parse the HTTP `Date` header (RFC 1123
format) and use it as the reference "now" for OpenPGP operations: signature
creation time, and key and signature validity checks. This tolerates local
clock skew.

### 4.4 API Error Object

```json
{
  "Code":    <integer>,
  "Error":   "<human readable message>",
  "Details": <any JSON value, optional>
}
```

The HTTP status code is carried alongside. If the body cannot be decoded, the
Gateway MUST synthesise an error with `Code = 0` and the HTTP status text as
the message.

Error codes with defined Gateway behaviour:

| Code | Meaning | Gateway behaviour |
|---|---|---|
| 1000 | Success | — |
| 1001 | Multi-status | Inspect each `Responses[i].Response.Code`. |
| 2001 | Invalid value / validation failed | During draft creation (HTTP 422): report "malformed message" (§13.15). |
| 2002 | Invalid list of recipients | During draft creation (HTTP 422): report it. |
| 2024 | Message too large | During draft creation (HTTP 422): report it. |
| 5001 | App version missing | Fatal configuration error. |
| 5003 | App version bad | Notify the user that an upgrade is mandatory. |
| 6003 | Username invalid | Login failure. |
| 8002 | Wrong password | Login failure. |
| 9001 | Human verification required | §5.3. |
| 10004 | Paid plan required | Login failure. |
| 10013 | Refresh token invalid | Clear the stored session. The Account becomes signed out. |
| 12087 | Invalid human-verification token | Login failure. |
| 33102 | Address does not exist | Recipient key lookup (HTTP 422): report the unknown recipient (§13.15). |

### 4.5 Transport-Level Retry

1. On HTTP 429 or 503, the request MUST be retried after `Retry-After`
   seconds. If the header is absent or not an integer, wait 10 s. Add a uniform
   random 0–9 s in both cases.
2. On a connection failure (no HTTP response) or a mid-stream network error,
   the request SHOULD be retried.
3. Retry at most **3** times. No single wait may exceed **60 s**.

### 4.6 Application-Level Back-off

Long-running loops (event polling §12.2, sync metadata/download §12.1, the
initial latest-event fetch) MUST wrap Service calls in an additional back-off.
On any error whose HTTP status is 429 or ≥ 500, wait the next value in the
sequence **20, 40, 80, 160, 300, 600 s** (staying at 600 s thereafter), plus a
uniform random 0–9 s, then retry indefinitely. The sequence resets at the start
of each logical operation.

### 4.7 Access-Token Refresh

1. If an authenticated request returns HTTP **401**, the Gateway MUST perform a
   token refresh (§5.5.1), then retry the original request exactly once.
2. If the refresh returns HTTP **400** or **422**, the session is dead. The
   Gateway MUST fire a "deauthenticated" condition **once per session**: it
   stops the Account's services and marks the Account signed out.
3. If the refresh returns HTTP 409, 429, 500 or 503, the failure is transient.
   The original operation fails, and the session is kept.
4. After a successful refresh, the Gateway MUST persist the new
   `RefreshToken`, and the new `AccessToken` if it stores one.

### 4.8 Connectivity State

The Gateway keeps a binary connectivity state (*up*/*down*). Any HTTP response
sets it to *up*. A transport failure that is not a caller cancellation sets it
to *down*. While it is *down*, event polling (§12.2) MUST pause; it resumes on
the transition back to *up*. `GET /tests/ping` MAY be used as a probe: any HTTP
response, including an error status, counts as reachable.

### 4.9 Paging Conventions

* The maximum page size for list endpoints is **150**.
* Bulk message actions (§8.7) MUST be split into chunks of at most 150 IDs.
* The message-ID enumeration endpoint returns at most **1000** IDs per call.

### 4.10 Certificate Pinning (OPTIONAL)

The Gateway SHOULD validate that the API server's certificate chain contains a
public key matching one of `API_TLS_PINS`. On a mismatch it MAY report the
failure to `TLS_REPORT_URL` and SHOULD refuse the connection.

When reporting a mismatch, the client sends an unauthenticated `POST` to
`TLS_REPORT_URL` with headers `User-Agent` and `x-pm-appversion` and an
RFC 7469-style JSON body:

```json
{
  "date-time": "<RFC 3339 timestamp>",
  "hostname": "<request host>",
  "port": "<decimal port string>",
  "effective-expiration-date": "<RFC 3339 timestamp>",
  "include-subdomains": false,
  "noted-hostname": "<pinned host>",
  "served-certificate-chain": ["<PEM certificate>", "..."],
  "validated-certificate-chain": ["<PEM certificate>", "..."],
  "known-pins": ["pin-sha256=\"<B64 SPKI SHA-256>\"", "..."],
  "app-version": "<x-pm-appversion value>"
}
```

---

## 5. Authentication and Session Management

### 5.1 SRP Login

The Service authenticates the password with a variant of SRP-6a. Every
big-integer value is 2048 bits (L = 256 octets), serialised **little-endian**,
zero-padded to L octets.

#### 5.1.1 Step 1 — Info Request

`POST /auth/v4/info`

```json
{ "Username": "<username or email>" }
```

Response:

```json
{
  "Code": 1000,
  "Version": 4,
  "Modulus": "<clear-signed armored text>",
  "ServerEphemeral": "<B64>",
  "Salt": "<B64>",
  "SRPSession": "<opaque>",
  "Username": "<canonical username, optional>",
  "2FA": { "Enabled": 0, "FIDO2": { "AuthenticationOptions": null, "RegisteredKeys": [] } }
}
```

#### 5.1.2 Modulus Verification

1. `Modulus` is an OpenPGP cleartext-signed message (RFC 4880 §7).
2. The Gateway MUST check that no data follows the signature block. If any
   does, it MUST abort.
3. The Gateway MUST verify the detached signature over the cleartext with
   `MODULUS_SIGNING_KEY`. If verification fails, it MUST abort.
4. The cleartext is B64. Decoding it yields the modulus octets **N̂**
   (256 octets). Interpreted little-endian, they give the integer **N**.

#### 5.1.3 Password Hashing

Let *P* be the password octets, *U* the username, *s* the B64-decoded `Salt`,
and **N̂** the modulus octets.

Define the **expand hash**:

```
H(x) = SHA-512(x ‖ 0x00) ‖ SHA-512(x ‖ 0x01) ‖ SHA-512(x ‖ 0x02) ‖ SHA-512(x ‖ 0x03)      (256 octets)
```

Define **bcrypt(P, S)** as the full 60-character modular-crypt output
`$2y$10$<22-char salt><31-char hash>`, with cost 10. *S* is a radix-64 salt
string in the bcrypt alphabet `./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789`,
unpadded.

| Version | Hashed password *x̂* (256 octets) |
|---|---|
| 3, 4 | `H( bcrypt(P, R64(s ‖ SRP_SALT_SUFFIX)) ‖ N̂ )`, where R64 is unpadded radix-64 encoding in the bcrypt alphabet. *s* is 10 octets, so the input is 16 octets and the salt 22 characters. |
| 2 | Same as version 1, with *U* first stripped of every `-`, `.`, `_` and lower-cased. |
| 1 | `H( bcrypt(P, hex(MD5(lower(U)))) ‖ N̂ )`. The salt string is the 32-character lowercase hex digest; bcrypt consumes its leading 22 characters. |
| 0 | Let *P′* = B64(SHA-512(lower(U) ‖ P)) (88 characters). Apply version 1 with password *P′* and username *U*. |

Versions other than 0–4 MUST be rejected. The salt is only decoded for
versions ≥ 3.

#### 5.1.4 Parameter Validation

Before computing proofs, the Gateway MUST verify all of the following, and
abort if any check fails:

* the generator *g* = 2;
* `bitlen(N)` = 2048;
* *N* ≡ 3 (mod 8): bits 0 and 1 set, bit 2 clear;
* (N−1)/2 is probably prime (≥ 10 Miller–Rabin rounds);
* g^((N−1)/2) mod N = N−1;
* 1 < B < N−1, where B is the little-endian integer of the decoded
  `ServerEphemeral`.

#### 5.1.5 Proof Computation

```
k  = int_le( H( LE(g) ‖ LE(N) ) ) mod N          ; MUST satisfy 1 < k < N−1
x  = int_le( x̂ )

repeat:
    a  ← uniform random in [0, N−1), accepted only if 4096 < a < N−1
    A  = g^a mod N                                ; Â = LE(A) (256 octets)
    u  = int_le( H( Â ‖ B̂ ) )                     ; B̂ = decoded ServerEphemeral octets
until u ≠ 0

base     = (B − k · g^x) mod N
exponent = (u · x + a) mod (N − 1)
S        = base^exponent mod N                    ; Ŝ = LE(S)

M1 = H( Â ‖ B̂ ‖ Ŝ )                              ; client proof
M2 = H( Â ‖ M1 ‖ Ŝ )                             ; expected server proof
```

Constant-time big-integer arithmetic is RECOMMENDED for every operation that
involves *a*, *x* or *S*.

#### 5.1.6 Step 2 — Auth Request

`POST /auth/v4`. If a human-verification token is available (§5.3), its
headers are added.

```json
{
  "Username": "<same as step 1>",
  "ClientEphemeral": "<B64(Â)>",
  "ClientProof": "<B64(M1)>",
  "SRPSession": "<from step 1>",
  "FIDO2": { "AuthenticationOptions": null, "ClientData": "", "AuthenticatorData": "", "Signature": "", "CredentialID": null }
}
```

(The `FIDO2` object MAY be sent empty, as above. Clients MAY also supply
`TwoFactorCode` or a populated `FIDO2` assertion inline in `POST /auth/v4` when
a second factor is already known, instead of making a separate `POST /auth/v4/2fa`
call.)

Response:

```json
{
  "Code": 1000,
  "UserID": "<id>",
  "UID": "<session uid>",
  "AccessToken": "<token>",
  "RefreshToken": "<token>",
  "ServerProof": "<B64>",
  "Scope": "<space separated scopes>",
  "Scopes": ["<scope>", "..."],
  "2FA": { "Enabled": <0|1|2|3>, "FIDO2": { "AuthenticationOptions": {...}, "RegisteredKeys": [...] } },
  "TwoFactor": <0|1|2|3>,
  "PasswordMode": <1|2>
}
```

The Gateway MUST compare B64-decoded `ServerProof` with M2. On a mismatch it
MUST abort and treat the server as unauthenticated.

* `Scope` (space-separated string) and `Scopes` (array of strings) carry the
  session's granted scopes; clients SHOULD accept either representation.
* `2FA.Enabled` (and legacy parallel field `TwoFactor`) is a bitmask: 1 = TOTP,
  2 = FIDO2, 3 = both.
* `PasswordMode`: 1 = single password (the login password is also the key
  password); 2 = two passwords (a separate mailbox password unlocks the keys).

#### 5.1.7 Duplicate Login

If the authenticated `UserID` already belongs to a connected Account in this
Gateway, the Gateway MUST revoke the new session (§5.5.2) and report "already
logged in".

### 5.2 Second Factor

`POST /auth/v4/2fa` (authenticated with the new session).

#### 5.2.1 TOTP

```json
{ "TwoFactorCode": "123456", "FIDO2": { ...empty... } }
```

#### 5.2.2 FIDO2 / WebAuthn Assertion

1. Read `2FA.FIDO2.AuthenticationOptions.publicKey` from the auth response:
   * `rpId` — string;
   * `challenge` — JSON array of integers 0–255;
   * `allowCredentials` — array of objects whose `id` is an integer array.
     The array MUST NOT be empty.
2. Build the client data JSON object
   `{"challenge": B64URL-NP(challenge), "origin": "https://" + rpId, "type": "webauthn.get"}`.
   Serialise it to UTF-8 JSON.
3. Ask the authenticator for an assertion with:
   relying party = `rpId`; client-data hash = SHA-256(client data JSON);
   allowed credentials = the decoded `id` byte strings;
   user presence required; PIN if the device supports one.
   With multiple devices attached, the Gateway SHOULD refuse and ask the user
   to keep one.
4. Decode the CBOR byte string returned as authenticator data to get the raw
   authenticator data.
5. Submit:

```json
{
  "FIDO2": {
    "AuthenticationOptions": <echo of the object received>,
    "ClientData":        "<B64(client data JSON)>",
    "AuthenticatorData": "<B64(raw authenticator data)>",
    "Signature":         "<B64(assertion signature)>",
    "CredentialID":      [<integers of the credential id used>]
  }
}
```

On success, `POST /auth/v4/2fa` returns `{"Code": 1000, "Scopes": [S]}` carrying
the updated list of session scopes.

### 5.3 Human Verification

If a login-phase request (`/auth/v4`, `/core/v4/users`) fails with code
**9001**, `Details` contains:

```json
{ "HumanVerificationMethods": ["captcha", ...], "HumanVerificationToken": "<token>" }
```

The Gateway MUST surface the challenge to the user. Once it is solved, the
Gateway repeats the full login (from §5.1.1). The complete set of methods
and token formats is specified in §17.28.3. On the auth request and the
first user fetch, it adds `x-pm-human-verification-token: <token>` and
`x-pm-human-verification-token-type: <methods joined by ",">`.

### 5.4 Completing Login

1. Determine the key password: the login password if `PasswordMode` = 1;
   otherwise prompt for the mailbox password.
2. `GET /core/v4/users` → User (§7.1).
3. `GET /core/v4/keys/salts` → salts (§6.1).
4. Derive the salted key passphrase for the **primary** user key (§6.2).
5. Unlock the User key ring (§6.3). If no key unlocks, report "failed to
   unlock" and keep the session open so the user can re-enter the mailbox
   password.
6. On any other failure after step 2, revoke the session (§5.5.2).
7. On success, persist: UserID, username, primary email, session UID,
   RefreshToken, salted key passphrase, and a Gateway password (§10.1).

### 5.5 Session Lifecycle

#### 5.5.1 Refresh

`POST /auth/v4/refresh` (unauthenticated):

```json
{
  "UID": "<session uid>",
  "RefreshToken": "<token>",
  "ResponseType": "token",
  "GrantType": "refresh_token",
  "RedirectURI": "<REFRESH_REDIRECT_URI>",
  "State": "<random opaque string, 32 random octets>",
  "AccessToken": "<current access token, omitted if unknown>"
}
```

The response has the same shape as §5.1.6 (including `Scope` and/or `Scopes`).
Alternatively, a client MAY identify the session with the `x-pm-uid` request
header and omit `UID`, `State` and `AccessToken` from the JSON body (the same
minimal body used by `POST /auth/refresh`, §17.19.11).

At start-up, a stored Account MUST be resumed with a refresh. If that fails
with code 10013, the stored UID and RefreshToken MUST be cleared.

#### 5.5.2 Logout / Revocation

`DELETE /auth/v4` (authenticated) revokes the current session. The Gateway
MUST call it on explicit logout, and on login failures after step 2 of §5.4.

#### 5.5.3 Other Session Endpoints (OPTIONAL)

* `GET /auth/v4/sessions` → `{"Sessions": [Session]}`, where each `Session`
  contains `UID`, `CreateTime`, `ClientID`, `MemberID`, `Revocable`,
  `LocalizedClientName`, and optionally `ExpirationTime`,
  `UnlockExpirationTime`, `AccessExpirationTime`, `PgpV6Capable` (boolean,
  whether the session supports OpenPGP v6 keys), `Scope` (integer bitmask),
  `ParentUID`, `RefreshCounter`, `Flags`, `Algo`, `UserID`, and `OwnerUserID`.
* `DELETE /auth/v4/sessions/{uid}` revokes one session.
* `DELETE /auth/v4/sessions` revokes all **other** sessions of the account,
  preserving the calling session.
* `GET /auth/v4/modulus` → `{"Modulus","ModulusID"}`.

---

## 6. Keys, Passphrases and Key Unlocking

### 6.1 Key Salts

`GET /core/v4/keys/salts`:

```json
{ "KeySalts": [ { "ID": "<key id>", "KeySalt": "<B64, 16 octets>" } ] }
```

### 6.2 Salted Key Passphrase

For a key with ID *id*:

1. Find the salt entry with matching `ID`. If there is none, the Gateway
   MUST fail. (Full clients accept accounts created before key salts
   existed: for them the raw key password is the passphrase, §17.28.4
   step 7.)
2. Compute `bcrypt(keyPassword, R64(B64decode(KeySalt)))` (cost 10, `$2y$`).
3. The salted key passphrase is the **last 31 octets** of the 60-character
   result (the hash component).

The Gateway derives it for the user's **primary** key (the key with
`Primary = 1`). It MUST store the result, never the plaintext password.

### 6.3 Unlocking Key Rings

A Key object (§7.1) carries an armored, passphrase-protected private key.

**User key ring.** Iterate keys with `Active = 1`. Unlock each with the
salted key passphrase. Then verify that each private key matches its public
key; discard keys that fail. At least one key MUST unlock.

**Address key ring.** Iterate keys with `Active = 1`. For each:

* If both `Token` and `Signature` are non-empty:
  decrypt `Token` (an armored OpenPGP message) with the User key ring;
  verify `Signature` (an armored detached signature) over the decrypted token
  octets with the User key ring;
  the passphrase is the decrypted token octets.
* Otherwise: the passphrase is the salted key passphrase.

Unlock and integrity-check as for user keys. An address with no unlockable key
is unusable: it is skipped for receiving, and sending from it fails.

**First key.** Where this document says "the address's first key", it means
the first unlocked key in the Address key ring, in Service order. That key is
used for every encryption-to-self and every signature the Gateway produces.

Private key material SHOULD be wiped from memory as soon as each operation
completes.

### 6.4 Public Key Lookup

`GET /core/v4/keys?Email=<address>`:

```json
{
  "Code": 1000,
  "Keys": [ { "Flags": <bitmask>, "PublicKey": "<armored>" } ],
  "RecipientType": <1|2>
}
```

* `RecipientType`: 1 = internal (hosted by the Service), 2 = external.
* `Flags` bits: 1 = trusted (not compromised; signatures may be trusted);
  2 = active (may be encrypted to).
* For external recipients, `Keys` may hold keys the Service discovered through
  Web Key Directory. Keys that cannot be parsed MUST be ignored.
* HTTP 422 with code 33102 means the address does not exist.

---

## 7. Remote Data Model

Field lists name the JSON properties. Types: `S` string, `I` integer,
`B` IntBool, `[]T` array of T.

### 7.1 User and Key

**User** (`{"User": {...}}`):
`ID S`, `Name S`, `DisplayName S`, `Email S`, `Keys []Key`, `UsedSpace I`,
`MaxSpace I`, `MaxUpload I`, `Credit I`, `Currency S`,
`ProductUsedSpace {Calendar,Contact,Drive,Mail,Pass: I}`.

**Key**:
`ID S`, `PrivateKey S` (armored), `Token S`, `Signature S`, `Primary B`,
`Active B`, `Flags I` (bits as in §6.4).

### 7.2 Address

`GET /core/v4/addresses` → `{"Addresses":[Address]}`.

**Address**:
`ID S`, `Email S`, `Send B`, `Receive B`, `Status I`, `Type I`, `Order I`,
`DisplayName S`, `Keys []Key`.

| `Status` | Meaning |
|---|---|
| 0 | Disabled |
| 1 | Enabled |
| 2 | Deleting |

| `Type` | Meaning |
|---|---|
| 1 | Original |
| 2 | Alias |
| 3 | Custom domain |
| 4 | Premium |
| 5 | External |

Addresses MUST be sorted by ascending `Order`. The **primary address** is the
first one after sorting. An external address with `Send = 1` is a
"bring-your-own-email" address that can send. An external address with
`Send = 0` can neither send nor be an import target.

**Email comparison.** Comparisons are case-insensitive. Before comparing an
email with an owned address, a `+tag` sub-address suffix in the local part
MUST be stripped: `user+tag@d` ≡ `user@d`.

### 7.3 Label

`GET /core/v4/labels?Type=<n>` → `{"Labels":[Label]}`. The Gateway queries
types 4, 3 and 1.

**Label**:
`ID S`, `ParentID S`, `Name S`, `Path S`, `Color S`, `Type I`.
`Path` is the full slash-separated path, e.g. `"Work/2024"`.

| `Type` | Meaning |
|---|---|
| 1 | Label (tag; flat; non-exclusive) |
| 2 | Contact group (ignored by the Gateway) |
| 3 | Folder (hierarchical; exclusive location) |
| 4 | System |

**Reserved system label IDs:**

| ID | Name | Exposed over IMAP |
|---|---|---|
| `0` | Inbox | yes |
| `1` | All Drafts | no |
| `2` | All Sent | no |
| `3` | Trash | yes |
| `4` | Spam | yes |
| `5` | All Mail | yes (visibility configurable) |
| `6` | Archive | yes |
| `7` | Sent | yes |
| `8` | Drafts | yes |
| `9` | Outbox | no |
| `10` | Starred | yes |
| `12` | All Scheduled | yes (as `Scheduled`, hidden when empty) |

A Label is **wanted** if it has type 1 or 3, or if it has type 4 and its ID is
in the "yes" rows above. Only wanted labels become Mailboxes, and only wanted
label IDs count when computing a message's Mailbox membership.

### 7.4 Message

**MessageMetadata**:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `AddressID` | S | The owning Address; its keys decrypt the message. |
| `LabelIDs` | []S | |
| `ExternalID` | S | RFC 5322 Message-ID without angle brackets. |
| `Subject` | S | |
| `Sender` | Addr | |
| `ToList`, `CCList`, `BCCList`, `ReplyTos` | []Addr | |
| `Flags` | I | Bitmask, see below. |
| `Time` | I | Unix seconds. |
| `Size` | I | Octets. |
| `Unread` | B | |
| `IsReplied`, `IsRepliedAll`, `IsForwarded` | B | |
| `NumAttachments` | I | |

**Addr** is `{"Name": S, "Address": S}`.

**Message** (full) = MessageMetadata plus:

* `Header S` — raw header block;
* `ParsedHeaders` — object: field name → string, or array of strings, with
  key order significant;
* `Body S` — armored OpenPGP message;
* `MIMEType S` — one of `text/plain`, `text/html`, `multipart/mixed`;
* `Attachments []Attachment`.

**Attachment**:
`ID S`, `Name S`, `Size I`, `MIMEType S`, `Disposition S` (`inline` |
`attachment`), `Headers` (same encoding as `ParsedHeaders`), `KeyPackets S`
(B64 of binary PKESK packets), `Signature S`.

**ParsedHeaders encoding.** The JSON key order is the original header order.
A string value is one field instance; an array value is several instances of
that field, in order. Any other value type is an error.

**Message flag bits:**

| Bit | Name | | Bit | Name |
|---|---|---|---|---|
| 0 | Received | | 14 | Receipt |
| 1 | Sent | | 16 | Receipt request |
| 2 | Internal | | 17 | Public key attached |
| 3 | End-to-end | | 18 | Signed |
| 4 | Auto | | 19 | Unsubscribed |
| 5 | Replied | | 20 | Scheduled send |
| 6 | Replied-all | | 21 | Alias |
| 7 | Forwarded | | 23 | DMARC pass |
| 8 | Auto-replied | | 24 | SPF fail |
| 9 | Imported | | 25 | DKIM fail |
| 10 | Opened | | 26 | DMARC fail |
| 11 | Receipt sent | | 27 | Ham (manual) |
| 12 | Notified | | 28 | Spam (auto) |
| 13 | Touched | | 29 | Spam (manual) |
| | | | 30 | Phishing (auto) |
| | | | 31 | Phishing (manual) |

Derived predicates:

* **Draft** ⇔ neither Received (bit 0) nor Sent (bit 1) is set.
* **Seen** ⇔ `Unread = 0`.
* **Starred** ⇔ `LabelIDs` contains `"10"`.

### 7.5 Mail Settings

`GET /mail/v4/settings` → `{"MailSettings": {...}}`:
`DisplayName S`, `Signature S`, `DraftMIMEType S`, `AttachPublicKey B`,
`Sign I` (0 = don't sign external mail by default, 1 = sign),
`PGPScheme I` (an encryption scheme value, §13.12).

### 7.6 Contacts

**ContactEmail**: `ID`, `Name`, `Email`, `Type []S`, `ContactID`, `LabelIDs`.

**Contact**: `ID`, `Name`, `UID`, `Size`, `CreateTime`, `ModifyTime`,
`ContactEmails []ContactEmail`, `LabelIDs`, `Cards []Card`.

**Card**: `Type I`, `Data S`, `Signature S`.

The Mobile Client profile reads further ContactEmail fields and specifies the
full card lifecycle in §15.4.

`Type` is a bitmask: 0 = clear, bit 0 (1) = encrypted, bit 1 (2) = signed.
For an encrypted card, `Data` is an armored OpenPGP message; decrypt it with
the User key ring. For a signed card, `Signature` is an armored detached
signature over the vCard text; verify it with the User key ring.

**Per-recipient encryption preferences** are stored in vCard 4.0 (RFC 6350)
**groups**. A group is identified by the group prefix of the `EMAIL` property
whose value equals the recipient address. Recognised properties in that group:

| Property | Values | Meaning |
|---|---|---|
| `X-PM-SCHEME` | `pgp-mime` \| `pgp-inline` | Preferred PGP scheme. |
| `X-PM-MIMETYPE` | `text/plain` \| `text/html` \| … | Preferred body format. |
| `X-PM-SIGN` | `true` \| `false` | Sign messages to this contact. |
| `X-PM-ENCRYPT` | `true` \| `false` | Encrypt messages to this contact. |
| `X-PM-ENCRYPT-UNTRUSTED` | `true` \| `false` | Encrypt with server-discovered (WKD) keys. Default **true** when absent. |
| `KEY` | `data:…;base64,<B64>` | A pinned public key. Everything after the first comma is B64 of a binary (unarmored) key. May repeat. |

The Gateway reads preferences **only from the signed card** (type 2). If the
card is missing, its signature fails to verify, or no group matches, the
contact has no preferences.

### 7.7 Events

**Event**:

| Field | Type | Notes |
|---|---|---|
| `EventID` | S | |
| `Refresh` | I | Bitmask: bit 0 (1) = mail refresh required; bit 1 (2) = contacts refresh required (§15.3.10); 255 = refresh everything. |
| `User` | User | Optional. |
| `UserSettings` | object | Optional. `{Telemetry: I, CrashReports: I}`. |
| `MailSettings` | MailSettings | Optional. |
| `Messages` | []`{ID, Action, Message: MessageMetadata}` | |
| `Labels` | []`{ID, Action, Label}` | |
| `Addresses` | []`{ID, Action, Address}` | |
| `Notifications` | []`{ID, UID, UserID, Type, Time, Payload: {Title, Subtitle, Body}}` | `Type` is text (e.g. `modal`) |
| `UsedSpace` | I | Optional. |
| `More` | B | 1 if further events are immediately available. |

`Action` values: 0 = delete, 1 = create, 2 = update, 3 = update flags.

### 7.8 Undo Token

`{"Token": S, "ValidUntil": I (unix seconds)}`.

---

## 8. Remote API Endpoint Reference

All endpoints except those in §5.1/§5.5.1 and the explicitly unauthenticated
ones require the authenticated headers of §4.2.

### 8.1 Summary

| Method | Path | Purpose | § |
|---|---|---|---|
| POST | `/auth/v4/info` | SRP parameters | 5.1.1 |
| POST | `/auth/v4` | SRP proof / login | 5.1.6 |
| POST | `/auth/v4/2fa` | Second factor | 5.2 |
| POST | `/auth/v4/refresh` | Refresh tokens | 5.5.1 |
| DELETE | `/auth/v4` | Logout | 5.5.2 |
| GET | `/core/v4/users` | Current user | 7.1 |
| GET | `/core/v4/keys/salts` | Key salts | 6.1 |
| GET | `/core/v4/keys?Email=` | Recipient public keys | 6.4 |
| GET | `/core/v4/addresses` | Addresses | 7.2 |
| GET | `/core/v4/addresses/{id}` | One address | 7.2 |
| GET | `/core/v4/labels?Type=` | Labels by type | 7.3 |
| POST | `/core/v4/labels` | Create label | 8.4 |
| PUT | `/core/v4/labels/{id}` | Update label | 8.4 |
| DELETE | `/core/v4/labels/{id}` | Delete label | 8.4 |
| GET | `/core/v4/events/latest` | Latest event ID | 8.5 |
| GET | `/core/v4/events/{id}` | Events after ID | 8.5 |
| POST (GET override) | `/mail/v4/messages` | Count / list metadata | 8.6 |
| GET | `/mail/v4/messages/{id}` | Full message | 8.6 |
| GET | `/mail/v4/messages/ids` | Enumerate IDs | 8.6 |
| GET | `/mail/v4/messages/count` | Per-label counts | 8.6 |
| PUT | `/mail/v4/messages/read` | Mark read | 8.7 |
| PUT | `/mail/v4/messages/unread` | Mark unread | 8.7 |
| PUT | `/mail/v4/messages/forward` | Mark forwarded | 8.7 |
| PUT | `/mail/v4/messages/unforward` | Unmark forwarded | 8.7 |
| PUT | `/mail/v4/messages/label` | Add label | 8.7 |
| PUT | `/mail/v4/messages/unlabel` | Remove label | 8.7 |
| PUT | `/mail/v4/messages/delete` | Permanently delete | 8.7 |
| POST | `/mail/v4/undoactions` | Undo label action | 8.7 |
| POST | `/mail/v4/messages` | Create draft | 8.8 |
| PUT | `/mail/v4/messages/{id}` | Update draft | 8.8 |
| POST | `/mail/v4/messages/{id}` | Send draft | 8.9 |
| POST | `/mail/v4/attachments` | Upload attachment | 8.10 |
| GET | `/mail/v4/attachments/{id}` | Download attachment data | 8.10 |
| POST | `/mail/v4/messages/import` | Import messages | 8.11 |
| GET | `/mail/v4/settings` | Mail settings | 7.5 |
| GET | `/contacts/v4/emails?Email=&Page=&PageSize=` | Contact emails | 8.12 |
| GET | `/contacts/v4/{id}` | Contact with cards | 8.12 |
| GET | `/core/v4/settings` | User settings | 8.12 |
| GET | `/tests/ping` | Reachability (unauthenticated) | 4.8 |
| POST | `/core/v4/devices` | Register device for push notifications | 14.3 |
| GET | `/mail/v4/conversations/{id}` | Conversation with message metadata | 14.7.2 |
| GET | `/core/v6/events/latest` | Latest core-domain event ID | 15.3.1 |
| GET | `/core/v6/events/{id}` | Core-domain event after ID | 15.3.2 |
| GET | `/contacts/v6/events/latest` | Latest contacts-domain event ID | 15.3.1 |
| GET | `/contacts/v6/events/{id}` | Contacts-domain event after ID | 15.3.2 |
| GET | `/mail/v6/events/latest` | Latest mail-domain event ID | 15.3.1 |
| GET | `/mail/v6/events/{id}` | Mail-domain event after ID | 15.3.2 |
| GET | `/contacts/v4/contacts?Page=&PageSize=` | List contacts (basic) | 15.4.2 |
| GET | `/contacts/v4/contacts/emails?Page=&PageSize=` | List contact emails | 15.4.2 |
| GET | `/contacts/v4/contacts/{id}` | Full contact with cards | 15.4.2 |
| PUT | `/contacts/v4/contacts/delete` | Delete contacts | 15.4.8 |
| POST | `/core/v4/labels/by-ids` | Contact groups by ID | 15.4.2 |
| GET | `/calendar/v1/{calID}/bootstrap` | Calendar keys, passphrase, member | 15.5.1 |
| GET | `/calendar/v1/{calID}/events/{eventID}` | One calendar event | 15.5.2 |
| GET | `/calendar/v1/events?UID=` | Calendar events by UID | 15.5.2 |
| GET | `/calendar/v1/vtimezones?Timezones[]=` | VTIMEZONE definitions | 15.5.2 |
| PUT | `/calendar/v1/{calID}/events/{eventID}/upgrade` | Re-wrap session key to calendar key | 15.5.5 |
| PUT | `/calendar/v1/{calID}/events/{eventID}/attendees/{attID}` | Update attendee status | 15.6.14 |
| PUT | `/calendar/v1/{calID}/events/{eventID}/personal` | Update colour and alarms | 15.5.2.1 |
| POST | `/mail/v4/messages/send/direct` | Send a message without a draft (RSVP reply) | 15.6.15 |
| various | `/calendar/v1…`, `/calendar/v2/{calID}/bootstrap`, `/calendar/v1/user-settings` | Calendars, members, settings, keys, passphrases | 19.4.1, 19.4.2 |
| various | `/calendar/v1/{calID}/events…`, `/calendar/v1/events`, `/calendar/v1/{calID}/alarms` | Events, attendees, personal parts, alarms | 19.4.3 |
| various | `/calendar/v1/{calID}/members`, `/calendar/v1/…/invitations…`, `/calendar/v1/{calID}/urls…`, `/calendar/v1/url/{id}/calendar.ics`, `/calendar/v1/subscription…`, `/calendar/v1/directory`, `/calendar/v1/{email}/busy-schedule`, `/calendar/v1/videoconferences` | Sharing, links, subscriptions, holidays, availability, conferences | 19.4.4 |
| various | `/calendar/v1/booking…` | Booking pages | 19.4.5 |
| GET | `/calendar/v1/{calID}/modelevents…`, `/calendar/v6/events…`, `/calendar/v1/timezones`, `/calendar/v1/vtimezones` | Calendar change logs and time zones | 19.4.6 |
| POST | `/auth/v4/sessions` | Create an anonymous session | 16.3.2 |
| GET | `/auth/v4/sessions/forks` | Obtain a fork selector and user code (QR sign-in) | 16.4.5 |
| POST | `/auth/v4/sessions/forks` | Fork the current session to a child or target device | 16.4.5, 16.4.6 |
| GET | `/auth/v4/sessions/forks/{selector}` | Collect a forked session | 16.4.5, 16.4.6 |
| GET | `/auth/v4/sessions/uuid` | Stable session identifier | 16.4.6 |
| GET | `/auth/v4/sessions/forks/code/{userCode}` | Location of the device that displayed a user code | 17.19.7 |
| POST | `/core/v4/auth/cookies` | Exchange tokens for session cookies | 17.19.11 |
| POST | `/auth/refresh` | Refresh (cookie or token transport) | 17.19.11 |
| GET | `/auth/v4/password-policies` | Password rules | 16.4.8 |
| POST | `/core/v4/keys/setup` | First-login key setup | 16.4.3 |
| POST | `/core/v4/keys/address` | Create an address key | 16.4.3 |
| PUT | `/core/v4/users/password` | SRP re-authentication before a password change | 16.4.7 |
| PUT | `/core/v4/keys/private` | Re-encrypt user keys under a new password | 16.4.7 |
| PUT | `/core/v4/settings/password` | Replace the SRP verifier | 16.4.7 |
| GET | `/core/v4/users/available`, `/core/v4/users/availableExternal` | Username availability | 16.4.8 |
| GET | `/core/v4/domains/available` | Sign-up domains | 16.4.8 |
| POST | `/core/v4/users`, `/core/v4/users/external` | Create a user | 16.4.8 |
| POST | `/core/v4/users/code` | Send a verification code | 16.4.8, 17.28.3 |
| POST | `/core/v4/member/reset` | Session from a managed member's reset code | 17.28.10 |
| PUT | `/core/v4/settings/username` | Set the username of an account without one | 17.28.6 |
| POST | `/core/v4/validate/email`, `/core/v4/validate/phone` | Validate recovery methods | 16.4.8 |
| POST | `/core/v4/addresses/setup` | Create the first address | 16.4.8 |
| GET | `/core/v4/captcha` | Captcha page | 16.4.8 |
| GET | `/core/v4/keys/all` | Public keys with signed key lists | 16.6.12 |
| GET | `/mail/v4/conversations` | List conversations | 16.6.1 |
| GET | `/mail/v4/conversations/count` | Conversation counters | 16.6.3 |
| PUT | `/mail/v4/conversations/{label,unlabel,read,unread,delete,snooze,unsnooze}` | Conversation actions | 16.6.4 |
| GET | `/mail/v4/messages` | List messages (query-string filter) | 16.6.1 |
| PUT | `/mail/v4/messages/{id}/mark/ham` | Not spam | 16.6.5 |
| PUT | `/mail/v4/messages/mark/unsubscribed` | Record newsletter unsubscribe | 16.6.5 |
| POST | `/mail/v4/messages/{id}/relabel` | Replace the label set | 16.6.5 |
| DELETE | `/mail/v4/messages/empty?LabelID=` | Empty a label | 16.6.5 |
| POST | `/mail/v4/messages/{id}/cancel_send` | Undo send / cancel a scheduled send | 16.6.8 |
| POST | `/core/v4/reports/phishing` | Report phishing | 16.6.5 |
| POST | `/core/v4/labels/{id}/seen` | Clear a category's unseen marker | 16.6.6 |
| PATCH | `/core/v4/labels/{id}` | Expand/collapse, notify | 16.6.6 |
| GET | `/mail/v4/attachments/{id}/metadata` | Attachment metadata | 16.6.2 |
| DELETE | `/mail/v4/attachments/{id}` | Remove a draft attachment | 16.6.7 |
| PUT | `/mail/v4/attachments/{id}/disposition` | Inline ↔ attachment | 16.6.7 |
| PUT | `/mail/v4/settings/{mobilesettings,next-message-on-move,mail-category-view}` | Mail-settings updates | 16.6.9 |
| GET, POST | `/mail/v4/incomingdefaults` | List / create sender rules | 16.6.10 |
| PUT | `/mail/v4/incomingdefaults/{id}`, `/mail/v4/incomingdefaults/delete` | Update / delete sender rules | 16.6.10 |
| GET | `/core/v4/images`, `/core/v4/images/logo` | Image proxy, sender logos | 16.6.11 |
| GET | `/core/v5/events/{id}` | Unified change log with counters (legacy mobile mode) | 16.7.4 |
| GET | `/feature/v2/frontend`, `/core/v4/features` | Feature flags | 16.6.13 |
| GET | `/core/v4/tests/ping` | Reachability (mobile) | 16.3.7 |
| GET | `/dns-query` (public DoH resolver) | Alternative-routing name resolution | 16.3.8 |
| GET, POST | `/auth/v4/devices` | List / create device-bound session devices | 16.4.12 |
| POST | `/auth/v4/devices/{id}` | Activate a device | 16.4.12 |
| POST | `/auth/v4/devices/{id}/associate` | Associate a session with a device | 16.4.12 |
| PUT | `/auth/v4/devices/{id}/admin`, `/auth/v4/devices/{id}/reject` | Request admin activation / reject | 16.4.12 |
| DELETE | `/auth/v4/devices`, `/auth/v4/devices/{id}` | Delete devices | 16.4.12 |
| GET | `/auth/v4/sso/{token}` | SSO redirect (HTML) | 16.4.13 |
| GET, POST | `/core/v4/settings/2fa/register` | Security-key registration | 16.4.14 |
| PUT | `/core/v4/settings/devicerecovery` | Device recovery preference | 16.4.14 |
| POST | `/core/v4/settings/recovery/secret` | Upload recovery secret | 16.4.14 |
| POST | `/core/v4/keys/user` | Add a user key | 16.4.15 |
| PUT | `/core/v4/keys/user/{id}` | Replace a user key | 16.4.15 |
| PUT | `/core/v4/features/{code}/value` | Override a legacy feature flag | 16.6.13 |
| POST | `/data/v1/stats/multiple` | Telemetry statistics | 16.6.13 |
| POST | `/growth/v1/measurement`, `/growth/v1/measurements` | Growth measurements | 16.6.13 |
| GET | `/payments/v6/status/{vendor}` | Payment availability | 16.11.1 |
| GET | `/payments/v5/plans`, `/payments/v5/resources/icons/{name}` | Plans and icons | 16.11.2 |
| GET | `/payments/v5/subscription`, `/payments/v5/methods/{id}` | Subscription, payment method | 16.11.3 |
| POST | `/payments/v5/tokens` | Register a store purchase | 16.11.4 |
| POST | `/payments/v5/subscription` | Create or change a subscription | 16.11.4 |
| PUT | `/core/v4/addresses/{id}` | Address display name and signature | D.7 |
| various | `/core/v4/organizations…`, `/core/v4/members…`, `/members/{id}/keys…`, `/core/v4/domains…` (`/domains…`), `/core/v4/saml…`, `/core/v4/organizations/scim` | Organisation, members, domains, SSO | D.1–D.7 |
| various | `/core/v4/organizations/keys…`, `/core/v4/keys/group`, `/core/v4/groups…` | Organisation keys, groups | D.8, D.9 |
| various | `/permissions/v1/…`, `/account/v1/service-accounts…`, `/core/v4/organizations/subsidiaries…`, `/organizations/subsidiaries…`, `/account/organization/events…` | Roles, service accounts, subsidiaries, activity logs | D.10–D.13 |
| GET | `/core/v4/auth/scopes` | Session scopes | 17.3.2 |
| PUT | `/core/v4/users/unlock`, `/core/v4/users/lock` | Unlock / drop elevated scopes | 17.3.2 |
| GET, POST | `/core/v4/verification/{method}/{token}[/{code}]` | Ownership verification | 17.3.3 |
| POST | `/event-notifier/v1/connection-token`, `/event-notifier/v1/connection/{id}/loops`; GET `/event-notifier/v1/events` | Change-notification channel | 17.3.4 |
| various | `/core/v4/settings/…`, `/core/v4/verify/…`, `/core/v4/logs/auth`, `/auth/v4/reminder`, `/core/v4/users/delete` | Account security | 17.4 |
| various | `/core/v4/users/reset`, `/core/v4/reset…`, `/core/v4/keys/reset`, `/auth/v4/mnemonic…`, `/core/v4/settings/mnemonic…`, `/account/v1/recovery/session…` | Account recovery | 17.5 |
| various | `/core/v4/keys…` (address, primary, flags, active, tokens, migrate, private/upgrade, signedkeylists) | Key management | 17.6 |
| GET, PUT | `/kt/epochs…`, `/kt/v1/epochs/{id}/proof`, `/kt/v1/verifiedepoch/{addressID}`, `/keys/signedkeylist` | Key Transparency | 17.7 |
| various | `/core/v4/addresses…`, `/core/v4/labels/order…`, `/mail/v4/settings/…` | Address, label and mail-settings management | 17.8–17.10 |
| various | `/mail/v4/filters…`, `/mail/v4/messages/apply-filters` | Filters | 17.11 |
| various | `/mail/v4/forwardings…` | Forwarding | 17.12 |
| various | `/mail/v4/messages/batch…`, `/expire`, `/{id}/force_send`, `/{id}/receipt`, `/{id}/unsubscribe` | Message operations | 17.13 |
| various | `/mail/v4/newsletter-subscriptions…`, `/mail/v4/smtptokens…` | Subscriptions, SMTP tokens | 17.14, 17.15 |
| GET, POST | `/mail/v4/eo/…` | Password-protected message access | 17.16 |
| various | `/core/v4/auth…` (aliases), `/auth/v4/jwt`, `/auth/v4/sessions/local…`, `/auth/v4/sessions/forks/code/{code}`, `/auth/v4/sessions/payload`, `/oauth/v1/…`, `/core/v4/users/disable/{jwt}` | Session extensions | 17.19 |
| various | `/auth/v4/devices/{id}`, `/auth/v4/recovery/devices…` | Device-bound sessions | 17.20 |
| various | `/account/v1/access…` | Delegated access | 17.21 |
| various | `/core/v4/users/invitations…`, `/core/v4/members/organizations`, `/core/v4/members/me`, `/core/v4/organizations/membership`, `/core/v4/users/apps`, `/auth/v4/organizations/loginlink/…` | Organisation membership | 17.22 |
| various | `/payments/v4/…`, `/payments/v5/…`, `/payments/v6/…`, `/core/v5/entitlements` | Billing | 17.24 |
| various | `/core/v4/referrals…`, `/core/v4/trials/{id}` | Referrals and trials | 17.25 |
| various | `/core/v4/users/check`, `/core/v4/invites/check`, `/core/v4/system/config`, `/core/v4/connection-information`, `/core/v4/reports/…`, `/core/v4/nps/…`, `/core/v4/checklist/…`, `/core/v4/resources/zendesk`, `/core/v4/org-provisioning/{token}`, `/inapp/…`, `/mail/v4/onboarding-survey/…`, `/partner/v1/…`, `/account/v1/born-private/recover` | Ancillary account endpoints | 17.26 |
| various | `/mail/v4/byoe-address…`, `/importer/v1/…`, `/oauth-token/v1/…` | BYOE, mail import/sync, external OAuth, org migration | 17.18.4, 17.18.5 |
| various | `/mail/v4/ai-assistant`, `/ai/v1/…` | Mail AI writing assistant and completions | 17.18.6 |
| various | `/auth/v4/sessions/external/{jwt}`, `/oauth/partners/{partnerId}/authorize`, `/challenge/v4/html`, `/challenge/v5/html`, `/auth/sso/{token}` | Additional session, partner OAuth and challenge endpoints | 17.19 |
| various | `/core/v4/members/…lumo-api`, `/vpn/v1/business/…` | Additional organisation B2B endpoints | D.2.3, D.13 |
| various | `/pass/v1/user/access…`, `/pass/v1/user/srp…`, `/pass/v1/user/session/lock…` | Password-manager access, extra password, PIN lock | 18.3 |
| various | `/pass/v1/share…`, `/pass/v1/vault…`, `/pass/v1/share/{id}/folder…`, `/pass/v1/share/{id}/item…` | Shares, vaults, folders and items | 18.6–18.8 |
| various | `/pass/v1/invite…`, `/pass/v1/share/{id}/invite…` | Sharing and invitations | 18.9 |
| GET | `/pass/v1/user/sync_event[/{id}]`, `/pass/v1/share/{id}/event[/{id}]` | Password-manager change logs | 18.10 |
| various | `/pass/v1/file…`, `/pass/v1/public_link…` | Files and secure links | 18.11, 18.12 |
| various | `/pass/v1/share/{id}/alias…`, `/pass/v1/user/alias…`, `/pass/v1/alias_sync…` | Aliases | 18.13 |
| various | `/pass/v1/breach…`, `/pass/v1/personal-access-token…`, `/pass/v1/pat/monitor…`, `/pass/v1/organization…`, `/pass/v1/notification…` | Monitor, access tokens, organisation, notifications | 18.14–18.17 |
| various | `/drive/volumes…`, `/drive/v2/volumes…`, `/drive/shares…`, `/drive/v2/shares…`, `/drive/blocks`, `/drive/devices…`, `/drive/photos…`, `/drive/me/…`, `/drive/entitlements`, `/drive/report/…`, `/drive/migrations/…`, `/drive/health/…` | File storage: volumes, shares, nodes, revisions, blocks, sharing, devices, photos, events, settings | 20.5 |
| various | `/drive/urls/{token}…`, `/drive/v2/urls/{token}/bookmark`, `/drive/v2/shared-bookmarks`, `/drive/unauth/…` | File-storage public links, bookmarks and link sessions | 20.5.8, 20.5.9, 20.5.13 |
| various | `/docs/volumes/{vol}/documents/{link}/…`, `/docs/urls/{token}/documents/{link}/…`, `/docs/recent` | Document-collaboration content (informative) | 20.19 |

### 8.2 Users and Addresses

* `GET /core/v4/users` → `{"User": User}`
* `GET /core/v4/addresses[?Handles]` → `{"Addresses": [Address]}`. The
  optional presence-only query parameter `Handles` includes address handles.
* `GET /core/v4/addresses/{id}` → `{"Address": Address}`

### 8.3 Keys

See §6.1 and §6.4.

### 8.4 Labels

Create: `POST /core/v4/labels`

```json
{ "Name": "x", "Color": "#f66", "Type": 3, "ParentID": "<id, omitted if none>", "Expanded": <0|1, optional> }
```

Response: `{"Label": Label}`.

Update: `PUT /core/v4/labels/{id}`

```json
{ "Name": "y", "Color": "<unchanged color>", "ParentID": "<omitted if none>", "Sticky": <0|1, optional>, "Expanded": <0|1, optional>, "Display": <0|1, optional> }
```

Response: `{"Label": Label}`.

Delete: `DELETE /core/v4/labels/{id}`.

To read a single label, the Gateway lists the relevant types and selects by
ID. If the ID is absent, the label is treated as "no such label".

### 8.5 Events

* `GET /core/v4/events/latest` → `{"EventID": S, ...}`
* `GET /core/v4/events/{eventID}` → `Event` (§7.7), describing the changes
  *after* `eventID`.

**Chained fetch.** While `More = 1`, the client SHOULD fetch again with the
returned `EventID`, up to **50** events per poll cycle. If the last returned
`EventID` equals the requested one, nothing has changed.

### 8.6 Message Retrieval

**Listing / counting.** `POST /mail/v4/messages` with header
`X-HTTP-Method-Override: GET`. Body = filter plus paging:

```json
{
  "ID": ["<id>", ...],          // omitted when empty
  "Subject": "...",             // omitted when empty
  "AddressID": "...",           // omitted when empty
  "ExternalID": "...",          // omitted when empty
  "LabelID": "...",             // omitted when empty
  "EndID": "...",               // omitted when empty
  "Desc": 0,
  "Page": 0,
  "PageSize": 150,
  "Sort": "ID"
}
```

* **Count only:** send the filter with `"Limit": "0"` (a *string*) and no
  paging fields. Response: `{"Total": I}`.
* **Page:** response `{"Messages": [MessageMetadata], "Stale": B}`. If
  `Stale = 1`, repeat the identical request until `Stale = 0`.
* `EndID` + `Desc = 1` returns messages ordered by ID descending, starting at
  `EndID` inclusive. This drives the cursor-based sync of §12.1.

**Full message.** `GET /mail/v4/messages/{id}` → `{"Message": Message}`.
HTTP 422 means the message no longer exists.

**ID enumeration.** `GET /mail/v4/messages/ids?Limit=<≤1000>[&AfterID=<id>]`
→ `{"IDs": [S]}`. Repeat with `AfterID` = last ID until the result is empty.

**Counts.** `GET /mail/v4/messages/count[?AddressID=<id>]` →
`{"Counts": [{"LabelID": S, "Total": I, "Unread": I}]}`. The total for label
`"5"` (All Mail) is the Account's message count. When `AddressID` is supplied,
counts are scoped to that address.

### 8.7 Message Actions

Body for read / unread / delete / forward / unforward:

```json
{ "IDs": ["<id>", ...] }      // ≤ 150 per request
```

* `read`, `unread`, `delete`: success is the HTTP status.
* `forward`, `unforward`: response `{"Code":1001,"Responses":[{"ID":S,"Response":{"Code":I,"Error":S}}]}`.
  Any per-item `Code ≠ 1000` is a failure.

Label / unlabel:

```json
{ "LabelID": "<label id>", "IDs": ["<id>", ...] }    // ≤ 150 per request
```

Response: `{"Responses":[{"ID","Response":{...}}], "UndoToken": UndoToken}`.

If any item in a chunk fails, the Gateway MUST undo every previously
*successful* chunk of the same logical operation. For each collected token
whose `ValidUntil` is still in the future, it sends `POST /mail/v4/undoactions`
with `{"Token": S}` (or the full `UndoToken` object, whose extra `ValidUntil`
field is ignored by the Service). It then reports failure. Response to undo:
`{"Messages":[Message]}`.

### 8.8 Drafts

Create: `POST /mail/v4/messages`

```json
{
  "Message": {
    "Subject": "...",
    "Sender":  {"Name": "...", "Address": "..."},
    "ToList":  [Addr], "CCList": [Addr], "BCCList": [Addr],
    "Body":    "<armored OpenPGP message, §9.4>",
    "MIMEType": "text/html" | "text/plain",
    "Unread":  0,
    "ExternalID": "<Message-ID without <>; omitted if empty>"
  },
  "AttachmentKeyPackets": null,
  "ParentID": "<id; omitted if none>",
  "Action": <0..4>
}
```

`Action`: 0 = reply, 1 = reply-all, 2 = forward, 3 = auto-response,
4 = read-receipt.

Response: `{"Message": Message}`.

Update: `PUT /mail/v4/messages/{id}`, with `{"Message": {...}, "AttachmentKeyPackets": ...}`.
`Body` is re-encrypted only if non-empty.

### 8.9 Send

`POST /mail/v4/messages/{draftID}[?Source=<source>]`

The optional `Source` query parameter identifies the sending origin (for
example `composer`). Clients MAY submit the body either as JSON (below) or as
`multipart/form-data` using bracket-indexed form field names (`Packages[i]...`)
with binary parts for encrypted payloads.

```json
{
  "Packages": [
    {
      "Addresses": {
        "<recipient email>": {
          "Type": <scheme>,
          "Signature": <0|1|2>,
          "BodyKeyPacket": "<B64; omitted if none>",
          "AttachmentKeyPackets": { "<attachmentID>": "<B64>" }   // omitted if empty
        }
      },
      "MIMEType": "text/plain" | "text/html" | "multipart/mixed",
      "Type": <bitwise OR of recipient schemes>,
      "Body": "<B64 of the encrypted data packet>",
      "BodyKey": { "Key": "<B64 session key>", "Algorithm": "aes256" },        // only for clear schemes
      "AttachmentKeys": { "<attachmentID>": { "Key": "...", "Algorithm": "..." } } // omitted if empty
    }
  ]
}
```

Response: `{"Sent": Message}`. Package construction is specified in §13.13.

### 8.10 Attachments

**Upload:** `POST /mail/v4/attachments`, `multipart/form-data`:

| Part | Kind | Content |
|---|---|---|
| `MessageID` | field | Draft ID. |
| `Filename` | field | Attachment filename. |
| `MIMEType` | field | Media type including parameters, excluding `name`/`filename`. |
| `Disposition` | field | `inline` or `attachment`. |
| `ContentID` | field | Content-ID without angle brackets; may be empty. |
| `KeyPackets` | file (`blob`, `application/octet-stream`) | Binary PKESK packet(s). |
| `DataPacket` | file (`blob`, `application/octet-stream`) | Binary SEIPD packet. |
| `Signature` | file (`blob`, `application/octet-stream`) | Binary detached signature over the plaintext. |

Response: `{"Attachment": Attachment}`.

**Download:** `GET /mail/v4/attachments/{id}`. The response body is the raw
binary **data packet**; the key packets come from the Attachment's
`KeyPackets` field. A non-200 status is decoded as an API Error object.

### 8.11 Import

`POST /mail/v4/messages/import`, `multipart/form-data`:

* For each message *i* (0-based, as a decimal string): a file part named
  `"<i>"`, filename `"<i>.eml"`, content type `message/rfc822`. Its content is
  the encrypted literal (§9.6) followed by CRLF.
* One part named `Metadata`, content type `application/json`, holding an
  object keyed by the same names:

```json
{
  "0": { "AddressID": "...", "LabelIDs": ["0", "10"], "Unread": 1, "Flags": 1 }
}
```

Constraints: at most **10** messages per request; the combined encrypted size
per request MUST NOT exceed **70 MiB**; any single encrypted message larger
than 70 MiB MUST be refused before upload.

Response:

```json
{ "Responses": [ { "Name": "0", "Response": { "Code": 1000, "MessageID": "<id>" } } ] }
```

Results MUST be matched to inputs by `Name`. Any per-item `Code ≠ 1000` is a
failure.

### 8.12 Contacts, Settings and Ancillary Endpoints

* `GET /contacts/v4/emails?Email=<e>&Page=<n>&PageSize=<≤150>` →
  `{"ContactEmails":[ContactEmail], "Total": I}`. Page from 0 until
  `Total` is covered.
* `GET /contacts/v4/{id}` → `{"Contact": Contact}`.
* `GET /core/v4/settings` → `{"UserSettings": {"Telemetry": I, "CrashReports": I}}`.
* OPTIONAL ancillary endpoints, with no effect on mail semantics:
  * `GET /feature/v2/frontend[?bridgeStickyKey=<uuid>&remoteAddress=<ip>&browserFamily=<f>&webExtensionId=<id>]`
    → `{"Code": I, "toggles": [{"name", "enabled", "variant"?}]}` (remote feature switches);
  * `POST /feature/v2/frontend/client/metrics` (feature-toggle usage metrics);
  * `POST /data/v1/metrics` with `{"Metrics":[{"Name","Version","Timestamp","Data"}]}`;
  * `POST /metrics` with `{"Log": S, "Title"?: S, "Data"?: any}` (legacy metrics);
  * `POST /data/v1/stats` with `{"MeasurementGroup": S, "Event": S, "Values"?: {...}, "Dimensions"?: {...}}` (single telemetry event; see §16.6.13 for batch `POST /data/v1/stats/multiple`);
  * `POST /data/v1/telemetry` (web product telemetry);
  * `POST /core/v4/reports/bug` (multipart; returns `{"Code", "Token"?: S}`) and `POST /core/v4/reports/bug/attachments` (multipart async attachment upload; §16.6.13);
  * `GET /core/v4/organizations`.

---

## 9. OpenPGP Lifecycle

### 9.1 Profile

* OpenPGP per RFC 4880, with the extensions of the crypto library used.
  Ed25519/X25519 keys MUST be supported.
* Symmetric cipher for every new encryption: **AES-256**. The session-key
  algorithm identifier on the wire is `"aes256"`.
* Message encryption is performed **without compression**.
* Default signature hash: **SHA-256**.
* The armor headers of produced messages MAY carry a `Version:` header and,
  for undecryptable-content placeholders, a `Comment:` header (§9.9).
* "Now" for every operation is the Service-synchronised time (§4.3).

### 9.2 Incoming Message Decryption

1. Select the Address key ring for the message's `AddressID`.
2. Dearmor `Body` and decrypt it with that key ring. Signatures are **not**
   verified on this path; the plaintext is accepted regardless of signature
   state.
3. For each attachment *j*: B64-decode `KeyPackets`, concatenate the
   downloaded data packet, and decrypt the resulting OpenPGP message with the
   same key ring.
4. A failure on the body or on any attachment is recorded per item and does
   not abort the build (§11.8.4).

For `MIMEType = multipart/mixed` messages (received as PGP/MIME), the
decrypted body is a complete MIME entity. If the encrypted message contained
one-pass signature packets, the first signature is extracted
(serialised packet plus hash algorithm name) so that it can be presented as
`multipart/signed` (§11.8.3).

### 9.3 Message Hashing for Deduplication

See Appendix A.

### 9.4 Draft Body Encryption

The draft body is UTF-8 text (HTML or plain). It is encrypted to the
address's **first key** only, unsigned, and armored. Encryption happens before
create/update (§8.8).

### 9.5 Attachment Encryption (Upload)

Using the address's first key:

1. Detached signature: sign the plaintext attachment octets → binary
   signature.
2. Encrypt the plaintext as a binary literal whose literal-data filename is
   the attachment filename. Split the result into the PKESK packet(s)
   (`KeyPackets`) and the SEIPD packet (`DataPacket`).
3. Upload per §8.10.
4. From the response, B64-decode `KeyPackets` and decrypt them with the
   address key ring. This recovers the attachment **session key**, which
   §13.13 needs.

### 9.6 Import Encryption

Before import, a literal is encrypted to the target Address's first key.

**Per-part mode (preferred).** Walk the MIME tree. If any part:
has an unparsable header or Content-Disposition; has a subtype of `encrypted`
or `signed`; or is a second `text/*` part — fall back to full mode.
Otherwise rebuild the tree, keeping the original multipart boundaries and
header blocks:

* Multipart: write the original header, then each child recursively,
  delimited by the original boundary.
* `text/*` or `message/*` leaf:
  decode the Content-Transfer-Encoding;
  if a `charset` parameter is present, transcode the body to UTF-8 and
  rewrite `Content-Type` with `charset=utf-8`;
  remove `Content-Transfer-Encoding`;
  the body becomes an **armored** OpenPGP message (encrypted, not signed) of
  the decoded text.
* Any other leaf:
  decode the CTE;
  set `Content-Transfer-Encoding: base64`;
  the body becomes the B64 encoding of the **binary** OpenPGP message
  (encrypted, not signed) of the decoded content.

Charset resolution order: an injected charset decoder if available; the IANA
MIME registry name; the same name with the prefix `cs`; the WHATWG encoding
label; otherwise the part fails.

**Full mode (fallback).** Encrypt **and sign** the whole literal with the
address key ring, armor it, and wrap it as RFC 3156 PGP/MIME:

```
Message-Id / From / To / Subject / Date / Received / Cc   (copied from original if present)
Mime-version: 1.0
Content-Type: multipart/encrypted; boundary=<32 hex>; protocol="application/pgp-encrypted"

--<b>
Content-Description: PGP/MIME version identification
Content-Type: application/pgp-encrypted

Version: 1
--<b>
Content-Description: OpenPGP encrypted message
Content-Disposition: inline; filename=encrypted.asc
Content-Type: application/octet-stream; name="encrypted.asc"

<armored message>
--<b>--
```

### 9.7 Outgoing Body Encryption (Send)

For each package (§13.13):

1. Encrypt the package body to the address's **first key**, **signed** with
   the same key ring (an embedded signature).
2. Split the result. The data packet (SEIPD) is B64-encoded into the package
   `Body`.
3. Decrypt the key packet with the address key ring to recover the body
   session key.
4. Per recipient:
   * encrypting schemes: encrypt the body session key to the recipient's
     selected public key → `BodyKeyPacket` (B64 of a PKESK); for text
     packages, encrypt each attachment session key the same way →
     `AttachmentKeyPackets[attID]`;
   * clear schemes: put the plaintext session key (B64) and algorithm into the
     package-level `BodyKey`, and, for text packages, `AttachmentKeys[attID]`.
     The Service then performs the clear delivery.

### 9.8 Contact Card Processing

See §7.6. Encrypted cards are decrypted with the User key ring. Signed cards
are verified with the User key ring. A verification failure means "no
preferences".

### 9.9 Undecryptable Content

If decryption fails, the Gateway MUST NOT drop the message. It produces a
placeholder (§11.8.4) that contains the original armored ciphertext. The armor
carries a `Comment:` header that reads
`This message could not be decrypted: <reason>` or
`This attachment could not be decrypted: <reason>`.

---

## 10. Local Credentials, Accounts and Address Modes

### 10.1 Gateway Password

1. When an Account is first added, the Gateway generates **16 random octets**
   from a CSPRNG. This is the Gateway password secret.
2. It is presented to the user as **B64URL-NP** (22 characters). The user
   enters this string in the mail client as the password for both IMAP and
   SMTP.
3. To authenticate, the Gateway B64URL-NP-decodes the supplied password and
   compares it with the stored secret **in constant time**.
4. The Gateway SHOULD keep an archive mapping SHA-256(primary email) to the
   secret, and reuse the secret when the same primary email logs in again.
   This way, client configuration survives a logout/login cycle.

### 10.2 Client Authentication Rule

A client credential pair (*username*, *password*) authenticates as Account
*A*, Address *X* if and only if:

* the password matches *A*'s Gateway password (§10.1); and
* *username* case-insensitively equals the email of an Address *X* of *A*
  whose `Status` = 1 (enabled). No `+tag` stripping is applied here.

### 10.3 Address Modes

Each Account is in one of two modes. The default is **combined**.

| Mode | IMAP | SMTP |
|---|---|---|
| **Combined** | One IMAP mailbox set, bound to the primary address, holds the messages of **all** addresses. Login with **any** enabled address succeeds into this set. | Any enabled address can authenticate. Parent lookup (§13.9) spans all addresses. |
| **Split** | One independent IMAP mailbox set **per address**. Login succeeds only into the set of the address used as username. Messages appear only in their owning address's set. | Any enabled address can authenticate. Parent lookup is restricted to the authenticated address. |

Changing the mode MUST discard all local IMAP state for the Account, rebuild
the mailbox set(s), and run a full resynchronisation (§12.1). In combined
mode, if the primary address changes (because of an `Order` change), the
existing mailbox set is re-bound to the new primary address without a resync.

### 10.4 Persisted Per-Account State

The Gateway MUST persist, encrypted at rest:

* UserID, username, primary email;
* session UID and RefreshToken;
* salted key passphrase;
* Gateway password secret;
* address mode;
* last processed EventID;
* sync progress: labels done, messages done, last synced message ID,
  failed message IDs, and the event ID at which sync started;
* a random key for the local message cache.

The persisted-state key SHOULD be held in the OS credential store.

---

## 11. IMAP Server

### 11.1 Listener

* Bind address: **127.0.0.1**.
* Port: configurable. The default is the first free port at or above **1143**.
* Security: configurable per listener.
  * **Implicit TLS** (TLS from the first octet), or
  * **Plain with STARTTLS** (the default).
  STARTTLS is offered in both cases.
* Certificate: a self-signed RSA-2048 X.509 certificate.
  Subject CN = `127.0.0.1`; SAN IP = `127.0.0.1`; CA = true;
  KeyUsage = keyEncipherment | digitalSignature | certSign;
  ExtKeyUsage = serverAuth, clientAuth; validity 20 years.
  It MUST be regenerated if it expires within 31 days.
* TLS parameters: minimum protocol version **TLS 1.2**. The server does not
  request client certificates. The same TLS configuration applies to the
  IMAP and SMTP listeners, for both implicit TLS and STARTTLS.

### 11.2 Greeting and Capabilities

Greeting:

```
* OK [CAPABILITY <caps…>] <product name> <version> - session ID <n>
```

The full capability set is
`IMAP4rev1 UNSELECT UIDPLUS MOVE ID IDLE AUTH=PLAIN STARTTLS`.

| Capability | Before auth | After auth | Notes |
|---|---|---|---|
| `IMAP4rev1` | ✓ | ✓ | RFC 3501 |
| `STARTTLS` | ✓ | ✓ | RFC 3501 §6.2.1 |
| `IDLE` | ✓ | ✓ | RFC 2177. MAY be disabled by operator switch. |
| `ID` | ✓ | ✓ | RFC 2971 |
| `AUTH=PLAIN` | ✓ | ✓ | RFC 4616. MAY be disabled by configuration. |
| `UNSELECT` | | ✓ | RFC 3691 |
| `UIDPLUS` | | ✓ | RFC 4315 |
| `MOVE` | | ✓ | RFC 6851 |

`CAPABILITY` returns the pre-auth subset until login succeeds. The tagged OK
of `LOGIN`/`AUTHENTICATE` carries the full list as a `[CAPABILITY …]` response
code. `LOGINDISABLED` is never advertised; plaintext LOGIN is allowed on
loopback.

### 11.3 Command Set and States

| State | Commands |
|---|---|
| Any | `CAPABILITY`, `NOOP`, `ID`, `LOGOUT`, `STARTTLS` |
| Not authenticated | `LOGIN`, `AUTHENTICATE PLAIN` |
| Authenticated | `SELECT`, `EXAMINE`, `CREATE`, `DELETE`, `RENAME`, `SUBSCRIBE`, `UNSUBSCRIBE`, `LIST`, `LSUB`, `STATUS`, `APPEND`, `IDLE` |
| Selected | `CHECK`, `CLOSE`, `EXPUNGE`, `UID EXPUNGE`, `UNSELECT`, `SEARCH`, `FETCH`, `STORE`, `COPY`, `MOVE`, and the `UID` forms of `FETCH`/`SEARCH`/`STORE`/`COPY`/`MOVE` |

* Unknown commands → `BAD`.
* After **20 consecutive** parse/syntax errors in one session, the server
  closes the connection.
* If the selected mailbox becomes invalid (for example, deleted by another
  session), the next command gets
  `* BYE` with an inconsistent-state reason, and the connection closes.
* `LOGIN`/`AUTHENTICATE` while already authenticated → `BAD`.

**FETCH attributes:** `ALL`, `FAST`, `FULL`, `ENVELOPE`, `FLAGS`,
`INTERNALDATE`, `RFC822`, `RFC822.HEADER`, `RFC822.SIZE`, `RFC822.TEXT`,
`BODY`, `BODYSTRUCTURE`, `BODY[<section>]<<partial>>`,
`BODY.PEEK[<section>]<<partial>>`, `UID`.
Section specifiers: `HEADER`, `HEADER.FIELDS (…)`, `HEADER.FIELDS.NOT (…)`,
`TEXT`, `MIME`, and numeric part paths.

**SEARCH keys:** all RFC 3501 keys: `ALL ANSWERED BCC BEFORE BODY CC DELETED
DRAFT FLAGGED FROM HEADER KEYWORD LARGER NEW NOT OLD ON OR RECENT SEEN
SENTBEFORE SENTON SENTSINCE SINCE SMALLER SUBJECT TEXT TO UID UNANSWERED
UNDELETED UNDRAFT UNFLAGGED UNKEYWORD UNSEEN`, sequence sets, and
parenthesised lists. `CHARSET` is accepted. Search is evaluated **locally**
against the cached literals.

**STATUS items:** `MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN`.

Mailbox names on the wire are modified UTF-7 (RFC 3501 §5.1.3). An
`INBOX<delim>` prefix is matched case-insensitively.

### 11.4 Authentication

#### 11.4.1 LOGIN / AUTHENTICATE PLAIN

1. Credentials are checked against every Account by the rule of §10.2. In
   split mode, the IMAP mailbox set chosen is the one bound to the matching
   address.
2. Failure → `NO`. After **3 consecutive** failed attempts (across all
   users), the third failure is reported as "login blocked", and the counter
   resets after a configurable jail interval (default 0 s). A successful
   login resets the counter.
3. Success → `OK [CAPABILITY …] Logged in`.

#### 11.4.2 Disabling AUTHENTICATE

If AUTHENTICATE is disabled by configuration, `AUTH=PLAIN` is not advertised
and only `LOGIN` is accepted.

#### 11.4.3 ID

`ID (<k> <v> …)` stores the client identity for the session and replies with
the server's `name`, `version`, `vendor` and `support-url`. `ID NIL` returns
the server identity only. The client `name` and `version` feed the API
User-Agent (§4.2) and the per-client connection limits (§11.12).

### 11.5 Mailbox Model

#### 11.5.1 Hierarchy and Naming

* Hierarchy delimiter: **`/`**.
* **System mailboxes** sit at the top level and are named by the Service label
  `Name`. Exceptions:
  * a name equal to "inbox" (case-insensitively) is normalised to `INBOX`;
  * label `12` is named **`Scheduled`**.
* **Folders** (type 3) appear under the top-level placeholder **`Folders`**:
  `Folders/<path segments of Label.Path>`.
* **Labels** (type 1) appear under the top-level placeholder **`Labels`**:
  `Labels/<Label.Path>`, a single level.
* `Folders` and `Labels` themselves are **`\Noselect`** placeholders and are
  always present.
* `RECOVERY_MAILBOX` (§11.11) is a local top-level mailbox with
  `\Noinferiors`.

#### 11.5.2 Mailbox Attributes

| Mailbox | Attributes |
|---|---|
| Every system mailbox | `\Noinferiors` plus the entry below |
| Trash (`3`) | `\Trash` |
| Spam (`4`) | `\Junk` |
| All Mail (`5`) | `\All` |
| Archive (`6`) | `\Archive` |
| Sent (`7`) | `\Sent` |
| Drafts (`8`) | `\Drafts` |
| Starred (`10`) | `\Flagged` |
| `Folders`, `Labels` placeholders | `\Noselect` |
| User folders and labels | (none) |

Special-use attributes follow RFC 6154 and are returned in `LIST` responses.

#### 11.5.3 Visibility

* All Mail: visible when the Gateway's "show All Mail" setting is on (the
  default); hidden otherwise.
* Scheduled: hidden while empty.
* Every other mailbox: always visible.

#### 11.5.4 Mailbox FLAGS and PERMANENTFLAGS

* All mailboxes except All Mail:
  `FLAGS` = `PERMANENTFLAGS` = `(\Seen \Flagged \Deleted $Forwarded Forwarded)`.
* All Mail: `(\Seen \Flagged)`.

#### 11.5.5 Subscriptions

`SUBSCRIBE`, `UNSUBSCRIBE` and `LSUB` are handled **locally**. Nothing is sent
to the Service.

### 11.6 Message Membership

A message is a member of Mailbox *M* if and only if its `LabelIDs` contains
*M*'s label ID **and** that label is wanted (§7.3). One Service message can
therefore appear in several Mailboxes (for example, Inbox, Starred,
`Labels/x` and All Mail), each time with its own UID.

### 11.7 UIDs and UIDVALIDITY

* UIDs are assigned per Mailbox, strictly increasing, starting at 1.
* UIDVALIDITY = the number of whole seconds since **2023-02-01T00:00:00Z**.
  If two values would collide within the same second, the later one is
  incremented, so every value generated is strictly greater than the last.
* UIDVALIDITY changes only when a Mailbox is recreated (for example, after a
  full resync).
* Upper bounds: 2³²−1 for mailbox count, messages per mailbox, UID and
  UIDVALIDITY. Exceeding a bound is an error.

### 11.8 Literal Synthesis

The Gateway builds the IMAP literal for each message from the full Message
and its decrypted parts. The literal is built once, cached, and served
byte-identically on every FETCH.

#### 11.8.1 Structure Selection

1. If the message has **attachments**: build **multipart/mixed** (§11.8.3,
   case A).
2. Otherwise, if `MIMEType` is **multipart/mixed**: PGP/MIME
   reconstruction (case B).
3. Otherwise: **single-part** (case C).

Before building, if the decrypted body starts with a header section that
contains `From:`, `To:` and `Date:` fields, every line inside that section
that begins with `From ` or `>From ` (an mbox delimiter) is removed.

#### 11.8.2 Top-Level Header Synthesis

1. Start with `ParsedHeaders`: every field instance, in the given order,
   copied verbatim.
2. Apply each of the following **only if the field is absent or its value
   differs**. This keeps unchanged fields in their original position.

| Field | Rule |
|---|---|
| `Subject` | `Subject`, RFC 2047 Q-encoded UTF-8 if non-ASCII. Only if `Subject` is non-empty. |
| `From` | `Sender` formatted as an RFC 5322 mailbox (display name encoded per RFC 2047 when needed). Only if `Sender` is non-empty. |
| `Reply-To` | Comma-joined `ReplyTos`. Only if the message is **not** a draft and `ReplyTos` is not a single empty entry. |
| `To` / `Cc` / `Bcc` | Comma-joined lists, when non-empty. |
| `Message-Id` | If absent: `<ExternalID>` when `ExternalID` is non-empty; otherwise `<ID@INTERNAL_ID_DOMAIN>`. |
| `Date` | If the existing value is missing, unparsable, or earlier than 1970-01-01: set it to `Time` (RFC 1123Z, UTC). If `Time` ≤ 0, use **1982-08-13 00:00:00 +0000** instead. If `X-Original-Date` is absent, add it with the (possibly zero) parsed original date, formatted the same way. |
| `HDR_INTERNAL_ID` | The Service message `ID`. |
| `HDR_EXTERNAL_ID` | `<ExternalID>`, when non-empty. |
| `HDR_SERVER_DATE` | `Time` (RFC 1123Z, UTC). |
| `References` | If no existing References value contains `ID`: append `<ID@INTERNAL_ID_DOMAIN>` to the existing references, space-separated. |

#### 11.8.3 Body Construction

Boundaries are 64 lowercase hex characters (32 octets from a CSPRNG). If the
CSPRNG is unavailable, the build MUST fail.

**Text part header:**

```
Content-Type: <MIMEType>[; charset=utf-8]          (charset only if body is valid UTF-8)
Content-Transfer-Encoding: quoted-printable
```

**Attachment part header:**

1. The attachment `Headers`, in order.
2. `Content-Type`: the attachment `MIMEType` with its parameters, plus
   `name` and `filename` set to the Q-encoded UTF-8 attachment name. If
   `MIMEType` cannot be parsed, it is copied verbatim.
3. `Content-Disposition: <Disposition>; filename=<Q-encoded name>`.
4. `Content-Transfer-Encoding: base64`. For `message/rfc822` attachments the
   CTE field is removed instead.

**Case A — multipart/mixed:**

```
<top header>
Content-Type: multipart/mixed; boundary=<b1>

--<b1>
[ if any inline attachments:
    Content-Type: multipart/related; boundary=<b2>
    --<b2> <text part>
    --<b2> <inline attachment 1> …
    --<b2>--
  else:
    <text part> ]
--<b1> <regular attachment 1>
…
--<b1>--
```

Inline attachments are those with `Disposition = inline`. Order within each
group follows the Service order.

**Case B — PGP/MIME:**

* If a signature was extracted (§9.2):
  ```
  <top header>
  Content-Type: multipart/signed; micalg=<hash name>; protocol="application/pgp-signature"; boundary=<b>

  --<b>
  <decrypted entity: header + body, as decrypted>
  --<b>
  Content-Type: application/pgp-signature; name="OpenPGP_signature.asc"
  Content-Disposition: attachment; filename="OpenPGP_signature"
  Content-Description: OpenPGP digital signature

  <armored detached signature>
  --<b>--
  ```
  `micalg` carries the hash algorithm name exactly as the OpenPGP library
  reports it (for example `SHA-256`).
* Otherwise:
  1. Remove `Content-Type` from the top header.
  2. Add each header field of the decrypted entity that is not already
     present in the top header.
  3. The body is the decrypted entity's body.

  The decrypted entity is split into header and body at the first empty line.
  If the header section is not a valid header, the whole content is treated
  as body.

**Case C — single-part:** the top header plus the text-part header fields,
followed by the decrypted body.

#### 11.8.4 Decryption-Failure Placeholders

* Body failure, cases A and C: build case A. The text part is replaced by a
  part with `Content-Type: <MIMEType>` whose content is the original armored
  message re-armored with the comment of §9.9.
* Body failure, case B:
  ```
  Content-Type: multipart/encrypted; boundary=<b>; protocol="application/pgp-encrypted"
  --<b>
  Content-Type: application/pgp-encrypted
  Content-Description: PGP/MIME version identification

  Version: 1
  --<b>
  Content-Type: application/octet-stream; name="encrypted.asc"
  Content-Disposition: inline; filename="encrypted.asc"
  Content-Description: OpenPGP encrypted message

  <original armored Body>
  --<b>--
  ```
* Attachment failure: the part becomes
  `Content-Type: application/octet-stream; name="<name>.pgp"` with
  `Content-Disposition: <disposition>; filename="<name>.pgp"`. Its content is
  the armored concatenation of `KeyPackets` and the data packet, with the
  comment of §9.9.

#### 11.8.5 Build Failure Placeholder

If building or parsing fails entirely, the message is still exposed in its
Mailboxes, as the following literal:

```
Date: <Time as RFC 1123Z>
Subject: Message failed to build
Content-Type: text/plain
Content-Transfer-Encoding: base64

<base64, wrapped at 76 columns, of:>
Failed to build message: 
Subject:   <Subject>
Error:     <error text>
MessageID: <ID>
```

The message ID MUST be recorded as **failed**. A later successful build (for
example, from an update event) MUST clear that record.

### 11.9 Flag Semantics

#### 11.9.1 Deriving Flags from the Service

| IMAP flag | Set when |
|---|---|
| `\Seen` | `Unread = 0` |
| `\Flagged` | `LabelIDs` contains `10` |
| `\Draft` | Draft predicate (§7.4) |
| `\Answered` | `IsReplied = 1` or `IsRepliedAll = 1` |
| `$Forwarded` **and** `Forwarded` | `IsForwarded = 1` |

#### 11.9.2 STORE → Service

Only *effective* changes are propagated. For example, adding `\Seen` to an
already-seen message sends nothing.

| Flag change | Service call |
|---|---|
| +`\Seen` / −`\Seen` | `PUT /mail/v4/messages/read` / `unread` |
| +`\Flagged` / −`\Flagged` | label / unlabel with label `10` |
| +/− `$Forwarded` or `Forwarded` (case-insensitive) | `forward` / `unforward`. Setting either variant sets both locally. |
| `\Deleted` | **Local only.** Scoped to the selected mailbox. |
| `\Answered`, `\Draft`, keywords | **Local only.** Not propagated. |
| `\Recent` | Read-only. Any attempt to set it is an error. |

`STORE FLAGS` (replace) is computed as the equivalent add/remove set.
Messages in `RECOVERY_MAILBOX` never trigger Service calls.

### 11.10 Command-to-API Mapping

#### 11.10.1 COPY

* The target MUST NOT be All Mail (`5`), Scheduled (`12`) or
  `RECOVERY_MAILBOX`; otherwise the result is `NO`.
* Action: label the messages with the target label (§8.7).
* Copying out of `RECOVERY_MAILBOX` re-imports each message into the target
  (APPEND semantics, §11.10.4).
* The response carries `[COPYUID <uidvalidity> <src-uids> <dst-uids>]`.

#### 11.10.2 MOVE

* Refused (`NO`) if:
  source is Inbox and target is Sent; source is Sent and target is Inbox;
  either side is All Mail or Scheduled; or the target is `RECOVERY_MAILBOX`.
* Action:
  1. Label the messages with the target label.
  2. Let *expunge-source* = (the source is a user label, type 1) **or** (the
     target is a folder or system label, types 3 or 4).
  3. If *expunge-source* is true: unlabel the messages from the source label,
     and expunge them from the source Mailbox in IMAP.
  4. Otherwise the messages stay in the source Mailbox. This happens when
     moving from a folder to a user label: IMAP MOVE then behaves like COPY.
* Moving out of `RECOVERY_MAILBOX` re-imports the messages and removes them
  from the recovery mailbox.
* The response carries `[COPYUID …]` and untagged `EXPUNGE` for the removed
  source messages.

#### 11.10.3 EXPUNGE / CLOSE / UID EXPUNGE

The messages flagged `\Deleted` in the selected Mailbox (restricted to the
given UID set for `UID EXPUNGE`) are removed from that Mailbox:

1. Refused for All Mail and Scheduled.
2. Unlabel the messages from the Mailbox's label.
3. If the Mailbox is **Trash** (`3`) or **Drafts** (`8`):
   1. Fetch the metadata of the affected messages in chunks of ≤ 150
      (`ID` filter, §8.6).
   2. For each message, collect its remaining label IDs, excluding:
      unwanted labels; labels `1`, `2`, `5` and `12`; and the mailbox's own
      label.
      A label unknown locally is resolved by listing types 3 and 4. If it
      still cannot be found, it is ignored.
   3. If nothing remains, the message is permanently deleted
      (`PUT /mail/v4/messages/delete`).
4. Expunging from `RECOVERY_MAILBOX` only removes local copies.

`CLOSE` performs an implicit expunge without untagged responses. `UNSELECT`
does not expunge.

#### 11.10.4 APPEND

1. Mailbox resolution: if the mailbox does not exist → `NO [TRYCREATE]`.
   All Mail → `NO` (not allowed).
2. Header validation, for any mailbox other than Drafts:
   * a non-empty `Date` is REQUIRED;
   * a non-empty, parsable `From` is REQUIRED;
   * if `From` lists more than one mailbox, a parsable `Sender` is REQUIRED;
   * if `Sender` is present, it MUST be non-empty and parsable.

   A violation → `BAD`.
3. **Re-APPEND detection** (not for Drafts). If the literal carries
   `HDR_LOCAL_ID` naming a message this IMAP server already knows, and that
   message is not marked deleted: add that existing message to the target
   Mailbox (COPY semantics) and return its new UID. No import happens. This
   supports clients that implement move as APPEND + delete.
   For APPEND to Drafts, any `HDR_LOCAL_ID` header is first stripped.
4. **Send deduplication.** Compute the message fingerprint (Appendix A) and
   collect the `To`/`Cc`/`Bcc` address set of the literal. If an SMTP
   submission with the same fingerprint and the same recipient set is in
   flight or recently completed (§13.6): wait up to **90 s** for it to finish.
   If it succeeded, do not import. Instead, fetch the already-sent Service
   message, build its literal, and bind the APPEND to that message.
5. **Import target address:**
   1. Start with the IMAP set's bound address (combined mode: primary;
      split mode: that address). If it is external and cannot send, use the
      primary address instead.
   2. In combined mode only, parse the first address of `From` (or of
      `Sender` if `From` is empty). Find an owned address that matches it
      (case-insensitive, `+tag` stripped). If one matches and it differs from
      the bound address, use it, **unless** it is external and cannot send,
      or the target is Drafts and the matched address is disabled or cannot
      send. In those cases keep the bound address.
6. **Drafts target:**
   * Parse the literal leniently (invalid address lists tolerated).
   * Create a draft (§8.8):
     body = the rich (HTML) body if non-empty, else the plain body;
     `MIMEType` per §13.8; `Sender` = the import address's DisplayName and
     Email; To/Cc/Bcc and `ExternalID` from the headers; no ParentID;
     `Action` = 0.
   * Upload each attachment (§8.10). Disposition is `inline` only if the
     part's disposition is `inline` **and** it has a Content-ID; otherwise
     `attachment`.
7. **Other targets: import** (§8.11) with:
   * `LabelIDs` = [target] + [`10`] if `\Flagged`;
   * `Unread` = not `\Seen` (for Drafts imports this is always false);
   * `Flags`:
     * Received if the target is Inbox;
     * Sent if the target is Sent;
     * else Received if the literal has a `Received:` header;
     * else Sent;
     * plus Replied if `\Answered` was given.
   * If the literal has no top-level text part (§13.8 rule 8), add an empty
     `text/plain; charset=utf8` part first.
8. After a successful create/import, fetch the resulting Service message,
   build its literal (§11.8), and store **that** literal as the appended
   message. The response is `OK [APPENDUID <uidvalidity> <uid>]`.
9. **Failure handling:**
   * If the encrypted size exceeds the import limit → `NO`. Nothing is
     stored.
   * For any other failure, the literal is stored in `RECOVERY_MAILBOX`
     (§11.11) and the command returns `NO`. If an identical literal is
     already there, the error text indicates a likely duplicate.

#### 11.10.5 CREATE

* The name MUST have at least two components. The first MUST be `Folders`
  or `Labels`. Anything else → `NO` (not allowed).
* `Labels/<name>`: exactly one component after the prefix. Create a type-1
  label with color `#f66`.
* `Folders/<p1>/…/<pn>`: if n > 1, the parent path `<p1>/…/<pn−1>` MUST
  already exist as a folder; otherwise → `NO`. Create a type-3 folder named
  `<pn>` with color `#f66` and the parent's ID.

#### 11.10.6 RENAME

* The same prefix and shape rules as CREATE apply to the new name.
* Label: fetch the current label, then update its name and keep its color.
* Folder: resolve the new parent from the new path (it MUST exist), then
  update the name and parent and keep the color.
* Renaming between the `Folders` and `Labels` hierarchies is not supported.

#### 11.10.7 DELETE

`DELETE /core/v4/labels/{id}` for the Mailbox's label.

#### 11.10.8 FETCH

Served from the local literal cache. If a cached literal is missing, the
Gateway fetches the full message and attachments from the Service and
rebuilds the literal (§11.8). `INTERNALDATE` = Service `Time`, or the current
time if `Time` ≤ 0. `RFC822.SIZE` = the size of the built literal.

### 11.11 Recovery Mailbox

* `RECOVERY_MAILBOX` exists for every IMAP set. It has attributes
  `\Noinferiors`, and FLAGS/PERMANENTFLAGS `(\Seen \Flagged \Deleted)`.
* It holds literals whose APPEND the Service rejected, so that user content
  is never silently lost.
* COPY/MOVE **into** it → `NO`. COPY/MOVE **out of** it re-imports.
* Its content is never synchronised to the Service.

### 11.12 Connection Admission Control

* **Rolling rate:** new connections are counted in 6 buckets of 10 s each
  (a 60 s window). When more than **400** connections were opened within the
  window, new connections are closed immediately.
* **Per-client concurrency:** sessions are keyed by the client's `ID name`.
  * `outlook` (substring) → Outlook;
  * `thunderbird` → Thunderbird;
  * contains both `mac` and `mail` → Apple Mail;
  * contains both `mac` and `notes`, or anything else → unknown.

  Apple Mail is limited to **60** concurrent sessions (fallback profile:
  **25**). The other clients are unlimited.

  A session that exceeds its client's limit receives
  `* BYE Too many connections for this IMAP client` and is closed.

### 11.13 Unsolicited Responses and IDLE

* Changes that arrive from the Service (§12) or from other sessions are
  delivered as standard untagged `EXISTS`, `EXPUNGE`, `FETCH (FLAGS …)` and
  `RECENT` responses. They are sent at command boundaries, and continuously
  during IDLE.
* During IDLE, pending responses are flushed in batches every **500 ms**.
* `DONE` ends IDLE with `OK IDLE`.

### 11.14 Mailbox Name Conflict Resolution

When the Gateway creates or renames a Mailbox for a Service label (during
sync or a label event), the target name may already be in use locally by a
**different** label ID. The Gateway resolves the conflict as follows:

1. Look up the label currently holding that name.
   * If it no longer exists on the Service: delete its Mailbox, then create
     or rename the new one.
   * If it exists and its current Service name differs from the local name:
     resolve that label's own new name recursively (this procedure), then
     create or rename the new one.
   * If it exists and its name is unchanged: report an inconsistency error.
2. If a cycle is found (as in a name swap), temporarily rename the label in
   the cycle by prefixing `tmp_` to the last path component. The final rename
   later in the chain overwrites the temporary name.
3. Before creating the `Folders` and `Labels` placeholders: if either name is
   held by a non-placeholder ID that is not a Service label, delete that
   Mailbox silently. If it is held by a Service label, this is an error.

---

## 12. Synchronisation and Event Processing

### 12.1 Initial Synchronisation

Sync runs for each Account whenever its sync state is incomplete: after
first login, after a refresh event, after an address-mode change, or after a
user-requested repair.

1. **Record the start event.** If no start-event ID is stored, store the
   current last-processed EventID as the *start-sync event ID*.
2. **Labels.** Fetch labels of types 4, 3 and 1. In every IMAP set, create
   the `Folders` and `Labels` placeholders and every wanted label's Mailbox,
   applying §11.14. Persist "labels done".
3. **Count.** `GET /mail/v4/messages/count`. The total for label `5` is the
   progress denominator. Progress is reported in 4 stages per message.
4. **Metadata pass.** Iterate in descending ID order:
   * First page: filter `{Desc:1}`, page 0, size **128**.
   * Next pages: filter `{EndID:<last ID>, Desc:1}`, page 0, size 128. If the
     first result's ID equals `EndID`, drop it.
   * Stop when a page is empty.
   * Persist the last ID seen, so that sync can resume.
5. **Batching.** Accumulate message IDs into a download batch. Close the batch
   when it reaches **64** messages, or when adding the next message's `Size`
   would reach the download-memory budget. A single oversized message forms a
   batch on its own.
6. **Download.** For each batch:
   1. Fetch the full messages concurrently. HTTP 422 means the message was
      deleted; skip it.
   2. Fetch every attachment's data packet concurrently.
   3. Concurrency starts at the maximum (default 2 × 32 = 64). Before each
      chunk, if the previous chunk hit any 429/5xx, concurrency resets to 2;
      otherwise it doubles, capped at the maximum.
   4. Each request uses the back-off of §4.6.
7. **Build.** Decrypt and build each literal (§11.8). Build failures produce
   placeholders (§11.8.5) and are recorded as failed.
8. **Apply.**
   * Combined mode: all messages go to the single IMAP set.
   * Split mode: each message goes to the set of its `AddressID`.
   * Membership = wanted labels; flags per §11.9.1. Label IDs that are
     unknown at this point are tolerated.
   * After each batch, persist the last synced message ID.
9. **Finish.** Persist "messages done". Then **rewind** the event loop to the
   start-sync event ID, and clear that ID. Changes that happened during sync
   are thereby replayed.
10. **Failure.** On any error, wait **20 s** and restart from step 1 using
    the persisted progress.

While sync is running, the event loop (§12.2) keeps processing events in
"sync mode": unknown labels are tolerated, and every update to a draft or
sent message triggers a full re-fetch.

**Memory budget.** The configured maximum sync memory defaults to 2 GiB. It
is clamped to between 800 MiB and half of system RAM.

| Budget | Download memory | Build memory |
|---|---|---|
| < 2 GiB | 40 MiB | 64 MiB |
| = 2 GiB | 128 MiB | 128 MiB |
| > 2 GiB | 128 MiB + (budget − 2 GiB) / 8 | 128 MiB + (budget − 2 GiB) / 8 |

### 12.2 Event Loop

1. **Start.** Load the last processed EventID. If there is none, fetch
   `/core/v4/events/latest` (with back-off) and store it.
2. **Poll.** Every **20 s + uniform random [0, 20 s)**: fetch events after
   the last EventID (with back-off and chained fetch, §8.5). Skip the cycle
   while paused (disconnected, §4.8).
3. **Dispatch.** Deliver each event, in order, to every Account subsystem
   (identity, IMAP, SMTP, user settings). Within an event, each subsystem
   processes the parts in this order:
   Refresh → User → Addresses → Labels → Messages → UsedSpace.
   Subsystems MAY process an event concurrently or one after another. In
   either case, an event completes only after every subsystem has finished
   it, and a failure in any subsystem fails the event (step 5).
4. **Commit.** After the whole batch succeeds, store the last EventID.
5. **Errors** while handling an event:
   * Retry on the next cycle without advancing (transient): caller
     cancellation; network errors; unexpected EOF; JSON type errors; HTTP 429;
     HTTP ≥ 500.
   * Any other error is a **bad event**: pause polling and notify the user,
     who chooses either **resync** (rebuild local IMAP state, §12.1) or
     **logout**.
6. **Rewind.** The loop MUST support being reset to an earlier EventID, as
   required by §12.1 step 9.

### 12.3 Event Semantics

#### 12.3.1 Refresh

If `Refresh & 1` is set:

1. Reload the User and the Addresses.
2. Cancel any running sync.
3. Remove all local IMAP data for the Account.
4. Rebuild the IMAP set(s).
5. Clear the sync state, and start a full sync (§12.1) whose start event is
   the refresh event.

#### 12.3.2 User

Replace the cached User. Its keys, used space and similar fields take effect
for subsequent operations.

#### 12.3.3 Addresses

All subsystems update their address view. Then:

* **Combined mode:** if the primary address changed, re-bind the IMAP set to
  the new primary.
* **Split mode:**

| Event | Condition | Effect |
|---|---|---|
| Create | Address is enabled | Add a new IMAP set for it and populate its Mailboxes from the label cache. |
| Update | Became enabled | Add an IMAP set. |
| Update | Became disabled | Remove the IMAP set and delete its local data. |
| Update | Other changes | Update metadata only. |
| Delete | Address was enabled | Remove the IMAP set. |

#### 12.3.4 Labels

Unwanted labels are ignored for create and update.

| Action | Effect |
|---|---|
| Create | Cache the label; resolve name conflicts (§11.14); create the Mailbox in every IMAP set. |
| Update | Re-fetch the label (the event may lack the updated path). If the label no longer exists (422), skip it. Update the cache, resolve conflicts, and rename the Mailbox. Then repeat for every cached descendant (labels whose `ParentID` chain leads to it), because their paths changed too. |
| Delete | Delete the Mailbox in every IMAP set and remove the label from the cache. |

#### 12.3.5 Messages

| Action | Condition | Effect |
|---|---|---|
| Create (1) | — | Fetch the full message; on 422, ignore. Build the literal. Add it to the IMAP set for `AddressID`. If that set is gone: in combined mode use the primary set; in split mode drop the update. Unknown label IDs are an error outside sync mode. |
| Update (2) | The message is a draft, or has the Sent flag | Full re-fetch and rebuild. **Replace** the literal in IMAP; the message gets new UIDs in its Mailboxes. Create the message if it is missing. |
| Update (2) or Update-flags (3) | Otherwise | Set Mailbox membership = wanted labels, and set the flags per §11.9.1. If the message is unknown locally, treat the event as Create. |
| Delete (0) | — | Remove the message from all Mailboxes in every IMAP set. |

In sync mode, the "draft or Sent" full-replace rule also applies to
Update-flags (3).

---

## 13. SMTP Submission Server

### 13.1 Listener

* Bind address: **127.0.0.1**. Default port: the first free port at or above
  **1025** that is not the IMAP port.
* Security: implicit TLS, or plain with STARTTLS (the default). It uses the
  same certificate as IMAP (§11.1).
* Greeting: `220 127.0.0.1 ESMTP Service Ready`.
* Maximum command line length: **65 536** octets. No recipient limit. No
  message size limit is advertised.

### 13.2 EHLO Response

```
250-Hello <domain>
250-PIPELINING
250-8BITMIME
250-ENHANCEDSTATUSCODES
250-CHUNKING
250-STARTTLS                 (only on a non-TLS connection)
250-AUTH PLAIN LOGIN         (mechanism order unspecified)
250 SIZE
```

`HELO` returns `250 2.0.0 Hello <domain>`. Responses carry RFC 3463 enhanced
status codes.

### 13.3 Commands

| Command | Behaviour |
|---|---|
| `EHLO` / `HELO` | Required before MAIL/AUTH. Creates the session. A missing argument → `501 5.5.2`. |
| `STARTTLS` | `220 2.0.0 Ready to start TLS`. If already in TLS → `502 5.5.1`. A failed handshake → `550 5.0.0`. |
| `AUTH PLAIN` | RFC 4616. An initial response is allowed. An authorization identity, if present, MUST equal the authentication identity; otherwise `454 4.7.0 Identities not supported`. |
| `AUTH LOGIN` | Legacy LOGIN mechanism: username and password exchanged as B64 334 challenges. |
| `MAIL FROM:<a>` | Records the reverse path. Accepted parameters: `SIZE=`, `BODY=7BIT\|8BITMIME`, `AUTH=<…>`. `SMTPUTF8`, `REQUIRETLS`, `BODY=BINARYMIME` → `504 5.5.4` (not implemented). Reply: `250 2.0.0 Roger, accepting mail from <a>`. |
| `RCPT TO:<a>` | Appends a recipient; an empty address is ignored. Reply: `250 2.0.0 I'll make sure <a> gets this`. |
| `DATA` | `354 2.0.0 Go ahead. End your data with <CR><LF>.<CR><LF>`. Then runs submission (§13.5). |
| `BDAT <n> [LAST]` | RFC 3030 chunking. Intermediate chunks → `250 2.0.0 Continue`. `LAST` triggers submission. |
| `RSET` | `250 2.0.0 Session reset`. Clears the reverse path and recipients. |
| `NOOP` | `250 2.0.0 I have sucessfully done nothing` |
| `VRFY` | `252 2.5.0 Cannot VRFY user, but will accept message` |
| `QUIT` | `221 2.0.0 Bye` |
| `SEND SOML SAML EXPN HELP TURN` | `502 5.5.1 <cmd> command not implemented` |

* AUTH is allowed over plaintext on loopback. A second AUTH →
  `503 5.5.1 Already authenticated`. An unknown mechanism → `504 5.7.4`. A
  client cancel (`*`) → `501 5.0.0 Negotiation cancelled`. Bad B64 →
  `454 4.7.0 Invalid base64 data`.
* More than 3 protocol syntax errors →
  `500 5.5.1 Too many errors. Quiting now`, and the connection closes.
* `MAIL` and `RCPT` do not require prior AUTH at the protocol level. An
  unauthenticated transaction fails at DATA with the "account not available"
  error (§13.15).
* After DATA/BDAT completes, successfully or not, the transaction state
  resets.

### 13.4 Authentication

AUTH succeeds by the rule of §10.2. The session then records the Account and
the authenticated **address ID**. Failure reasons map to the reply text
`invalid username or password` (unknown credentials) or `unknown error`, with
code `454 4.7.0`.

### 13.5 Submission Pipeline

On end-of-data, with reverse path *F*, recipients *R* (from RCPT TO) and raw
octets *D*:

1. If *R* is empty → error *InvalidRecipient*.
2. If the session's Account is unknown → error *NoSuchUser*.
3. **Throttle check** (§13.16).
4. *F* MUST match an owned address (case-insensitive, `+tag` stripped);
   otherwise → *InvalidReturnPath*.
5. Read *D* fully. If *D* ends with `CRLF.CRLF`, strip that terminator.
6. **Deduplication** (§13.6). If an identical submission already succeeded
   within the window, return success **without sending**.
7. Parse *D* as MIME (§13.8). If the first address of the top-level `From`
   header parses, it **replaces** *F*. It MUST again match an owned address;
   otherwise → *InvalidReturnPath*.
8. The sender address MUST have `Send = 1` and `Status = 1`. Otherwise →
   *CannotSendFromAddress(address)*.
9. Fetch the mail settings (§7.5).
10. Unlock the User key ring and the sender's Address key ring. Use the
    address's **first key** for every operation below.
11. If the message has no text part, attach an empty text part (§13.8,
    rule 8).
12. If `AttachPublicKey = 1`: attach the armored public key of the first key,
    as described in §13.8 rule 9.
13. Extract the message model (§13.8).
14. Resolve the parent and the drafts to delete (§13.9).
15. Create the draft (§13.10).
16. Upload the attachments and collect their session keys (§13.11).
17. Resolve the per-recipient send preferences (§13.12).
18. Build the packages (§13.13) and send (§8.9).
19. On success: delete the drafts collected in step 14 (failures are only
    logged), and mark the dedup entry as sent with the resulting message ID.
20. On any failure after step 6: remove the dedup entry, and return the
    mapped error (§13.15).

### 13.6 Duplicate Suppression

* Key: (message fingerprint per Appendix A, **set** of recipients compared
  order-independently).
* Entries expire **30 minutes** after insertion.
* SMTP: if an entry with the same key exists, wait up to **90 s** for it to
  resolve.
  * If it was sent, report success without re-sending.
  * If it failed (its entry was removed), insert a new entry and proceed.
* IMAP APPEND (§11.10.4 step 4) only *queries* entries. The recipient set is
  taken from the literal's To/Cc/Bcc headers.

### 13.7 Sender Address Canonicalisation

In the draft, the sender address is replaced by the owned address's
canonical form. If the header address was `local+tag@domain`, the `+tag` is
preserved: `<canonical-local>+tag@<canonical-domain>`.

### 13.8 MIME Parsing and Normalisation

The parser applies these rules in order:

1. **End-of-data trimming.** A trailing `\r\n.\r\n` is removed.
2. **Encoded CTE.** An RFC 2047 encoded-word inside
   `Content-Transfer-Encoding` is decoded.
3. **Charset normalisation.**
   * Every `text/html` part is converted to UTF-8, and every
     `<meta charset>` or `<meta content="…; charset=…">` in it is rewritten
     to `UTF-8`. The HTML is re-serialised only if a meta tag changed.
   * Every non-attachment `text/*` part is converted to UTF-8.
   * In both cases the `charset` parameter is set to `UTF-8`.
   * The decoder comes from the declared charset. If the charset is unknown:
     use no conversion if the body is already valid UTF-8; otherwise detect
     the encoding heuristically from the content.
4. **Inline-image patch** (top-level children only, at least two children).
   For each `image/*` child whose disposition is `inline` (explicit, or
   implied by a Content-ID when no disposition header exists) **and** that
   has no Content-ID:
   * Generate a UUID content ID and set it on the image.
   * If the previous sibling is `text/plain`: convert it to `text/html`
     (`<html><body><p>…</p><img src="cid:<id>"/></body></html>`, with
     newlines turned into `<br/>`).
   * Otherwise: insert a new `text/html; charset=UTF-8` part
     `<html><body><img src="cid:<id>"/></body></html>` before the image.

   Once any patch applies, every other top-level `text/plain` child is also
   converted to HTML in the same way.
5. **Header extraction** (top level):
   * `Subject`: RFC 2047 decoded, with a fallback charset-tolerant decoder.
   * `From`: first mailbox.
   * `To`, `Cc`, `Bcc`, `Reply-To`: address lists.
   * `Message-ID` → ExternalID, with angle brackets stripped.
   * `In-Reply-To` → reply-to ID, with angle brackets stripped.
   * `X-Forwarded-Message-Id` → forward ID, with angle brackets stripped.
   * `References`: split on whitespace and commas, angle brackets stripped.

   SMTP submission rejects unparsable address lists. IMAP draft APPEND
   tolerates them.
6. **Attachment collection** (tree walk; the first matching rule wins):
   1. disposition `attachment` → attachment;
   2. `text/calendar` → attachment;
   3. other `text/*` → body candidate, not an attachment;
   4. any other leaf → attachment.

   For each attachment:

   | Property | Derivation |
   |---|---|
   | MIME type | From `Content-Type`. An empty value means `text/plain`. Duplicate parameters are tolerated. |
   | Name | `filename` from Content-Disposition, else `name` from Content-Type, else `message.eml` for `message/rfc822`, else `attachment<ext>` from the MIME type, else `attachment.bin`. |
   | Content-ID | Set if the disposition is `inline`, or if there is no disposition header and a `Content-Id` is present. Angle brackets and spaces are trimmed. |
   | Data | The decoded body. |

7. **Bodies.**
   * *Rich body*: concatenate all non-attachment `text/html` parts. Within
     `multipart/alternative`, choose the last alternative made entirely of
     `text/html`; otherwise choose the last alternative.
   * *Plain body*: the same walk, preferring `text/plain`. Any selected
     `text/html` part is converted to plain text.
   * *MIME type*: `text/html` if any non-attachment `text/html` part exists
     anywhere; otherwise `text/plain`.
   * *MIME body*: the entire (normalised) message re-serialised. Any part
     whose content has octets ≥ 0x80 is re-encoded as base64.
8. **Empty text part rule.** A message has no text part if (a) the root is
   `multipart/mixed` and none of its direct children without a
   Content-Disposition is `text/*`, or (b) the root is not multipart/mixed and
   is not `text/*`. In that case append a child:
   `Content-Type: text/plain;charset=utf8`,
   `Content-Transfer-Encoding: quoted-printable`, with an empty body.
9. **Adding a child to a non-multipart/mixed root.** Move the root's content
   headers (`Content-Type`, `Content-Disposition`,
   `Content-Transfer-Encoding`) and body into a new first child. The root
   becomes `multipart/mixed`. Public-key attachments use:
   `Content-Type: application/pgp-keys; name="<n>.asc"; filename="<n>.asc"`,
   `Content-Disposition: attachment; name=…; filename=…`,
   `Content-Transfer-Encoding: base64`.
   Here `<n>` = `publickey - <first identity name> - 0x<first 8 hex digits of fingerprint, uppercase>`,
   Q-encoded if needed.

### 13.9 Parent Resolution

Let *refs* = References + [In-Reply-To] (if present).

1. Partition *refs*:
   * **internal**: the reference contains `INTERNAL_ID_DOMAIN`; the Service ID
     is the part before `@INTERNAL_ID_DOMAIN`;
   * **external**: everything else.
2. For each internal ID: list its metadata (`ID` filter; plus `AddressID` =
   the authenticated address in split mode).
   * A non-draft result becomes the parent (a later one overrides an earlier
     one).
   * A draft result is added to *drafts-to-delete*.
3. If there is no parent and *external* is non-empty: list metadata with
   `ExternalID` = the **last** external reference (plus `AddressID` in split
   mode).
   * Exactly one result: it becomes the parent, but only if it has the Sent
     or the Received flag.
   * More than one result: the first with the Sent flag becomes the parent.
   * None: no parent.
4. A lookup failure is logged. The send proceeds without a parent.

### 13.10 Draft Creation

* `Sender`: the parsed From. If it is missing, use *F*; if the address is
  empty, fill in *F*. The address MUST match an owned address (`+tag`
  stripped, case-insensitive); otherwise → *SenderAddressNotOwned*. The
  address is then canonicalised (§13.7).
* `ToList`: the header To entries **whose address is in *R***; other To
  entries are dropped.
* `CCList`: the header Cc, unchanged.
* `BCCList`: the header Bcc, plus every address in *R* that is not already in
  To, Cc or Bcc. The `Name` of the added entries is empty.
* `Subject`, `ExternalID`: from the headers.
* `MIMEType`: from §13.8. `Body` = the rich body if `text/html`, the plain
  body if `text/plain`. Any other type → *UnsupportedOutgoingMIME*.
* `ParentID`: from §13.9.
* `Action`:
  * if In-Reply-To is present and equals `X-Forwarded-Message-Id` → 2
    (forward);
  * else if In-Reply-To is present → 0 (reply);
  * else → 2.
* Create per §8.8. On HTTP 422, map codes 2001, 2024 and 2002 per §13.15.

### 13.11 Attachment Upload

The attachments are uploaded concurrently. For each one:

* Disposition normalisation:
  * `inline` with no Content-ID → `attachment`;
  * `attachment` → unchanged;
  * anything else (including empty) → `inline` if it has a Content-ID,
    otherwise `attachment`.
* The `MIMEType` field is the media type with its original parameters,
  except `name` and `filename`.
* Encrypt, sign and upload per §9.5. Recover the session key keyed by the
  returned attachment `ID`.

### 13.12 Send Preference Resolution

For each recipient address in the **created draft's** To, Cc and Bcc lists
(all looked up concurrently):

1. **Key lookup** (§6.4). On HTTP 422 with code 33102 →
   *RecipientAddressDoesNotExist(address)*. Any other error fails the send.
2. **Contact settings** (§7.6). List the contact emails for the address and
   pick an entry whose `Email` equals the recipient exactly. Fetch the
   contact and read the signed card's group. Missing data means empty
   settings, with `EncryptUntrusted` defaulting to true.
3. **Compute** the preferences (encrypt *e*, sign *s*, scheme *σ*, MIME type
   *m*, public key *k*). Each starts **unset**.

**Encryption scheme values:**

| Value | Name | Meaning |
|---|---|---|
| 1 | Internal | The Service's internal end-to-end scheme. |
| 2 | Encrypted-to-outside | Password-protected external mail. Never chosen by the Gateway. |
| 4 | Clear | Cleartext; optionally signed inline for `text/plain`. |
| 8 | PGP/Inline | Inline PGP, `text/plain` only. |
| 16 | PGP/MIME | RFC 3156 encrypted and signed. |
| 32 | Clear-MIME | RFC 3156 signed, not encrypted. |

**Signature type values:** 0 = none, 1 = detached, 2 = attached.

**Phase A — PGP settings.**

* **Internal recipient** (`RecipientType` = 1):
  * Keys MUST be non-empty.
  * *e* = true, *s* = true, *σ* = "internal".
  * If the contact sets `X-PM-MIMETYPE`, *m* = that value.
  * *k* = the selected key (see below).
* **External with usable WKD keys** (`RecipientType` = 2 and at least one
  parseable key):
  * *e* = `EncryptUntrusted`.
  * If `EncryptUntrusted`, *s* = true; else if the contact sets `X-PM-SIGN`,
    *s* = that value.
  * If the contact sets a scheme, *σ* = that scheme.
  * If *σ* = pgp-mime, unset *m*. If *σ* = pgp-inline, *m* = `text/plain`.
  * *k* = the selected key.
* **External without keys:**
  * *e* = `X-PM-ENCRYPT` (false if absent).
  * If the contact sets `X-PM-SIGN`, *s* = that value. If *e* is true,
    *s* = true.
  * If the contact sets a scheme, *σ* = that scheme.
  * If the contact's sign is true: pgp-mime → unset *m*; pgp-inline →
    *m* = `text/plain`.
  * Otherwise, if the contact sets `X-PM-MIMETYPE`, *m* = that value.
  * If the contact pins keys: *k* = the first pinned key.

**Key selection** (internal and WKD cases):

1. Compare the fingerprints of the contact's pinned keys with the Service
   keys.
2. If any match: the first matching Service key.
3. Else: the first Service key. (If pinned keys exist but none match, an
   interactive client SHOULD ask the user to confirm trust. The Gateway
   proceeds.)

**Phase B — defaults from the mail settings.**

* If *e* is unset, *e* = false.
* If mail settings `Sign` > 0 and *s* is unset, *s* = true.
* If *e* is true, *s* = true.
* If *σ* is unset: `PGPScheme` = 8 → pgp-inline; `PGPScheme` = 16 →
  pgp-mime. Any other value leaves it unset.
* If *s* is true and *σ* = pgp-inline: *m* = `text/plain`. Otherwise, if *m*
  is unset, *m* = mail settings `DraftMIMEType`.

**Phase C — composer MIME type** (the draft's MIME type *c*):

* If the recipient is not internal and *s* is true: *m* = `text/plain` for
  pgp-inline, `multipart/mixed` for anything else.
* Else if *c* = `text/plain`: *m* = `text/plain`.

**Phase D — final mapping.**

| Condition | EncryptionScheme |
|---|---|
| Internal recipient | 1 (Internal) |
| *s* ∧ *e* | 8 if *σ* = pgp-inline, else 16 |
| *s* ∧ ¬*e* | 4 if *σ* = pgp-inline, else 32 |
| otherwise | 4 (Clear) |

`SignatureType` = 1 if *s*, else 0. The result also carries `Encrypt` = *e*,
`MIMEType` = *m* and `PubKey` = *k*.

### 13.13 Package Construction

Partition the recipients by the result of §13.12:

**MIME package.** Built if any recipient has scheme 16 or 32.

* `MIMEType` = `multipart/mixed`.
* Body = the MIME body (§13.8 rule 7), encrypted per §9.7.
* Every member MUST have MIME type `multipart/mixed` and signature type 1.
  A violation is an error.
* Scheme 16: `BodyKeyPacket` = the session key encrypted to *k*. *k* is
  required.
* Scheme 32: the package-level `BodyKey` = the plaintext session key.
* No attachment keys: attachments are already inside the MIME body.

**Text packages.** Built for recipients with scheme 1, 4 or 8, grouped by
*m*:

* *m* = `text/html`: package body = the rich body.
* *m* = `text/plain`: package body = the plain body.
* *m* = `multipart/mixed`: error.

Validation per recipient:

* scheme 1 requires *e*;
* scheme 8 requires *m* = `text/plain`;
* *s* ∧ ¬*e*: scheme 8 is invalid, and scheme 4 requires a `text/plain`
  package.

Per recipient:

* Scheme 4: the package-level `BodyKey` and `AttachmentKeys[id]` = the
  plaintext session keys.
* If *e*: *k* is required, and the signature type MUST be 1.
  `BodyKeyPacket` = the body session key encrypted to *k*.
  `AttachmentKeyPackets[id]` = each attachment session key encrypted to *k*.

In every package, `Addresses[email]` = `{Type: scheme, Signature: type, …}`,
and the package `Type` |= scheme. PGP/Inline (8) is deprecated and SHOULD
trigger a warning in logs.

### 13.14 Response to the Client

On success, the reply is `250 2.0.0 OK: queued`. The sent message reaches
the Sent mailbox through the normal event flow (§12.3.5).

### 13.15 Error Mapping

All submission errors are returned to the client as
**`554 5.0.0 Error: <text>`**. The text is chosen by the first matching rule:

| Condition | Text |
|---|---|
| Recipient key lookup failed with "address does not exist" for address *a* | `No email was sent. The address <a> does not exist. Correct the recipient and resend the message` |
| Same chain, address unknown | `No email was sent. One or more addresses do not exist. Correct the recipients and resend the message` |
| Draft creation returned 422 / 2001 | `This message couldn't be sent because the email client sent a malformed message` |
| *CannotSendFromAddress(a)* | `You cannot send from this address: <a>. Check your email client and gateway settings` |
| Throttled (§13.16) | `Too many failed send attempts. Try again later` |
| *SenderAddressNotOwned* | `The sender address is not valid for this account. Check your email client and account settings, or choose a different sender address` |
| *UnsupportedOutgoingMIME* | `This message uses an unsupported message format. Try plain text or HTML` |
| Authentication check failed | `User Authentication failed. Please check the outgoing server configuration in your mail client and try again` |
| *NoSuchUser* | `The account is not available in the gateway. Verify the outgoing server settings in your mail client and try again` |
| *InvalidRecipient* or *InvalidReturnPath* | `The sender or recipient address is not valid. Review the addresses and resend the message` |
| Anything else | The underlying error text. |

Draft-creation 422 codes 2024 (too large) and 2002 (invalid recipients) are
reported as "message too large" and "invalid list of recipients"
respectively.

### 13.16 Failure Throttling

Per Account:

* Each submission records its request time *t*.
* If the submission fails **and** *t* − *t*_prev ≤ 1 s, increment the
  failure counter. Otherwise (success, or a gap > 1 s), reset it to 0.
  Then *t*_prev ← *t*.
* If the counter is ≥ **3** when a new submission arrives:
  * if *t* − *t*_prev ≥ **20 s**, reset the counter and proceed;
  * otherwise reject with the *Throttled* error, without contacting the
    Service.

---

## 14. Mobile Push-Notification Client Profile

This section specifies how a **Notification Client** (a mobile mail
application, with the Android profile as the reference) receives,
decrypts and acts on push notifications from the Service. It is
independent of the IMAP/SMTP Gateway in §10–§13. It reuses the transport
(§4), authentication (§5) and data model (§7) of this document.

### 14.1 Overview and Design Goals

1. **Confidentiality from the Push Provider.** Every notification travels
   through a third-party Push Provider. The Service MUST encrypt the whole
   notification (topic, sender, subject and recipient metadata) with a public
   key that only the receiving device holds. The Push Provider sees nothing
   but an opaque session identifier and an OpenPGP message.
2. **Account-independent key.** One device key serves every Account signed in
   on the installation. Decrypting a notification needs neither the user's
   password nor an unlocked User or Address key ring. This lets notifications
   be processed while the application is not running and the mailbox keys are
   locked.
3. **Business-unit agnostic envelope.** The decryption step makes no
   assumption about the notification's content beyond "UTF-8 JSON". Product
   semantics are applied in a second, separate parsing step (§14.5).
4. **Bounded background work.** Actions taken from a notification run inside
   the operating system's limited background-execution window (§14.6).

The lifecycle has five phases:

```
 ┌────────────┐   ┌──────────────┐   ┌─────────────┐   ┌───────────┐   ┌───────────────┐
 │ Device key │──▶│ Registration │──▶│  Delivery   │──▶│ Decryption│──▶│ Payload       │
 │ (§14.2)    │   │ (§14.3)      │   │ (§14.4)     │   │ (§14.4.3) │   │ & actions     │
 └────────────┘   └──────────────┘   └─────────────┘   └───────────┘   │ (§14.5–14.7)  │
                                                                       └───────────────┘
```

### 14.2 Device Key

#### 14.2.1 Generation

1. The Notification Client MUST generate the device key locally. It MUST NOT
   synchronise the key's private half with the Service or with other devices.
2. Algorithm: a version 4 elliptic-curve OpenPGP key (RFC 4880 / RFC 9580).
   That is, an EdDSA (Ed25519, public-key algorithm 22) primary key with
   one ECDH (Curve25519, public-key algorithm 18) encryption subkey. Both
   carry the same creation time.
3. The encryption subkey's ECDH KDF parameters (RFC 6637 §9) MUST name
   SHA-512 (hash algorithm 10) and AES-256 (symmetric algorithm 9). The
   Service rejects device keys with other KDF parameters, including the
   SHA-256 / AES-128 pair that many implementations choose by default for
   Curve25519, with HTTP 400 and code 2001 (§14.3.2).
4. User ID: a fixed, non-routable placeholder with identical name and email
   components. The RECOMMENDED value is
   `not_for_email_use@domain.tld <not_for_email_use@domain.tld>`. The key
   MUST NOT be usable as, or published as, a mail key.
5. Self-signatures SHOULD be laid out as follows. Each is a version 4
   signature over SHA-512, made at the key's creation time, with no
   unhashed subpackets:

   | Signature | Hashed subpackets, in order |
   |---|---|
   | Positive certification (type 0x13) of the user ID | Signature creation time (critical); preferred symmetric algorithms AES-256, AES-128; issuer key ID; salt notation; preferred hash algorithms SHA-512, SHA-256; preferred compression algorithms uncompressed, ZLIB; primary user ID; key flags certify and sign (critical); features: version 1 SEIPD; issuer fingerprint. |
   | Subkey binding (type 0x18) | Signature creation time (critical); issuer key ID; salt notation; key flags encrypt communications and encrypt storage (critical); issuer fingerprint. |

   The salt notation is a non-human-readable notation named
   `salt@notations.openpgpjs.org` whose value is random octets as long as
   the salt RFC 9580 assigns the signature's hash algorithm (32 octets for
   SHA-512).
6. The private key is generated **without** a passphrase.
7. Exactly **one** device key exists per application installation. It is
   shared by all Accounts and sessions on that installation.

#### 14.2.2 Storage

1. The private key is serialised as an **unlocked binary** (unarmored)
   OpenPGP transferable secret key, then encoded as B64 for storage.
2. The B64 string MUST be stored only in the platform's secure credential
   store (for example, a hardware-backed key store or keychain). It MUST NOT
   be written to the general application database, logs or backups.
3. The serialised bytes are secret. In-memory copies SHOULD be zeroed when
   no longer needed.
4. On load, the client decodes the B64, imports the unlocked binary secret
   key, and derives the public key from it. The public key is never stored
   separately as a secret.

#### 14.2.3 Reuse and Regeneration

* If a device key is already in the secure store, the client MUST reuse it
  for every registration.
* If none exists (first run, or the secure store was cleared), the client
  MUST generate a new key, store it (§14.2.2), and use its public half for
  the registration in progress.
* A regenerated key makes notifications encrypted to the previous key
  undecryptable. Because registrations are repeated for every session on
  every process start (§14.3.3), the Service learns the new key at the next
  registration pass.

#### 14.2.4 Public-Key Export

For registration, the public key is exported as an **ASCII-armored** OpenPGP
public key block (`-----BEGIN PGP PUBLIC KEY BLOCK-----` …), without armor
headers, with the CRC-24 checksum line, and SHOULD end with the armor tail
line, with no line terminator after it.

### 14.3 Device Registration

#### 14.3.1 Inputs from the Platform

The host platform supplies a **device registration record**:

| Element | Type | Description |
|---|---|---|
| Device token | string | The Push Provider address of this installation. |
| Environment | enumeration | The Push Provider and build channel (§14.3.4). |
| Ping notification status | integer, OPTIONAL | Opaque platform-reported status of background "ping" delivery. Passed through unchanged. |
| Push notification status | integer, OPTIONAL | Opaque platform-reported status of user-visible notification permission. Passed through unchanged. |

The platform MAY update this record at any time, for example when the Push
Provider rotates the token or the user changes notification permissions.

#### 14.3.2 Request

`POST /core/v4/devices` (authenticated with the session being registered,
§4.2):

```json
{
  "DeviceToken": "<push provider token>",
  "Environment": <integer, §14.3.4>,
  "PublicKey": "<ASCII-armored device public key>",
  "PingNotificationStatus": <integer | null>,
  "PushNotificationStatus": <integer | null>
}
```

* Absent OPTIONAL statuses are sent as JSON `null`.
* `PublicKey` is always present in this profile. A null `PublicKey` would ask
  for unencrypted delivery, which this profile forbids.
* Success: HTTP 200 with `"Code": 1000`. The response body carries nothing
  else of significance.
* HTTP 400 with code 2001 ("Invalid input") and empty `Details` reports an
  unacceptable request. A device public key that does not meet §14.2.1 is
  one cause; the response does not say which field was refused.

A registration binds **(session UID, device token, device public key)** on
the Service. Every Account signed in on the device is registered separately,
under its own session.

#### 14.3.3 Registration Procedure

The client runs a long-lived background registration process. Its only state
is the **current registration record** and the **set of session UIDs already
registered** in this process lifetime. Both are held in memory only.

1. **Triggers.** The procedure runs one step whenever either of these
   happens:
   a. the platform supplies a new or changed registration record. The client
      then clears the registered-session set, because every session must be
      re-registered under the new token;
   b. the set of stored sessions changes (a session is added, rotated or
      replaced). Only sessions not yet in the registered set are processed.
2. **Candidate selection.** Candidates are stored sessions whose UID is not
   in the registered set **and** whose Account is fully signed in. A session
   that is still mid-login, still waiting for a second factor, or still
   waiting for key unlock MUST be skipped silently. It is picked up on a
   later trigger.
3. If there are no candidates, or no registration record has been supplied
   yet, the step ends.
4. For each candidate:
   a. obtain the device public key (§14.2.3);
   b. send the request in §14.3.2 with the candidate's session;
   c. on success, add the UID to the registered set.
5. **Error handling** (per step):

| Condition | Behaviour |
|---|---|
| Network failure (no HTTP response, or a transport error classed as network) | Wait until the OS reports connectivity, then wait a further **500 ms**, then retry the whole step. The delay prevents a tight loop when the connectivity probe succeeds but the endpoint keeps failing. |
| HTTP 403 with API error code **9100** (missing scopes) | The session is authenticated but not yet fully scoped, typically because a second factor is pending. Abandon the step **without** error. The scope upgrade later changes the stored session, which re-triggers registration. |
| Another in-memory user context already owns the Account (the session was rotated while the old context is alive) | Skip that session, log a warning, and continue with the others. |
| Device-key generation, storage or export fails | Fatal for the step. Report the error. |
| Any other API error | Fatal for the step. Report the error. |

   A reported error MUST name the UID of the session being registered when
   the step failed, so that the embedding application can attribute it to
   that session's Account. A step that fails before reaching a candidate
   (for example, when the stored sessions cannot be read) reports no
   session.

6. Because the registered set lives only in memory, every process start
   re-registers every signed-in session as soon as the platform supplies the
   registration record. This is REQUIRED behaviour. It keeps the Service's
   view of the token and key current.

#### 14.3.4 Environment Codes

| Value | Push Provider / channel |
|---|---|
| 4 | Android cloud messaging (the reference profile) |
| 6 | Apple push, production |
| 7 | Apple push, beta / pre-release |
| 14 | Apple push, production, alternate app target |
| 15 | Apple push, development, alternate app target |
| 16 | Apple push, development |

Other values MUST NOT be sent. On a local store, values outside this table
MUST be rejected as out of range.

#### 14.3.5 Unregistration

This profile defines no explicit unregistration request. A registration is
scoped to the session that created it, so revoking the session (§5.5.2) ends
delivery for that Account. On sign-out, a client SHOULD revoke the session.

### 14.4 Delivery and Decryption

#### 14.4.1 Push Envelope

The Push Provider delivers a data message carrying two string fields:

| Field | Description |
|---|---|
| `UID` | The session UID (§5.1.6) of the recipient Account's registered session. This is **not** the UserID. |
| `encryptedMessage` | An ASCII-armored OpenPGP message (`-----BEGIN PGP MESSAGE-----` …), encrypted to the device public key. |

The field names are case-sensitive, and their casing differs on purpose.
The envelope carries nothing else in the clear.

#### 14.4.2 Service-Side Encryption (informative)

The Service:

1. builds the notification object (§14.5) and serialises it as UTF-8 JSON;
2. encrypts the octets to the device public key registered for the target
   session, as a raw (literal-data) OpenPGP message, ASCII-armored;
3. adds **no** signature;
4. places the result, and the session UID, into the envelope.

#### 14.4.3 Client-Side Decryption

On receipt, the client MUST:

1. Load the device private key from the secure store (§14.2.2). If it is
   missing, fail with a cryptographic error. The client MUST NOT ask the
   Service for the notification's content.
2. Decrypt `encryptedMessage` (armored) with the device private key.
3. **Not** verify a signature. The notification is encrypted to a public key
   and carries no signer, so authenticity comes only from the channel and
   from the follow-up authenticated API calls (§14.7). Content from a
   notification MUST therefore be treated as **advisory**. It MUST NOT be
   stored as authoritative mailbox state.
4. Parse the plaintext as UTF-8 JSON. If parsing fails, report a
   deserialisation error.
5. Map `UID` to a locally stored session. That identifies which Account the
   notification belongs to. If no local session matches the UID, the client
   SHOULD discard the notification.
6. Run product-level parsing (§14.5).

Decryption needs no network access and no unlocked mailbox keys.

Failures in steps 1–4 MUST be logged without the plaintext, and the
notification MUST be dropped.

### 14.5 Notification Payloads

#### 14.5.1 Discriminated Union

The decrypted JSON is an adjacently tagged object:

```json
{ "type": "<kind>", "data": { ... } }
```

| `type` | Meaning |
|---|---|
| `email` | A new or changed mail message (§14.5.2). |
| `open_url` | An informational notice that references a web page. For example, the Service sends one when the Account signs in on a new device (§14.5.3). |

A client MUST reject an unknown `type` with a deserialisation error.

Within `data`, property names are **camelCase**, except inside the sender
object (§14.5.4), which uses **PascalCase**. Boolean-like fields use
**IntBool** (§2).

#### 14.5.2 `email` Payload

| Field | Type | Req. | Description |
|---|---|---|---|
| `title` | S | yes | Service-generated title text. |
| `subtitle` | S | yes | Service-generated subtitle text. |
| `body` | S | yes | The message **subject**. |
| `messageId` | S | yes | The Service message ID (§7.4). |
| `sender` | Sender | yes | §14.5.4. |
| `badge` | I | yes | Unread count. |
| `largeIcon`, `smallIcon` | S | yes | Constants `"large_icon"` and `"small_icon"`. Carry no data. |
| `sound`, `vibrate` | IntBool | no | Service hints. Default 0. |
| `action` | S | no | **Android profile only.** See below. |

**`action` values:**

| Value | Meaning |
|---|---|
| `message_created` | A new message arrived. |
| `message_touched` | Another device has already seen or handled the message (it corresponds to the *Touched* message flag, §7.4). It supersedes an earlier `message_created` for the same (Account, `messageId`). |
| *absent* | Treat as `message_created`. Non-Android profiles never send `action`. |
| *any other string* | Forward-compatible. The client MUST accept the payload and keep the raw value. |

#### 14.5.3 `open_url` Payload

| Field | Type | Req. | Description |
|---|---|---|---|
| `title` | S | yes | Title. |
| `subtitle` | S | yes | Subtitle. |
| `body` | S | yes | Notification text. |
| `url` | S | yes | Absolute URL to open when the user taps the notification. |
| `sender` | Sender | yes | §14.5.4. |
| `badge` | I | yes | Unread count. |
| `largeIcon`, `smallIcon` | S | yes | Constants. Carry no data. |
| `messageId` | S | yes | Correlation identifier. May be empty. Not a mail message reference. |
| `sound`, `vibrate` | IntBool | no | Service hints. Default 0. |

When the user taps the notification, the client SHOULD open `url` in an
in-application web view. The client SHOULD refuse to open URLs whose scheme is not `https`.

#### 14.5.4 Sender Object

```json
{ "Name": "<display name>", "Address": "<email>", "Group": "<contact group name or empty>" }
```

All three properties are REQUIRED strings and MAY be empty. They are
personal data. Clients MUST redact them in logs.

### 14.6 Notification Quick Actions

#### 14.6.1 Action Set

An `email` notification MAY offer these actions. Each targets the Service
message ID from the payload. When the action fires, the client may not know
any local identifier for the message.

| Action | Remote effect | Endpoint |
|---|---|---|
| Mark as read | Clear *Unread* | `PUT /mail/v4/messages/read` with `{"IDs": ["<messageId>"]}` |
| Move to Archive | Move to system label `6` | `PUT /mail/v4/messages/label` with `{"Action": 1, "IDs": ["<messageId>"], "LabelID": "6", "SpamAction": null}` |
| Move to Trash | Move to system label `3` | `PUT /mail/v4/messages/label` with `{"Action": 1, "IDs": ["<messageId>"], "LabelID": "3", "SpamAction": null}` |

Responses follow §8.7: `{"Code": 1001, "Responses": [{"ID", "Response": {"Code", "Error"}}], "UndoToken": …}`
for label, and `{"Responses": [...]}` for read. Quick actions never use undo
tokens.

#### 14.6.2 Execution Procedure

Inputs: the Account (resolved from `UID`), the action, and OPTIONALLY the
remaining background-execution time *T* that the operating system reports,
in milliseconds.

1. Resolve the Account's session. If the Account has no initialised session
   (for example, signed out), finish successfully without doing anything.
2. **Time budget.** If *T* is known, the request deadline is
   `min(T − 1 s, 30 s)`, floored at zero. The 30 s cap reflects the shortest
   background window that mobile operating systems guarantee for
   notification handlers. If *T* is unknown, the normal request timeout
   applies.
3. **Immediate remote attempt.** Send the request in §14.6.1 once, within
   the deadline, with transport-level retries (§4.5) **disabled**.
4. **Durable enqueue.** Whatever the result of step 3, record the action in
   the Account's persistent outgoing-action queue at the **highest**
   priority. The record holds:
   * the action and its target message ID;
   * a flag that says whether the remote request must still be sent. The
     flag is *true* if step 3 failed and *false* if it succeeded.
5. **Local application.** When the queued action is processed locally:
   * If the message already exists in the local store, apply the matching
     local mutation (mark read, or move to Archive or Trash) and record its
     inverse so that it can be reverted.
   * If the message is not in the local store, which is the usual case
     because the notification arrived before event sync, do nothing locally.
     The next event sync (§12.3) brings the server state, which already
     reflects the action.
6. **Deferred remote application.** When the queue runs its remote phase,
   it re-sends the request in §14.6.1 only if the flag is *true*. It then
   uses the queue's normal retry policy and no deadline.
7. **Revert.** If the queued action fails permanently, any local mutation
   from step 5 MUST be reverted.
8. **Rebase.** When server state for the message arrives later, the queued
   action needs no reconciliation of its own. Server state wins.

Queue records MUST be versioned. A record written by an earlier format that
lacks the remote-pending flag MUST be read with the flag set to *true*.

### 14.7 Notification-Originated Synchronisation

When an `email` notification is acted on, the client MUST resolve the
message from fresh server state, not cached state. Locally cached data may be
stale, or the message may not have been synced yet.

#### 14.7.1 Message Resolution

1. **Always fetch.** Request the message metadata by ID, even if a local copy
   exists:
   `GET /mail/v4/messages?ID[0]=<messageId>&Page=0`
   (array filters use indexed query parameters).
   Response: `{"Messages": [MessageMetadata], "Total": I, "Stale": B, ...}`.
2. If `Messages` is empty, fail with "message not found on server".
3. **Dependencies.** Before storing the message, fetch and store any
   referenced objects that are missing locally: labels and folders in
   `LabelIDs`, the owning Address, and the conversation.
4. **Store.** In one local transaction:
   a. decide whether the server copy may overwrite the local copy. If the
      message is a draft with unsaved local changes, and it has not been
      sent or scheduled in the meantime, the stored copy is kept as is.
      Otherwise the server copy is applied;
   b. upsert the message;
   c. re-apply ("rebase") every pending local action that touches this
      message, so that the stored state equals server state plus pending
      local intent.
5. Re-read the message from the local store and return it. It now carries
   the server update with the rebased local actions applied.

#### 14.7.2 Conversation Resolution

To resolve the conversation that holds the message, after a notification:

1. If the OS reports no connectivity, fail with a network error. A
   notification-originated open MUST NOT silently fall back to stale data.
2. Request `GET /mail/v4/conversations/{conversationId}`.
   Response: `{"Conversation": Conversation, "Messages": [MessageMetadata]}`.
3. If the request returns HTTP 422 with API code **20052** (conversation does
   not exist), the conversation has been deleted. This is not an error.
4. Fetch missing dependencies, as in §14.7.1 step 3, for the conversation
   and each message.
5. Store the conversation and its messages, and rebase pending local
   actions, in one transaction.
6. If the conversation no longer carries the label in whose context it was
   requested (normally Inbox), fail with an error.
7. If the conversation was resurfaced by a snooze reminder
   (`DisplaySnoozedReminder`), mark it as read in that label.

Message bodies are fetched and decrypted later, on demand, with the
Address key ring (§9.2). Neither the notification nor the device key ever
gives access to message bodies.

### 14.8 Relationship to Authentication

* **SRP is not used** to receive or decrypt notifications. The device key
  works without the user's password and without any SRP exchange.
* Registration (§14.3) and every follow-up request (§14.6, §14.7) need a
  session established through the normal login (§5.1–§5.4), including any
  second factor (§5.2). On a 401 they refresh the token as in §4.7.
* A session that is still waiting for its second factor has reduced scopes.
  Its registration requests fail with code 9100 and are deferred (§14.3.3).
* Mobile clients send `x-pm-appversion` as `<platform>-<product>@<semver>`.
  The `<platform>` token names the mobile operating system, for example
  `android`. The values listed in §4.2 apply only to desktop clients.
* The device registration request (§14.3.2) sends `x-pm-appversion` built
  from `PUSH_APP_PLATFORM`, `PUSH_APP_PRODUCT_TOKEN` and `PUSH_APP_VERSION`
  (§3.1), each one not configured taken from the header every other request
  sends. Every other request, including the follow-up requests of §14.6 and
  §14.7, keeps that header.

### 14.9 Error Summary

| Phase | Condition | Outcome |
|---|---|---|
| Registration | Network failure | Wait for connectivity, then 500 ms, then retry. |
| Registration | 403 / 9100 | Defer until the session's scopes change. |
| Registration | Duplicate in-memory context | Skip the session. |
| Registration | 400 / 2001 | The step fails and the error is reported. A device key that does not meet §14.2.1 is one cause. |
| Registration | Key failure / other API error | The step fails and the error is reported. |
| Decryption | Device key missing or unreadable | Cryptographic error. The notification is dropped. |
| Decryption | OpenPGP decryption fails | Cryptographic error. The notification is dropped. |
| Decryption | Plaintext is not valid JSON | Deserialisation error. The notification is dropped. |
| Parsing | Unknown `type` | Deserialisation error. The notification is dropped. |
| Parsing | Unknown `action` | Accepted. Raw value kept. |
| Quick action | Immediate attempt fails or times out | Queued for a deferred remote retry. |
| Quick action | Account has no session | Success, with no effect. |
| Resolve | Message not on server | "Not found". |
| Resolve | Conversation deleted (422 / 20052) | Not an error. |
| Resolve | Offline | Network error. No stale fallback. |

---

## 15. Mobile Calendar, Contacts and Event-Synchronisation Client Profile

This section specifies how a **Mobile Client** (a mobile mail application,
with the Android profile as the reference) keeps a local replica of the
user's contacts, consumes the per-domain change logs of the Service, reads
encrypted calendar events, and answers calendar invitations received by
mail. It is independent of the IMAP/SMTP Gateway in §10–§13 and complements
the push-notification profile in §14. It reuses the transport (§4), the
authentication and session model (§5), key unlocking (§6) and the data model
(§7) of this document.

### 15.1 Overview and Scope

The profile covers five functional areas:

| Area | Purpose | § |
|---|---|---|
| Domain-split event synchronisation | Incremental, per-domain change feeds for core account data, contacts and mail. | 15.3 |
| Contacts | Local replica of contacts, contact emails, contact groups and encrypted vCards; sending preferences; deletion. | 15.4 |
| Calendar data access | Calendar key unlocking, event payload encryption and decryption, key-packet upgrade. | 15.5 |
| Invitations, reminders and RSVP | Detecting calendar invitations and reminders in mail, resolving them against the Service event, and answering them. | 15.6 |
| Notes | Free-text notes attached to contacts and to calendar events. | 15.7 |

**Relationship to SRP.** No operation in this section performs an SRP
exchange. Every request uses a session established by the normal login
(§5.1–§5.4), including any second factor, and follows the token-refresh rules
of §4.7. SRP is needed only to obtain that session and the salted key
passphrase (§6.2) that unlocks the User key ring.

**Key material used.** Contacts are protected by the **User key ring**
(§6.3). Calendar data is protected by **calendar keys**, which are themselves
unlocked through **Address key rings** (§15.5.3). Invitation replies are
protected by the Address key ring of the receiving address and by the
recipient-preference machinery of §13.12.

### 15.2 Additional Terminology

| Term | Meaning |
|---|---|
| **Mobile Client** | The client software specified in this section. |
| **Domain** | A partition of Service state with its own change log: *core* (user, addresses, user settings), *contacts* (contacts and contact groups) and *mail* (labels, conversations, messages, mail settings). |
| **Event source** | One domain's change log, together with its locally persisted cursor (last applied event ID). |
| **Contact card** | One vCard 4.0 (RFC 6350) blob attached to a contact, in clear text, signed, encrypted, or encrypted and signed. |
| **Contact group** | A Label of type 2 (§7.3) used to group contact emails. |
| **Calendar** | A Service-side container of events. Each calendar has exactly one *member* entry for the current user, tied to one Address. |
| **Calendar key** | An OpenPGP key pair owned by a calendar. Its private half is locked with a random passphrase that is encrypted to the member's Address key ring. |
| **Session key** | The symmetric key that encrypts every encrypted payload of one calendar event. |
| **Key packet** | An OpenPGP public-key encrypted session-key packet (RFC 4880 §5.1), transported as B64 of its binary encoding. |
| **Event part** | One iCalendar (RFC 5545) fragment of a calendar event, stored with its own protection type (§15.5.1). |
| **Single edit** | An exception to a recurring event: a separate calendar event with the same `UID` and its own `RECURRENCE-ID`. |
| **Invitation** | A mail message whose attachment is an iCalendar object with `METHOD:REQUEST` or `METHOD:CANCEL`. |
| **Reminder** | A mail message generated by the Service for a calendar alarm, identified by headers (§15.6.1). |
| **RSVP** | The act of answering an invitation (accept, tentatively accept, decline). |

Unless stated otherwise, timestamps in this section are integer Unix seconds,
colours are `#RRGGBB` strings, and identifiers are opaque strings that MUST be
compared octet-for-octet.

### 15.3 Domain-Split Event Synchronisation

#### 15.3.1 Event Sources and Endpoints

In this profile each domain has its own change log. The Mobile Client MUST
keep one independent cursor per domain.

| Domain | Latest-ID endpoint | Event endpoint | Depends on |
|---|---|---|---|
| core | `GET /core/v6/events/latest` | `GET /core/v6/events/{id}` | — |
| contacts | `GET /contacts/v6/events/latest` | `GET /contacts/v6/events/{id}` | core |
| mail | `GET /mail/v6/events/latest` | `GET /mail/v6/events/{id}` | core |

The latest-ID endpoints return:

```json
{ "Code": 1000, "EventID": "<event id>" }
```

#### 15.3.2 Event Envelope

Every event endpoint returns one JSON object. Its control fields are common to
all domains:

| Field | Type | Meaning |
|---|---|---|
| `EventID` | S | The cursor to persist after this event has been applied. |
| `More` | boolean | `true` if further events are immediately available and belong to the same logical change. |
| `Refresh` | boolean | `true` if the local replica of this domain MUST be rebuilt (§15.3.6). |

For compatibility with the unified change log (§15.3.10), a receiver MUST
also accept `More` and `Refresh` as integers. A non-zero integer means
`true`. A boolean `true` for `Refresh` is equivalent to the integer 255.

Domain payload fields are arrays of **change references**. A change reference
carries only an identifier and an action. It carries no object state: the
Mobile Client fetches the current state itself (§15.3.7, §15.3.8).

```json
{ "ID": "<object id>", "Action": <0|1|2|3> }
```

`Action` uses the codes of Appendix C.3: 0 = delete, 1 = create, 2 = update,
3 = update flags. Each payload field is optional and MAY be `null`.

| Domain | Payload fields |
|---|---|
| core | `Users`, `Addresses`, `UserSettings` |
| contacts | `Contacts`, `Labels` (contact groups) |
| mail | `Labels`, `Conversations`, `Messages`, `MailSettings`, `IncomingDefaults`, `Filters`, `IncomingForwardings`, `OutgoingForwardings` |

#### 15.3.3 Initialisation

For each event source, in dependency order (§15.3.4):

1. Load the persisted cursor.
2. If there is none, call the domain's latest-ID endpoint and persist the
   returned `EventID` as the cursor.

Initialisation does not download state. The initial replica of each domain
MUST be built by that domain's full synchronisation (for contacts, §15.4.3).
Event processing then applies only changes made after the cursor was taken.

#### 15.3.4 Polling Algorithm

A poll runs every registered event source once, **sequentially**, in an order
that satisfies the dependency column of §15.3.1 (a topological order). Sources
MUST NOT be polled in parallel. Dependencies MUST be acyclic; a configuration
with a cycle MUST be rejected. The order is stable as long as the set of
sources does not change. When polls happen is decided by the host application
(for example on foreground, on a timer, or after a push notification).

For one source:

1. Load the cursor *c*. If none exists, the poll fails.
2. Set *n* = 0 and *more* = true.
3. While *n* < 50 **or** *more*:
   1. `GET <event endpoint>/{c}`.
   2. If the returned `EventID` equals *c*, there are no new events. Stop
      successfully.
   3. Set *more* = the event's `More`.
   4. If `Refresh` is true, run the refresh procedure of every subscriber of
      this source (§15.3.6). Otherwise, apply the event (§15.3.5).
   5. Persist the returned `EventID` as the new cursor *c*. If persisting
      fails, the poll fails.
   6. *n* = *n* + 1.

A chain of events marked `More` MUST be followed to its end even if this
exceeds the cap of 50. A failure in any step aborts the poll of this source
and all later sources. The cursor is never advanced past an event that was
not fully applied.

#### 15.3.5 Applying an Event

1. Decode the envelope into the domain's typed payload. A decoding failure
   aborts the poll.
2. Create an empty **per-event fetch cache**. All subscribers of the source
   share it, so an object fetched by one subscriber is not fetched again by
   another. It is discarded after the event.
3. Deliver the event to each subscriber in registration order. When a
   subscriber fails:
   * If the error is **retryable**, retry that subscriber, up to **3**
     attempts in total.
   * Otherwise, or after the third attempt, abort the poll.

An error is retryable if it is:

* a network failure (no HTTP response, connection error, timeout or
  redirect failure);
* a server failure (HTTP 429, or any HTTP status ≥ 500);
* an authentication failure (HTTP 401 or 403);
* a timeout while acquiring the local database.

Non-retryable failures SHOULD be reported to the issue-reporting facility,
without personal data. Retryable failures and provider network failures
SHOULD NOT be reported.

Each subscriber MUST apply all local changes for one event in **one local
transaction**. After applying it, the subscriber MUST replay ("rebase") any
pending, not-yet-acknowledged local actions on top of the new state, so that
optimistic local edits (for example the deletion of §15.4.8) stay visible.

#### 15.3.6 Refresh

A refresh rebuilds the domain's replica from the Service. It runs for every
subscriber of the source, with the same retry rules as §15.3.5. A refresh MAY
also be triggered locally without an event; it then runs for every source in
dependency order.

* **core**: concurrently fetch all addresses (`GET /core/v4/addresses`), the
  user (`GET /core/v4/users`) and the user settings
  (`GET /core/v4/settings`). In one transaction, delete every local address
  whose ID is not in the remote list, then upsert every remote address, the
  user and the settings.
* **contacts**: run the full contact synchronisation of §15.4.3, including
  contact groups. Delete every local contact group whose ID is not in the
  remote list.
* **mail**: the mail refresh of §16.7.3.

#### 15.3.7 Core Domain Processing

1. **Fetch phase.** Run the following requests concurrently:
   * if `Users` is non-empty: `GET /core/v4/users`;
   * if `UserSettings` is non-empty: `GET /core/v4/settings`;
   * for every `Addresses` entry whose action is not delete:
     `GET /core/v4/addresses/{ID}`. HTTP 422 with code **2501** (does not
     exist) means the address is gone. It is skipped, not an error.

   Wait for all requests. If any failed, fail with the first error, after
   caching every success.
2. **Apply phase.** In one transaction:
   * `Users` present: replace the local user record. Invalidate every cached
     unlocked key ring, because keys may have changed.
   * `UserSettings` present: replace the local user settings.
   * For every `Addresses` entry: delete → remove the local address;
     create/update/update-flags → upsert the fetched address. Invalidate
     every cached unlocked key ring.

#### 15.3.8 Contacts Domain Processing

1. **Fetch phase.** Run the following requests concurrently:
   * for every `Contacts` entry whose action is neither delete nor
     update-flags, and which is not already in the per-event cache:
     `GET /contacts/v4/contacts/{ID}` (full contact, §15.4.2). HTTP 422 with
     code **2501** means the contact no longer exists. It is skipped with a
     warning, not an error.
   * for the `Labels` entries whose action is not delete: fetch the contact
     groups with `POST /core/v4/labels/by-ids`, in chunks of at most **50**
     IDs per request.

   If any request failed, fail with the first error.
2. **Apply phase.** In one transaction, **contact groups first**, then
   contacts:
   * Contact group: delete → remove the local group and its links;
     create, update or update-flags → upsert the fetched group. A missing
     fetched group is logged and skipped.
   * Contact: delete → remove the local contact with its emails, cards and
     group links; create or update → upsert the full contact (§15.4.3,
     *Upsert rule*); update-flags → no effect.
3. Rebase pending local contact actions (§15.3.5).

#### 15.3.9 Mail Domain Envelope (informative)

The mail domain payload has the same reference shape. Its processing (label,
conversation and message replicas) is specified in §16.7.2.

#### 15.3.10 Unified Change Log (Legacy Mode)

A Mobile Client MAY instead consume the unified change log of §8.5
(`GET /core/v4/events/{id}`). In that mode:

* `More` is an IntBool and `Refresh` an integer bitmask:

  | `Refresh` | Meaning | Action |
  |---|---|---|
  | 0 | None | — |
  | 1 | Mail | Rebuild the mail replica. |
  | 2 | Contacts | Rebuild the contacts replica (§15.3.6, *contacts*). |
  | 255 | Everything | Rebuild addresses, user, user settings, contact groups and contacts. |
  | other | Unknown | Log and ignore. |

* `Contacts` entries carry the **full** contact (`{ID, Action, Contact}`),
  including emails and cards. They are applied as in §15.3.8 step 2 without a
  fetch.
* `ContactEmails` entries (`{ID, Action, ContactEmail}`) MUST be ignored,
  because the corresponding contact entry already carries the complete
  state.
* `User`, `UserSettings`, `UsedSpace`, `ProductUsedSpace`, `Addresses` and
  `Labels` carry full objects and are applied directly.

### 15.4 Contacts

#### 15.4.1 Data Model

**Contact (basic)**, as returned by list endpoints:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `Name` | S | Display name. |
| `UID` | S | The vCard `UID`. |
| `Size` | I | Octets. |
| `CreateTime` | I | |
| `ModifyTime` | I | |
| `LabelIDs` | []S | Contact groups of the contact. |

**Contact (full)** adds:

| Field | Type | Notes |
|---|---|---|
| `Cards` | []Card | §15.4.5. |
| `ContactEmails` | []ContactEmail | |

**ContactEmail**:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `ContactID` | S | Owning contact. |
| `Email` | S | As entered. |
| `CanonicalEmail` | S | Canonical form (§15.4.10). |
| `Name` | S | May be empty. |
| `Type` | []S | vCard `TYPE` values of the `EMAIL` property. |
| `Defaults` | I | 0 = custom sending preferences, 1 = default preferences. |
| *`PROP_HOSTED_FLAG`* | B | 1 if the address is hosted by the Service. The property name is a deployment constant (§3.1). |
| `LabelIDs` | []S | Contact groups of this email. |
| `LastUsedTime` | I | Last time the user sent to this address. |
| `Order` | I | Display order within the contact. |

**Card**:

| Field | Type | Notes |
|---|---|---|
| `Type` | I | 0 = clear text, 1 = encrypted, 2 = signed, 3 = encrypted and signed. |
| `Data` | S | vCard text (types 0, 2) or an armored OpenPGP message (types 1, 3). |
| `Signature` | S or null | Armored detached signature (types 2, 3). |

**Contact group** (a Label of type 2):

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `Name` | S | |
| `Color` | S | |
| `Display` | B | `null` is read as 0. |
| `Order` | I | Absent is read as 0. |
| `Sticky` | B | `null` is read as 0. |

A contact group has no parent and no path; where a path is required, the
group's name serves as its path.

#### 15.4.2 Endpoints

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/contacts/v4/contacts` | Query: `Page`, `PageSize`, optional `LabelID` | `{"Contacts":[Contact (basic)], "Total": I}` |
| GET | `/contacts/v4/contacts/emails` | Query: `Page`, `PageSize`, optional `Email`, optional `LabelID` | `{"ContactEmails":[ContactEmail], "Total": I}` |
| GET | `/contacts/v4/contacts/{id}` | — | `{"Contact": Contact (full)}` |
| PUT | `/contacts/v4/contacts/delete` | `{"IDs":[S]}` | `{"Code":1001, "Responses":[{"ID": S, "Response": {"Code": I, ...}}]}` |
| GET | `/core/v4/labels?Type=2` | — | `{"Labels": [Contact group]}` |
| POST | `/core/v4/labels/by-ids` | `{"LabelIDs":[S]}` | `{"Labels": [Contact group]}` |
| POST | `/core/v4/labels` | `{"Type": 2, "Name": S, "Color": S}` | `{"Label": Contact group}` |
| PUT | `/core/v4/labels/{id}` | `{"Name": S, "Color": S}` | `{"Label": Contact group}` |
| DELETE | `/core/v4/labels/{id}` | — | `{"Code": 1000}` |
| GET | `/contacts/v6/events/latest` | — | §15.3.1 |
| GET | `/contacts/v6/events/{id}` | — | §15.3.2 |

* The default `PageSize` is **200**. Full synchronisation uses **1000**.
* A `Labels` value MAY be either a JSON array or a JSON object whose values
  are contact groups (keyed by ID). A receiver MUST accept both.
* These are the paths this profile uses. The shorter paths of §8.12 are used
  by the Gateway.

#### 15.4.3 Full Synchronisation

Full synchronisation builds the contact replica **without cards**. Cards are
fetched on demand (§15.4.4).

1. Run concurrently:
   * all contacts: paginated `GET /contacts/v4/contacts`;
   * all contact emails: paginated `GET /contacts/v4/contacts/emails`;
   * if groups are included: `GET /core/v4/labels?Type=2`.
2. **Pagination.** Request page 0 with page size *s*. Let *T* = `Total`. If
   *T* > *s*, request pages 1 … ⌈(*T* − *s*) / *s*⌉ **in parallel**.
   Concatenate the items in page order. Any page failure fails the whole
   synchronisation.
3. **Store**, in one transaction:
   1. Upsert every fetched contact group.
   2. Delete **all** local contacts, contact emails, cards and
      email-to-group links.
   3. Insert every contact and link it to its `LabelIDs`.
   4. Insert every contact email, bound to the local contact whose ID equals
      its `ContactID`. A contact email with no `ContactID`, or whose contact
      was not fetched, MUST be dropped and logged. Link each stored email to
      its `LabelIDs`.

The contact-group list MUST be stored before the contacts that reference it.
References to unknown groups are ignored.

**Upsert rule** (event application and on-demand fetch). When a full contact
is stored:

1. Match an existing record by contact `ID`. Keep its local identity.
2. Replace its group links with `LabelIDs`.
3. Upsert every contact email. Delete the contact's local emails that are
   not in the new list.
4. Delete all of the contact's local cards, then insert the new cards.

#### 15.4.4 On-Demand Card Retrieval

When the full details of a contact are requested:

1. If at least one card is stored for the contact, use the stored cards.
2. Otherwise, `GET /contacts/v4/contacts/{id}` and store the result with the
   Upsert rule.

A client MAY force a re-fetch. A contact create or update event replaces the
stored cards through the Upsert rule (§15.3.8), so the cache does not go
stale.

#### 15.4.5 Contact-Card Cryptographic Lifecycle

**Keys.** Decryption keys are every unlocked key of the User key ring.
Verification keys are the public halves of the same keys.

**Reading a card:**

| `Type` | Procedure | Signature information |
|---|---|---|
| 0 | `Data` is the vCard text. | none |
| 1 | Decrypt `Data` (armored) with the decryption keys. | none |
| 2 | Normalise `Data` (below), then verify `Signature` (armored, detached) over the normalised text with the verification keys. On success the card text is the **original** `Data`. | creation time of the verified signature |
| 3 | Decrypt `Data` with the decryption keys and verify `Signature` as a detached signature over the **plaintext**, in one operation. Verification failure is a card failure. | creation time of the verified signature |

A type-2 or type-3 card without a `Signature` is a card failure.

**Normalisation for signed cards.** Split the text on LF (0x0A). Remove the
trailing whitespace (including CR) from every line. Re-join with LF. This
accepts legacy cards whose signatures were computed over trimmed lines.

**Producing a card.** A client that creates or edits contacts MUST produce
cards as follows, using the **primary** User key:

* *Signed card (type 2).* Normalise the vCard text as above and compute an
  armored detached signature over it. `Data` is the vCard text.
* *Encrypted and signed card (type 3).* Encrypt the vCard text as UTF-8 text
  to the primary User key and sign it with the same key, producing an armored
  message and an armored detached signature over the plaintext, in one
  operation.

Conventionally, identity and crypto-preference properties (`FN`, `UID`,
`EMAIL`, `KEY`, `X-PM-*`) live in the signed card, and private properties
(`TEL`, `ADR`, `NOTE`, `BDAY` and so on) live in the encrypted and signed card.
A receiver MUST NOT rely on this split and MUST apply §15.4.6.

#### 15.4.6 vCard Parsing and Merging

1. Decode each card's text as UTF-8; replace invalid sequences.
2. Parse every vCard 4.0 object in the text. One card MAY hold several.
3. Merge all parsed vCards of the contact, across all cards, into one:
   * **Multi-instance property families**: `ADR`, `CALADRURI`, `CALURI`,
     `CATEGORIES`, `CLIENTPIDMAP`, `EMAIL`, `FBURL`, `FN`, `GEO`, `IMPP`,
     `KEY`, `LANG`, `LOGO`, `MEMBER`, `NICKNAME`, `NOTE`, `ORG`, `PHOTO`,
     `RELATED`, `ROLE`, `SOUND`, `SOURCE`, `TEL`, `TITLE`, `TZ`, `URL`,
     `XML`, and extended (`X-`) properties. Each family is taken from the
     **one** vCard that carries it. If two vCards both carry instances of
     the same family, the merge fails.
   * **Single-instance properties**: `ANNIVERSARY`, `BDAY`, `GENDER`,
     `KIND`, `N`, `PRODID`, `REV`, `UID`. The first vCard (in card order)
     that carries the property wins.
4. If no vCard was parsed, the merge fails.

**Failure handling.** If any card fails (§15.4.5) or the merge fails, the
merged vCard MUST be treated as unavailable: only the contact's basic fields
(§15.4.1) and stored ContactEmails remain usable, and no partial vCard data
may be used.

#### 15.4.7 Pinned Keys and Sending Preferences

The rules of §7.6 and §13.12 apply, with these precisions for this profile:

1. Only the **signed** card (type 2) is consulted. It is verified with the
   User key ring and an empty decryption-key set. Exactly the first vCard in
   it is parsed.
2. The `EMAIL` property is matched **case-insensitively**. The matching
   property MUST have a group prefix. Otherwise, there are no preferences.
3. `KEY` values in that group: the B64 data is everything after the **last**
   comma, decoded and imported as a binary public key. Keys that fail to
   decode or import are skipped and logged.
4. Pinned keys are ordered by `PREF` ascending. A missing or invalid `PREF`
   sorts last.
5. `X-PM-ENCRYPT`, `X-PM-ENCRYPT-UNTRUSTED` and `X-PM-SIGN` are parsed
   case-insensitively as `true` / `false`. Other values leave the
   preference unset. `X-PM-SCHEME` and `X-PM-MIMETYPE` values that are not
   recognised leave their preference unset.

#### 15.4.8 Contact Deletion

Deletion is optimistic and queued:

1. **Local apply.** Mark the selected contacts as deleted; contacts marked
   deleted are excluded from every local query. Record the remote IDs of the
   selection.
2. **Remote apply.** `PUT /contacts/v4/contacts/delete` with
   `{"IDs": [...]}`. Every entry of `Responses` whose `Response.Code` is not
   1000 is a failure for that ID.
3. If any ID failed, keep only the failed contacts in the pending action and
   report the action as failed. The queue MAY retry it.
4. **Revert.** If the action is abandoned, clear the deleted mark of the
   contacts that remain in it.
5. **Completion.** The local record is removed when the delete event arrives
   (§15.3.8). Until then, a rebase re-applies the deleted mark (§15.3.5).

#### 15.4.9 Contact Groups

* Contact groups are Labels of type 2, managed through the label endpoints
  of §15.4.2. Creating one MUST send `"Type": 2`.
* Membership is recorded per contact (contact `LabelIDs`) and per contact
  email (email `LabelIDs`). The **email** membership defines the addresses
  that belong to a group.
* The members of a group are the emails carrying its ID whose contacts are
  not marked deleted, ordered by email `Order`.
* A group that has not yet been created on the Service (no Service ID) MUST
  NOT be referenced in requests.

#### 15.4.10 Email Canonicalisation

Canonicalisation turns equivalent address spellings into one key. The scheme
is chosen from the lower-cased domain:

| Scheme | Domains | Local-part transformation |
|---|---|---|
| Service | `SERVICE_MAIL_DOMAINS` (§3.1) | Drop everything from the first `+`; remove every `.`, `-` and `_`; lower-case. |
| Dot-insensitive | `gmail.com`, `googlemail.com`, `google.com` | Drop everything from the first `+`; remove every `.`; lower-case. |
| Plus-alias | `hotmail.com`, `hotmail.co.uk`, `hotmail.fr`, `outlook.com`, `yandex.ru`, `mail.ru` | Drop everything from the first `+`; lower-case. |
| Default | all others | Lower-case the whole address. |

The domain is always lower-cased.

### 15.5 Calendar Data Access

This section and §15.6 describe the read and RSVP subset used by the Mobile
Client. The complete calendar profile, including every write operation, is
specified in §19.

#### 15.5.1 Data Model

**Calendar bootstrap** (`GET /calendar/v1/{calendarID}/bootstrap`):

```json
{
  "Code": 1000,
  "Keys": [
    { "ID": "<key id>", "PrivateKey": "<armored, locked>", "Flags": 3 }
  ],
  "Passphrase": {
    "MemberPassphrases": [
      { "MemberID": "<member id>",
        "Passphrase": "<armored OpenPGP message>",
        "Signature": "<armored detached signature>" }
    ]
  },
  "Members": [
    { "ID": "<member id>", "Name": "<calendar name>",
      "Color": "#RRGGBB", "AddressID": "<address id>" }
  ]
}
```

* `Keys[].Flags`: 0 = inactive, 1 = active, 3 = active and primary.
* `Members` always holds **exactly one** entry, the current user's
  membership. A receiver MUST treat any other length as malformed.

**Calendar event**:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | Service event ID. |
| `CalendarID` | S | |
| `AddressID` | S or null | Set when the event was encrypted to an address (invitations between Service users). |
| `SharedEvents` | []Part | Parts visible to every participant. |
| `CalendarEvents` | []Part | Parts private to this calendar (for example `STATUS`). |
| `AttendeesEvents` | []Part | Zero or one part listing the attendees. |
| `Attendees` | []Attendee | Per-attendee status, keyed by token. |
| `SharedKeyPacket` | S or null | Session key encrypted to the calendar key (B64). |
| `AddressKeyPacket` | S or null | Session key encrypted to an Address key (B64). |
| `Notifications` | []Notification or null | Personal alarms. `null` means "use the calendar defaults". |
| `Color` | S or null | Personal colour override. |
| *`PROP_INTERNAL_INVITE_FLAG`* | B | 1 if this is an invitation between two Service users. The property name is a deployment constant (§3.1). |
| `StartTime`, `EndTime` | I | Informative. |
| `FullDay` | B | Informative. |
| `RecurrenceID` | I or null | Informative. |

**Part**:

| Field | Type | Notes |
|---|---|---|
| `Type` | I | 0 = clear text, 1 = encrypted, 2 = signed, 3 = encrypted and signed. |
| `Data` | S | Clear types: iCalendar text (`BEGIN:VCALENDAR` …). Encrypted types: B64 of an OpenPGP symmetrically encrypted data packet, **without** key packets. |
| `Signature` | S or null | Armored detached signature over the iCalendar plaintext. |
| `Author` | S | Email address of the part's author. |

Each part decodes to a `VCALENDAR` containing **exactly one** `VEVENT`. A part
with more than one is malformed. A part with none is malformed.

**Attendee**: `ID S`, `Token S`, `Status I`. Status codes: 0 = unanswered,
1 = maybe, 2 = no, 3 = yes.

**Notification**: `Type I` (0 = email, 1 = push), `Trigger S` (an ISO 8601 /
RFC 5545 duration relative to the start, for example `-PT15M`). Two
notifications are equal if their types are equal and their triggers are equal
field by field.

**Typical part layout (informative).**

| List | Type | Typical properties |
|---|---|---|
| `SharedEvents` | 2 | `UID`, `DTSTAMP`, `DTSTART`, `DTEND`, `RRULE`, `RECURRENCE-ID`, `SEQUENCE`, `ORGANIZER` |
| `SharedEvents` | 3 | `SUMMARY`, `LOCATION`, `DESCRIPTION` |
| `CalendarEvents` | 2 / 3 | `STATUS`, calendar-private data |
| `AttendeesEvents` | 3 | `ATTENDEE` properties, each with an `X-PM-TOKEN` parameter |

#### 15.5.2 Endpoints

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/calendar/v1/{calendarID}/bootstrap` | — | Calendar bootstrap (§15.5.1) |
| GET | `/calendar/v1/{calendarID}/events/{eventID}` | — | `{"Code":1000, "Event": Calendar event}` |
| GET | `/calendar/v1/events` | Query: `UID`, `Page=0`, `PageSize=100`, `CalendarType=0`, optional `RecurrenceID` (Unix seconds) | `{"Code":1000, "Events": [Calendar event]}` |
| GET | `/calendar/v1/vtimezones` | Query: `Timezones[]` repeated, 1 to 10 values | `{"Code":1000, "Timezones": {"<tzid>": "BEGIN:VTIMEZONE…"}}` |
| PUT | `/calendar/v1/{calendarID}/events/{eventID}/upgrade` | `{"SharedKeyPacket": S}` | `{"Code":1000}` |
| PUT | `/calendar/v1/{calendarID}/events/{eventID}/attendees/{attendeeID}` | `{"Status": I, "UpdateTime": I, "Comment": null}` | `{"Code":1000}` |
| PUT | `/calendar/v1/{calendarID}/events/{eventID}/personal` | §15.5.2.1 | `{"Code":1000}` |

**Lookup by UID.** When `RecurrenceID` is omitted and the event recurs, the
response holds the parent event **first**, followed by all of its single
edits. When `RecurrenceID` is given, only the matching occurrence is
returned. An empty list means the event is not in the user's calendars.

**Time-zone lookup.** The request MUST name at least one and at most ten
zones. A request with no zones MUST NOT be sent.

##### 15.5.2.1 Personal-Part Update Body

| Field | Presence | Meaning |
|---|---|---|
| `Color` | Always | The colour to store. `null` clears the override. The field MUST be present even when unchanged, so a client that does not intend to change the colour MUST echo the event's current `Color`. |
| `Notifications` | Optional | Absent = leave the alarms unchanged; array = replace them (an empty array removes every alarm); `null` = reset to the calendar defaults. |

#### 15.5.3 Calendar Key Lifecycle

**Unlocking a calendar key:**

1. From the bootstrap, select the key with `Flags` = 3 (active and primary).
   If there is none, fail.
2. Select the `MemberPassphrases` entry whose `MemberID` equals
   `Members[0].ID`. If there is none, fail.
3. Unlock the Address key ring of `Members[0].AddressID` (§6.3).
4. Decrypt `Passphrase` (armored) with that Address key ring. In the same
   operation, verify `Signature` as a detached signature over the decrypted
   passphrase, with the same Address key ring. Both decryption and
   verification MUST succeed.
5. Import `PrivateKey` (armored) with the decrypted passphrase octets.
   Derive its public key.

**Creating a calendar key** (when a client sets up a calendar):

1. Generate an OpenPGP key with user ID `Calendar key <Calendar key>` and the
   library's default algorithm.
2. Generate 32 random octets from a CSPRNG. The passphrase is their B64
   encoding (44 ASCII characters).
3. Export the private key armored and locked with that passphrase.
4. Sign the passphrase as UTF-8 text with the Address key, producing an
   armored detached signature.
5. Encrypt the passphrase as UTF-8 text to the Address key, armored.
6. The private key, the encrypted passphrase and the signature form the
   calendar's key and member-passphrase entries.

The passphrase and the unlocked key MUST be wiped from memory after use.

#### 15.5.4 Event Payload Encryption and Decryption

An event's encrypted parts all share one session key. That session key is
wrapped in **exactly one** of two key packets:

| Key packet | Wrapped to | Used for |
|---|---|---|
| `SharedKeyPacket` | The calendar's public key. | Normal events. |
| `AddressKeyPacket` | The primary key of an Address of the attendee. | Invitations between Service users, encrypted by the organizer before the attendee has answered. |

**Decryption:**

1. Pick the address keys *A*: the Address key ring of the event's
   `AddressID` if present; otherwise the Address key ring of the calendar
   member's address.
2. If `AddressKeyPacket` is present, B64-decode it and decrypt the session
   key with *A*.
3. Otherwise, if `SharedKeyPacket` is present, B64-decode it and decrypt the
   session key with the unlocked calendar key (§15.5.3).
4. Otherwise, fail: both key packets are missing.
5. For each part:
   * Types 0 and 2: `Data` is the iCalendar text.
   * Types 1 and 3: B64-decode `Data` and decrypt it as a symmetrically
     encrypted data packet with the session key.

**Signature policy.** A decryptor MAY verify part signatures against *A*.
The reference profile does **not** verify them when reading events. The
reasoning is that the session key is wrapped only to keys that the user
holds, so a third party cannot produce a part that decrypts. Implementations
that verify MUST treat a failure as an error for that part. The calendar-key
passphrase signature (§15.5.3 step 4) MUST always be verified.

**Encryption** (when a client writes an event):

1. Choose the mode:
   * *calendar mode*: the wrap key is the calendar public key, and the
     output fills `SharedKeyPacket`;
   * *address mode*: the wrap key is the primary key of the address, and
     the output fills `AddressKeyPacket`.

   In both modes the **signing key** is the primary key of the event's
   Address key ring.
2. Generate one session key (AES-256) for the event.
3. For each part to encrypt:
   1. Compute a binary-mode detached signature over the iCalendar
      plaintext octets with the signing key, armored. This is the part's
      `Signature`.
   2. Encrypt the plaintext with the session key. Keep **only** the
      symmetrically encrypted data packet. B64-encode it. This is the part's
      `Data`.
4. Encrypt the session key to the wrap key, producing a key packet.
   B64-encode it into the field chosen by the mode. The other field is
   `null`.

#### 15.5.5 Key-Packet Upgrade

An event that carries an `AddressKeyPacket` becomes unreadable once the
address key is rotated away. The Mobile Client MUST therefore move it to the
calendar key the first time the user answers it (§15.6.14):

1. Decrypt the session key from `AddressKeyPacket` with *A* (§15.5.4 step 1).
2. Encrypt that same session key to the calendar public key.
3. `PUT /calendar/v1/{calendarID}/events/{eventID}/upgrade` with
   `{"SharedKeyPacket": "<B64>"}`.
4. Locally set `AddressKeyPacket` = null and `SharedKeyPacket` = the new
   value, so that later operations in the same session use the new packet.

The encrypted parts are not re-encrypted. Only the wrapping of the session
key changes.

#### 15.5.6 Event Materialisation

To materialise an event, decrypt every `SharedEvents` part, then every
`CalendarEvents` part, in that order. Merge them into one `VEVENT`. For each
of `DESCRIPTION`, `DTEND`, `DTSTAMP`, `DTSTART`, `LOCATION`, `ORGANIZER`,
`RRULE`, `SEQUENCE`, `STATUS` and `SUMMARY`, the **first** part that carries
the property wins.

`AttendeesEvents` parts are decoded separately (§15.6.6).

iCalendar input from third parties is often not fully RFC-compliant. Parser
and validator diagnostics MUST be logged at debug level and MUST NOT by
themselves cause a failure, as long as a `VEVENT` could be recovered.

#### 15.5.7 Bootstrap Caching

Calendar bootstraps SHOULD be cached per calendar ID for the lifetime of the
session, because unlocking a calendar key needs one. A cache without event
invalidation serves a rotated calendar key until the application restarts.
Implementations SHOULD invalidate the cache when they observe a calendar-key
change.

### 15.6 Invitations, Reminders and RSVP

#### 15.6.1 Identification

The Mobile Client decides whether a decrypted mail message carries a calendar
item. It checks the message's address first, then the message itself:

1. If the receiving address is not known locally, stop. If it has the
   **bring-your-own-email** flag (Address `Flags` bit 6, value 64), stop:
   such messages are not processed for calendar items.
2. **Reminder.** If the parsed headers contain all three of
   `X-Pm-Calendar-Calendarid`, `X-Pm-Calendar-Eventid` and
   `X-Pm-Calendar-Intent`, and the intent equals `reminder`, the item is a
   **reminder** for (calendar ID, event ID). Any other intent value is not a
   reminder.
3. **Invitation.** Otherwise, take the first attachment whose MIME type is
   `text/calendar`. Download and decrypt it. Then parse it:
   * A missing `METHOD`, or a method other than `REQUEST` or `CANCEL`, means
     "not an invitation". This is not an error.
   * Take the **first** `VEVENT`; ignore any others. If there is none, fail.
   * Its `UID` is REQUIRED. Otherwise, fail.
   * Its optional `RECURRENCE-ID` is converted to Unix seconds.

   The item is an **invitation** identified by (`UID`, recurrence ID), with
   its method and parsed `VEVENT`.
4. Otherwise, the message has no calendar item.

#### 15.6.2 Retrieval Pipeline

```
 ┌──────────┐   ┌───────────┐   ┌──────────┐   ┌──────────────┐
 │ Fetch    │──▶│ Decrypt   │──▶│ Inflate  │──▶│ Extract      │
 │ (API)    │   │ (keys)    │   │ (merge)  │   │ (state)      │
 └──────────┘   └───────────┘   └──────────┘   └──────────────┘
```

**Fetch.**

* Invitation: `GET /calendar/v1/events?UID=…[&RecurrenceID=…]`. If the
  list is empty, the result is *event missing* (the event may have been
  deleted, or automatic import of invitations may be off). Otherwise the
  first entry is the event and the rest are its single edits.
* Reminder: `GET /calendar/v1/{calendarID}/events/{eventID}`. Single edits
  are not fetched.
* If an event was found, obtain its calendar's bootstrap (§15.5.7).
* A network failure during fetch becomes the result *network failure*. It is
  not an error, and the pipeline continues (§15.6.3). Any other API error is
  an error.

**Decrypt.** Unlock the Address key ring of the calendar member's address
and, if the event has an `AddressID`, the Address key ring of that address.
Unlock the calendar key. Build the session-key decryptor (§15.5.4).

**Inflate.** Materialise the event (§15.5.6).

**Extract.** Derive the state needed to answer (§15.6.4–§15.6.10).

#### 15.6.3 Offline and Missing-Event Degradation

| Item | Event fetched | Behaviour |
|---|---|---|
| Invitation | yes | Use the Service event (merged parts) for state, and the invitation attachment for comparison. |
| Invitation | no (*event missing* or *network failure*) | Only the attachment is available. There is no calendar, no attendee status and no attendee IDs. Recency is *unknown* with the reason. The item cannot be answered. |
| Reminder | yes | Use the Service event. |
| Reminder | no | Nothing further is derived. The headers alone carry no event data. |

#### 15.6.4 Summary

The *summary* used in replies (§15.6.15) is the trimmed `SUMMARY` of the
invitation `VEVENT` (invitations) or of the materialised event (reminders);
an empty result is absent.

#### 15.6.5 Organizer

1. If the source `VEVENT` has no `ORGANIZER`, the event is not an invitation
   (for example a reminder for a personal event). The organizer is the
   `Author` of the first `SharedEvents` part. If no Service event is
   available, fail.
2. A non-email `ORGANIZER` address is an error.
3. If the `ORGANIZER` has an `EMAIL` parameter, the **display** address is
   that parameter, and the **reply** address is the `mailto:` value. Some
   providers send a random relay address as the value and the real address
   in the parameter.
4. Otherwise both addresses are the `mailto:` value, provided that it is a
   syntactically valid address **or** no Service event is available. If it is
   invalid and a Service event is available, both addresses become the
   `Author` of the first `SharedEvents` part.

#### 15.6.6 Attendees

**With a Service event and a decryptor:**

1. Build a map from `Attendees[].Token` to (`ID`, `Status`).
2. Decrypt and parse every `AttendeesEvents` part. Collect its `ATTENDEE`
   properties in order.
3. For each attendee:
   * A non-email address is an error.
   * If the address equals the organizer's reply or display address, drop
     it. Some systems list the organizer as an attendee.
   * The `X-PM-TOKEN` parameter is REQUIRED. Its absence is an error.
   * The token MUST be in the map. Otherwise, it is an error.
   * The attendee gets the ID and status from the map and its `ROLE`
     (default `REQ-PARTICIPANT`).

**Without a Service event:** take the email `ATTENDEE` properties of the
invitation `VEVENT`, with role, and without ID, token or status.

#### 15.6.7 Relation of the User to the Event

Canonicalise the receiving address (§15.4.10), then compare canonical forms:

1. If an attendee's address matches, the user is that **attendee**.
2. Else, if the item is an invitation and neither organizer address matches,
   the user is an **uninvited recipient** (for example the invitation was
   forwarded).
3. Else, the user is the **organizer**. This includes every reminder without
   attendees.

#### 15.6.8 Cancellation

The event is **cancelled** if the materialised event exists and its `STATUS`
is `CANCELLED`, or, when there is no materialised event, if the invitation's
method is `CANCEL`. Offline results can be wrong in either direction; this
is accepted.

#### 15.6.9 Recency

Recency applies to invitations only. Reminders are always *fresh*.

1. If no Service event is available: **unknown**, with the reason (*event
   missing* or *network failure*).
2. If either the invitation or the event lacks a parseable `DTSTAMP`:
   **fresh**, logged as a warning.
3. Let `SEQUENCE` default to 0. If the invitation's `DTSTAMP` is earlier than
   the event's, or the invitation's `SEQUENCE` is lower than the event's:
   **outdated**. The organizer has updated the event since this message was
   sent.
4. Otherwise: **fresh**.

#### 15.6.10 Answerability

An item can be answered only if **all** of the following hold:

* it is an invitation, not a reminder;
* recency is *fresh*;
* the event is not *cancelled*;
* the user's relation is *attendee*;
* the Service event is available;
* the receiving address is currently allowed to send (it is enabled, and the
  user's account state permits sending from it).

#### 15.6.11 Answering: Initialisation and Planning

An answer is one of **yes** (status 3, `PARTSTAT=ACCEPTED`), **maybe**
(status 1, `PARTSTAT=TENTATIVE`) or **no** (status 2, `PARTSTAT=DECLINED`). The
same item MAY be answered again to change the answer.

1. Check answerability (§15.6.10). Otherwise, fail with "not answerable".
2. Obtain the bootstrap (§15.5.7) and unlock the keys (§15.6.2 *Decrypt*).
3. The user's attendee MUST have a token. Otherwise, fail.
4. Build the event list: the parent event, then every single edit that
   belongs to the **same calendar** as the parent. Single edits in other
   calendars are skipped.
5. Plan each event (§15.6.12) into an ordered list of steps.
6. Add one **notify-organizer** step:
   * invitation between Service users (*`PROP_INTERNAL_INVITE_FLAG`* = 1): **after**
     all calendar steps. The calendar update is primary; the reply mail is
     bookkeeping.
   * external invitation: **before** all calendar steps. The reply mail is
     primary. If it cannot be sent, the calendar MUST NOT change.

#### 15.6.12 Per-Event Planning

For each event in the list:

1. **Skip cancelled.** If it has `CalendarEvents` parts, decrypt them. If any
   has `STATUS:CANCELLED`, plan nothing for this event. This matters for
   cancelled single edits of an active series.
2. **Current status.** Find the `Attendees` entry whose `Token` equals the
   user's token. If there is none, fail.
3. **New status:**
   * Parent: the chosen answer.
   * Single edit:
     * if its current status already equals the answer: plan nothing;
     * if its current status is unanswered: plan nothing;
     * otherwise: the new status is **unanswered**. Re-answering the series
       resets every single edit whose answer now disagrees, and leaves
       matching or unanswered edits alone.
4. **Steps**, in order:
   1. *Upgrade* (§15.5.5), only if the event has an `AddressKeyPacket`. This
      can only happen for the parent.
   2. *Update attendee* with (attendee ID, old status, new status).
   3. *Update personal part* with the event's **current** `Color`, echoed
      unchanged, and the alarm decision of §15.6.13.

#### 15.6.13 Alarm Policy

A status *notifies* if it is maybe or yes.

| Old notifies | New notifies | Event has alarms | `Notifications` sent |
|---|---|---|---|
| = new | = old | any | *absent* (unchanged) |
| no | yes | yes | *absent*. User-set alarms are kept. |
| no | yes | no | `null` (calendar defaults) |
| yes | no | any | `[]` (remove all alarms) |

"Event has alarms" means `Notifications` is non-null and non-empty.

#### 15.6.14 Execution

The steps run strictly in order. The first failure aborts the remaining
steps.

* **Upgrade**: §15.5.5.
* **Update attendee**:
  `PUT /calendar/v1/{calendarID}/events/{eventID}/attendees/{attendeeID}`
  with `{"Status": <new>, "UpdateTime": <now, Unix seconds>, "Comment":
  null}`. On success, update the attendee status in the local copy of that
  event, including the parent event's attendee list.
* **Update personal part**:
  `PUT /calendar/v1/{calendarID}/events/{eventID}/personal` (§15.5.2.1).
* **Notify organizer**: §15.6.15.

#### 15.6.15 Reply Message

**Body text** (UTF-8 plain text):
`<attendee address> <verb> your invitation to <summary>`. The verb is
`accepted`, `tentatively accepted` or `declined`. The summary falls back to
`(no title)`.

**`invite.ics`**, an iTIP (RFC 5546) REPLY:

1. Merge the `SharedEvents` parts of the parent event, first non-empty wins,
   over `UID`, `DTSTART`, `DTEND`, `SUMMARY`, `LOCATION`, `ORGANIZER`,
   `RRULE`, `SEQUENCE` and `RECURRENCE-ID`. Alarms and other properties are
   not copied.
2. Set `DTSTAMP` to the current time in UTC.
3. Add exactly one `ATTENDEE`: `mailto:<user's attendee address>` with
   `PARTSTAT` set from the answer.
4. Wrap in a `VCALENDAR` with `PRODID` = `ICAL_PRODID` (§3.1), `VERSION:2.0`
   and `METHOD:REPLY`.
5. **Time zones.** Collect the distinct `TZID` parameters of `DTSTART` and
   `DTEND`. If there are any, fetch them with `GET /calendar/v1/vtimezones`
   and add each one that parses as a `VTIMEZONE`. Zones that fail to parse
   are skipped with a warning. Floating and UTC times need no request.
6. Validate. Violations (for example a zone that could not be fetched) are
   logged and the object is sent anyway. Most receivers accept replies
   without `VTIMEZONE`, because the `TZID` stays on the properties.

**Submission** uses the direct-send endpoint:

`POST /mail/v4/messages/send/direct`

```json
{
  "Message": {
    "Subject": "Re: <original subject>",
    "Sender": { "Address": "<from>", "Name": "<address display name>" },
    "ToList": [ { "Address": "<organizer reply address>", "Name": "", "Group": null } ],
    "Body": "<armored OpenPGP message>",
    "Attachments": [
      { "Filename": "invite.ics",
        "MIMEType": "text/calendar; method=reply",
        "Contents": "<B64>" }
    ]
  },
  "ParentID": "<invitation message ID>",
  "Action": 0,
  "Packages": [ <Package> ],
  "AutoSaveContacts": 0
}
```

* **Subject**: the original subject, trimmed, prefixed with `Re: ` unless it
  already starts with it.
* **From**: the receiving address. If the invitation's parsed headers contain
  `X-Original-To` with a plus-alias (`local+tag@domain`), the From is
  `<address local part>+<tag>@<address domain>`. The alias tag is applied to
  the address's own spelling, because the Service matches sender addresses
  case-sensitively. If the header is an array, its first value is used.
* **Body**: the body text, encrypted to and signed with the primary key of
  the receiving address, armored (as for drafts, §9.4).
* **Attachment encryption**: generate a session key; encrypt the `invite.ics`
  octets with it; wrap the session key to the primary key of the receiving
  address; sign the plaintext with the same key, as a binary detached
  signature. `Contents` is the B64 of the concatenation **data packet ‖ key
  packets ‖ signature**.
* **Packages**: resolve the organizer's sending preferences (§13.12), with a
  `text/plain` composer MIME type and the mail settings, then build the
  packages (§13.13) for the plain-text body and the single attachment.
* `Action` 0 = reply (Appendix C.4). `AutoSaveContacts` MUST be 0.

The response is `{"Code":1000, "Sent": Message}`. The Mobile Client SHOULD
store the returned message and its attachment locally (with the remote
attachment ID from `Sent.Attachments[0]`). If that local store fails after a
successful send, the failure MUST NOT be reported as a send failure: the
organizer has already received the reply, so the RSVP flow MUST continue. The
mail change log will later deliver the message.

### 15.7 Notes

"Notes" are free-text annotations. They are always end-to-end protected and
never interpreted by the Service.

| Object | Carrier | Protection | Read path |
|---|---|---|---|
| Contact | vCard `NOTE` property, conventionally in the encrypted and signed card | User key ring (§15.4.5) | §15.4.4 → §15.4.6 |
| Calendar event | iCalendar `DESCRIPTION`, conventionally in the encrypted and signed shared part | Event session key (§15.5.4) | §15.5.6 |

Rules:

1. Notes MUST NOT be written to logs in clear.
2. Notes are **not** copied into invitation replies (§15.6.15 step 1 does not
   include `DESCRIPTION`).
3. If a contact's cards fail to decrypt or merge, its notes are unavailable
   (§15.4.6).

### 15.8 Error Summary

| Area | Condition | Behaviour |
|---|---|---|
| Event loop | No stored cursor at poll time | Poll fails. Re-initialise (§15.3.3). |
| Event loop | Subscriber error, retryable | Up to 3 attempts, then abort the poll. Cursor not advanced. |
| Event loop | Subscriber error, not retryable | Abort the poll and report. Cursor not advanced. |
| Event loop | Referenced object returns 422 / 2501 | Treat as deleted on the Service. Skip. |
| Contacts | Card decryption, verification or merge fails | Merged vCard unavailable (§15.4.6). |
| Contacts | Contact email references an unknown contact during full sync | Drop that email. |
| Contacts | Partial failure of bulk delete | Keep the failed IDs pending. The action fails and MAY be retried or reverted. |
| Calendar | No primary calendar key, or no member passphrase | Error. The event cannot be decrypted. |
| Calendar | Passphrase signature fails | Error. |
| Calendar | Both key packets missing | Error. |
| Calendar | Part contains zero or several `VEVENT`s | Error. |
| RSVP | Attachment without `METHOD`, or with another method | Not an invitation. |
| RSVP | Network failure while fetching | Degrade (§15.6.3). |
| RSVP | Attendee without `X-PM-TOKEN`, or with an unknown token | Error. |
| RSVP | Item not answerable | "Not answerable". No request is sent. |
| RSVP | External invitation: reply mail fails | Abort. The calendar is unchanged. |
| RSVP | Invitation between Service users: reply mail fails | The calendar is already updated. Report the failure. |
| RSVP | Reply sent but not stored locally | Log only. Continue. |

---

## 16. Mobile Mail Client Profile

This section specifies the API behaviour of the mail domain of a
**Mobile Client** (a mobile mail
application, with the Android profile as the reference): how it signs in and
manages accounts, how it keeps a local replica of labels, conversations and
messages, how it decrypts and verifies messages, how it applies mailbox
actions while offline, and how it composes, encrypts and submits mail. It
completes the mobile profiles of §14 (push notifications) and §15 (contacts,
calendar and domain-split event synchronisation), and reuses the transport
(§4), SRP authentication (§5), key unlocking (§6), data model (§7) and
recipient-preference machinery (§13.12) of this document. Where this section
and an earlier section disagree for a Mobile Client, this section takes
precedence. User-interface behaviour (presentation, rendering, composer
content, local settings) is out of scope.

### 16.1 Overview and Scope

| Area | Purpose | § |
|---|---|---|
| Transport profile | Mobile-specific headers, anonymous sessions, query encoding, inline human verification, API hosts and alternative routing, cookies and locale headers. | 16.3 |
| Account lifecycle | Login state machine, first-login key setup, QR-code sign-in, session forking, password change, sign-up, sign-out, device-bound sessions, single sign-on, security-key registration, user-key management. | 16.4 |
| Mail data model | Conversations, extended message metadata, extended labels and mail settings, incoming defaults. | 16.5 |
| Mail endpoint reference | Every mail-domain endpoint the Mobile Client calls, with payloads. | 16.6 |
| Mail-domain synchronisation | Initialisation, mail change-log processing, refresh, history back-fill, mailbox paging, remote search. | 16.7 |
| Offline action model | Optimistic local application, durable queuing, partial-failure recovery and the semantics of each mailbox action. | 16.8 |
| Reading messages | Body and attachment decryption, PGP/MIME processing, signature verification, Service encryption headers, image proxy. | 16.9 |
| Composing and sending | Draft lifecycle, attachments, recipient preferences, package construction, password-protected mail, scheduled and undoable send. | 16.10 |
| Payments | Plan listing, subscription status, registration of in-app purchases. | 16.11 |

**Relationship to SRP.** SRP (§5.1) is used in four places by this profile:
interactive login (§16.4.1), privilege elevation before a password change
(§16.4.7), creation of SRP verifiers whenever a password is set (§16.4.3,
§16.4.4, §16.4.7, §16.4.8), and the challenge attached to password-protected
outgoing mail (§16.10.6). Every other operation uses the bearer session
obtained from login.

### 16.2 Additional Terminology

| Term | Meaning |
|---|---|
| **Conversation** | A Service-side thread grouping messages with the same `ConversationID`. A conversation carries labels with *contextual* counters (§16.5.2). |
| **Context counters** | Per-label aggregates of a conversation (number of messages, unread messages, attachments, size, latest time, snooze time, expiration time) computed over the messages of that conversation that carry the label. |
| **View mode** | Whether the replica is listed by conversation or by message (`ViewMode` mail setting, §16.5.7). |
| **Exclusive location** | One of the system folders Inbox, Trash, Archive, Spam, Snoozed, Scheduled, Outbox, Drafts, Sent, or a user folder (label type 3). A message has at most one exclusive location. |
| **Movable folder** | Inbox, Archive, Spam, Trash. |
| **Category** | One of the system labels 20–26 used to classify Inbox mail (§16.5.1). Categories are mutually exclusive. |
| **Pending action** | A user mutation that has been applied to the local replica but not yet acknowledged by the Service (§16.8). |
| **Rollback item** | The identifier of a conversation or message whose remote mutation failed for that item only; its state is re-fetched from the Service to undo the optimistic change (§16.8.1). |
| **Busy label** | A label that is being emptied asynchronously by the Service (§16.8.7). |
| **Undo window** | The delay, in seconds, during which a submitted message is held by the Service and can still be cancelled (§16.10.8). |
| **EO recipient** | An external recipient who receives a password-protected message ("encrypted to outside", scheme 2 of §13.12). |
| **Origin device** | In QR-code sign-in, the already signed-in device that approves the login (§16.4.5). |
| **Target device** | In QR-code sign-in, the device that obtains the user code and receives the new session (§16.4.5). |

### 16.3 Transport Profile

#### 16.3.1 Application Version and Client Identifier

The `x-pm-appversion` header (§4.2) MUST be
`<platform>-<product>@<version>`, where `<platform>` is the mobile operating
system (`android` for the reference profile, `ios` for the other mobile
platform), `<product>` is the product token (for this profile, `mail`) and
`<version>` is the application's semantic version. The **client
identifier** is `<platform>-<product>` (for example `android-mail`). It is
used as `ChildClientID` in session forks (§16.4.5, §16.4.6).

#### 16.3.2 Anonymous Sessions

Before login, and for unauthenticated flows such as sign-up and QR-code
sign-in, the Mobile Client MUST obtain an **anonymous session**:

`POST /auth/v4/sessions`. The body is OPTIONAL. When present, it is either
the anti-abuse challenge payload of §16.4.2 directly, or the wrapper object
`{"ClientSecret"?: S, "Payload"?: <challenge payload>}` used by web clients.

Response: the token object of §5.1.6 (`UID`, `AccessToken`, `RefreshToken`,
`Scopes`, and optionally `LocalID`), without `UserID`. The anonymous session
is used with the headers of §4.2 and MAY be refreshed like any other session
(§5.5.1) in mobile/native clients (browser cookie sessions create a fresh
anonymous session instead, §17.19.11). A successful login (§16.4.1) upgrades
the session in place: the `UID` and tokens returned by `POST /auth/v4` replace
the anonymous ones.

#### 16.3.3 Query-String Encoding

Endpoints that take filter parameters in the query string (§16.6.1,
§16.6.3) use the following encoding:

* Absent optional parameters are omitted.
* Arrays are encoded with zero-based bracket indices:
  `LabelID[0]=a&LabelID[1]=b`.
* Parameters typed IntBool in §16.6 are encoded `0` or `1`. Other booleans
  are encoded `true` or `false`.
* Values are percent-encoded per the `application/x-www-form-urlencoded`
  rules.

The message list MUST be requested with `GET` (not the `POST` override of
§8.6), so that it can be cached and proxied. A Mobile Client MUST keep the
number of IDs per request small enough that the URI stays within the
Service's limit; the reference profile uses at most **50** IDs per listing
request.

#### 16.3.4 Inline Human Verification

In this profile, human verification applies to **every** request, not only to
login (§5.3):

1. If a response has HTTP status **422** and an API error `Code` of **9001**,
   the Mobile Client MUST decode `Details` as:

   | Field | Type | Meaning |
   |---|---|---|
   | `HumanVerificationToken` | S | Challenge token. |
   | `HumanVerificationMethods` | []S | Allowed methods (for example `captcha`, `email`, `sms`). |
   | `WebUrl` | S | URL of the Service-hosted verification page. |
   | `Direct` | I | Service-defined flag. |
   | `ExpiresAt` | I | Unix time after which the token is useless. |
   | `Description` | S | Human-readable explanation. |

2. The challenge is completed on the Service-hosted page at `WebUrl`. Any
   request timeout of the original request MUST be suspended meanwhile.
3. On success the page yields a token and a token type. The Mobile Client
   repeats the **same** request once, adding
   `x-pm-human-verification-token` and
   `x-pm-human-verification-token-type`.
4. On failure or cancellation, the original 422 response is returned to the
   caller unchanged.

A response with code **9002** (device verification required) MUST be
surfaced as an error; this profile does not solve device-verification
challenges.

#### 16.3.5 Time Budgets

Requests that move message bodies or attachment data (`GET` full message,
`GET` attachment, `POST` attachment) SHOULD be given a total time budget of at
least **2 minutes**. Notification quick actions use the shorter budget of
§14.6.

#### 16.3.6 Error Classes

For queued operations (§16.8) and change-log processing (§15.3.5), an error
is **retryable** if it is a network failure (no HTTP response, connection
error, timeout), HTTP 429, HTTP ≥ 500, HTTP 401/403 (until the refresh logic
of §4.7 resolves it), or a local storage lock timeout. Every other error is
**fatal** for that operation. A fatal error MUST cause the optimistic local
change to be reverted (§16.8.1).

#### 16.3.7 Reachability

The Mobile Client probes reachability with `GET /core/v4/tests/ping`. Any
HTTP response counts as reachable (§4.8). Pending actions (§16.8) MUST NOT be
sent while the device is offline; they resume when connectivity returns.

#### 16.3.8 API Hosts and Alternative Routing

**Hosts.** The API host is derived from the product token and the operator's
API domain `API_DOMAIN` (§3.1): mobile and desktop clients use
`https://<product>-api.<API_DOMAIN>/` (paths at the root); web clients use
`https://<product>.<API_DOMAIN>/api`. TLS pins `API_TLS_PINS` apply to hosts
equal to or under `API_DOMAIN`.

**Alternative routing.** Where the API host is blocked, the Mobile Client
reaches the Service through an **indirect host**:

1. The indirect name of a direct host *h* is
   `d<BASE32(h)>.<ALT_ROUTING_DOMAIN>`, where BASE32 is RFC 4648 Base32 with
   the upper-case alphabet and no padding, applied to the ASCII host name.
   The reverse mapping strips the `d` prefix and the domain suffix and
   Base32-decodes the remainder.
2. An indirect name is resolved in two steps, both over DNS-over-HTTPS
   (RFC 8484) through a public resolver (the reference profile knows
   Cloudflare, Google and Quad9):
   1. query the `TXT` records of the indirect name; each TXT string that
      parses as a host name is a **relay host**;
   2. query the `A` and `AAAA` records of every relay host. The union of the
      addresses is the address set of the indirect host.
3. A DNS-over-HTTPS query is `GET /dns-query?dns=<B64URL-NP(DNS wire message)>`
   on the resolver, with `Accept: application/dns-message`, recursion desired,
   and a timeout of **10 s**. The response body is one DNS wire message.
4. Every request to an indirect host MUST carry the header
   `x-pm-doh-host: <direct host name>`, so the relay can route it.
5. Connections to indirect hosts MUST be validated against a separate pin set
   `API_TLS_PINS_ALT` (§3.1). The pins of the direct host MUST NOT be used for
   indirect hosts, and vice versa.
6. The client's server list is [direct host, indirect host]. When no pooled
   connection exists, the client connects to **all** servers concurrently and
   uses the first that completes the TLS handshake; that connection is pooled
   and reused for later requests until it fails, after which the race is
   repeated.

Connection timeouts: TCP connect 5 s, TLS handshake 5 s, HTTP/2 keep-alive
ping every 5 s. The default total request timeout is **60 s** unless an
endpoint specifies otherwise (§16.3.5).

#### 16.3.9 Cookies and Locale Headers

* The Mobile Client MUST keep a per-session cookie jar: every `Set-Cookie`
  received from the API is stored and returned in `Cookie` on later requests
  to the API. The Service MAY rely on cookies for session affinity and abuse
  protection.
* `Accept-Language`: the device locale. Omitted when the platform cannot
  provide one (for example in a share extension).
* `x-pm-locale`: the locale chosen in the account settings. Omitted before
  login and until the user settings have been fetched.
* Both headers are re-evaluated on every request, so locale changes take
  effect immediately.

### 16.4 Account Lifecycle

#### 16.4.1 Login

The login is a state machine. Its states are: **want-credentials**,
**want-second-factor**, **want-mailbox-password**, **want-new-password**,
**want-QR-confirmation** (§16.4.5) and **complete**. A recoverable error
leaves the machine in the state where it occurred, so the user can retry.

1. **Credentials.** Run the SRP exchange of §5.1. The `POST /auth/v4` body
   MAY carry an additional property `Payload` holding the anti-abuse
   challenge of §16.4.2. Verify `ServerProof` (§5.1.6).
2. **Second factor.** If `2FA.Enabled` ≠ 0, enter want-second-factor and
   accept TOTP or FIDO2 (§5.2) according to the bitmask. Invalid codes
   (10101, 10102) keep the state.
3. **Inspect the user.** `GET /core/v4/users`. Then, in order:
   * If the user flag `no-login` is true: clear the account and fail with
     "login not allowed".
   * If the "no hosted address" flag (`FLAG_NO_HOSTED_ADDRESS`) is true and
     `has-a-byoe-address` is false: clear the account and fail with
     "no address".
   * If `has-temporary-password` is true: enter want-new-password (§16.4.4).
   * `GET /core/v4/settings`. If `Password.Mode` = 2, enter
     want-mailbox-password and wait for the mailbox password. Otherwise the
     login password is the key password.

   The user-flag names are fixed wire strings (§16.5.10).
4. **Finalise** with the key password *p*:
   1. `GET /core/v4/users` and `GET /core/v4/addresses`.
   2. If the user has no keys and **key setup is wanted** (the user is
      private, `Private` = 1, and has no bring-your-own-email address),
      perform the first-login key setup of §16.4.3 with *p*, then re-fetch
      the user and the addresses. If key setup is not wanted, fail.
   3. `GET /core/v4/keys/salts` and derive the salted key passphrase of the
      primary user key (§6.2).
   4. Unlock the User key ring (§6.3). If no key unlocks, the state becomes
      want-mailbox-password again (two-password mode) or the login fails
      (one-password mode).
   5. For every address that has no keys, and if key setup is wanted, create
      an address key (§16.4.3, step 4).
   6. `GET /core/v4/settings` and persist: user ID, session UID, refresh
      token, username, display name, primary email, password mode and the
      salted key passphrase.
5. Enter **complete**. The mail initialisation of §16.7.1 starts.

If the authenticated user ID is already signed in on the device, the new
session MUST be revoked and the login reported as a duplicate (§5.1.7).

#### 16.4.2 Anti-Abuse Challenge Payload

The challenge payload is a JSON object whose property names are
`<product>-v4-challenge-<n>`, with *n* = 0, 1, … in insertion order. Each
value is a **frame**:

```json
{
  "v": "2.2.0",
  "frame": { "name": "username" },
  "appLang": "en", "timezone": "Europe/Zurich", "timezoneOffset": 60,
  "deviceName": "<model>", "deviceBrand": "<brand>", "deviceCodename": "<codename>",
  "uuid": "<installation UUID>", "regionCode": "CH", "isJailbreak": false,
  "preferredContentSize": "1.0", "storageCapacity": 128.0, "isDarkmodeOn": false,
  "keyboards": ["<input method id>", "..."],
  "timeUsername": [3, 1], "clickUsername": 2,
  "copyUsername": [], "pasteUsername": [], "keydownUsername": ["a", "b"]
}
```

* `frame.name` is `username` or `recovery`. It is omitted, together with the
  behaviour fields, when the frame only carries device information.
* The behaviour fields carry the suffix of the frame name (`…Username` or
  `…Recovery`): `time` (seconds of each focus session), `click` (number of
  taps), `copy` and `paste` (copied and pasted chunks), `keydown` (typed
  characters).
* With no behaviour data, a single frame with device information only is
  sent. With behaviour data, one frame per input field is sent.

Device information is personal data. It MUST only be sent in the requests
listed here (anonymous session, login, sign-up) and MUST NOT be logged.

#### 16.4.3 First-Login Key Setup

Used when an account has no keys yet.

1. Generate a new **user key**: an OpenPGP key pair (ECC: Ed25519 primary key
   with a Curve25519 encryption subkey is RECOMMENDED), protected with the
   salted key passphrase (§6.2) derived from the password and a fresh random
   16-octet **key salt**.
2. For every address, generate an **address key**: an OpenPGP key pair whose
   user ID is the address, protected with a random **token**. The token is 32
   random octets, hex-encoded. Encrypt the token to the user key and sign it
   with the user key (armored `Token` and detached `Signature`, §6.3).
3. For every address key, build a **signed key list**: `Data` is a JSON array
   with one entry per key of the address,
   `{"Primary": 1, "Flags": 3, "Fingerprint": "<hex>", "SHA256Fingerprints": ["<hex>", ...]}`,
   and `Signature` is an armored detached signature over `Data` made with the
   address key.
4. `GET /auth/v4/modulus` → `{"Modulus", "ModulusID"}`. Generate an SRP
   verifier for the password: verify the modulus (§5.1.2), draw a fresh
   random 10-octet salt *s*, compute *x* with password-hash version 4
   (§5.1.3) and the verifier *v* = g^x mod N, little-endian, 256 octets.
5. `POST /core/v4/keys/setup[?AsyncUserInitialization=<0|1>]`:

```json
{
  "Auth": { "Version": 4, "ModulusID": "<id>", "Salt": "<B64(s)>", "Verifier": "<B64(v)>" },
  "PrimaryKey": "<armored user private key>",
  "KeySalt": "<B64(key salt)>",
  "AddressKeys": [
    {
      "AddressID": "<id>", "PrivateKey": "<armored>", "Primary": 1,
      "Revision": 0,
      "Token": "<armored>", "Signature": "<armored>",
      "SignedKeyList": { "Data": "<json>", "Signature": "<armored>" }
    }
  ]
}
```

`Revision` is optional (default `0`). Response: `{"Code": 1000, "User": User}`.

To add a key to a single address later (finalisation step 5 of §16.4.1):
`POST /core/v4/keys/address` with
`{"AddressID", "PrivateKey", "Primary": 1, "Token", "Signature", "SignedKeyList"}`.

#### 16.4.4 Temporary-Password Replacement

When the user has a temporary password, the Mobile Client asks for a new
password *p′*, fetches the addresses, generates a new user key and address
keys protected under *p′* (§16.4.3 steps 1–3), creates an SRP verifier for
*p′* (step 4), and submits them with `POST /core/v4/keys/setup` (step 5). It
then re-fetches the user, records whether the temporary-password flag is
still set, and continues with finalisation (§16.4.1 step 4) using *p′*.

#### 16.4.5 QR-Code Sign-In

(The complete fork protocol, including every header, is specified in
§17.19.7; this subsection is the mobile profile of its flow C.)

QR-code sign-in transfers a session to a new device without typing a
password.

**Target device.**

1. Obtain an anonymous session (§16.3.2).
2. `GET /auth/v4/sessions/forks` → `{"Selector": "<20 chars>", "UserCode": "<8 chars>"}`.
3. Generate a random 32-octet **transfer key** *K*.
4. Build the transfer string `0:<UserCode>:<B64(K)>:<client identifier>` and
   deliver it to the origin device (the reference profile encodes it as a QR
   code).
   (*K* MAY be omitted, leaving the third field empty; the target then
   receives no key password and cannot unlock keys.)
5. Poll `GET /auth/v4/sessions/forks/{Selector}`. HTTP 422 means "not yet
   confirmed"; keep polling at a modest interval. Success returns
   `{"UID", "UserID", "AccessToken", "RefreshToken", "Scopes", "Payload"}`.
6. Install the returned tokens as the device session.
7. If `Payload` is present and non-empty: B64-decode it, decrypt it with
   *K* (AES-256-GCM; see below), parse the JSON and read `keyPassword`. An
   absent or empty payload means an empty key password.
8. `GET /core/v4/users` and `GET /core/v4/settings`. Unlock the User key ring
   with `keyPassword` used directly as the salted key passphrase. If no key
   unlocks, fail.
9. Persist the account as in §16.4.1 step 4.6.

**Origin device** (already signed in):

1. Parse the transfer string. It MUST match four colon-separated fields; the
   version MUST be `0`; the user code and the client identifier MUST be
   non-empty; *K*, if present, MUST decode to exactly 32 octets.
2. If *K* is present, build `{"type": "default", "keyPassword": "<salted key passphrase>"}`
   and encrypt its UTF-8 JSON with AES-256-GCM under *K*.
3. `POST /auth/v4/sessions/forks`:

```json
{ "ChildClientID": "<client identifier from QR>", "Independent": 1,
  "UserCode": "<user code from QR>", "Payload": "<B64(ciphertext); omitted without K>" }
```

   Response: `{"Selector": "..."}`.

**Payload encryption.** The ciphertext is the AES-GCM nonce followed by the
encrypted data and the 16-octet tag, without associated data. Two nonce
lengths exist: the **legacy** encoding uses a 16-octet nonce, the current
encoding a 12-octet nonce. The origin device produces the legacy encoding. A
receiver MUST try the legacy encoding first and fall back to the current one.

#### 16.4.6 Forking for Child Applications

(Flow D of §17.19.7.)

A signed-in Mobile Client MAY create a session for a companion application of
the same user: `POST /auth/v4/sessions/forks` with
`{"ChildClientID": "<platform>-<product>", "Independent": 0}` (optionally with
a `Payload`), which returns a `Selector`. The child, presenting an
application version whose platform and product match `ChildClientID`, calls
`GET /auth/v4/sessions/forks/{Selector}` to receive its tokens.
`GET /auth/v4/sessions/uuid` → `{"UUID": "..."}` returns a stable identifier
of the current session.

#### 16.4.7 Password Change

1. **Elevate.** `POST /auth/v4/info` with the username (§5.1.1), compute the
   SRP proof for the **current** password (§5.1.5), then
   `PUT /core/v4/users/password`:

```json
{ "ClientEphemeral": "<B64>", "ClientProof": "<B64>", "SRPSession": "<id>",
  "TwoFactorCode": "<optional>", "FIDO2": { ...optional, §5.2.2... } }
```

   The response `{"Code": 1000, "ServerProof": "<B64>"}` MUST be checked
   against M2. The session then holds a short-lived elevated scope.
2. **One-password mode, login password change.** Unlock the user keys with
   the current salted key passphrase. Draw a new 16-octet key salt, derive
   the new salted key passphrase from the new password, re-export every user
   key protected with it, create an SRP verifier for the new password
   (§16.4.3 step 4) and send `PUT /core/v4/keys/private`:

```json
{ "KeySalt": "<B64 new salt>", "UserKeys": [ { "ID": "<key id>", "PrivateKey": "<armored>" } ],
  "Auth": { "Version": 4, "ModulusID": "...", "Salt": "...", "Verifier": "..." } }
```

   Then replace the stored salted key passphrase.

   `PUT /core/v4/keys/private` also accepts: `Keys` (address keys to
   re-protect, same entry shape as `UserKeys`), `OrganizationKey` (armored, for
   organisation administrators), `EncryptedSecret` (device-bound sessions,
   §16.4.12), `PersistPasswordScope` (boolean, optional), and, instead of a
   prior elevation, inline SRP proof fields `ClientEphemeral`, `ClientProof`,
   `SRPSession`, `TwoFactorCode` and `FIDO2`; in that case the response carries
   `ServerProof`, which MUST be checked as in step 1.
3. **Two-password mode, login password change.** Only the SRP verifier
   changes: `PUT /core/v4/settings/password` with `{"Auth": {...}}`.
4. **Two-password mode, mailbox password change.** As step 2, without
   `Auth`.

Error 8002 means the current password is wrong.

#### 16.4.8 Sign-Up (Informative)

(Superseded by the complete specification in §17.28.7.)

Sign-up runs on an anonymous session:

* `GET /core/v4/users/available?Name=<name>&ParseDomain=<0|1>` and
  `GET /core/v4/users/availableExternal?Name=<email>` check availability.
  When the sign-up includes a purchase, the header
  `X-PM-Payment-Info-Token` carries the payment token (§16.11.4).
* `GET /core/v4/domains/available?Type=signup` lists the domains offered.
* `POST /core/v4/validate/email` `{"Email"}` and
  `POST /core/v4/validate/phone` `{"Phone"}` validate recovery methods.
* `POST /core/v4/users/code` sends a verification code:
  `{"Username", "Type": "email"|"sms", "Platform": "android", "Destination": {"Address"|"Phone"}}`.
* `POST /core/v4/users` creates the user:
  `{"Type": 1, "Username", "Domain", "Auth": {...verifier...}, "Email", "Phone", "Referrer", "Payload": {challenge, §16.4.2}}` → `{"Code": 1000, "User": User}`.
  `POST /core/v4/users/external` creates a user identified by an external
  email: `{"Type": 1, "Email", "Auth", "Referrer"}` (legacy clients may send
  `"UserType": 1`) → `{"Code": 1000, "User": User}`.
* After the first login, `POST /core/v4/addresses/setup`
  `{"Domain", "DisplayName", "AddressList"?: [...], "Signature"?: S, "MemberID"?: S, "RequesterMemberId"?: S}` creates the address, and
  the key setup of §16.4.3 creates the keys.
* `GET /auth/v4/password-policies` →
  `{"PasswordPolicies": [{"PolicyName", "State": 0|1|2, "RequirementMessage", "ErrorMessage", "Regex", "HideIfValid"}]}`.
  Each enabled policy's `Regex` MUST match a new password; optional policies
  (`State` = 2) are advisory. `HideIfValid` hides the requirement once met.
* `GET /core/v4/captcha?Token=<token>&ForceWebMessaging=<0|1>` returns the
  captcha page for human verification.

#### 16.4.9 Sign-Out

Signing out an account MUST, in order: unregister the push device for that
account (§14.3.5); revoke the session (`DELETE /auth/v4`, §5.5.2); and delete
every local artefact of the account (replica, pending actions, cached keys,
cached bodies and attachments, stored secrets). A failure to reach the
Service MUST NOT prevent the local deletion.

#### 16.4.10 Session Import from a Previous Client

When replacing an earlier client version on the same device, the Mobile
Client MAY import an existing session (user ID, session UID, refresh token,
user data and salted key passphrase) instead of asking for credentials. It
MUST immediately refresh the session (§5.5.1) and fetch the user
(`GET /core/v4/users`) to confirm that the session is alive.

#### 16.4.12 Device-Bound Sessions

Accounts without a usable password for key unlocking (for example accounts
that sign in through single sign-on, §16.4.13) unlock their keys with a
per-device secret instead of a salted key passphrase.

**Model.** Each installation holds a random **device secret** in the
platform's secure credential store. The Service stores, per device, the key
password encrypted with that secret (`EncryptedSecret`). A device is in one of
these states:

| `State` | Meaning |
|---|---|
| 0 | Inactive |
| 1 | Active: `EncryptedSecret` is set and the device can unlock keys |
| 2 | Pending activation by another active device of the user |
| 3 | Pending activation by an organisation administrator |
| 4 | Rejected |
| 5 | No session |

**AuthDevice** object: `ID`, `State`, `Name`, `LocalizedClientName`,
`Platform` (optional), `CreateTime`, `ActivateTime` (optional),
`RejectTime` (optional), `LastActivityTime`, `ActivationToken` (optional),
`ActivationAddressID` (optional), `MemberID` (optional), `DeviceToken`
(optional). Times are Unix seconds and MAY arrive as decimal strings.

**Endpoints:**

| Method & path | Body | Response |
|---|---|---|
| `GET /auth/v4/devices` | — | `{"AuthDevices": [AuthDevice]}` |
| `POST /auth/v4/devices` | `{"Name", "ActivationToken"?}` | `{"AuthDevice": AuthDevice}` |
| `POST /auth/v4/devices/{id}` | `{"EncryptedSecret"}` | — (activates the device) |
| `POST /auth/v4/devices/{id}/associate` | `{"DeviceToken"}` | `{"AuthDevice": {"ID", "EncryptedSecret"}}` |
| `PUT /auth/v4/devices/{id}/admin` | — | — (asks an administrator to activate) |
| `PUT /auth/v4/devices/{id}/reject` | — | — |
| `DELETE /auth/v4/devices/{id}` | — | — |
| `DELETE /auth/v4/devices` | — | — (all **other** devices; preserves the calling device) |

**Procedure.**

1. After authentication, if the installation already has a device ID, device
   token and device secret for this user, associate the new session with the
   device (`…/associate`), decrypt `EncryptedSecret` with the device secret
   and use the result as the key password.
2. Otherwise create a device (`POST /auth/v4/devices`), generate a new device
   secret and keep it locally. Activation then happens through one of:
   * another active device of the user (state 2), which encrypts the key
     password to the new device and calls `POST /auth/v4/devices/{id}`;
   * an administrator (state 3, after `…/admin`), see Appendix D.4;
   * the user entering a backup password, after which the client itself
     encrypts the key password with the device secret and calls
     `POST /auth/v4/devices/{id}`.

   The device secret, activation token, confirmation code and encrypted
   secret are specified in §17.20.
3. Error handling: 10300 (device not found) → create a new device; 10301
   (device not active) → wait for activation or use a backup password;
   10302 (device token invalid) and 10303 (device rejected) → delete the
   local secret and create a new device.

#### 16.4.13 Single Sign-On

**Info request extensions.** `POST /auth/v4/info` (§5.1.1) accepts these
optional properties in addition to `Username`:

| Property | Values | Meaning |
|---|---|---|
| `Intent` | the hosted-login value `INTENT_HOSTED` (§3.1), `SSO`, `Auto` | Requested login type. `Auto` lets the Service decide. |
| `ReauthScope` | `password`, `locked` | Re-authentication of an existing session (sent with an authenticated session). |
| `ClientSecret` | S | Client credential, where the client has one. |
| `IsTesting` | boolean | Test traffic marker. |

The response is either the SRP challenge of §5.1.1 or, for an SSO account,
`{"Code": 1000, "SSOChallengeToken": "<token>"}`. A client that receives code
**8100** (switch to SSO) repeats the info request with `Intent` = `SSO`; code
**8101** (switch to SRP) means the account uses the password flow of §16.4.1.

**SSO flow.**

1. `GET /auth/v4/sso/{SSOChallengeToken}[?FinalRedirectBaseUrl=<url>]` on an
   anonymous session. The success response is **HTML**, not JSON. It contains
   `<meta http-equiv="refresh" content="0;url='<URL>'">`; the client extracts
   `<URL>` (replacing `&amp;` with `&`). A body without that element is an
   error.
   Browser clients MAY instead open the unversioned path
   `GET /auth/sso/{SSOChallengeToken}[?FinalRedirectBaseUrl=<url>]` directly in
   a browser tab; on completion the landing page delivers
   `{"action": "sso", "payload": {"uid": S, "token": S}}` to the opener via
   `window.postMessage`.
2. The client opens `<URL>` in a browser context so the user authenticates
   with the identity provider. The provider and the Service's web pages
   complete the flow and redirect to `FinalRedirectBaseUrl`. The hand-back
   delivers a session UID and an SSO response token, which complete the
   login as specified in §17.19.3.
3. Keys are unlocked with a device-bound session (§16.4.12).

#### 16.4.14 Second-Factor Registration and Recovery Settings

* **Register a security key:** `GET /core/v4/settings/2fa/register` →
  `{"RegistrationOptions": <WebAuthn credential creation options>, "AttestationFormats": [...], "RegisteredKeys": [{"AttestationFormat", "CredentialID", "Name"}]}`.
  Run the WebAuthn registration ceremony with `RegistrationOptions`, then
  `POST /core/v4/settings/2fa/register` with
  `{"Name", "ClientData": "<B64>", "AttestationObject": "<B64>", "Transports": [...], "RegistrationOptions": <echo>}`
  → `{"UserSettings": ...}`. Requires an elevated scope (§16.4.7 step 1).
* **Device recovery preference:** `PUT /core/v4/settings/devicerecovery` with
  `{"DeviceRecovery": 0|1}` → `{"UserSettings": ...}`.
* **Recovery secret:** `POST /core/v4/settings/recovery/secret` with
  `{"RecoverySecret": "<B64>", "Signature": "<armored detached signature by the primary user key>"}`.
  The secret lets the device restore access to the keys after a password
  reset; it MUST be generated and stored on the device.

#### 16.4.15 Adding and Updating User Keys

* **Add a user key:** `POST /core/v4/keys/user` with
  `{"PrivateKey": "<armored, protected with the current salted key passphrase>", "Primary": 0|1}`
  → `{"Code": 1000, "KeyID": "<id>"}`.
* **Replace a user key's private part** (for example to re-protect it):
  `PUT /core/v4/keys/user/{keyID}` with
  `{"PrivateKey": "<armored>", "AddressKeyFingerprints": ["<hex>", ...], "SignedKeyLists": {"<addressID>": {"Data", "Signature"}}}`.
  `AddressKeyFingerprints` lists the address keys covered, and
  `SignedKeyLists` carries an updated signed key list (§16.4.3 step 3) for
  every affected address.

### 16.5 Mail Data Model

This subsection extends §7. Types are as in §7. Fields not listed in §7 or
here MUST be ignored. Unless stated otherwise, a JSON `null` is equivalent to
an absent field and to the type's default value.

#### 16.5.1 Labels

**Label** (extends §7.3):

| Field | Type | Notes |
|---|---|---|
| `ID`, `ParentID`, `Name`, `Path`, `Color`, `Type` | — | As §7.3. |
| `Order` | I | Ordering among siblings. Default 0. |
| `Display` | B | Service-stored flag. |
| `Expanded` | B | Service-stored flag (folders). |
| `Notify` | B | Whether new mail in this label triggers notifications. |
| `Sticky` | B | Advisory. |
| `LastUnseenMessageEventID` | S | For category labels: the mail-domain event ID of the newest message the user has not yet seen in the category. `null` if none. |

`GET /core/v4/labels` and `POST /core/v4/labels/by-ids` MAY return `Labels`
either as an array or as an object keyed by label ID. A receiver MUST accept
both.

**System labels.** In addition to §7.3, the Mobile Client uses:

| ID | Name | Notes |
|---|---|---|
| `13` | Broken | Never removed by the client. |
| `14` | Blocked | Mail from blocked senders. |
| `15` | Almost All Mail | All mail except Spam and Trash. |
| `16` | Snoozed | Exclusive location of snoozed mail. |
| `17` | Pinned | |
| `20` | Category: Social | |
| `21` | Category: Promotions | |
| `22` | Category: Updates | |
| `23` | Category: Forums | Deprecated. |
| `24` | Category: Primary (default) | |
| `25` | Category: Newsletters | |
| `26` | Category: Transactions | |

* **Exclusive locations:** `0`, `3`, `4`, `6`, `7`, `8`, `9`, `12`, `16`,
  and every label of type 3.
* **Movable folders:** `0`, `3`, `4`, `6`.
* **Non-removable labels** (never stripped by a move to Trash or Spam):
  `1`, `2`, `5`, `13` and the categories `20`–`26`.
* The Service does not always return every system label in listings. A
  Mobile Client MUST NOT delete a local system label merely because it is
  absent from a refresh (§16.7.3).
* `AlmostAllMail` (mail setting, §16.5.7) selects whether label `5` (value 0)
  or label `15` (value 1) is used where "all mail" is queried.

#### 16.5.2 Conversation

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `Subject` | S | Clear text. |
| `Senders` | []Sender | Distinct senders, `null` ≡ empty. |
| `Recipients` | []Recipient | Distinct recipients, `null` ≡ empty. |
| `NumMessages`, `NumUnread`, `NumAttachments` | I | Totals over all labels. |
| `Size` | I | Octets. |
| `Order` | I | Tie-breaker for equal times; higher is newer. |
| `ExpirationTime` | I | Unix seconds; 0 = none. |
| `DisplaySnoozedReminder` | B | Set when the conversation returned from snooze; cleared by marking it read. |
| `Labels` | []ConversationLabel | One entry per label present on any message. |
| `AttachmentInfo` | object | MIME type → `{"attachment": I, "inline": I}`. |
| `AttachmentsMetadata` | []AttachmentMetadata | Previews of non-inline attachments. |
| `ContextTime` | I | Only in filtered listings (§16.7.6). |

**ConversationLabel**: `ID S`, `ContextNumMessages I`, `ContextNumUnread I`,
`ContextNumAttachments I`, `ContextSize I`, `ContextTime I`,
`ContextSnoozeTime I`, `ContextExpirationTime I`.

A conversation is listed in a mailbox if it has a ConversationLabel for that
mailbox's label. Its sort time in that mailbox is `ContextTime` (or
max(`ContextSnoozeTime`, `ContextTime`) when sorting by snooze time). It is
unread in that mailbox if `ContextNumUnread` > 0.

#### 16.5.3 Message Metadata (Extensions)

In addition to §7.4, MessageMetadata carries:

| Field | Type | Notes |
|---|---|---|
| `ConversationID` | S | |
| `Order` | I | Tie-breaker for equal times. |
| `SnoozeTime` | I | Unix seconds; 0 = not snoozed. |
| `ExpirationTime` | I | Unix seconds; 0 = never. |
| `AttachmentsMetadata` | []AttachmentMetadata | |
| `AttachmentInfo` | object | Optional. MIME type → `{"attachment"?: I, "inline"?: I}`. |
| `CategoryID` | S | Optional. Category label ID (`20`–`26`). |
| `DisplaySnoozedReminder` | B | Optional. Set when returned from snooze. |
| `NewsletterSubscriptionID` | S | Optional. Associated newsletter subscription ID (§17.14). |
| `Sender` | Sender | See below. |
| `ToList`, `CCList`, `BCCList` | []Recipient | See below. |

**Sender**: `Address S`, `Name S`, `BimiSelector S` (nullable),
`DisplaySenderImage B`, the hosted-address flag named by `PROP_HOSTED_FLAG`
(B, §3.1), and the alias-service flag named by `PROP_ALIAS_SERVICE_FLAG`
(B, set when the sender is a forwarding alias of the operator's alias
service).

**Recipient**: `Address S`, `Name S`, the hosted-address flag
(`PROP_HOSTED_FLAG`), `Group S` (nullable; the contact-group path when the
recipient was added through a group).

**Additional message flag bits** (extending §7.4):

| Bit | Name | Notes |
|---|---|---|
| 15 | Hosted sender | The message was sent by a user of the Service. |
| 22 | Synced | The message was imported by the Service from an external mailbox. |
| 32 | Frozen expiration | |
| 33 | Suspicious | The Service considers the message suspicious. |
| 34 | Auto-forwarder | The message was auto-forwarded by this account. |
| 35 | Auto-forwardee | The message was auto-forwarded to this account. |
| 36 | Password-protected reply | A reply received through a password-protected message. |
| 37 | Display snooze reminder | |

`Flags` is a 64-bit unsigned integer. Bit 21 MUST be ignored by this profile.

#### 16.5.4 Message Body (Extensions)

The full message (§7.4) additionally carries `ReplyTo` (a Sender, the
primary reply address), `ReplyTos` ([]Sender), and optional draft/EO fields
`Password` (S), `PasswordHint` (S), `RightToLeft` (B), and `EORecipient` (S).
`ParsedHeaders` values are strings or arrays of strings. `MIMEType` MAY also be
`multipart/related`, `message/rfc822`, `application/json` or `application/pdf`;
values other than `text/plain`, `text/html` and `multipart/mixed` are treated as
`text/html`.

**MessageAttachment** (extends §7.4 Attachment):

| Field | Type | Notes |
|---|---|---|
| `ID`, `Name`, `Size`, `MIMEType`, `Disposition`, `KeyPackets` | — | As §7.4. |
| `Signature` | S | B64 of a binary detached signature over the plaintext; nullable. |
| `EncSignature` | S | B64 of an OpenPGP message that contains the same detached signature, encrypted with the attachment session key; nullable. |
| `Headers` | object | Lower-case header names: `content-disposition` (string or array), `content-id` (`<…>`), `content-transfer-encoding`, `x-pm-image-width`, `x-pm-image-height`. Other keys MUST be ignored. |

**AttachmentMetadata**: `ID S`, `Name S` (default empty), `Size I`,
`MIMEType S`, `Disposition S`.

**Attachment (metadata endpoint)**: MessageAttachment fields plus `AddressID`,
`ConversationID`, `MessageID`, `ContentID` (nullable), `Sender`
(nullable) and `IsAutoForwardee` (boolean).

#### 16.5.5 Counts

**Count**: `{"LabelID": S, "Total": I, "Unread": I}`. Message counts count
messages; conversation counts count conversations.

#### 16.5.6 Operation Results

Bulk endpoints return `Responses`: an array of
`{"ID": S, "Response": {"Code": I, "Error": S, "Details": any}}`. An item
succeeded if `Code` = 1000. Some endpoints treat additional codes as success
(§16.6.4). Label and unlabel responses also carry `UndoToken` (§7.8,
nullable).

**TasksRunning.** Listing responses (§16.6.1) MAY carry `TasksRunning`:

* absent or `null` → unknown;
* an empty array → no background task is running;
* an object keyed by label ID → a background task (for example emptying the
  label) is running on each listed label.

#### 16.5.7 Mail Settings

`GET /mail/v4/settings` → `{"MailSettings": {...}}`. The Mobile Client reads:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `DisplayName` | S | | Default sender display name. |
| `Signature` | S | | HTML signature. |
| `DraftMIMEType` | S | `text/html` | MIME type of new drafts. |
| `ReceiveMIMEType`, `ShowMIMEType` | S | `text/html` | Preferred MIME types. |
| `AttachPublicKey` | B | 0 | Attach the sender's public key (§16.10.1). |
| `Sign` | B | 0 | Sign external mail by default (§13.12). |
| `PGPScheme` | I | 16 | 8 = PGP/Inline, 16 = PGP/MIME. |
| `AutoSaveContacts` | B | 1 | Sent as `AutoSaveContacts` with each send (§16.6.8). |
| `DelaySendSeconds` | I | 10 | Sent as `DelaySeconds` (§16.6.8, §16.10.8). 0 disables undo. |
| `ImageProxy` | I | 0 | Bitmask; bit value 2 = fetch remote resources through the Service proxy (§16.9.7). |
| `HideRemoteImages`, `HideEmbeddedImages`, `HideSenderImages` | B | 0 | Whether remote resources, embedded images and sender logos are fetched by default. |
| `ShowImages` | I | 2 | Legacy form of the above: 0 none, 1 remote, 2 embedded, 3 both. |
| `ViewMode` | I | 0 | 0 = conversations, 1 = messages; selects conversation or message listings (§16.7.3, §16.7.6). |
| `AlmostAllMail` | I | 1 | §16.5.1. |
| `NextMessageOnMove` | I | 0 | 0 disabled (explicit), 1 disabled (implicit), 2 enabled. Nullable. Updated with §16.6.9. |
| `MailCategoryView` | boolean | false | Category classification enabled. Updated with §16.6.9. |
| `MailCategoryViewCountersEnabled` | boolean | | Category counters enabled. Updated with §17.10. |
| `ByoeNewMessageReminder` | boolean | | Reminder flag for bring-your-own-email accounts. Updated with §17.10. |
| `RemoveImageMetadata` | boolean | | Strip metadata from attached images before upload. Updated with §17.10. |
| `KT` | I | | Key Transparency mode (§17.7.1). Updated with §17.10. |
| `AutoResponder` | object | | Out-of-office auto-responder configuration (§17.10). |
| `SpamAction` | I | | 0 = nothing, 1 = request one-click unsubscribe when moving to Spam (`SpamAction` of §16.6.5). Nullable. |
| `AutoDeleteSpamAndTrashDays` | I | | Service-side retention. Nullable. |
| `MobileSettings` | object | | Opaque client preferences, see below. Nullable. |
| Branded footer flags | | | The properties named by `PROP_BRAND_FOOTER` (I), `PROP_BRAND_FOOTER_REFERRAL` (B), and `PROP_BRAND_FOOTER_CONTENT` (S, read-only rendered footer HTML). Client preferences. |
| Other fields | | | `ConfirmLink`, `ViewLayout`, `ShowMoved`, `SwipeLeft`, `SwipeRight`, `MessageButtons`, `BlockSenderConfirmation`, `PromptPin`, `NumMessagePerPage`, `PageSize`, `ComposerMode`, `RightToLeft`, `FontFace`, `FontSize`, `UnreadFavicon`, `Shortcuts`, `StickyLabels`, `EnableFolderColor`, `InheritParentFolderColor`, `SubmissionAccess`, `RecipientLimit`, `Theme`: client preferences or Service limits with no gateway-protocol effect. They MUST be preserved. |

**MobileSettings**: `{"ListToolbar": T, "MessageToolbar": T, "ConversationToolbar": T}`,
where T = `{"IsCustom": boolean, "Actions": [string, ...]}`. The action
strings are client-defined and MUST be preserved verbatim.

#### 16.5.8 Incoming Defaults

An **incoming default** routes future mail from a sender or domain:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `Location` | I | 0 = Inbox (allow), 4 = Spam, 14 = Blocked. |
| `Type` | I | Nullable; origin of the rule. |
| `Email` | S | Nullable. |
| `Domain` | S | Nullable. |

A sender is **blocked** if an incoming default with `Location` = 14 exists
for its address.

#### 16.5.9 Address (Extensions)

In addition to §7.2, an Address carries `DomainID`, `CatchAll` (boolean),
`Signature` (HTML address signature), `Flags` (bitmask), the hosted-MX flag
named by `PROP_HOSTED_MX_FLAG` (boolean) and `SignedKeyList`
(`{"Data", "Signature", "Revision", "MinEpochID", "MaxEpochID", "ExpectedMinEpochID", "ObsolescenceToken"}`,
`null` ≡ empty). A `Send` value other than 0 means the address can send.

#### 16.5.10 User and User Settings (Extensions)

The User object (§7.1) additionally carries: `CreateTime`, `Delinquent`
(0 paid, 1 available, 2 overdue, 3 delinquent, 4 not received),
`Private` (B), `Role` (0 none, 1 member, 2 admin), `Services`,
`Subscribed` (bitmask of subscribed products), `Type`, `ToMigrate` (B),
`MnemonicStatus`, and `Flags`, an object of booleans with the fixed names
`has-temporary-password`, `has-a-byoe-address`, `no-login`, the
"no hosted address" flag named by `FLAG_NO_HOSTED_ADDRESS`,
`onboard-checklist-storage-granted`, `protected`, `recovery-attempt`, `sso`
and `test-account`.

The user settings (`GET /core/v4/settings`, §8.12) additionally carry
`Password` (`{"Mode": 1|2, "ExpirationTime"}`), `2FA`
(`{"Enabled", "Allowed", "ExpirationTime", "RegisteredKeys": [{"AttestationFormat", "CredentialID", "Name"}]}`),
`WeekStart` (Appendix C.14), `DateFormat`, `TimeFormat`, `Locale`,
`Telemetry`, `CrashReports`, `DeviceRecovery`, `SessionAccountRecovery` (B),
`Density` (I), `HideSidePanel` (B), `Welcome` (B), `Email` and `Phone`
(`{"Value", "Status", "Notify", "Reset"}`), `HighSecurity`
(`{"Eligible", "Value"}`) and `Referral` (`{"Eligible": boolean, "Link": S, "Links"?: {"b2c"?: S, "b2c2b"?: S}}`).
For the complete `UserSettings` object see §17.4.1.

### 16.6 Mail Endpoint Reference

All endpoints are authenticated (§4.2). Responses carry `"Code": 1000` on
success unless stated otherwise.

#### 16.6.1 Listing Conversations and Messages

`GET /mail/v4/conversations?<filter>` and `GET /mail/v4/messages?<filter>`,
encoded per §16.3.3.

| Parameter | Type | Conv. | Msg. | Meaning |
|---|---|---|---|---|
| `LabelID` | []S | ✓ | ✓ | Items carrying any of these labels. |
| `Location` | S | ✓ | ✓ | Exclusive location label ID filter. |
| `Starred` | IntBool | ✓ | ✓ | 1 = starred only, 0 = unstarred only. |
| `NewsletterSubscriptionID` | []S | | ✓ | Messages belonging to these newsletter subscriptions (§17.14). |
| `ID` | []S | ✓ | ✓ | Items with these IDs. |
| `ConversationID` | []S | | ✓ | Messages of these conversations. |
| `AddressID` | S | ✓ | ✓ | Items received on / sent from this address. |
| `ExternalID` | S | ✓ | ✓ | Items with this RFC 5322 Message-ID. |
| `Unread` | IntBool | ✓ | ✓ | 1 = unread only, 0 = read only. |
| `Attachments` | boolean (conv.) / IntBool (msg.) | ✓ | ✓ | With / without attachments. |
| `Keyword` | S | ✓ | ✓ | Keyword search over To, CC, BCC, From and Subject. |
| `From`, `Subject` | S | ✓ | ✓ | Keyword search in one field. |
| `To`, `CC`, `BCC` | S | | ✓ | Keyword search in one field. |
| `Recipients` | []S | ✓ | ✓ | Keyword search over To, CC and BCC. |
| `AutoWildcard` | boolean | ✓ | ✓ | Turn `test` into `*test*`. |
| `Begin`, `End` | I | ✓ | ✓ | Time window (Unix seconds), inclusive. |
| `BeginID`, `EndID` | S | ✓ | ✓ | Tie-breakers for items whose time equals `Begin` / `End`. |
| `Anchor`, `AnchorID` | I, S | ✓ | ✓ | Cursor: value of the current sort field and ID of the item at the page boundary (§16.7.6). |
| `Sort` | S | ✓ | ✓ | `Time` (default), `SnoozeTime`, `Size`, `ID`. |
| `Desc` | IntBool | ✓ | ✓ | 1 = descending. |
| `Page` | I | ✓ | ✓ | Zero-based page index. |
| `PageSize` | I | ✓ | ✓ | ≤ **200**. |
| `Limit` | I | ✓ | ✓ | ≤ **150**; overall cap on returned items. |

Response:

```json
{ "Code": 1000, "Total": 1234, "Stale": 0,
  "Conversations": [Conversation] /* or */ "Messages": [MessageMetadata],
  "TasksRunning": { "<labelID>": [ {} ] } }
```

* `Total` is the number of matching items, independent of paging.
* `Stale` = 1 means the Service index is behind; the result MAY be
  incomplete and the request SHOULD be repeated later.
* `TasksRunning`: §16.5.6.
* In a filtered conversation listing (for example `Unread` set), each
  conversation carries `ContextTime`: the sort value that MUST be used as the
  next `Anchor` (§16.7.6).

#### 16.6.2 Single Objects

* `GET /mail/v4/conversations/{id}[?MessageID=<id>]` →
  `{"Conversation": Conversation, "Messages": [MessageMetadata]}`. HTTP 422
  with code 20052: the conversation does not exist. When `MessageID` is given,
  the response focuses on the context containing that message.
* `GET /mail/v4/messages/{id}` → `{"Message": Message}`. HTTP 422 with code
  2501: the message does not exist.
* `GET /mail/v4/attachments/{id}/metadata` → `{"Attachment": Attachment}`
  (§16.5.4).
* `GET /mail/v4/attachments/{id}` → raw binary data packet (§8.10).

#### 16.6.3 Counts

* `GET /mail/v4/messages/count?OnlyInInboxForCategories=1[&AddressID=<id>]` and
  `GET /mail/v4/conversations/count?OnlyInInboxForCategories=1[&AddressID=<id>]` →
  `{"Counts": [Count]}` for every label. With
  `OnlyInInboxForCategories=1` the category counters only count items that
  are also in the Inbox. A Mobile Client MUST send this parameter. Optional
  `AddressID` restricts counters to that address.
* `GET /mail/v4/messages/count?LabelIDs[0]=…` and
  `GET /mail/v4/conversations/count?LabelIDs[0]=…` restrict the result to
  the given labels.

#### 16.6.4 Conversation Actions

All bodies use `"IDs": [conversation IDs]`. Responses carry `Responses`
(§16.5.6).

| Method & path | Additional body fields | Response extras | Notes |
|---|---|---|---|
| `PUT /mail/v4/conversations/label` | `"LabelID"`, `"Action": 1`, `"SpamAction"` (IntBool, optional) | `UndoToken` | Adds the label to every message of the conversation. For a folder (exclusive) label, this is a move. |
| `PUT /mail/v4/conversations/unlabel` | `"LabelID"` | `UndoToken` | Removes the label from every message. |
| `PUT /mail/v4/conversations/read` | — | — | Marks every message read. Code 2501 for an already-read conversation counts as success. |
| `PUT /mail/v4/conversations/unread` | `"LabelID"` | — | Marks the newest message in `LabelID` unread. Code 2501 for an already-unread conversation counts as success. |
| `PUT /mail/v4/conversations/delete` | `"LabelID"` | — | Permanently deletes the messages of the conversation that are in `LabelID`. |
| `PUT /mail/v4/conversations/snooze` | `"SnoozeTime"` (Unix seconds, MUST be in the future) | `Code` | Moves the conversation from Inbox to Snoozed until `SnoozeTime`. |
| `PUT /mail/v4/conversations/unsnooze` | — | `Code` | Returns the conversation to Inbox. |

The reference profile sends conversation actions with **one ID per request**
and issues the requests concurrently. A compatible implementation MAY batch up
to 150 IDs per request.

#### 16.6.5 Message Actions

Message bulk actions use `"IDs"` with at most **150** IDs per request (§4.9).

| Method & path | Body | Response | Notes |
|---|---|---|---|
| `PUT /mail/v4/messages/label` | `{"IDs", "LabelID", "Action": 1, "SpamAction"?}` | `Responses`, `UndoToken` | |
| `PUT /mail/v4/messages/unlabel` | `{"IDs", "LabelID"}` | `Responses`, `UndoToken` | |
| `PUT /mail/v4/messages/read` | `{"IDs"}` | `Responses` | |
| `PUT /mail/v4/messages/unread` | `{"IDs"}` | `Responses` | |
| `PUT /mail/v4/messages/delete` | `{"IDs", "CurrentLabelID"?}` | `Responses` | Permanent deletion. `CurrentLabelID` names the mailbox the deletion was requested from. |
| `PUT /mail/v4/messages/{id}/mark/ham` | — | `{"Code", "AddedFlag", "EditedIncomingDefaults", "FedLogs", "EditedLabels"}` (booleans) | Not spam; the Service also allow-lists the sender. |
| `PUT /mail/v4/messages/mark/unsubscribed` | `{"IDs"}` | — | Records that the user unsubscribed (sets flag 19). |
| `POST /mail/v4/messages/{id}/relabel` | `{"LabelIDs": [...]}` | `{"Message": MessageMetadata}` | Replaces the label set. |
| `DELETE /mail/v4/messages/empty?LabelID=<id>[&AddressID=<id>]` | — | — | Empties a label (Trash, Spam, Drafts or a user folder/label) asynchronously (§16.8.7); optional `AddressID` scopes the operation to one address. |
| `POST /core/v4/reports/phishing` | `{"MessageID", "MIMEType", "Body"}` | — | Reports phishing. `Body` is the **decrypted** message body (§21, item 23). |

`SpamAction` = 1 on a move to Spam asks the Service to also perform a
one-click unsubscribe when the message supports it.

#### 16.6.6 Labels

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/labels?Type=<1\|3\|4>` | — | `{"Labels": [Label] or {id: Label}}` |
| `POST /core/v4/labels/by-ids` | `{"LabelIDs": [...]}` (≤ 50) | `{"Labels": ...}` |
| `POST /core/v4/labels` | `{"Name", "Color", "Type": 1\|3, "ParentID"?, "Notify": 0\|1}` | `{"Label": Label}` |
| `PUT /core/v4/labels/{id}` | `{"Name", "Color", "ParentID"?, "Notify"?}` | `{"Label": Label}` |
| `PATCH /core/v4/labels/{id}` | `{"Expanded"?, "Notify"?}` (IntBool) | `{"Label": Label}` |
| `DELETE /core/v4/labels/{id}` | — | — |
| `POST /core/v4/labels/{id}/seen` | `{"LastEventID": "<current mail-domain cursor>"}` | — |

Deleting a folder deletes its descendants. Messages whose only exclusive
location was a deleted folder end up with no exclusive location (they remain
in All Mail).

#### 16.6.7 Drafts and Attachments

**Create draft:** `POST /mail/v4/messages`

```json
{
  "Message": {
    "Subject": "...", "Unread": 0,
    "Sender": { "Address": "...", "Name": "..." },
    "ToList": [ { "Address": "...", "Name": "...", "Group": "<path or null>" } ],
    "CCList": [], "BCCList": [],
    "ExternalID": "<Message-ID without <>, or null>",
    "DraftFlags": 0,
    "Body": "<armored OpenPGP message, §16.10.1>",
    "MIMEType": "text/html" | "text/plain"
  },
  "AttachmentKeyPackets": { "<attachmentID>": "<B64 key packets>" },
  "ParentID": "<message id; omitted when not a reply/forward>",
  "Action": 0 | 1 | 2
}
```

* `Action`: 0 reply, 1 reply-all, 2 forward (omitted otherwise).
* `DraftFlags` bits: 16 = request read receipt, 17 = attach public key,
  18 = sign.
* `AttachmentKeyPackets`: for every attachment of the draft that already has
  a Service ID, the key packets of that attachment encrypted to the draft's
  sender address (§16.10.4). Insertion order is preserved.

Response: `{"Message": Message}`.

**Update draft:** `PUT /mail/v4/messages/{id}` with
`{"Message": {...}, "AttachmentKeyPackets": {...}}`. Response:
`{"Message": Message}`. Error 2500 or 15034 means the message is no longer a
draft (it was sent from another session).

**Upload attachment:** `POST /mail/v4/attachments`, `multipart/form-data`,
as §8.10 with these differences: `ContentID` is sent only for inline
attachments; an optional file part `EncSignature` (`blob`) carries the
encrypted detached signature (§16.10.4). Response:

```json
{ "Attachment": { "ID", "Name", "Size", "Disposition", "KeyPackets", "Signature", "EncSignature", "Headers" } }
```

**Delete attachment:** `DELETE /mail/v4/attachments/{id}[?MessageID=<draftID>]`.
Web clients pass `MessageID` as a query parameter.

**Change disposition:** `PUT /mail/v4/attachments/{id}/disposition` with
`{"Disposition": "inline"|"attachment", "ContentID": "<cid without <>; null for attachment>"}`.

#### 16.6.8 Send

**Send a draft:** `POST /mail/v4/messages/{draftID}[?Source=<source>]`

The optional `Source` query parameter identifies the sending origin (for
example `composer`). Clients MAY submit the body either as JSON (below) or as
`multipart/form-data` using bracket-indexed form field names (`Packages[i]...`)
with binary parts for encrypted payloads.

```json
{
  "Packages": [ Package, ... ],
  "AutoSaveContacts": 1,
  "DelaySeconds": 10,
  "DeliveryTime": 1767225600,
  "ExpirationTime": 1767312000
}
```

| Field | Meaning |
|---|---|
| `Packages` | §16.10.6. |
| `AutoSaveContacts` | IntBool; from the mail setting of the same name. |
| `DelaySeconds` | Undo window. Absent or 0 = deliver immediately. When > 0 the send is undoable (§16.10.8). |
| `DeliveryTime` | Scheduled delivery time. Takes precedence over `DelaySeconds`; the message becomes a scheduled send. |
| `ExpirationTime` | Absolute time after which the Service deletes the message for all recipients. |
| `ExpiresIn` | Alternative to `ExpirationTime`: seconds from delivery. |

Absent optional fields are omitted. Response:

```json
{ "Code": 1000, "DeliveryTime": 1767225600, "Sent": Message, "Conversation": Conversation }
```

**Package** (extends §8.9):

| Field | Meaning |
|---|---|
| `Addresses` | Recipient email → sub-package. |
| `MIMEType` | `text/html`, `text/plain` or `multipart/mixed`. |
| `Type` | Bitwise OR of the sub-package `Type`s. |
| `Body` | B64 of the encrypted data packet. |
| `BodyKey` | `{"Key": B64, "Algorithm": "aes256"}`, present when any recipient needs the clear session key. |
| `AttachmentKeys` | Clear attachment session keys, keyed by attachment ID (draft send) or listed by position (direct send). |

**Sub-package:**

| Field | Meaning |
|---|---|
| `Type` | Scheme (§13.12): 1, 2, 4, 16 or 32. |
| `BodyKeyPacket` | B64 PKESK (or SKESK for EO) of the body session key. |
| `AttachmentKeyPackets` | Per attachment: B64 key packet for this recipient. |
| `AttachmentEncSignatures` | Per attachment: B64 encrypted detached signature for this recipient. |
| `Signature` | 0 = no attachment signatures, 1 = attachment signatures provided. |
| `Token`, `EncToken`, `Auth`, `PasswordHint` | EO only (§16.10.6). `Auth` = `{"Version", "ModulusID", "Salt", "Verifier"}`. |

Per-attachment collections are objects keyed by attachment ID for a draft
send, and arrays in attachment order for a direct send (§15.6.15).

**Direct send:** `POST /mail/v4/messages/send/direct` (§15.6.15):
`{"Message": {"Subject", "Sender", "ToList", "CCList"?, "BCCList"?, "MIMEType"?, "Flags"?, "Body", "Attachments": [{"Filename", "MIMEType", "Contents": B64}]}, "ParentID"?, "Action"?, "Packages", "AutoSaveContacts", "AttachmentKeys"?, "ExpirationTime"?, "ExpiresIn"?}`.
`Action` takes the same values as §8.8 (`0` reply, `1` reply-all, `2` forward,
`3` auto-response, `4` read-receipt); `ParentID` and `Action` MAY be `null` or
omitted when unused. Each attachment's `Contents` is the encrypted data packet
followed by its key packets and, if present, its binary detached signature.
Response: `{"Sent": Message}`.

**Cancel send:** `POST /mail/v4/messages/{id}/cancel_send` →
`{"Message": MessageMetadata}`. The message returns to Drafts.

#### 16.6.9 Mail-Settings Updates

| Method & path | Body | Response |
|---|---|---|
| `PUT /mail/v4/settings/mobilesettings` | `{"ListToolbar": [actions], "MessageToolbar": [actions], "ConversationToolbar": [actions]}` | `{"Code"}` |
| `PUT /mail/v4/settings/next-message-on-move` | `{"NextMessageOnMove": 0\|1}` | `{"Code", "MailSettings"}` |
| `PUT /mail/v4/settings/mail-category-view` | `{"MailCategoryView": true\|false}` | `{"Code", "MailSettings"}` |

#### 16.6.10 Incoming Defaults

| Method & path | Parameters / Body | Response |
|---|---|---|
| `GET /mail/v4/incomingdefaults[?Location=&Page=&PageSize=&Keyword=]` | Query params (web) or JSON body `{"Page": n, "PageSize": 100}` (mobile) | `{"IncomingDefaults": [IncomingDefault], "Total", "GlobalTotal"}` |
| `POST /mail/v4/incomingdefaults[?Overwrite=1]` | `{"Email"?, "Domain"?, "Location"}` (one of `Email` or `Domain` is required) | `{"IncomingDefault": IncomingDefault}` |
| `PUT /mail/v4/incomingdefaults/{id}` | `{"Email"?, "Domain"?, "Location"}` | `{"IncomingDefault": IncomingDefault}` |
| `PUT /mail/v4/incomingdefaults/delete` | `{"IDs": [id]}` | `{"Code", "Responses"}` |

Paging continues until `GlobalTotal` entries have been read. With `Overwrite=1`,
creating a rule replaces any existing rule for the same sender/domain. Code
35023 on update means the entry no longer exists; the list SHOULD be
re-synchronised.

#### 16.6.11 Images

* **Proxy:** `GET /core/v4/images?Url=<absolute URL>&DryRun=<0|1>[&UID=<sessionUID>]`. With
  `DryRun=0` the response body is the image and `Content-Type` its type; an
  empty body means the image could not be loaded. With `DryRun=1` the image
  is not returned. In both cases the response header `X-Pm-Tracker-Provider`,
  if present, names the tracking provider the URL belongs to.
* **Sender logo:** `GET /core/v4/images/logo?Address=<email>|Domain=<domain>&BimiSelector=&Size=&MaxScaleUpFactor=&Mode=light|dark&Format=[&UID=<sessionUID>]`
  → image bytes. Either `Address` or `Domain` is required.

#### 16.6.12 Public Keys

`GET /core/v4/keys/all?Email=<address>[&InternalOnly=<0|1>]`:

```json
{
  "Code": 1000,
  "Address":    { "Keys": [ { "Flags": 3, "PublicKey": "<armored>", "Source": 0 } ],
                  "SignedKeyList": { ... } },
  "CatchAll":   { "Keys": [...], "SignedKeyList": { ... } } | null,
  "Unverified": { "Keys": [...] } | null,
  "Warnings":   [ "..." ]
}
```

plus the hosted-domain flag named by `PROP_HOSTED_FLAG` (IntBool: the
address is an official address of the Service) and the hosted-MX flag named
by `PROP_HOSTED_MX_FLAG` (boolean: the domain's MX points to the Service).

* `Address.Keys` are the keys of a hosted address, covered by its signed key
  list. They are the preferred keys. A non-empty list makes the recipient
  **internal** (`RecipientType` 1 of §6.4).
* `CatchAll` holds the keys of a catch-all address of the domain.
* `Unverified.Keys` holds keys that cannot be verified through a signed key
  list, notably keys discovered through Web Key Directory (`Source` = 1) or
  legacy keys. Their presence alone makes the recipient **external with
  keys**.
* `Flags` as §6.4 (1 = not compromised, 2 = can encrypt).
* `Warnings` are Service-provided routing or phishing warnings (strings).

With `InternalOnly=1`, HTTP 422 with code 33102 (address missing) or 33103
(external domain) MUST be treated as "no keys". The Mobile Client MAY cache
responses and MAY fall back to a cached response when the network is
unavailable, but MUST NOT use a cached response for sending when the live
request fails for another reason.

#### 16.6.13 Ancillary Endpoints

* **Feature flags:** `GET /feature/v2/frontend?appName=&userId=&sessionId=&currentTime=&remoteAddress=&<property>=<value>…`
  → `{"Code": 1000, "toggles": [{"name", "enabled", "impressionData", "variant": {"name", "enabled", "feature_enabled", "payload": {"type": "json"|"csv"|"string"|"number", "value"}}}]}`.
  Unknown toggles default to disabled. Clients MAY also pass
  `bridgeStickyKey` (Gateway), `browserFamily` and `webExtensionId` (browser
  extensions). `POST /feature/v2/frontend/client/metrics` reports feature-flag
  usage metrics.
* **Legacy features:** `GET /core/v4/features` (paged; query params `Page`,
  `PageSize`, `Limit` up to 150, `Type`, and comma-separated `Code`) →
  `{"Total", "Features": [{"Code", "Type", "Value", "DefaultValue", "Minimum"?, "Maximum"?, "Global", "Writable", "ExpirationTime", "UpdateTime"}]}`.
* **Reachability:** §16.3.7.
* **Bug report:** `POST /core/v4/reports/bug` (`multipart/form-data`, fields as
  §17.26 plus optional `AsyncAttachments`: `0|1`, `BrowserExtensions`,
  `DisplayMode`, `Country`, `ISP`; optional log archive part named
  `ApplicationLogs` or `logs.zip`, `application/zip`). Response:
  `{"Code": 1000, "Token"?: S}`. When `AsyncAttachments=1`, follow up with
  `POST /core/v4/reports/bug/attachments` (`multipart/form-data` with `Product`,
  `Body`, `Token` from the initial response, and one or more binary file parts)
  → `{"Code": 1000}`.
* **Metrics:** `POST /data/v1/metrics` (§8.12) and legacy `POST /metrics`
  (`{"Log": S, "Title"?: S, "Data"?: any}`). Metric payloads MUST NOT contain
  personal data.
* **Feature-flag override:** `PUT /core/v4/features/{Code}/value` with
  `{"Value": <typed value>}` → `{"Code": 1000, "Feature": {...}}` (same shape
  as a legacy feature). Only features with `Writable` = true accept overrides.
* **Telemetry statistics:** `POST /data/v1/stats` with a single event
  `{"MeasurementGroup": S, "Event": S, "Values"?: {name: number}, "Dimensions"?: {name: S}}`,
  `POST /data/v1/stats/multiple` with `{"EventInfo": [...]}` and header
  `Priority: u=6`, or `POST /data/v1/telemetry` (web product telemetry). Events
  are queued locally and sent in the background. They MUST only be sent if the
  user setting `Telemetry` = 1 and MUST NOT contain personal data.
* **Growth measurements:** `POST /growth/v1/measurement` with one event, or
  `POST /growth/v1/measurements` with an array of events. An event is
  `{"event_type": "install"|"signup"|"sub"|"feature_usage"|"uninstall"|"open"|"opt_out", "event_timestamp_ms": I, "asid": S, "app_package_name": S, "session_start_ms": I?, <additional fields>: string|boolean|number|null}`
  (snake_case names; `asid` is an installation-scoped anonymous identifier).
  Response: `{"session_start_ms": I?}`. These events MUST NOT be sent after
  the user opts out, except the `opt_out` event itself.

### 16.7 Mail-Domain Synchronisation

#### 16.7.1 Initialisation

After login, and on each cold start until it has once succeeded, the Mobile
Client initialises the account. Initialisation runs at most once at a time
per account. The following run concurrently:

* labels: `GET /core/v4/labels?Type=1`, `?Type=3` and `?Type=4`;
* message and conversation counters (§16.6.3);
* contacts (§15.4.3);
* the change-log cursors (§15.3.3) for the core, contacts and mail domains;
* user settings, mail settings and addresses.

Initialisation succeeds only if all of them succeed. The cursors MUST be
taken **before** any listing is fetched, so that changes made during
initialisation are delivered as events afterwards. Initialisation does not
download mailbox contents; mailboxes are filled on demand (§16.7.6) and by
the history back-fill (§16.7.5).

#### 16.7.2 Mail Change-Log Processing

This completes §15.3.9. The mail domain is polled after the core domain
(§15.3.4). For one mail event (`GET /mail/v6/events/{id}`):

1. **Fetch phase.** Run concurrently, skipping objects already in the
   per-event cache (§15.3.5):
   * labels referenced with an action other than delete:
     `POST /core/v4/labels/by-ids`, ≤ 50 IDs per request;
   * conversations referenced with an action other than delete:
     `GET /mail/v4/conversations?ID[0]=…&PageSize=50`, ≤ 50 IDs per request;
   * messages referenced with an action other than delete:
     `GET /mail/v4/messages?ID[0]=…&PageSize=50`, ≤ 50 IDs per request;
   * if `MailSettings` is non-empty: `GET /mail/v4/settings`;
   * if any label was **created**, or `Messages` or `Conversations` is
     non-empty: both count endpoints (§16.6.3).

   If any request fails, the event fails with the first error.
2. **Dependency phase.** For every fetched conversation and message, collect
   label IDs and address IDs that are not in the local replica. Fetch missing
   labels by ID (including missing ancestors of folders, recursively) and
   missing addresses with `GET /core/v4/addresses/{id}`. Store them. Label
   IDs that still cannot be resolved MUST be removed from the fetched objects
   before they are stored.
3. **Apply phase**, in one local transaction, in this order:
   1. mail settings (replace);
   2. labels: delete → remove the label and its counters; create, update →
      upsert the fetched label;
   3. conversations: delete → remove; create, update, update-flags → upsert
      the fetched conversation (a conversation that was not returned by the
      fetch is treated as deleted);
   4. messages: delete → remove the message and its cached body; create,
      update, update-flags → upsert the fetched metadata. A cached body is
      kept on metadata updates;
   5. counters: upsert every fetched message and conversation count;
   6. incoming defaults: if `IncomingDefaults` is non-empty, schedule a full
      re-synchronisation of incoming defaults (§16.6.10) after the
      transaction.
4. **Rebase** pending actions over the changed objects (§16.8.1).
5. Optionally schedule body prefetch (§16.7.8) for the created and updated
   conversations and messages.

`Refresh` = true triggers the mail refresh of §16.7.3 instead.

#### 16.7.3 Mail Refresh

1. Concurrently fetch all labels (types 1, 3 and 4), both counter sets and
   the mail settings.
2. In one transaction: discard every cached mailbox page and every rollback
   item (§16.8.1); upsert the fetched labels; delete every local label that
   is absent from the result **unless it is a system label**; store the
   counters and the mail settings; rebase pending actions.
3. Schedule a full re-synchronisation of incoming defaults.
4. Re-validate the locally known contents of All Mail: walk the local
   conversations (`ViewMode` = 0) or messages (`ViewMode` = 1) of All Mail
   in pages of **50** and, for each page, re-fetch their metadata by ID
   (§16.6.1). Objects that are not returned are deleted locally.

#### 16.7.4 Unified Change Log (Legacy Mode)

A Mobile Client MAY consume the unified change log
`GET /core/v5/events/{id}?ConversationCounts=<0|1>&MessageCounts=<0|1>[&OnlyInInboxForCategoriesCounts=<0|1>]`
(initial cursor from `GET /core/v5/events/latest` or `GET /core/v4/events/latest`)
instead of the domain-split feeds. Events then carry full objects:
`Messages: [{ID, Action, Message: MessageMetadata}]`,
`Conversations: [{ID, Action, Conversation}]`,
`Labels: [{ID, Action, Label}]`, `MailSettings` (object),
`IncomingDefaults: [{ID, Action}]`, `MessageCounts: [Count]` and
`ConversationCounts: [Count]`, together with the core fields of §7.7 and
§15.3.10. They are applied as in §16.7.2 step 3 without a fetch phase.

#### 16.7.5 History Back-Fill

To make older mail available offline and to local search, the Mobile Client
MAY back-fill the replica in the background:

1. The first request is `GET /mail/v4/messages?LabelID[0]=5&Desc=1&PageSize=200`.
2. Each later request adds `End=<time of the oldest message received>` and
   `EndID=<its ID>`. If the first returned message is that same message, it
   is dropped.
3. Received metadata is stored (with the dependency phase of §16.7.2), and
   the range covered by each page (newest and oldest ID and time) is
   persisted, so that back-fill resumes where it stopped after a restart.
4. Back-fill stops when a page is empty. It pauses while offline.

#### 16.7.6 Listing Pagination

A listing covers one or more labels, by conversation or by message,
optionally filtered to unread items, sorted by `Time` or, for Snoozed, by
`SnoozeTime`.

* **First page:** list with `LabelID`, `PageSize` = *n*, `Unread` (if
  filtering), `Desc`, `Sort`.
* **Next (older) page:** list with `Anchor` = sort value of the last item,
  `AnchorID` = its ID and `PageSize` = *n* + 1, same direction. If the first
  returned item is the anchor item, drop it; otherwise, if more than *n*
  items were returned, drop the last.
* **Newer items:** list with `Anchor`/`AnchorID` of the
  newest known item, `PageSize` = *n* + 1 and the **reverse** direction.
* **Filtered conversation listings:** the sort value used as `Anchor` MUST be
  the `ContextTime` returned by the listing for the last conversation, not
  the `ContextTime` of its ConversationLabel.
* **Busy labels:** if a listed label is marked busy locally (§16.8.7) and
  `TasksRunning` names it, the page MUST be treated as empty. If
  `TasksRunning` does not name it, the label is no longer busy.
* Returned objects are stored through the dependency phase of §16.7.2 and
  merged into the replica, so that later events apply to them.
* `Total` from the listing, or the counters of §16.6.3, give the item count.

#### 16.7.7 Remote Search

Keyword search on the Service covers only unencrypted metadata (addresses
and subjects): `GET /mail/v4/messages?LabelID[0]=<scope>&Keyword=<q>&Desc=1&PageSize=n`
for the first page, then `End`/`EndID` of the last result with
`PageSize` = *n* + 1 for later pages (dropping a repeated first item). Body
content can only be searched locally, over decrypted bodies held by the
device; such an index MUST be stored encrypted at rest.

#### 16.7.8 Prefetch and Expiry

* The Mobile Client MAY prefetch and decrypt bodies of recent conversations
  and messages in the background, at low priority, behind user-initiated
  requests.
* A message whose `ExpirationTime` is non-zero and in the past MUST be
  treated as deleted and its local copy removed, even before the Service
  sends the corresponding delete event.

### 16.8 Offline Action Model

#### 16.8.1 General Requirements

Every user mutation of mailbox state is a **pending action** with the
following lifecycle:

1. **Local application.** The action is applied to the local replica
   immediately, in one transaction, so that its effect is reflected in the
   replica even while offline. The action records what it changed, so that it can be
   reverted precisely.
2. **Durable queuing.** The action is persisted. Pending actions survive
   process termination and are executed after restart. Actions that affect
   the same objects MUST be sent in the order in which the user issued them.
   An action that depends on the result of another (for example, uploading
   an attachment to a draft that has not been created on the Service yet)
   MUST wait for it; if the prerequisite fails fatally, the dependent action
   MUST be cancelled and reverted.
3. **Remote execution.** When online, the action is sent. On a retryable
   error (§16.3.6) it stays queued and is retried later. Actions MAY declare a
   retry limit (newsletter unsubscribe: 3; attachment upload: 4).
4. **Revert.** On a fatal error, or when the user cancels the action, the
   local change is undone.
5. **Partial failure.** For bulk endpoints, items whose per-item `Code` is not
   a success code become **rollback items**. A low-priority task later
   re-fetches the metadata of all rollback items (≤ **50** per request,
   §16.6.1) and overwrites the local state, which undoes the optimistic
   change for exactly those items.
6. **Rebase.** When the change log (§16.7.2) or a refresh (§16.7.3) changes
   objects that a pending action touched, the action MUST be re-applied on
   top of the new state, so that unacknowledged user intent is not lost.

Counters (§16.5.5) MUST be adjusted locally together with each action and are
overwritten by the next counter fetch.

#### 16.8.2 Move

A move of conversations or messages to a destination *D* is sent as a
**label** request with `LabelID` = *D* (§16.6.4, §16.6.5). The Service then
removes the previous exclusive location. Locally, for each item:

1. If *D* is Trash: mark all its messages read (remember which ones changed).
2. If *D* is Trash or Spam: remove every label except the non-removable
   labels (§16.5.1), including Starred and user labels.
3. Otherwise, if *D* is not a category:
   * remove each original exclusive location that is a movable folder, a
     user folder or Snoozed;
   * if an original location was Trash or Spam, add Almost All Mail (`15`).
4. Add *D*.
5. If *D* is a category: remove every other category; the folder is kept.
6. If nothing changed, the move is a no-op and SHOULD NOT be sent.

A move whose destination is "no folder" (All Mail) is a local no-op; it can
occur only as the undo of a move out of All Mail.

**Undo of a move.** While the move is still queued, undo cancels it (and
thereby reverts it). After it has been sent, undo is performed by queuing the
inverse label/unlabel actions and, if messages were marked read by step 1,
an unread action for exactly those messages. Clients MAY instead submit the
returned `UndoToken` to `POST /mail/v4/undoactions` (§8.7) while it is valid.

#### 16.8.3 Label As

"Label as" applies a set of user labels to items and removes others, from a
source mailbox. For each (item, label) pair that changes, the Mobile Client
sends **label** or **unlabel** requests grouped by label. An optional
"also archive" choice is a subsequent move to Archive (§16.8.2). Starring is
labelling with `10`; unstarring is unlabelling.

#### 16.8.4 Read and Unread

* Conversations: `read` marks every message of the conversation read;
  `unread` marks the newest message in the current mailbox unread (§16.6.4).
  Locally, an unread action on a conversation that already has unread
  messages in that mailbox is a no-op. Codes 1000 and 2501 are successes.
  Failed items are reverted locally and become rollback items.
* Messages: `read` / `unread` per message.

#### 16.8.5 Permanent Deletion

Permanent deletion is allowed from Trash, Spam and Drafts (and, for
messages, from any mailbox by `CurrentLabelID`). The local items are removed
immediately. Items that exist only locally (never created on the Service) are
simply discarded.

#### 16.8.6 Snooze

* Snooze applies only to conversations in Inbox. The snooze time MUST be in
  the future when the request is sent; otherwise the action fails fatally.
* Locally: remove Inbox, add Snoozed (`16`), set the context snooze time.
  Unsnooze reverses this. When the snooze time passes, the Service returns
  the conversation to Inbox and sets `DisplaySnoozedReminder`.
* Failed items of a snooze are unsnoozed locally; failed items of an unsnooze
  become rollback items.

#### 16.8.7 Emptying a Label

1. Locally: mark the label **busy**, set its message and conversation
   counters to 0, and hide every item currently in it.
2. Send `DELETE /mail/v4/messages/empty?LabelID=<id>`. The Service performs
   the deletion asynchronously; the label stays busy after the response.
3. The label becomes idle when a listing of it (§16.7.6) no longer reports
   it in `TasksRunning`. While busy, listings of it are treated as empty and
   no new local items are added to it.
4. On a fatal error, the counters and items are restored and the label is
   marked idle.

The deleted items are removed from the replica by the change log.

#### 16.8.8 Spam, Not Spam, Phishing, Blocking

* **Report spam:** a move to Spam (§16.8.2), with `SpamAction` = 1 when a
  one-click unsubscribe is also requested.
* **Not spam:** a move to Inbox, followed by an action that sets flag 27
  locally and sends `PUT /mail/v4/messages/{id}/mark/ham` for each message
  (concurrently).
* **Report phishing:** a move to Spam, followed by an action that sets flag
  31 locally and sends the report of §16.6.5. The report includes the
  decrypted body (§21, item 23).
* **Block sender:** create an incoming default with `Location` = 14 for the
  sender address (`POST`), or update the existing one for that address
  (`PUT`). **Unblock:** `PUT /mail/v4/incomingdefaults/delete` with its ID.

#### 16.8.9 Newsletter Unsubscribe

1. Read the `List-Unsubscribe` header from `ParsedHeaders`. Split it at
   commas; strip surrounding whitespace and angle brackets; parse each entry
   as a URL. Keep the first `mailto:` URL and the first other URL.
2. If there is no non-`mailto` URL, the action is not available (mail-based
   unsubscribe is not supported by the reference profile).
3. Locally set flag 19 (Unsubscribed).
4. Send an HTTP `GET` to the URL **directly from the device** (not through
   the Service). A non-success status is an error. Retry at most 3 times.
5. On success, `PUT /mail/v4/messages/mark/unsubscribed` with the message ID.

Step 4 reveals the device's network address to the list operator (§21,
item 23).

#### 16.8.10 Category Seen Marker

To mark a category label as seen when its `LastUnseenMessageEventID` is
non-null, the Mobile Client clears the marker locally and sends `POST /core/v4/labels/{id}/seen` with `LastEventID` = the current
mail-domain cursor (§15.3.1). Only category labels (20–26) accept this
action. If no cursor is known, the action fails and is reverted.

#### 16.8.11 Label and Folder Management

* **Create:** add the label locally, then `POST /core/v4/labels`; store the returned ID. The parent, if any, MUST
  have been created on the Service first.
* **Update:** `PUT /core/v4/labels/{id}`.
* **Expanded flag:** `PATCH` with `Expanded`. Not sent if the
  value would not change.
* **Delete:** mark the label and all its descendants deleted locally, then
  `DELETE /core/v4/labels/{id}`.

#### 16.8.12 Mail-Settings Changes

Mobile settings, next-message-on-move and category view are applied
locally, then sent with the endpoints of §16.6.9. The `MailSettings` object
returned by the latter two replaces the local copy.

### 16.9 Reading Messages

#### 16.9.1 Retrieval

A message body is obtained from the local cache if present; otherwise it is
fetched with `GET /mail/v4/messages/{id}`, decrypted (§16.9.2) and cached
encrypted at rest. A conversation and its message metadata are fetched with
`GET /mail/v4/conversations/{id}`. When a conversation whose
`DisplaySnoozedReminder` is set is fetched for reading, the Mobile Client
marks it read (§16.8.4), which clears the flag.

#### 16.9.2 Body Decryption

1. Select the Address key ring of the message's `AddressID` (§6.3). For a
   password-protected reply (flag 36), or another message encrypted to a
   password, decrypt with that password instead; the result is treated as a
   plain body without signatures.
2. Decrypt `Body` (armored). Collect the signature packets embedded in the
   decrypted message; do **not** verify them yet (§16.9.5). The decrypted
   octets MUST be valid UTF-8 after sanitisation of invalid sequences.
3. If `MIMEType` is not `multipart/mixed`, the plaintext is the body
   (`text/html` or `text/plain`).
4. If `MIMEType` is `multipart/mixed`, the plaintext is a MIME entity. Process
   it as follows:
   * If the root part is `multipart/signed` with exactly two sub-parts, the
     second being `application/pgp-signature`: record that signature together
     with the exact octet range of the first sub-part (from the start of its
     headers to its end), and continue processing with the first sub-part
     only.
   * **Body selection.** If there are `text/html` body parts, the body is
     all of them concatenated with `<br>` LF between them, with CRLF
     normalised to LF, and its type is HTML. Otherwise, if there are
     `text/plain` body parts, the body is all of them concatenated with LF.
     Otherwise the body is empty.
   * **Attachments.** Every other leaf becomes an attachment, except parts of
     type `application/pgp-signature`. Its filename is the part's filename or
     a generated name derived from its content type; duplicate names get
     ` (2)`, ` (3)`, … appended. Its Content-ID is the part's Content-ID or a
     random one. Its disposition is the part's disposition, `attachment` by
     default. These attachments exist only on the device; they are not
     downloaded separately.
   * A `Subject` header inside the MIME entity is the protected subject;
     it takes precedence over the metadata `Subject`.
5. A decryption failure MUST be recorded for that message; the message MUST
   NOT be dropped from the replica.

#### 16.9.3 Attachment Download and Decryption

1. `GET /mail/v4/attachments/{id}` (data packet).
2. B64-decode `KeyPackets` and decrypt the session key with the Address key
   ring of the message. Decrypt the data packet with it.
3. If `Signature` is present, verify it over the plaintext; otherwise, if
   `EncSignature` is present, decrypt it with the same session key and
   verify the contained signature. Use the sender verification keys of
   §16.9.4. The result is advisory.
4. A `cid:` reference in a body refers to an attachment of the same message
   with that Content-ID; references MUST NOT be resolved across messages.

Decrypted attachments MAY be cached; the cache MUST be encrypted at rest and
cleared on sign-out.

#### 16.9.4 Sender Verification Keys

To verify a message from address *a*:

1. If *a* is one of the user's own active addresses: the verification keys
   are that address's keys, except keys flagged compromised. These keys count
   as **self-owned**.
2. Otherwise, concurrently fetch `GET /core/v4/keys/all?Email=a` (§16.6.12)
   and the pinned keys of *a* from the signed contact card (§15.4.7). A
   failure to load contact keys is ignored. The verification keys are the
   pinned keys whose fingerprints are not flagged compromised by the
   Service. The Service keys are not used for verification.
3. **Uses pinned keys** ⇔ at least one pinned key remains after step 2.

Signature verification is performed **only** when the verification keys are
pinned or self-owned. Otherwise the result is *not verified*.

#### 16.9.5 Signature Verification

* **Non-MIME body:** if no signature was collected, the result is *not
  signed*. If there are no verification keys, *no public key*. Otherwise
  verify the collected signature as a detached signature over the plaintext.
* **MIME body:** if no verification keys exist, *no public key*. If a
  signature was embedded in the encrypted message, verify it over the whole
  decrypted MIME entity. Otherwise, if a `multipart/signed` signature was
  recorded, verify it over the recorded octet range after canonicalisation
  to CRLF line endings. Otherwise *not signed*. If several MIME signatures
  exist, the first valid one wins; if none is valid, the result of the first
  is reported.

Results: *valid*, *invalid* (verification failed or bad context),
*no public key*, *not signed*, *not verified* (verification could not run).

#### 16.9.6 Service Encryption Headers

The Service reports how a message was protected in these `ParsedHeaders`
entries:

| Header | Values |
|---|---|
| `X-Pm-Origin` | `internal` (sent by a user of the Service), `external` (received from outside), `import`, `none` |
| `X-Pm-Content-Encryption` | `end-to-end` (encrypted by the sender's client), `on-delivery` (encrypted by the Service on receipt), `on-compose`, `none` |
| `X-Pm-Recipient-Encryption` | Sent messages only: `;`-separated `<percent-encoded email>=<value>` entries, one per recipient, with values `pgp-pm` (internal scheme), `pgp-pm-pinned` (internal, to a pinned key), `pgp-eo` (password-protected), `pgp-mime`, `pgp-mime-pinned`, `pgp-inline`, `pgp-inline-pinned`, `none` |
| `X-Pm-Recipient-Authentication` | Sent messages only: same syntax, values `pgp-pm`, `pgp-eo`, `pgp-mime`, `pgp-inline`, `none` (how each recipient copy was signed) |

Values are compared case-insensitively after trimming; entries are split at
`;`, empty entries are skipped, and the value is the text after the last
`=`. A missing or unparsable header means "unknown". Combined with the
signature-verification result of §16.9.5 and the key origin of §16.9.4,
these headers are the inputs a client needs to report a message's protection
level.

#### 16.9.7 Image Proxy and Tracker Lookup

* When the `ImageProxy` mail setting has bit value 2 set, remote resources
  referenced by a message are fetched through
  `GET /core/v4/images?Url=<url>&DryRun=0` (§16.6.11) instead of directly,
  with `http` URLs upgraded to `https`. An empty response body means the
  resource could not be fetched.
* **Tracker lookup:** `GET /core/v4/images?Url=<url>&DryRun=1` returns no
  content; a response header `X-Pm-Tracker-Provider` identifies the URL as a
  tracker of the named provider. The reference profile performs this lookup
  only when the proxy is enabled, and caches the result per message for
  **3 days**.

#### 16.9.8 Sender Logos

`GET /core/v4/images/logo` (§16.6.11) returns the logo for a sender address
or domain. The `BimiSelector` of the message Sender, when present, is passed
through. `DisplaySenderImage` on the Sender and the `HideSenderImages` mail
setting indicate whether a logo is expected to be requested.

### 16.10 Composing and Sending

#### 16.10.1 Draft Lifecycle

* Each save creates the draft on the Service (§16.6.7) the first time and
  updates it afterwards. Saves are pending actions (§16.8).
* **Draft body encryption** (differs from §9.4): the UTF-8 body is encrypted
  to the sender address's primary key **and signed** with it, armored.
* If an update fails with code 2500 or 15034 (already sent / no longer a
  draft), the local draft MUST be converted into a sent message (remove
  labels 8 and 1, add 7) and its metadata re-fetched. Code 15033 means the
  draft no longer exists on the Service.
* Attachments that have not finished uploading are omitted from
  `AttachmentKeyPackets`; the next save after the upload includes them.
* `DraftFlags` is always 0 in the reference profile. Read-receipt requests
  are not sent.
* **Public-key attachment.** If the `AttachPublicKey` mail setting is 1, the
  draft carries an attachment holding the armored public key of the sender
  address's primary key: MIME type `application/pgp-keys`, disposition
  `attachment`, filename
  `publickey - <address email> - 0x<first 8 hex digits of the fingerprint, upper case>.asc`.
  A draft holds at most one; when the sender address changes, it is replaced
  by the key of the new address. It is uploaded like any other attachment
  (§16.10.4).

#### 16.10.2 Replies and Forwards

* A reply or forward is created with `ParentID` = the source message ID and
  `Action` = 0 (reply), 1 (reply all) or 2 (forward) (§16.6.7). The source
  MUST NOT be a draft and MUST exist on the Service. The Service sets the
  parent's replied/forwarded flags when the message is sent.
* **Sender:** the address that received the source (its `AddressID`), if it
  can send (§16.10.3).
* **Inherited attachments:** a forward inherits all attachments of the
  source, a reply only its inline attachments. Inherited Service attachments
  are referenced by ID in `AttachmentKeyPackets`, with key packets
  re-encrypted to the new sender's primary key (§16.10.4 step 5).
  Attachments that existed only inside a PGP/MIME body (§16.9.2) have no
  Service ID and MUST be uploaded as new attachments of the draft.
* **Expiration:** if the source expires, the draft inherits the remaining
  lifetime measured from now: *now* + (`ExpirationTime` − `Time`) of the
  source.
* **Alias sender:** if the source's `X-Original-To` header contains a `+tag`
  sub-address, the draft's `Sender.Address` is the replying address with the
  same `+tag` inserted before `@`. The Service matches it to the owning
  address.

#### 16.10.3 Sender Address

Valid senders are the addresses with `Send` ≠ 0 and `Status` = 1, plus the
alias form of §16.10.2 if applicable. Addresses on the operator's premium
short domain require a paid plan. Changing the sender re-encrypts the draft
body and the attachment key packets to the new address (§16.10.4).

#### 16.10.4 Attachments

1. **Limits:** at most **100** attachments and **25 MiB** total per message;
   a single attachment larger than 25 MiB is rejected before upload.
2. **Encryption:** generate a session key; encrypt the session key to the
   sender address's primary key (`KeyPackets`); encrypt the plaintext with the
   session key (`DataPacket`); create a binary detached signature over the
   plaintext with the same key (`Signature`); and encrypt that signature
   with the same session key (`EncSignature`).
3. **Inline images** get a new random UUID as Content-ID and disposition
   `inline`; HTML references them as `cid:<uuid>`.
4. **Upload** per §16.6.7, after the draft exists on the Service. Errors:
   11109 → the message was already sent; 11100 → storage quota exceeded;
   2024 → too large or too many (disambiguate with the local totals).
5. **Inherited attachments** (forwards, or a sender change): their key
   packets MUST be decrypted with the original address keys and re-encrypted
   to the new sender's primary key, then sent in `AttachmentKeyPackets` with
   the next create or update.
6. **Remove:** `DELETE /mail/v4/attachments/{id}`. **Inline ↔ attachment:**
   `PUT …/disposition` (§16.6.7); code 11126 means the message is no longer a
   draft.

#### 16.10.5 Recipient Send Preferences

Per recipient, the Mobile Client resolves send preferences as in §13.12, with
these differences:

* **Keys** come from `GET /core/v4/keys/all` (§16.6.12) and from the pinned
  keys in the signed contact card. A recipient with `Address.Keys` is
  internal; with only `Unverified.Keys`, external with keys.
* **Encryption disabled.** If an internal recipient's address keys are all
  unusable for encryption (the recipient disabled end-to-end encryption, for
  example for forwarding), then *e* = false, *s* = false and the scheme is
  not 1.
* **Pinned-key mismatch.** If the contact pins keys but none matches a key
  served by the Service, sending MUST NOT proceed until one of the served keys
  is explicitly trusted (§21, item 24).
* **Password protection (EO).** If the draft has a message password and the
  recipient is external with *e* = false, the scheme is **2**; then *e* =
  true and *s* = true.
* **PGP/Inline** (8) is never produced; it is replaced by PGP/MIME (16).
* **MIME type:** scheme 16 or 32 → `multipart/mixed`; scheme 2 → the
  draft's MIME type; schemes 1 and 4 → `text/plain` if the draft is
  plain text, otherwise the contact's preferred MIME type if set, else
  `text/html`.
* **Sending to oneself**: own addresses use the own active address keys, with
  *e* = *s* = true and scheme 1.

Address-not-found (33102) for a recipient blocks sending and identifies that
recipient. Recipients are validated syntactically before resolution.

#### 16.10.6 Package Construction

1. **Bodies.** Determine the set of MIME types demanded by the recipients and
   build one body per type, each **signed and encrypted** to the sender
   address's primary key:
   * `text/html`: the HTML body (a plain-text draft is sent as is);
   * `text/plain`: the plain body, or the HTML body converted to text
     (sanitised; links and images not decorated);
   * `multipart/mixed`: a MIME entity built as specified in §16.10.6.1.
     Attachment plaintexts are embedded.

   Split each encrypted body into its data packet (`Body`) and its session
   key.
2. **Sub-packages** per recipient, in the package of its MIME type:
   * **1 (internal) and 16 (PGP/MIME):** `BodyKeyPacket` = body session key
     encrypted to the selected key. For scheme 1 only, for every attachment:
     decrypt its session key with the sender keys, encrypt it to the
     recipient key (`AttachmentKeyPackets`) and, if a signature exists,
     encrypt the signature to the recipient key
     (`AttachmentEncSignatures`); `Signature` = 1 if *s* and every attachment
     has a signature, else 0. A missing selected key is an error.
   * **4 (clear):** package `BodyKey` = clear body session key; package
     `AttachmentKeys` = clear attachment session keys (filled once per
     package); `Signature` = 0.
   * **32 (clear MIME):** package `BodyKey`; `Signature` = 1 if *s*.
   * **2 (EO):** fetch `GET /auth/v4/modulus` once per send. Generate a 32-octet
     random token *t*; `Token` = B64(*t*); `EncToken` = *t*'s B64 text
     encrypted with the message password (armored, symmetric);
     `Auth` = an SRP verifier for the message password (§16.4.3 step 4) with
     `ModulusID`; `PasswordHint` = the hint or empty string;
     `BodyKeyPacket` = body session key encrypted with the password (SKESK);
     `AttachmentKeyPackets` = attachment session keys encrypted with the
     password; `Signature` as for scheme 1.
3. Package `Type` = OR of its sub-package types.
4. Attachment entries are keyed by attachment ID (draft send) or listed by
   attachment position (direct send).

The message password MUST be at least **8** characters. It is stored with
the draft only in encrypted form and is never sent to the Service.

##### 16.10.6.1 Outgoing MIME Body

The `multipart/mixed` package body has this structure:

```
multipart/mixed
├── BODY
└── attachment parts 1 … n   (inline and regular attachments, in draft order)
```

where BODY is:

* HTML draft: `multipart/alternative` containing (1) `text/plain` with the
  HTML converted to text and (2) `multipart/related` containing only the
  `text/html` part;
* plain-text draft: the `text/plain` part alone;
* empty draft: an empty `text/plain` part.

Inline and regular attachments are siblings of BODY at the top level, in the
order in which they appear in the draft; inline images are **not** placed
inside the `multipart/related` part. An inline attachment without a
Content-ID is emitted as a regular attachment.

**Part headers:**

| Part | Headers |
|---|---|
| multipart | `Content-Type: multipart/<subtype>;boundary=<boundary>` |
| `text/plain` | `Content-Type: text/plain;charset=utf-8`, `Content-Transfer-Encoding: quoted-printable` |
| `text/html` | `Content-Type: text/html;charset=utf-8`, `Content-Transfer-Encoding: base64` |
| attachment | `Content-Type: <type>; filename="<name>"; name="<name>"` (type `application/octet-stream` if unknown), `Content-Transfer-Encoding: base64`, `Content-Disposition: attachment; filename="<name>"; name="<name>"` |
| inline | as attachment, with `Content-Disposition: inline; …` and `Content-ID: <<cid>>` (angle brackets added; any brackets in the stored value are removed first) |

* Boundaries are unique random strings chosen by the writer; receivers MUST
  NOT depend on their format.
* Base64 lines are at most 76 characters (RFC 2045). Quoted-printable
  encoding follows RFC 2045.
* Non-ASCII parameter values (for example filenames) are encoded by the MIME
  writer; RFC 2231 encoding is RECOMMENDED.
* The entity has no top-level message headers (no From, To, Subject, Date);
  those are carried by the Service from the draft metadata.

An illustrative entity is given in Appendix E.5.

#### 16.10.7 Submission

1. Locally: verify that there is at least one recipient and that every
   attachment has been uploaded; set the Sent flag; remove Drafts and All
   Drafts; add Outbox (or All Scheduled for a scheduled send).
2. Save the draft (§16.10.1) so that the Service copy matches.
3. Resolve preferences (§16.10.5), build packages (§16.10.6) and send
   (§16.6.8) with `DelaySeconds` = the `DelaySendSeconds` mail setting and
   `AutoSaveContacts` from the mail settings.
4. On success, replace the local message and conversation with the returned
   `Sent` and `Conversation` and remember `DeliveryTime`.

**Scheduled send.** `DeliveryTime` MUST be in the future when sent (else
"schedule expired"). At most **100** messages may be scheduled; the client
MUST check the All Scheduled counter (label `12`) first.

**Expiration.** `ExpirationTime` MUST be at least **15 minutes** in the
future when sent. Code 2023 means the time is too soon.

**Error handling:**

| Code | Meaning | Client behaviour |
|---|---|---|
| 2500 | Already sent | Drop the local draft state; the change log delivers the sent message. |
| 2501 | Draft does not exist | Report. |
| 2023 | Expiration too soon | Report. |
| 2024 | Message too large (body + attachments > 25 MiB) | Report. |
| other 4xx with `Error` | Validation | Report the Service text. |

#### 16.10.8 Undo Send and Cancel Schedule

* While the undo window (`DelaySendSeconds` after `DeliveryTime` was issued)
  is open, the send can be cancelled: `POST /mail/v4/messages/{id}/cancel_send`.
  Locally the message moves back from Sent to Drafts; the returned metadata
  replaces it. Code 2511 means the window closed (the message stays sent);
  2501 means the draft no longer exists.
* A scheduled message can be cancelled the same way before its delivery
  time. Code 2500 means it was already delivered.
* Undo send is a pending action (§16.8.1) that is executed ahead of
  ordinary actions; if it reaches the Service too late, code 2511 reverts it.
* Cancel-schedule MUST NOT be queued for later execution: it is sent
  immediately and fails if the device is offline, because a delayed
  cancellation could arrive after delivery. If the local message is not yet
  marked as scheduled, the client first processes pending change-log events
  for it.

#### 16.10.9 Discard

Discarding a draft deletes it locally and, if it exists on the Service,
`PUT /mail/v4/messages/delete` with `CurrentLabelID` = `8`.

### 16.11 Payments and Subscriptions

Mobile Clients sell subscriptions through the platform's in-app purchase
system and register the purchase with the Service. All endpoints are
authenticated except where noted.

#### 16.11.1 Availability

`GET /payments/v6/status/{vendor}` (vendor: `google` or `apple`) →

```json
{ "Code": 1000,
  "Location": { "CountryCode": "CH", "State": null, "ZipCode": null },
  "PaymentMethods": { "Card":    { "State": 1, "Reason": null },
                      "Paypal":  { "State": 1, "Reason": null },
                      "Bitcoin": { "State": 0, "Reason": "..." },
                      "InApp":   { "State": 1, "Reason": null } } }
```

`State`: 0 = disabled, 1 = enabled. When `InApp.State` = 0, in-app purchases
cannot be registered (§16.11.4).

#### 16.11.2 Plans

`GET /payments/v5/plans?Currency=&Vendor=&State=&Timestamp=&Fallback=` →
`{"Plans": [Plan], "DefaultCycle": I}`.

**Plan**: `ID`, `Name` (nullable), `Title`, `Description`, `State`, `Type`
(0 = add-on, 1 = primary plan), `Features` (bitmask), `Services` (bitmask),
`Layout`, `Offers` (opaque array), `Instances`, `Entitlements`,
`Decorations`.

* **Instance**: `{"Cycle": months, "Description", "PeriodEnd", "Price": [{"ID", "Currency", "Current": minor units}], "Vendors": {"Google"|"Apple": {"ProductID", "CustomerID"?}}}`.
  `Vendors.<store>.ProductID` is the store product to purchase for that
  plan and cycle.
* **Entitlement** (tagged by `Type`):
  `{"Type": "description", "Text", "IconName", "Hint"?}` or
  `{"Type": "progress", "Text", "Title"?, "Min", "Max", "Current", "IconName"?}`.
* **Decoration** (tagged by `Type`): `{"Type": "starred", "IconName"}` or
  `{"Type": "badge", "Text", "Anchor", "PlanID"}`.

`GET /payments/v5/resources/icons/{name}` returns the icon image referenced
by `IconName`.

#### 16.11.3 Current Subscription

`GET /payments/v5/subscription` →
`{"Subscriptions": [Subscription], "UpcomingSubscriptions": [Subscription]}`.

**Subscription**: `ID`, `Name`, `Title`, `Description`, `Cycle`,
`CycleDescription`, `Currency`, `Offer`, `Amount`, `RenewAmount`,
`Discount`, `RenewDiscount`, `PeriodStart`, `PeriodEnd`, `CreateTime`,
`CouponCode`, `Renew` (0/1), `External` (non-zero when billed by an app
store), `BillingPlatform`, `Entitlements`, `Decorations`. All but
`Title`, `Description`, `Entitlements` and `Decorations` are nullable.

`GET /payments/v5/methods/{id}` → `{"PaymentMethod": {"ID", "Type", "Autopay" (B), "External" (B), "Order", "Details"}}`,
where `Details` is one of:
card `{"Last4", "Brand", "ExpMonth", "ExpYear", "Name"?, "Country"?, "ZIP"?, "ThreeDSSupport"}`;
PayPal `{"BillingAgreementID", "PayerID"?, "Payer"}`;
direct debit `{"AccountName", "Country", "Last4"}`.

#### 16.11.4 Registering an In-App Purchase

1. Complete the purchase with the platform store.
2. `POST /payments/v5/tokens`:

```json
{ "Amount": 499, "Currency": "CHF",
  "Payment": { "Type": "google",
               "Details": { "orderID": "...", "customerID": "...", "productID": "...",
                            "packageName": "...", "purchaseToken": "..." } } }
```

   For the other mobile platform: `"Type": "apple-recurring"` with
   `"Details": {"TransactionID", "ProductID", "BundleID", "Receipt"}`.
   Response: `{"Code": 1000, "Token": "<payment token>", "Status": I}`.
3. `POST /payments/v5/subscription`:

```json
{ "Cycle": 12, "Currency": "CHF", "Plans": { "<plan name>": 1 },
  "CouponCode": null, "Codes": null, "GiftCode": null,
  "Amount": 499, "PaymentToken": "<token from step 2>" }
```

   `Plans` maps plan names to quantities. `PlanIDs`, `CurrencyID` and
   `Payments` are alternative forms accepted by the Service. Absent optional
   values are sent as `null`.
4. Refresh the user (`GET /core/v4/users`) to pick up the new `Subscribed`
   value.

A purchase that was completed in the store but could not be registered
(for example after a network failure) SHOULD be registered again later from
the store's purchase record, without starting a new purchase. Payment error codes are listed in
Appendix C.23.

### 16.12 Error Summary

| Code | HTTP | Context | Meaning / behaviour |
|---|---|---|---|
| 2001 | 422 | various | Invalid value. Report. |
| 2011 | 422 | various | Action not allowed. Report. |
| 2023 | 422 | send | Expiration too soon. |
| 2024 | 422 | send, upload | Too large / too many attachments. |
| 2032 | 422 | various | Feature disabled; re-fetch feature flags. |
| 2500 | 422 | draft update, send, cancel | Message already sent. |
| 2501 | 422 | fetch by ID, read/unread, send | Object does not exist (read/unread: already in that state). |
| 2511 | 422 | cancel send | Undo window closed. |
| 8002 | 422 | password change | Current password wrong. |
| 9001 | 422 | any | Human verification (§16.3.4). |
| 9002 | 422 | any | Device verification required; report. |
| 9100–9106 | 403 | any | Missing scope (for example second factor pending, or re-authentication required). |
| 10001–10004 | 422 | login | Login failed / account deleted / disabled / paid plan required. |
| 10013 | 400/422 | refresh | Refresh token invalid; sign the account out locally. |
| 10101, 10102 | 422 | second factor | Invalid code; stay in want-second-factor. |
| 10300–10303 | 422 | device-bound sessions | Device not found / inactive / token invalid / rejected. |
| 10400 | 422 | login | Missing SRP parameters; key/password setup needed. |
| 11100 | 422 | upload | Storage quota exceeded. |
| 11109 | 422 | upload | Message already sent. |
| 11125, 11127 | 422 | attachments | Message / attachment does not exist. |
| 11126 | 422 | disposition | Message is not a draft. |
| 12087 | 422 | sign-up, login | Human-verification token invalid. |
| 15033 | 422 | draft update | Draft no longer exists; create a new one. |
| 15034 | 422 | draft update | Message is no longer a draft. |
| 15225 | 422 | search | Search syntax error. |
| 20052 | 422 | conversation fetch | Conversation does not exist. |
| 33101–33104 | 422 | key lookup | Invalid email / address missing / external domain / key transparency failure. |
| 35023 | 422 | incoming defaults | Entry does not exist; resync. |

---

## 17. Account, Key and Mail-Management Client Profile

This section specifies the rest of a full-featured API client, here called the
**Management Client**. It covers re-authentication scopes, account security
settings, account recovery, the complete key-management lifecycle, Key
Transparency, address, label, filter and forwarding management, further
message operations, newsletter subscriptions, SMTP submission tokens,
recipient-side access to password-protected messages, and the change-notification
channel.

The section builds on §§4–9, §15 and §16. Where this section says nothing
about a behaviour, §16 applies. All paths are relative to `API_BASE_URL`.
Requests are authenticated unless marked *anonymous*. Anonymous requests use
an anonymous session (§16.3.2).

### 17.1 Overview and Scope

| Capability | Summary | Section |
|---|---|---|
| Transport additions | Paged collections, missing-scope handling and re-authentication, API-driven ownership verification, the change-notification channel. | 17.3 |
| Account security | User settings, second-factor enrolment, recovery email and phone, authentication log, password reminders, account deletion. | 17.4 |
| Account recovery | Recovery methods, password reset by ownership code, recovery phrase, recovery file and secret, session-based recovery. | 17.5 |
| Key management | Key flags, key versions, signed key lists, key creation, import, primary and flag changes, deletion, rotation, reactivation, migration and format upgrade. | 17.6 |
| Key Transparency | Epoch, VRF and Merkle-proof verification, outbound key verification, pending commitments and self-audit. | 17.7 |
| Addresses and labels | Address creation, ordering, enabling, renaming and type changes; label ordering and availability. | 17.8, 17.9 |
| Mail settings | Update endpoints and the auto-responder. | 17.10 |
| Filters | The filter object, the simple model, tree construction and retroactive application. | 17.11 |
| Forwarding | Unencrypted and end-to-end encrypted forwarding through proxy re-encryption. | 17.12 |
| Message operations | Batch body retrieval, context-wide batch actions, expiration, forced send, read receipts and one-click unsubscribe. | 17.13 |
| Newsletter subscriptions | Listing, unsubscribing and sender-wide filters. | 17.14 |
| SMTP submission tokens | Per-address credentials for the Service's own submission server. | 17.15 |
| Password-protected messages | Recipient-side retrieval, decryption and reply. | 17.16 |
| Contacts | Group membership, export and bulk deletion. | 17.17 |
| Optional services | Breach alerts, retention rules and organisation-wide sender rules. | 17.18 |
| Session extensions | Path aliases, claimed-address login, SSO completion, token-based sessions, session inventory, persisted session secrets, general forks, third-party authorisation, the complete User object. | 17.19 |
| Device-bound sessions | Device secret, confirmation codes, activation and recovery devices. | 17.20 |
| Delegated access | Emergency contacts and recovery contacts. | 17.21 |
| Organisation membership | Invitations, several organisations, joining links. | 17.22 |
| Organisation policies | Password policies, second-factor requirement, sign-in identifiers. | 17.23 |
| Billing | Plans, subscription, price checks, payment tokens and methods, invoices, credits, entitlements. | 17.24 |
| Referrals | Referral programme and trials. | 17.25 |
| Ancillary endpoints | Sign-up checks, reports, partner and miscellaneous account endpoints. | 17.26 |
| Change log | Account entities of the core change log. | 17.27 |
| Sign-in and sign-up | Session lifecycle, request-handling rules, human verification, the complete password and single-sign-on sign-in, address and key setup, sign-up, invited-member activation, password modes. | 17.28 |

**Out of scope:** user-interface behaviour; local search indexing; calendar
management beyond §15 (sharing, subscriptions, booking pages); the password
manager (specified separately in §18); file storage, VPN, wallet,
conferencing and assistant products;
third-party mailbox importers and their OAuth connections; store-specific
purchase flows beyond §16.11; and the interactive approval steps of payment
processors and identity providers, which run outside the API client.

### 17.2 Additional Terminology

| Term | Meaning |
|---|---|
| **Scope** | A capability attached to a session by the Service. Some operations require a scope that a session only holds for a short time after re-authentication. |
| **Elevated session** | A session that currently holds the `password` scope (§17.3.2). |
| **Address-key token** | The random passphrase of an address key, stored encrypted to and signed by the user key (§6.3, §16.4.3). |
| **Legacy address key** | An address key protected directly with the salted key passphrase (no `Token`/`Signature`). |
| **v4 key / v6 key** | An OpenPGP key of version 4 (RFC 4880) or version 6 (RFC 9580). |
| **Signed key list (SKL)** | A signed statement of an address's active keys, their flags and which key is primary (§17.6.3). |
| **Epoch** | One published state of the Key Transparency tree (§17.7). |
| **Verified epoch** | The latest epoch at which the user's own client fully audited an address (§17.7.9). |
| **Recovery phrase** | A 12-word mnemonic that can unlock a copy of the user keys (§17.5.3). |
| **Recovery secret / recovery file** | A random secret registered with the Service, and a file containing the user keys encrypted with that secret (§17.5.6). |
| **Forwarder / forwardee** | The user whose incoming mail is forwarded, and the recipient of the forwarded copies (§17.12). |
| **Proxy instance** | The parameters that let the Service transform a message encrypted to the forwarder's key into one that the forwardee's key can decrypt, without decrypting it (§17.12.4). |
| **EO recipient** | An external recipient of a password-protected message (§16.10.6, §17.16). |

### 17.3 Transport Additions

#### 17.3.1 Paged Collections

Many collections are paged with `Page` (0-based) and `PageSize` and return a
`Total`. Unless an endpoint states otherwise, the Management Client fetches
page 0, computes ⌈`Total` / `PageSize`⌉ pages, and fetches the remaining pages.
It MAY fetch them concurrently. The reference profile uses a page size of
50, issues pages in chunks of 10 with a 100 ms pause between chunks, and
abandons the whole collection on the first failed page.

#### 17.3.2 Scopes and Re-authentication

`GET /core/v4/auth/scopes` → `{"Scopes": [S]}` lists the scopes the session
holds. The scope names that affect client behaviour are:

| Scope | Meaning |
|---|---|
| `self` | The session belongs to the user itself, not to an administrator acting on the user's behalf. |
| `password` | Recently re-authenticated with the password (and second factor). Required for sensitive changes. |
| `locked` | Granted by unlocking. Required for some operations of accounts in a locked state. |
| `delinquent` | Reported as *missing* when an operation requires an account without unpaid invoices. |

**Missing scope.** A request that needs a scope the session lacks fails with
HTTP **403**. `Details.MissingScopes` lists the missing scopes. The
Management Client MUST handle the response as follows:

1. `delinquent` listed: report the unpaid-account condition. Do not retry.
2. Otherwise, `locked` listed: run the re-authentication procedure below
   with scope `locked`, sending the proof to `PUT /core/v4/users/unlock`.
   On success, repeat the original request once.
3. Otherwise, `password` listed: run the re-authentication procedure with
   scope `password`. Send the proof **inside the original request**: repeat
   the original request with `ClientEphemeral`, `ClientProof`, `SRPSession`
   and, when a second factor is required, `TwoFactorCode` or `FIDO2`
   (§5.2.2) merged into its JSON body. The response MUST carry a
   `ServerProof` equal to the expected M2. Otherwise the client MUST treat the
   call as failed.

Error code **9100** (HTTP 403) means a scope is missing in a way that
re-authentication cannot fix. It MUST be reported, not retried.

**Re-authentication procedure.**

1. `POST /auth/v4/info` with `{"Intent": "Auto", "ReauthScope": "password"|"locked"}`.
   No `Username` is sent; the session identifies the user. The response is the
   SRP challenge of §5.1.1. It also carries a `2FA` object (`Enabled` bitmask:
   1 = TOTP, 2 = FIDO2, plus the FIDO2 assertion options of §5.2.2).
2. If the response carries `SSOChallengeToken`, or is code **8100** (in which
   case repeat with `Intent` = `SSO` to obtain the token), the account uses
   single sign-on. Complete the identity-provider
   flow of §16.4.13 to obtain an SSO re-authentication token, and send the
   original request (or the unlock request) with `"SsoReauthToken": "<token>"`
   merged into its body instead of SRP fields. Code **9107** means that this
   token is invalid or expired; the flow MUST restart from step 1.
3. Otherwise compute the SRP proof for the user's login password (§5.1.3 –
   §5.1.5).
4. A second factor is required only for scope `password`, and only when
   `2FA.Enabled` ≠ 0. It is never required for scope `locked`.
5. Code **8002** means a wrong password. The procedure MAY be repeated.

**Explicit elevation and locking.**

* `PUT /core/v4/users/password` with SRP proof fields only (§16.4.7 step 1)
  grants the `password` scope without changing anything. The Service decides
  how long it lasts.
* Write endpoints marked **(P)** in this section require the `password`
  scope. Many of them accept `"PersistPasswordScope": true`, which asks the
  Service to keep the scope after the call. Without it, the Service MAY
  consume the scope.
* `PUT /core/v4/users/lock` drops all elevated scopes. A client SHOULD call it
  after finishing a sensitive operation. A failure of this call MUST be
  ignored.

**Restricted account.** Code **12100** means the account is in a restricted
state. The client MUST report the `Error` text and MUST NOT retry.

**Password-hash upgrade at login.** If the SRP challenge of a successful
login used a password-hash version below 4 (§5.1.3), the client SHOULD send
`PUT /core/v4/settings/password/upgrade` with an SRP verifier (`Auth`,
§16.4.3 step 4) for the same password, computed with version 4.

#### 17.3.3 Ownership Verification Without a Browser

A human-verification challenge (code 9001, §16.3.4) whose
`HumanVerificationMethods` include `ownership-email` or `ownership-sms` can
be solved through the API:

1. `GET /core/v4/verification/{method}/{token}` →
   `{"ChallengeType", "ChallengeText", "ChallengeDestination"}`. The
   destination is shown redacted.
2. `POST /core/v4/verification/{method}/{token}` sends a one-time code to the
   destination. Repeating the call sends a new code.
3. `POST /core/v4/verification/{method}/{token}/{code}` → `{"Token": S}`.
   Code **12087** means a wrong code.
4. Repeat the original request once with
   `x-pm-human-verification-token: <Token>` and
   `x-pm-human-verification-token-type: <method>`.

A captcha that was solved outside the Service page is submitted with
`POST /core/v4/verification/captcha/{token}` and `{"CaptchaToken": S}`.

#### 17.3.4 Change-Notification Channel

The Service can push a hint that new change-log entries exist, so that
clients need not wait for the next poll. The channel is an optimisation only.
Polling (§12.2, §15.3, §16.7) remains the source of truth, and every failure
of the channel MUST be handled silently.

**Connection.**

1. `POST /event-notifier/v1/connection-token` →
   `{"ConnectionToken": {"Token": S}}`. The token is valid for about two
   minutes. A fresh token MUST be fetched for every connection attempt.
2. Open `GET /event-notifier/v1/events?ConnectionToken=<token>` either as a
   Server-Sent Events stream (`text/event-stream`), or as a WebSocket on the
   same URL with the `wss` scheme. The session cookies, if any, accompany the
   request; no other credential is needed.
3. Frames carry an event name and data. Over SSE these are the `event` and
   `data` fields. Over WebSocket each message is a JSON object
   `{"event": S, "data": S|object}`; object data is treated as its JSON
   serialisation.

| Event | Data | Client action |
|---|---|---|
| `Hello` | JSON `{"id": S}` | Subscribe the connection (below). |
| `Ping` | JSON `{"type": S, "identifier": S}` | Poll the matching change log now. |
| `Goodbye` | — | Reconnect. |
| `Error` | text | Log only. |

Unknown events and malformed data MUST be ignored.

**Subscription.** After `Hello`, send
`POST /event-notifier/v1/connection/{id}/loops` with
`{"Add": [{"Type": S, "Identifier": S}], "Remove": [{"Type": S, "Identifier": S}]}`.
`Type` is one of `core`, `mail`, `contacts`, `calendar`, `lumo`, `meet` or
`legacy` (§15.3.10, §16.7.4); other product-specific values exist. `Identifier`
is the user ID for user-scoped change logs and the calendar ID for per-calendar
change logs. Entries in `Add` subscribe the connection; entries in `Remove`
unsubscribe it. Pings arrive only after a successful subscription.

**Polling while connected.** While the channel is subscribed, a client MAY
lengthen its polling interval. It MUST NOT exceed 60 times its normal
interval (30 minutes for the 30-second web default).

**Reconnection.** After a dropped connection or a `Goodbye`, the client closes
the connection and reconnects after 2 s × *F*(*n*) + U[0, 1 s], where *F* =
1, 1, 2, 3, 5, 8, 13 and *n* is the number of consecutive failures. After
seven failed attempts it stops until the network comes back or the
application becomes active again; it then retries at once with *n* reset. The
counter is reset after a connection has stayed up for one polling interval.

### 17.4 Account Security Settings

#### 17.4.1 User Settings (Extensions)

In addition to §16.5.10, `GET /core/v4/settings` returns:

| Field | Type | Meaning |
|---|---|---|
| `2FA.Enabled`, `2FA.Allowed` | I | Bitmask: 1 = TOTP, 2 = FIDO2. `Allowed` lists the methods the user may enable. |
| `2FA.ExpirationTime` | I | Nullable. If set, a second factor must be enabled before this time. |
| `Password.Mode` | I | 1 = one-password mode, 2 = two-password mode (separate mailbox password). |
| `Password.ExpirationTime` | I | Nullable. If set, the password must be changed before this time. |
| `Email`, `Phone` | object | `{"Value", "Status": 0 unverified \| 1 verified, "Notify": B, "Reset": B, "UpdateTime": ISO 8601 string or null}`. `Reset` = 1 allows password reset through this channel. |
| `LogAuth` | I | Authentication log: 0 disabled, 1 basic, 2 advanced (records network addresses). |
| `HighSecurity` | object | `{"Eligible": B, "Value": B, "SummaryEmail": B}`. Enhanced account protection. |
| `BreachAlerts` | object | `{"Eligible": B, "Value": B, "EmailNotifications": B}` (§17.18). |
| `Mnemonic` | object | `{"UpdateTime": I or null}`: when the recovery phrase was last set. |
| `DeviceRecovery` | B | Allows automatic local recovery files (§17.5.6). |
| `DateFormat` | I | 0 locale default, 1 DD/MM/YYYY, 2 MM/DD/YYYY, 3 YYYY/MM/DD. |
| `TimeFormat` | I | 0 locale default, 1 24-hour, 2 12-hour. |
| `News` | I | Bitmask of newsletter subscriptions. |
| `InvoiceText` | S | Free text printed on invoices. |
| `EarlyAccess` | B | Opt-in to pre-release client versions. |
| `Flags` | object | `{"Welcomed", "SupportPgpV6Keys": B, "EdmOptOut", "PasswordReminderOptOut", "Fido2CredentialsPinOptIn", "DisplayTrialEndModal", ...}`. `SupportPgpV6Keys` = 1 means the user accepts v6 keys (§17.6.2). |
| `AIAssistantFlags` | I | 0 unset, 1 off, 2 server-side, 3 on-device. |
| `Density` | I | UI layout density: 0 comfortable, 1 compact. |
| `HideSidePanel` | B | 0 show side panel, 1 hide side panel. |
| `Theme`, `ThemeType` | S, I | Serialised theme configuration and legacy theme type. |
| `Welcome`, `WelcomeFlag`, `AppWelcome` | B, I, object | Onboarding welcome flags (`AppWelcome`: `{"Account"?, "Calendar"?, "Contacts"?, "Mail"?, "Drive"?}`). |
| `Checklists` | []S | Active onboarding checklist identifiers (§17.26). |
| `Referral` | object | `{"Eligible": boolean, "Link": S, "Links"?: {"b2c"?: S, "b2c2b"?: S}}` (§17.25). |
| `SessionAccountRecovery` | B | Whether session-based account recovery is enabled (§17.5.7). |
| `LoginIdentifierPolicy` | I | Sign-in identifier bitmask (§17.4.2, §17.23.3). |
| `ProductDisabled` | object | Per-product opt-out map (`{"Mail", "VPN", "Calendar", "Drive", "Pass", "Wallet"}`). |
| `UsedClientFlags`, `UsedClients` | I, object | Bitmask / map of client applications used by the account. |
| `OrganizationPolicy` | object | `{"Enforced": I}`: whether an organisation policy is enforced on this account. |
| Security timestamps | I (nullable) | `NextPasswordReminderTime`, `EmergencyContactsLastModifiedTime`, `QrCodeSignInLastModifiedTime`, `RecoveryContactsLastModifiedTime`, `SignedInResetLastModifiedTime` (Unix seconds). |

#### 17.4.2 Settings Endpoints

Each endpoint below takes `PUT` unless shown otherwise, with the body shown.
On success the Service returns `{"Code": 1000, "UserSettings": {...}}`, or
the change arrives through the core change log (§15.3.7).

| Path (`/core/v4/settings/…`) | Body | Notes |
|---|---|---|
| `username` | `{"Username"}` | Only for accounts without a username. |
| `locale` | `{"Locale"}` | BCP 47 tag. |
| `logauth` | `{"LogAuth"}` | |
| `email` | `{"Email", "PersistPasswordScope"?}` | **(P)** Recovery email. |
| `email/reset` | `{"Reset": 0\|1, "PersistPasswordScope"?}` | **(P)** |
| `phone` | `{"Phone", "PersistPasswordScope"?}` | **(P)** Recovery phone. |
| `phone/reset` | `{"Reset": 0\|1, "PersistPasswordScope"?}` | **(P)** |
| `password` | `{"Auth", "PersistPasswordScope"?}` | **(P)** §16.4.7. |
| `password/upgrade` | `{"Auth"}` | §17.3.2. |
| `weekstart` | `{"WeekStart"}` | Appendix C.14. |
| `dateformat`, `timeformat` | `{"DateFormat"}`, `{"TimeFormat"}` | |
| `density` | `{"Density": 0\|1}` | 0 comfortable, 1 compact. |
| `hide-side-panel` | `{"HideSidePanel": 0\|1}` | 0 show, 1 hide. |
| `theme` | `{"Mode", "LightTheme", "DarkTheme", "FontSize", "FontFace", "Features"}` | Integer theme settings. |
| `welcome` | — | Marks `WelcomeFlag` complete. |
| `flags` | any subset of `Flags`, plus `"PersistPasswordScope"?` | |
| `telemetry`, `crashreports` | `{"Telemetry": 0\|1}`, `{"CrashReports": 0\|1}` | |
| `earlyaccess` | `{"EarlyAccess": 0\|1}` | |
| `invoicetext` | `{"InvoiceText"}` | |
| `news` (`PATCH`) | partial object of boolean flags (below) | Returns `{"UserSettings": {"News": I}}`. |
| `highsecurity` (`POST` / `DELETE`) | `{}` | Enable / disable. |
| `highsecurity/summary/email` (`POST` / `DELETE`) | `{}` | |
| `breachalerts` (`POST` / `DELETE`) | `{}` | |
| `loginidentifierpolicy` | `{"LoginIdentifierPolicy": 1 \| 6}` | Bitmask of identifiers accepted at sign-in: 1 all, 2 username, 4 primary address. Only 1 and 6 are accepted. |
| `product-disabled` | `{"Product": I, "Disabled": 0\|1}` | Product code (e.g. `6` = Wallet). |
| `ai-assistant-flags` | `{"AIAssistantFlags"}` | |
| `sessionaccountrecovery` | `{"SessionAccountRecovery": 0\|1, "PersistPasswordScope"?}` | **(P)** §17.5.7. |
| `devicerecovery` | `{"DeviceRecovery": 0\|1}` | §16.4.14. |

**Newsletter preference keys (`News` bitmask and `PATCH /core/v4/settings/news`):**
`Announcements` (`1<<0`), `Features` (`1<<1`), `Newsletter` (`1<<2`),
`Beta` (`1<<3`), `Business` (`1<<4`), `Offers` (`1<<5`),
`NewEmailNotif` (`1<<6`), `Onboarding` (`1<<7`), `UserSurveys` (`1<<8`),
`InboxNews` (`1<<9`), `VpnNews` (`1<<10`), `DriveNews` (`1<<11`),
`PassNews` (`1<<12`), `WalletNews` (`1<<13`), `InAppNotifications` (`1<<14`),
`LumoNews` (`1<<15`), `MeetNews` (`1<<16`), `AccountRecovery` (`1<<17`). Each
key in the `PATCH` body takes a JSON boolean (`true`/`false`).

#### 17.4.3 TOTP Enrolment

1. Elevate the session (§17.3.2).
2. `GET /core/v4/settings/2fa/totp/secret` → `{"Secret": "<Base32>"}`.
3. Give the secret to an authenticator, normally as the URI
   `otpauth://totp/<identifier>?secret=<Secret>&issuer=<TOTP_ISSUER>&algorithm=SHA1&digits=6&period=30`,
   where `<identifier>` is the primary email, or the username if there is
   none.
4. `POST /core/v4/settings/2fa/totp` with `{"TOTPConfirmation": "<current code>"}`
   → `{"TwoFactorRecoveryCodes": [S], "UserSettings": {...}}`. Code **12060**
   means a wrong code.
5. Show the recovery codes to the user **once**. Each one can be used as a
   `TwoFactorCode` at login (§5.2.1).

**Disabling.** `PUT /core/v4/settings/2fa/totp` (no body) removes TOTP
only. `PUT /core/v4/settings/2fa` with `{"PersistPasswordScope"?}` **(P)**
removes every second factor.

#### 17.4.4 Security Keys

Registration is specified in §16.4.14. The registration-options request
accepts `CrossPlatform=0|1` (1 = roaming authenticator). Registered keys
appear in `2FA.RegisteredKeys`.

* Rename: `PUT /core/v4/settings/2fa/{CredentialID}/rename` with `{"Name"}`.
* Remove: `POST /core/v4/settings/2fa/{CredentialID}/remove` with
  `{"PersistPasswordScope"?}` **(P)**.

#### 17.4.5 Recovery Email and Phone Verification

* `POST /core/v4/verify/send` with `{"Type": "recovery_email"}` sends a
  verification link to the recovery email. For an account identified by an
  external email, `{"Type": "external_email", "Destination": "<email>"}`
  verifies that email instead.
* The link carries a JWT. `POST /core/v4/verify/validate` with `{"JWT"}`
  marks the address verified (this request MAY be anonymous).
  `DELETE /core/v4/verify/validate` with the same body withdraws it.
* `POST /core/v4/verify/email` and `POST /core/v4/verify/phone` start an
  ownership check of the current recovery email or phone. The Service
  answers with a 9001 challenge offering `ownership-email` or
  `ownership-sms`. The client solves it as in §17.3.3.

#### 17.4.6 Re-authentication Through Recovery Methods

A user who has lost a second factor can obtain the `password` scope another
way:

* `POST /core/v4/verify/reauth/email` or `POST /core/v4/verify/reauth/phone`
  answers with a 9001 ownership challenge. After the challenge is solved and
  the request repeated (§17.3.3), the session holds the `password` scope.
* With the recovery phrase: §17.5.5.

The client can then disable the lost factor (§17.4.3).

#### 17.4.7 Authentication Log

`GET /core/v4/logs/auth?Page=&PageSize=` →
`{"Logs": [AuthLog], "Total": I}`. `DELETE /core/v4/logs/auth` clears the log.

**AuthLog:** `Time` (I), `Event` (I, Appendix C.33), `Status` (`attempt` or
`failure`, nullable), `Description` (S), `IP` (S), `InternetProvider` (S,
nullable), `Location` (S, nullable), `Device` (S), `AppVersion` (S,
nullable), `Protection` (I, nullable; 5 = evaluated as safe by anti-abuse
checks) and `ProtectionDesc` (S, nullable). Unknown event codes MUST be shown
generically.

#### 17.4.8 Password Reminder

To confirm periodically that the user still remembers the password:
`POST /auth/v4/info` (re-authentication form, §17.3.2), then
`POST /auth/v4/reminder` with the SRP proof fields (and second factor, if
enabled) → `{"ServerProof"}`, which MUST equal M2. `DELETE /auth/v4/reminder`
dismisses future reminders.

#### 17.4.9 Account Deletion

* `GET /core/v4/users/delete` returns code 1000 if the account may be deleted
  now, or an error that explains why not.
* `PUT /core/v4/users/delete` with `{"Reason"?, "Feedback"?, "Email"?}`
  **(P)** deletes the account (older clients MAY call `DELETE /core/v4/users/delete`
  with inline SRP proof fields). The session is then invalid, and the client
  MUST delete every local artefact of the account (§16.4.9).

### 17.5 Account Recovery

#### 17.5.1 Recovery Methods

*Anonymous.* `GET /core/v4/users/reset?Username=<name>` →

```json
{ "Type": "internal" | "external",
  "Methods": [ "email", "sms", "login", "mnemonic" ],
  "Email": "<redacted>", "Phone": "<redacted>",
  "HasEmergencyContacts": false }
```

`login` applies to externally identified accounts and `mnemonic` is the
recovery phrase. Code **2029** means that no method is available.

#### 17.5.2 Password Reset With an Ownership Code

This flow replaces all keys. Data encrypted to the old keys stays
unreadable until those keys are reactivated (§17.6.7).

1. *Anonymous.* `POST /core/v4/reset` with
   `{"Username", "Method": "email"|"phone"}`. The Service sends a reset code to
   the recovery channel. An older form,
   `{"Username", "Email"|"Phone": "<value>"}`, requires the caller to restate
   the recovery value.
2. `GET /core/v4/reset/{Username}/{Code}` returns the reset context:

   | Field | Meaning |
   |---|---|
   | `UserID` | |
   | `UserKeys` | User Key objects, including `RecoverySecret` and `RecoverySecretSignature` (§17.5.6). |
   | `Addresses` | The addresses that need new keys. |
   | `ToMigrate` | B. Legacy address keys exist. |
   | `SupportPgpV6Keys` | B. New keys MAY use the v6 profile. |
   | `PasswordPolicies` | As §16.4.8. |
   | `PasswordMode` | 1 or 2. |
   | `Sessions` | `[{"CreateTime", "LocalizedClientName"}]`: other signed-in sessions, which may still hold unlocked keys (§17.5.7). |
   | `2FA` | `{"Enabled"}`. |
   | `DelegatedAccesses` | Emergency-access grants: `[{"DelegatedAccessID", "State", "Types", "TargetEmail", "CreateTime"}]` (informative). |

   HTTP 422 with code 2001 means an invalid code.
3. If the device holds a recovery file whose keys cover the user keys
   (§17.5.6), the client MAY tell the user that data can be fully or
   partially restored after the reset.
4. Generate a new key salt and the salted key passphrase for the new
   password. Generate a new user key (§16.4.3 step 1) and, for every address,
   an address key with a token and signed key list (§16.4.3 steps 2–3).
5. `POST /core/v4/keys/reset`:

```json
{ "Username": "<name>", "Token": "<reset code>",
  "KeySalt": "<B64>", "PrimaryKey": "<armored user key>",
  "AddressKeys": [ { "AddressID", "PrivateKey", "Token", "Signature", "SignedKeyList" } ],
  "Auth": { "Version": 4, "ModulusID", "Salt", "Verifier" } }
```

   For an account without keys, `PrimaryKey` and `AddressKeys` are omitted
   (`{"Username", "Token", "KeySalt"?, "Auth"}`); legacy accounts may omit
   `Token`/`Signature` on `AddressKeys` entries. This request is the only one
   that consumes the code.
6. Sign in with the new password (§5.1). If the user still has no keys,
   run the key setup of §16.4.3.
7. Record the new signed key lists for Key Transparency (§17.7.8). Reset the
   self-audit state. Verified epochs signed with the old user key no longer
   verify, and are treated as absent (§17.7.9).

#### 17.5.3 Recovery Phrase

**Generation.**

1. Draw 16 random octets *E*.
2. The **phrase** is the BIP-39 mnemonic of *E* with the English word list
   (128 bits of entropy plus a 4-bit SHA-256 checksum, 12 words).
3. The **phrase secret** is *P* = B64(*E*), a 24-character string.
4. Draw a 16-octet **phrase key salt** *S*ₚ. The phrase key passphrase is the
   salted key passphrase of §6.2 computed with password *P* and salt *S*ₚ.

**Setting.** `PUT /core/v4/settings/mnemonic` **(P)**:

```json
{ "MnemonicUserKeys": [ { "ID": "<user key id>", "PrivateKey": "<armored, protected with the phrase key passphrase>" } ],
  "MnemonicSalt": "<B64(Sp)>",
  "MnemonicAuth": { "Version": 4, "ModulusID", "Salt", "Verifier" },
  "PersistPasswordScope": true }
```

`MnemonicUserKeys` contains every unlocked user key. `MnemonicAuth` is an
SRP verifier (§16.4.3 step 4) for the password *P*.

* `PUT /core/v4/settings/mnemonic/reactivate` with the same body (without
  `PersistPasswordScope`) replaces an outdated phrase copy.
* `POST /core/v4/settings/mnemonic/disable` disables the phrase.
* `GET /core/v4/settings/mnemonic` →
  `{"MnemonicUserKeys": [{"ID", "PrivateKey", "Salt"}]}`.

**Status.** `MnemonicStatus` on the User object is one of:

| Value | Meaning |
|---|---|
| 0 | Disabled by the user. |
| 1 | Enabled but not set. |
| 2 | Outdated. The stored copy can recover older keys, but not the current ones. |
| 3 | Set and current. |
| 4 | Not set; the user should be prompted. |

The phrase is offered only to accounts that use token-based address keys
and are signed in as themselves (`self` scope) with a private account.

**Input validation.** A phrase entered by the user MUST decode to exactly
16 octets with a valid BIP-39 checksum before any request is made.

#### 17.5.4 Signing In With the Recovery Phrase

This flow keeps the user keys, and therefore the data.

1. Decode the phrase to *E*; *P* = B64(*E*).
2. *Anonymous.* `POST /auth/v4/mnemonic/info` with `{"Username"?}` → an SRP
   challenge for the phrase verifier (§5.1.1). `Username` is omitted when called
   on an authenticated session.
3. `POST /auth/v4/mnemonic` with `{"Username", "PersistentCookies": 0|1}` plus
   the SRP proof fields computed with password *P*. The response is the auth
   response of §5.1.6. `ServerProof` MUST be checked. Code 8002 means a wrong
   phrase.
4. `GET /core/v4/settings/mnemonic/reset` →
   `{"MnemonicStatus", "MnemonicUserKeys": [{"ID", "PrivateKey", "Salt"}]}`.
   Unlock each key with the passphrase §6.2(*P*, `Salt`). If no key
   unlocks, fail.
5. For the new password: draw a new key salt, re-protect every unlocked key,
   create an SRP verifier and send `POST /core/v4/settings/mnemonic/reset`
   with `{"UserKeys": [{"ID", "PrivateKey"}], "KeysSalt": "<B64>", "Auth": {...}}`.
6. Continue with the session. Derive the salted key passphrase from the new
   password.

With status 2 (outdated), only the keys that were current when the phrase was
set are restored. Newer keys remain inactive.

#### 17.5.5 Re-authenticating With the Recovery Phrase

On an existing session: `POST /auth/v4/mnemonic/info` (body `{"Username"}` or
omitted), then `POST /auth/v4/mnemonic/reauth` with `{"Username", "PersistentCookies": 0|1}`
plus the SRP proof for *P*. Success grants the `password` scope (for
example, to disable a lost second factor).

#### 17.5.6 Recovery Secret and Recovery File

**Recovery secret.** *R* is the B64 text of 32 random octets. Its signature
is an armored detached signature over the text *R* (trailing whitespace
stripped), made with the primary user key. Registration is
`POST /core/v4/settings/recovery/secret` with
`{"RecoverySecret", "Signature", "PersistPasswordScope"?}` **(P)**.
`DELETE /core/v4/settings/recovery/secret` removes every registered secret.
The Service attaches `RecoverySecret` and `RecoverySecretSignature` to the
user Key object that was primary at registration. A client MUST verify the
signature with the user's public keys before it uses a secret.

**Recovery file.** Serialise every unlocked user private key in binary
without passphrase protection, concatenate the results, and encrypt the
concatenation symmetrically (SKESK) with password *R*. The armored result is
the recovery file. The user keeps it outside the Service. A recovery file is
**outdated** when some user key carries a recovery secret but the primary key
does not.

**Restoring.** For each available recovery secret (from the user's own keys,
or from the reset context of §17.5.2), try to decrypt the file. Split the
plaintext into keys, and reactivate the inactive keys whose fingerprints match
(§17.6.7).

**Device recovery.** When `DeviceRecovery` = 1, a client MAY keep a recovery
file on the device and refresh it automatically. During a password reset, the
recovery is **full** if the file's keys cover every active user key,
**partial** if they cover at least one user key, and **none** otherwise.

The recovery file and recovery secret are offered only under the conditions
of the recovery phrase (§17.5.3).

#### 17.5.7 Session-Based Account Recovery

A signed-in session whose keys are unlocked can replace a forgotten password
after a waiting period.

* Enabling: `PUT /core/v4/settings/sessionaccountrecovery` **(P)**.
* `POST /account/v1/recovery/session` starts the recovery.
  `User.AccountRecovery` then reads
  `{"State", "StartTime", "EndTime", "Reason", "UID", "IsCurrentSession"}`.

  | `State` | Meaning |
  |---|---|
  | 0 | None |
  | 1 | Grace period; ends at `EndTime` |
  | 2 | Cancelled (`Reason`: 1 by the user, 2 by a successful authentication) |
  | 3 | Grace period elapsed; the password may be replaced |

* `POST /account/v1/recovery/session/abort` cancels the recovery.
* When `State` = 3 and `IsCurrentSession` is true, the session can set a new
  password. Draw a new key salt and re-protect the current user keys (and
  the organisation key, for administrators). Send
  `POST /account/v1/recovery/session/consume` with
  `{"UserKeys": [{"ID", "PrivateKey"}], "KeySalt", "OrganizationKey"?, "Auth": {...}}`.
  Then lock the session (§17.3.2).

This flow is not available while legacy address keys exist.

#### 17.5.8 Username Reminder

*Anonymous.* `POST /core/v4/reset/username` with `{"Email"}` or `{"Phone"}`
sends the usernames associated with that recovery value.

### 17.6 Key Management

#### 17.6.1 Key Object (Extensions)

In addition to §7.1, a Key carries:

| Field | Meaning |
|---|---|
| `Version` | Key-format version. Values below 3 denote legacy keys (§17.6.9). |
| `Fingerprint` | Hex fingerprint of the primary key. |
| `Fingerprints` | Hex fingerprints of the primary key and its subkeys. |
| `Activation` | Armored activation token. It is set on address keys that an organisation administrator created for a member and that the member has not yet activated. Until activation, the key passphrase is this token decrypted with the user keys. |
| `RecoverySecret`, `RecoverySecretSignature` | User keys only (§17.5.6). |
| `AddressForwardingID` | Address keys only: set on keys that receive forwarded mail (§17.12). |
| `GroupMemberID` | Address keys only: set on keys of a group membership. |

**Key flags** (the `Flags` of address keys and of signed-key-list entries):

| Bit | Meaning when set |
|---|---|
| 1 | Not compromised: signatures by this key may be trusted. |
| 2 | Not obsolete: mail may be encrypted to this key. |
| 4 | Not for mail encryption (for example, an address of a product without mail, an external address, or E2EE disabled for forwarding). |
| 8 | Signatures from this address are not expected. |

The default flags of a new address key are 3, plus 4 if the address flag 16
is set, plus 8 if the address flag 32 is set.

Flag changes:

| Change | Rule |
|---|---|
| Mark obsolete / not obsolete | Clear / set bit 2. |
| Mark compromised | Clear bits 1 and 2. |
| Mark not compromised | Set bit 1. |
| Disable / enable mail encryption | Set / clear bit 4. |
| Disable / enable expected signatures | Set / clear bit 8. |

**Address flags** (`Address.Flags`): 16 = end-to-end encryption disabled,
32 = signatures not expected, 64 = external mailbox connected to the Service.

#### 17.6.2 Key Versions and Primary Keys

* A user has exactly one primary user key, of either version.
* An address has exactly one primary v4 key and at most one primary v6
  key. A v6 key can be primary only alongside a primary v4 key, so that
  senders without v6 support can still encrypt to the address.
* v6 keys are created only when the user setting `Flags.SupportPgpV6Keys` = 1.
  They use the post-quantum profile of the deployment. v6 keys do not
  support forwarding (§17.12).
* The **active keys** of an address are its unlocked keys. For each one, the
  primary and flag values are taken from the signed-key-list entry whose
  `SHA256Fingerprints` match the key, or from the Key object if there is no
  such entry.
* Within each version, active keys are ordered with the primary key first.

#### 17.6.3 Signed Key List Construction

Every request that changes an address's active keys, their flags or the
primary key carries a new signed key list for that address. A client
constructs it from the active keys **as they will be after the change**:

1. Order: all v4 keys, then all v6 keys. Then stable-sort by primary
   (primary first). The result starts with the primary v4 key, followed by the
   primary v6 key if there is one.
2. Exclude forwarding keys (§17.12.4).
3. `Data` is the compact JSON array (no insignificant whitespace) of one
   object per key, with properties in this order:
   `{"Primary": 0|1, "Flags": I, "Fingerprint": "<hex>", "SHA256Fingerprints": ["<hex>", ...]}`.
   `Fingerprint` is the lower-case hex fingerprint of the primary key.
   `SHA256Fingerprints` holds, for the primary key and then each subkey in
   key order, the lower-case hex SHA-256 digest of the octets hashed for the
   OpenPGP fingerprint of that key (0x99, two-octet length and packet body for
   v4; 0x9B, four-octet length and packet body for v6).
4. `Signature` is an armored detached text-mode signature over `Data`
   (trailing whitespace of each line removed), made with the primary v4
   address key and, when present, also with the primary v6 key. It carries
   the signature context `key-transparency.key-list` as a **non-critical**
   notation (see below).
5. After the Service accepts the change, the client records the new list
   for Key Transparency verification (§17.7.8).

If no active key would remain, `SignedKeyList` is `null`.

**Signature contexts.** A signature context is an OpenPGP notation-data
subpacket whose name is `SIG_CONTEXT_NOTATION` (§3.1) and whose value is the
context string. A verifier that requires a context MUST reject a signature
that lacks a matching notation. Contexts used in this document:

| Context | Critical | Used for |
|---|---|---|
| `key-transparency.key-list` | no | Signed key lists |
| `key-transparency.verified-epoch.1` | yes | Verified epochs (§17.7.9) |
| `account.key-token.address` | yes | Group-address tokens held by group owners, and group membership signatures (§D.9) |
| `account.key-token.organization` | yes | Organisation tokens and their re-encryptions (§D.8, §D.12) |
| `account.organization-fingerprint` | yes | Organisation identity signatures (§D.8.5) |
| `account.key-token.delegated` | yes | Delegated-access tokens (§17.21) |
| `account.unprivatization-invitation-data` | yes | Unprivatization invitations (§D.3.2) |
| `account.key-token.user-unprivatization` | yes | Unprivatization activation tokens (§D.3.3) |
| `account.key-token.group-owner-invite` | yes | Group-owner invitations (§D.9.5) |

**SKL object** as returned by the Service:
`{"Data", "Signature", "Revision", "MinEpochID", "MaxEpochID", "ExpectedMinEpochID", "ObsolescenceToken"}`.
`Revision` increases by one with every change. `MinEpochID` and `MaxEpochID`
delimit the epochs that include the revision; both are null until the
revision is included. `ExpectedMinEpochID` predicts the first epoch that
will include it. An **obsolete** list has no `Data` or `Signature`, and an
`ObsolescenceToken` instead (for example, for a disabled address).

#### 17.6.4 Creating and Importing Address Keys

**New key.**

1. Generate a token (32 random octets, hex). Encrypt it to the primary user
   key and sign it with that key (§16.4.3 step 2).
2. Generate the key pair with user ID `<email> <email>` (name and email both
   equal to the address), protected with the token. The client SHOULD check
   that the key can encrypt and decrypt a test message before using it.
3. The new key becomes the primary key of its version; the other keys of that
   version lose primary status. Build the signed key list (§17.6.3).
4. `POST /core/v4/keys/address`:

```json
{ "AddressID": "<id>", "Primary": 1, "PrivateKey": "<armored>",
  "Token": "<armored>", "Signature": "<armored>", "SignedKeyList": { "Data", "Signature" },
  "AddressForwardingID": "<optional, §17.12>", "GroupMemberID": "<optional>" }
```

   → `{"Key": {"ID", ...}}`.

For accounts that still use legacy address keys, the key is protected with
the salted key passphrase and sent to `POST /core/v4/keys` with
`{"AddressID", "Primary", "PrivateKey", "SignedKeyList", "AddressForwardingID"?, "GroupMemberID"?}`.

**Import.** The user supplies an armored private key and its passphrase. The
client unlocks it locally and re-protects it with a fresh token as above. The
key becomes primary only if the address has no active key of the same
version, and an imported v6 key is never made primary automatically. Flags
are the defaults (§17.6.1). The request is the same.

#### 17.6.5 Primary, Flags, Activation and Deletion

| Operation | Request |
|---|---|
| Make a key primary | `PUT /core/v4/keys/{id}/primary` with `{"SignedKeyList", "Primary": 1}`. |
| Remove primary status from a v6 key | Same, with `"Primary": 0`. Required before end-to-end encrypted forwarding can be set up (§17.12.4). |
| Change flags | `PUT /core/v4/keys/{id}/flags` with `{"Flags", "SignedKeyList"}`. |
| Delete an address key | `POST /core/v4/keys/address/{id}/delete` (legacy alias `POST /core/v4/keys/{id}/delete`) with `{"SignedKeyList"}` (the list without the key, or `null`). A primary key cannot be deleted. |
| Delete a user key | `DELETE /core/v4/keys/user/{id}`. |
| Set which keys are active | `PUT /core/v4/keys/address/active` with `{"AddressID", "Keys": [{"AddressKeyID", "Active": 0\|1}], "SignedKeyList"}`. |
| Address-wide encryption switch | `PUT /core/v4/addresses/{id}/encryption` with `{"Encrypt": 0\|1, "Sign": 0\|1, "SignedKeyList"}`. In the list, every active key has bit 4 set if `Encrypt` = 0 and bit 8 set if `Sign` = 0, and those bits cleared otherwise. |

In each case the signed key list reflects the state after the change.

#### 17.6.6 User-Key Rotation and Token Re-wrapping

A new user key is added with `POST /core/v4/keys/user` (§16.4.15),
normally as primary. The address-key tokens SHOULD then be re-wrapped so that
the new primary user key can decrypt them:

1. For each address key whose `Token` the new primary key cannot decrypt:
   decrypt the token's session key with any user key, and encrypt the same
   session key to the new primary key (a new PKESK, binary, then B64).
2. Make a detached signature over the token plaintext with the new primary
   key.
3. `PUT /core/v4/keys/tokens` with
   `{"AddressKeyTokens": [{"AddressKeyID", "KeyPacket", "Signature"}]}`.

The data packet of each token does not change; the Service replaces only the
key packet and the signature. A client SHOULD perform this check at sign-in
whenever the user has more than one user key and token-based address keys.

#### 17.6.7 Inactive Keys and Reactivation

A key is **inactive** when `Active` = 0, or when it cannot be unlocked with
the current credentials (for example, after a password reset). Key material
for reactivation can come from:

1. **A previous password:** derive the salted passphrase from the old
   password and the key's own salt (§6.1; the Service keeps salts for
   inactive keys).
2. **An exported private key** that the user supplies with its passphrase.
3. **A recovery file** (§17.5.6).
4. **The recovery phrase** (§17.5.3).

The supplied keys are matched to Key objects by fingerprint.

**User key.**

1. Check that the key can encrypt and decrypt. Its user ID MUST be the fixed
   user-key ID `not_for_email_use@domain.tld`; if not, replace it.
2. Re-protect the key with the current salted key passphrase.
3. Find the inactive address keys whose tokens the reactivated key can
   decrypt (or, for legacy keys, that the passphrase unlocks). For every
   affected address, build a signed key list that adds those keys with their
   stored flags (or the defaults) **minus bit 2**. Reactivated keys serve to
   decrypt old data and are not used for new encryption until marked not
   obsolete.
4. `PUT /core/v4/keys/user/{id}` with
   `{"PrivateKey", "AddressKeyFingerprints": ["<hex>", ...], "SignedKeyLists": {"<addressID>": SKL}}`.

**Address key** (when its token cannot be recovered): generate a new token,
re-protect the key and send `PUT /core/v4/keys/address/{id}` with
`{"PrivateKey", "Token", "Signature", "SignedKeyList"}`. For legacy keys, send
`PUT /core/v4/keys/{id}/activate` with `{"PrivateKey", "SignedKeyList"}`.

Before reactivating an address key from user-supplied material, the client
SHOULD check through Key Transparency that the key appeared in a past signed
key list of the address and was not marked compromised (§17.7.7). A failed
check is a warning that the user MAY override.

If a re-authentication prompt is cancelled (HTTP 403) during a batch of
reactivations, the remaining keys MUST NOT be attempted.

#### 17.6.8 Address-Key Migration

An account must migrate legacy address keys to token-based keys when
`User.ToMigrate` = 1, the user has keys, and no address key has a `Token`
and `Signature`. Members of an organisation whose keys the organisation can
read are migrated by an organisation administrator instead; that procedure is
out of scope.

1. Unlock every address key with the salted key passphrase.
2. For each key, generate a token, re-protect the key with it, and encrypt
   and sign the token with the primary user key.
3. For each address that has no signed key list, or whose list is obsolete,
   build a new list (§17.6.3). Before replacing an existing list, the client
   SHOULD verify it with Key Transparency.
4. `POST /core/v4/keys/migrate` with
   `{"AddressKeys": [{"ID", "PrivateKey", "Token", "Signature"}], "SignedKeyLists": {"<addressID>": SKL}}`.

#### 17.6.9 Legacy Key-Format Upgrade

Keys with `Version` < 3 MUST be reformatted when the plaintext password is
available, typically at login. Reformatting keeps the key material and
issues new self-signatures and user IDs (the fixed user-key ID for user keys,
`<email> <email>` for address keys).

With token-based address keys: draw a new key salt, derive the new salted
key passphrase, re-protect the user keys with it, re-protect each address key
with a new token wrapped to the new primary user key, and send
`POST /core/v4/keys/private/upgrade` with
`{"KeySalt", "UserKeys": [{"ID", "PrivateKey"}], "AddressKeys": [{"ID", "PrivateKey", "Token", "Signature"}], "OrganizationKey"?, "SignedKeyLists": {...}}`.

With legacy address keys the body is
`{"KeySalt", "Keys": [{"ID", "PrivateKey"}], "OrganizationKey"?}`, with all
keys protected with the new salted key passphrase.

In one-password mode the request also carries `Auth`, an SRP verifier for the
(unchanged) login password. An administrator signed in to a member account
MUST NOT perform the upgrade.

### 17.7 Key Transparency

#### 17.7.1 Model

The Service maintains a verifiable log of every signed key list. Each epoch
it publishes the root (`TreeHash`) of a sparse Merkle tree of depth 256. Each
leaf commits to one revision of one address's signed key list. Leaf positions
are derived from a verifiable random function (VRF) of the address, so the
tree does not reveal which addresses exist. Epochs are hash-chained, and each
chain value is embedded in an X.509 certificate that is published in public
Certificate Transparency logs. Anyone can therefore detect a Service that
shows different keys to different users.

A client uses the log in two ways:

* **Outbound verification:** it checks the keys of a recipient before
  encrypting to them (§17.7.7).
* **Self-audit:** it checks that the log shows the keys the user actually
  owns (§17.7.9).

**Activation.** The deployment enables Key Transparency in one of three
modes: *disabled*, *log-only* (checks run, failures are recorded but have no
user-visible effect) or *enforced*. In enforced mode, the mail setting `KT`
(0 = off, 1 = on, §17.10) selects whether results are shown to the user.
A client MUST NOT refuse to send solely because of a verification failure in
log-only mode.

**Constants** (§3.1): `KT_VRF_PUBLIC_KEY`, `KT_BASE_DOMAIN`,
`KT_ROOT_CERTIFICATES`, `KT_CT_LOGS`, `KT_EXEMPT_DOMAINS`.

| Parameter | Value |
|---|---|
| Expected epoch interval | 4 h |
| Maximum epoch interval | 72 h |
| Certificate-expiry threshold | 90 days |
| Required CT log operators | ≥ 1 distinct operator with a valid SCT |
| Epoch-chain version | 1 |

#### 17.7.2 Endpoints

| Method & path | Response / meaning |
|---|---|
| `GET /kt/epochs` (optional `SinceEpochID`, `Page`, `PageSize`) | `{"Epochs": [Epoch]}`, newest first. |
| `GET /kt/epochs/{EpochID}` | `Epoch`. |
| `GET /kt/v1/epochs/{EpochID}/proof?Identifier=<id>&Revision=<n>` | `{"Proof": Proof}`. HTTP 422 means the epoch is stale: fetch the latest epoch and retry once. |
| `GET /core/v4/keys/signedkeylists?Identifier=<email>&AfterRevision=<n>` | `{"SignedKeyLists": [SKL]}`, every revision after *n*. |
| `GET /keys/signedkeylist?Identifier=<email>&Revision=<n>` | `{"SignedKeyList": SKL}`. HTTP 422 means that the revision does not exist. |
| `POST /core/v4/keys/signedkeylists` | `{"AddressID", "SignedKeyList"}` → `{"SignedKeyList": SKL}`. Uploads a missing list. |
| `PUT /core/v4/keys/signedkeylists/signature` | `{"AddressID", "Revision", "Signature"}`. Replaces the signature of an existing revision. |
| `GET /kt/v1/verifiedepoch/{AddressID}` | `{"Data", "Signature"}`. HTTP 422 means none was ever uploaded. |
| `PUT /kt/v1/verifiedepoch/{AddressID}` | `{"Data", "Signature"}`. |

Identifiers in KT requests are canonicalised with the Service scheme of
§15.4.10, whatever the domain. A catch-all identifier is `@` followed by the
domain.

**Epoch:** `EpochID` (I), `TreeHash` (hex, 32 octets), `ChainHash` (hex),
`PrevChainHash` (hex), `Certificate` (PEM chain, leaf first, certificates
separated by a blank line), `CertificateIssuer` (I, selects a root set in
`KT_ROOT_CERTIFICATES`), `ClaimedTime` (I), `CertificateTime` (I) and `Domain`.

**Proof:** `Neighbors` (256 entries, each hex or null), `Verifier` (hex VRF
proof, 80 octets), `Type` (0 absence, 1 existence, 2 obsolescence) and
`ObsolescenceToken` (hex or null). The first 16 hex digits of an obsolescence
token encode its creation time.

#### 17.7.3 Epoch Verification

An epoch is valid at verification time *t* if all of the following hold:

1. `Certificate` parses as a chain that validates at time *t* up to a root in
   the set selected by `CertificateIssuer`. The validated path MUST start at
   the first (leaf) certificate and end at one of those roots.
2. The leaf carries embedded Signed Certificate Timestamps (extension OID
   1.3.6.1.4.1.11129.2.4.2). Each SCT is verified against the issuer
   certificate and the log keys in `KT_CT_LOGS`. Valid SCTs MUST come from at
   least one distinct log operator.
3. `ChainHash` = hex(SHA-256(hexdecode(`PrevChainHash` ‖ `TreeHash`))).
4. Among the leaf's subject-alternative DNS names, the longest one MUST equal
   `<ChainHash[0..32)>.<ChainHash[32..64)>.<CertificateTime>.<EpochID>.1.<KT_BASE_DOMAIN>`
   (hex digits split into two labels; decimal integers).
5. The certificate time is the leaf's `notBefore`.

**Latest epoch.** The first entry of `GET /kt/epochs`. It is verified at the
current server time (§4.3), and its certificate time MUST be no more than 72 h
old. Clients MAY cache it, and refresh it on a stale-epoch response.

**A specific epoch.** `GET /kt/epochs/{EpochID}`. Its `ClaimedTime` MUST be
less than 90 days old, and the epoch is verified at time `ClaimedTime`.

#### 17.7.4 VRF

The VRF is ECVRF-EDWARDS25519-SHA512-TAI as specified in
draft-irtf-cfrg-vrf-10 (suite octet 0x03), with public key `KT_VRF_PUBLIC_KEY`:

* α = the octets of the canonical identifier (each character's code unit
  modulo 256, which equals ASCII for ASCII input).
* π = `Verifier`: Γ (32 octets) ‖ *c* (16 octets) ‖ *s* (32 octets). *s* MUST
  be less than the field prime.
* Hash-to-curve uses try-and-increment over
  SHA-512(0x03 ‖ 0x01 ‖ Y ‖ α ‖ ctr ‖ 0x00), with *ctr* = 0…255. The first
  32 octets are decoded as a point, and the result is multiplied by the
  cofactor 8.
* Verification recomputes *U* = *s*·B − *c*·Y and *V* = *s*·H − *c*·Γ, and
  checks *c* = the first 16 octets (little-endian) of
  SHA-512(0x03 ‖ 0x02 ‖ H ‖ Γ ‖ U ‖ V ‖ 0x00).
* β = SHA-512(0x03 ‖ 0x03 ‖ 8·Γ ‖ 0x00), 64 octets.

A failed check is a verification failure.

#### 17.7.5 Merkle Proofs

**Leaf position.** *K* = β[0..28) ‖ BE32(*Revision*), 32 octets.

> Interoperability note: the reference client computes the second octet of
> BE32(*Revision*) as (*Revision* >> 18) mod 256 instead of
> (*Revision* >> 16) mod 256. The two agree for revisions below 2¹⁶.
> Implementations SHOULD use true big-endian encoding, and SHOULD treat a
> revision ≥ 2¹⁶ as unverifiable.

**Leaf value.**

* For a signed key list: *L* = SHA-256(SHA-256(`Data`) ‖ BE32(`MinEpochID`)).
* For an obsolete list: *L* = SHA-256(SHA-256(`ObsolescenceToken`) ‖ BE32(`MinEpochID`)).
  `ObsolescenceToken` MUST match `^[a-f0-9]+$`.
* For absence: *L* = 32 zero octets.

`Data` and `ObsolescenceToken` are hashed as their character octets: the hex
text itself, not its decoding.

**Root computation.** `Neighbors` MUST have exactly 256 entries. Set
*h* = *L*. For *i* = 255 down to 0:

* *b* = bit *i* of *K*, counting from the most significant bit of octet 0;
* *n* = hexdecode(`Neighbors[i]`), or 32 zero octets if the entry is null;
* *h* = SHA-256(*n* ‖ *h*) if *b* = 1, else SHA-256(*h* ‖ *n*).

For **absence** proofs, the null entries at the high-index end are skipped
until the first non-null entry, and hashing starts there. Existence and
obsolescence proofs hash all 256 levels. The final *h* MUST equal the
epoch's `TreeHash`.

**Proof checks.**

| Check | Requirements |
|---|---|
| Existence of revision *r* | `Type` = 1; the SKL has `Data`, `MinEpochID` and `Revision`; VRF valid; root matches. |
| Obsolescence of revision *r* | `Type` = 2; the SKL has `ObsolescenceToken`, `MinEpochID` and `Revision`; VRF valid; root matches. |
| Absence of revision *r* | `Type` = 0; VRF valid; root matches. |
| Absence of all revisions | Absence check with *r* = 0, and `Neighbors[224..255]` all null. |

#### 17.7.6 Local Pending Commitments

A client records a signed key list for later verification when:

* it publishes the list itself (every operation of §17.6), or
* it sees a list whose `MinEpochID` is null (not yet included).

The record is `{creation time, email, data (Data or ObsolescenceToken), revision, expected MinEpochID, catch-all flag}`.
Records are grouped per user and address, encrypted to the primary user key,
and stored locally. For another user's address, the grouping key is the
pseudonym B64URL-NP(SHA-256(*userID* ‖ *email*)), so that the email does not
appear in clear.

At each self-audit (§17.7.9), each record is checked against the latest
epoch:

1. If the record is less than 72 h old and its expected `MinEpochID` is
   greater than the latest `EpochID`: keep it for later.
2. Fetch the proof for (identifier, revision) at the latest epoch.
3. Absence: success if the record is more than 90 days old (the revision may
   have been garbage-collected); failure if it is more than 72 h old; keep it
   otherwise.
4. Otherwise fetch the list by revision. Its `Data` or `ObsolescenceToken`
   MUST equal the recorded data, and the existence or obsolescence proof MUST
   verify.

Records that are kept are re-encrypted and stored again; the others are
removed and reported.

#### 17.7.7 Outbound Verification

Applied to the `Address` part, and to the `CatchAll` part (when present or
when `Address.Keys` is empty), of the public-key response of §16.6.12:

1. If the list is absent or has no `Signature`, and the recipient's domain
   is in `KT_EXEMPT_DOMAINS` (mail context only): result **unverified**,
   without a proof.
2. `Revision` = 0: **failure**.
3. If the list has `Data`, the served keys MUST match it. Both lists MUST
   have the same non-zero length. After sorting both by `Fingerprint`, each
   pair MUST have equal `Fingerprint`, equal `SHA256Fingerprints` (same
   order), equal `Flags`, and equal `Primary` (a missing value counts as 0).
   The signature of another user's list is **not** verified.
4. If `MinEpochID` is null: `ExpectedMinEpochID` and either `Data` or
   `ObsolescenceToken` MUST be present. Record the list (§17.7.6). The result
   is **verified** (with `Data`) or **unverified** (obsolete), marked
   *recently changed*.
5. Otherwise take the latest epoch, and fetch the proofs for revision *r* and
   *r* + 1 (or for revision 1 when there is no list). On a stale-epoch
   response, refresh the epoch once.
6. No list: absence of all revisions → **unverified**.
7. Absence of *r* + 1 MUST verify. With a `Signature`, existence of *r* MUST
   verify → **verified**. Otherwise obsolescence of *r* MUST verify →
   **unverified**.
8. Any failed check → **failure**.

**Recipient selection.** The keys of §16.6.12 are used in this order, and
the corresponding KT result travels with them:

1. `Address.Keys` without flag 4;
2. if none, and every address key has flag 4 while the hosted-MX flag is
   set: treat the recipient as external (the result is failure if the
   address check failed, else unverified);
3. `Unverified.Keys` with `Source` = 0 (Service) and without flag 4;
4. `CatchAll.Keys` without flag 4;
5. the first `Unverified.Keys` entry with another source (for example WKD)
   and without flag 4, as an external recipient.

In enforced mode, the client MUST NOT present a failed result as verified.
It SHOULD warn the user before encrypting to keys whose verification failed.

**Checking a key to recover (§17.6.7).** The address's list for the
relevant revision MUST have `Data`, `Signature` and `MaxEpochID`. Otherwise
the result is an overridable warning. Find the entry whose
`SHA256Fingerprints` equal the key's. It MUST exist and MUST have bit 1. The
list's signature MUST verify with the key being recovered. The existence
proof at epoch `MaxEpochID` (fetched and verified as a specific epoch) MUST
verify.

#### 17.7.8 Verified Epochs

A **verified epoch** records how far the user's own client has audited an
address: `Data` is the JSON
`{"EpochID": I, "Revision": I, "SKLCreationTime": I}` (Unix seconds), and
`Signature` is a detached signature over `Data` by the primary user key with
the critical context `key-transparency.verified-epoch.1`. When reading, a
signature that does not verify with the user keys (expected after a password
reset) is treated as if no verified epoch existed.

#### 17.7.9 Self-Audit

The self-audit runs every 4 h. After a failure, the next run is scheduled
after min(2ⁿ minutes, 4 h), where *n* is the number of consecutive failures.
After 6 failures it falls back to 4 h. Each run verifies the pending
commitments (§17.7.6) and audits every address with unlocked keys against
the latest epoch *e*:

1. **No keys.** Without a list, absence of all revisions MUST verify. With a
   list, it MUST have an `ObsolescenceToken`. If its `MinEpochID` is null,
   record it. Otherwise obsolescence of *r* and absence of *r* + 1 MUST
   verify. Result: warning *address without keys*.
2. **No list.** Build one from the active keys (§17.6.3), upload it
   (`POST /core/v4/keys/signedkeylists`) and record it. Result: success.
3. Fetch the verified epoch *VE* (§17.7.8).
4. **Early end.** If *VE*.`EpochID` = *e*: success. If *VE*.`Revision` equals
   the current revision *r*: verify absence of *r* + 1 at *e*, upload
   {*e*, *r*, *VE*.`SKLCreationTime`}, and succeed.
5. Fetch the lists after *VE*.`Revision` (or 0). The *last included revision*
   is the highest `Revision` among them with `MinEpochID` ≤ *e*, or
   *VE*.`Revision` if there is none.
6. For each revision in (*VE*.`Revision`, last included], fetch the proof at
   *e*:
   * missing list: absence MUST verify (status *deleted*);
   * otherwise existence or obsolescence MUST verify. If the list has `Data`
     and `Signature`, verify the signature with the address's public keys
     that have bit 1 (context `key-transparency.key-list`). The status is
     *verified* (creation time = signature time) or *unverified*. Without
     `Data`, the status is *obsolete*.
7. The non-null `MinEpochID` values MUST be non-decreasing, starting from
   *VE*.`EpochID`. The creation times of verified revisions MUST be
   non-decreasing, starting from *VE*.`SKLCreationTime`.
8. Absence of (last included + 1) MUST verify.
9. **Current list.** If it was audited in step 6, its `Data` MUST equal the
   audited one. If it was not audited, verify its signature now and record
   it (§17.7.6). In either case, if the signature is not valid: for revision
   1 only, if the signature verifies when evaluated at time 2³² − 1 s
   (creation time in the future), re-sign `Data` with the primary address key
   and send it with `PUT /core/v4/keys/signedkeylists/signature`. Otherwise
   the audit fails.
10. The address's active keys, without forwarding keys, MUST match the
    current `Data` (§17.7.7 step 3).
11. If the highest audited revision is *verified*, upload the verified epoch
    {*e*, that revision, its creation time}.
12. **Result:** success, or warning *unverifiable history* when an audited
    revision was obsolete (the address was disabled), or when more than one
    signature was unverified (or exactly one that the step-9 repair does not
    explain).

Any failed check above gives the address the result *failure*. Network and
server errors abort the run and count towards the retry back-off.

### 17.8 Address Management

**Address (extensions to §7.2 and §16.5.9).** `Priority` (I), `HasKeys` (B),
`ConfirmationState` (0 not confirmed, 1 confirmed, 2 invalid), `Permissions`
(bitmask: 1 receive all, 2 send all, 4 auto-responder, 8 receive from the
organisation, 16 send to the organisation), `Flags` (§17.6.1). The address
`Type` table of §7.2 is extended with 6 = group and 7 = handle.

| Method & path | Body | Notes |
|---|---|---|
| `GET /core/v4/addresses?Page=&PageSize=[&Handles]` | — | `{"Addresses", "Total"}`; paged (§17.3.1). Optional presence-only `Handles` includes address handles. |
| `GET /core/v4/addresses/{id}` | — | `{"Address"}`. |
| `POST /core/v4/addresses` | `{"Local", "Domain", "DisplayName"?, "Signature"?, "MemberID"?}` | `{"Address"}`. Then create a key (§17.6.4). |
| `PUT /core/v4/addresses/{id}` | `{"DisplayName"?, "Signature"?}` | Only `Code`; read the address back with `GET /core/v4/addresses/{id}`. |
| `PUT /core/v4/addresses/order` | `{"AddressIDs": [...]}` | The first address becomes the default sender. |
| `PUT /core/v4/addresses/{id}/enable` | — | |
| `PUT /core/v4/addresses/{id}/disable` | — | The Service makes the address's list obsolete. |
| `PUT /core/v4/addresses/{id}/delete` | — | Only for disabled addresses (older clients MAY also call `DELETE /core/v4/addresses/{id}`). |
| `GET /core/v4/addresses/allowAddressDeletion` | — | `{"AddressDeletion": {"Allow": boolean}}`: whether the account may delete addresses. |
| `PUT /core/v4/addresses/{id}/rename/internal` | `{"Local", "AddressKeys": [{"ID", "PrivateKey"}]}` | |
| `PUT /core/v4/addresses/{id}/rename/external` | `{"Local", "Domain", "AddressKeys": [...]}` | |
| `PUT /core/v4/addresses/{id}/type` | `{"Type", "SignedKeyList"}` | |
| `GET /core/v4/addresses/canonical?Emails[]=<e1>&Emails[]=<e2>…` | — | `{"Code": 1001, "Responses": [{"Email", "Response": {"Code", "CanonicalEmail"}}]}`. At most 100 percent-encoded emails per request. |

**Renaming.** Every address key is re-issued with the user ID
`<new email> <new email>`, keeping the key material and the same protection
(the token does not change). The keys are sent in `AddressKeys`.

### 17.9 Label Management (Extensions)

Labels additionally carry `Notify` (B), `Expanded` (B), `Sticky` (B),
`Display` (B, system folders only) and `Order` (I).

| Method & path | Body | Notes |
|---|---|---|
| `PUT /core/v4/labels/order` | `{"LabelIDs": [...], "ParentID"?, "Type"}` | Orders siblings. `Type` 1 labels, 3 folders, 4 system folders (no `ParentID`). |
| `PUT /core/v4/labels/order/tree` | — | The Service sorts all folders alphabetically at every level. |
| `GET /core/v4/labels/available?Name=&Type=&ParentID=` | — | Code 1000 if the name is free at that level. |
| `DELETE /core/v4/labels` | `{"LabelIDs": [...]}` | Bulk deletion. |
| `PUT /core/v4/labels/{id}` (system folder) | `{"Name", "Color", "Display"}` | Only these properties can change on system folders. Non-system folders also accept `Sticky`, `Expanded` and `Display`; `POST /core/v4/labels` also accepts `Expanded`. |

Contact groups are labels of `Type` 2 and use the same create, update and
delete endpoints (§17.17).

### 17.10 Mail Settings Updates

Each endpoint below is `PUT /mail/v4/settings/<path>` with the body shown, and
returns `{"Code", "MailSettings"}`. Settings that only affect presentation
(fonts, layout, swipe actions, colours, favicon, shortcuts) also exist; a
client MUST preserve them (§16.5.7) but need not offer them.

| Path | Body | Effect |
|---|---|---|
| `autocontacts` | `{"AutoSaveContacts": 0\|1}` | §16.6.8. |
| `drafttype` | `{"MIMEType": "text/html"\|"text/plain"}` | Sets `DraftMIMEType`. |
| `righttoleft` | `{"RightToLeft": 0\|1}` | Default text direction of new drafts. |
| `sign` | `{"Sign": 0\|1}` | §13.12. |
| `attachpublic` | `{"AttachPublicKey": 0\|1}` | |
| `pgpscheme` | `{"PGPScheme": 8\|16}` | |
| `promptpin` | `{"PromptPin": 0\|1}` | Ask before pinning keys received in mail. |
| `kt` | `{"KT": 0\|1}` | §17.7.1. |
| `delaysend` | `{"DelaySendSeconds": I}` | Undo window. |
| `hide-remote-images`, `hide-embedded-images`, `hide-sender-images` | `{"HideRemoteImages"}` and so on | §16.9.7, §16.9.8. |
| `imageproxy` | `{"ImageProxy": I, "Action": 1\|0}` | Adds (1) or removes (0) the given bit. |
| `remove-image-metadata` | `{"RemoveImageMetadata": true\|false}` | Strip metadata from attached images before upload. |
| `viewmode` | `{"ViewMode": 0\|1}` | Conversation or message mode. |
| `moved` | `{"ShowMoved": I}` | Whether moved sent messages and drafts still appear in Sent and Drafts. |
| `almost-all-mail` | `{"AlmostAllMail": 0\|1}` | §16.5.1. |
| `stickylabels` | `{"StickyLabels": 0\|1}` | Labels applied to a conversation also apply to its future messages. |
| `pagesize` | `{"PageSize": I}` | Listing page size. |
| `spam-action` | `{"SpamAction": 0\|1\|null}` | §16.5.7. |
| `block-sender-confirmation` | `{"BlockSenderConfirmation": I\|null}` | |
| `auto-delete-spam-and-trash-days` | `{"Days": I\|null}` | Service-side retention for Spam and Trash; 0 or null disables it. |
| `confirmlink` | `{"ConfirmLink": 0\|1}` | |
| `pmsignature`, `pmsignature-referral` | value of the property named by `PROP_BRAND_FOOTER` / `PROP_BRAND_FOOTER_REFERRAL` | |
| `mail-category-view`, `next-message-on-move` | §16.6.9 | |
| `mail-category-view-counters-enabled` | `{"MailCategoryViewCountersEnabled": true\|false}` | |
| `byoe-new-message-reminder` | `{"ByoeNewMessageReminder": true\|false}` | Reminder preference for bring-your-own-email accounts. |
| `composermode` | `{"ComposerMode": I}` | Presentation preference (0 normal, 1 maximised). |
| `viewlayout` | `{"ViewLayout": I}` | Presentation preference (0 column, 1 row). |
| `shortcuts` | `{"Shortcuts": 0\|1}` | Presentation preference (keyboard shortcuts). |
| `enablefoldercolor`, `inheritparentfoldercolor` | `{"EnableFolderColor": 0\|1}`, `{"InheritParentFolderColor": 0\|1}` | Presentation preferences (folder colours). |
| `fontface`, `fontsize` | `{"FontFace": S}`, `{"FontSize": I}` | Presentation preferences (default composer font). |
| `unread-favicon` | `{"UnreadFavicon": 0\|1}` | Presentation preference (unread badge in browser tab icon). |
| `swipeleft`, `swiperight` | `{"SwipeLeft": I}`, `{"SwipeRight": I}` | Presentation preferences (mobile swipe actions). |
| `display`, `signature` | `{"DisplayName": S}`, `{"Signature": S}` | Legacy account-wide defaults (superseded by per-address `PUT /core/v4/addresses/{id}`, §17.8). |
| `autoresponder` | `{"AutoResponder": AutoResponder}` | See below. |

**AutoResponder:**

| Field | Meaning |
|---|---|
| `IsEnabled` | boolean |
| `Subject` | Reply subject |
| `Message` | HTML body |
| `Repeat` | 0 fixed period, 1 daily, 2 weekly, 3 monthly, 4 permanent |
| `DaysSelected` | Weekdays (0 = Sunday … 6) on which a daily reply is active |
| `Zone` | IANA time-zone name |
| `StartTime`, `EndTime` | Encoding depends on `Repeat` (below) |

| `Repeat` | `StartTime` / `EndTime` |
|---|---|
| 0 fixed | Absolute Unix times. |
| 1 daily | Seconds after midnight. |
| 2 weekly | *d* × 86 400 + seconds after midnight, with *d* = weekday 0–6. |
| 3 monthly | *d* × 86 400 + seconds after midnight, with *d* = day of month. |
| 4 permanent | 0. |

Times of day are interpreted in `Zone`.

### 17.11 Mail Filters

Filters run on the Service when mail is delivered. They are stored as Sieve
scripts (RFC 5228). The client can describe a filter in three forms: a
**simple** form (a fixed condition/action model), a **tree** form (a JSON
syntax tree from which the Service generates the Sieve text), and raw
**Sieve** text for advanced filters.

#### 17.11.1 Filter Object and Endpoints

**Filter:** `ID`, `Name`, `Status` (0 disabled, 1 enabled), `Priority` (I;
evaluation order), `Version` (1 or 2; new filters use 2), `Simple`
(optional), `Tree` (optional) and `Sieve` (S).

| Method & path | Body | Response |
|---|---|---|
| `GET /mail/v4/filters` | — | `{"Filters": [Filter]}` |
| `GET /mail/v4/filters/{id}` | — | `{"Filter"}` |
| `POST /mail/v4/filters[?Source=AutoLabel\|AutoFolder]` | `{"ID"?, "Name", "Status", "Version", "Simple"?, "Tree"?, "Sieve"?}` | `{"Filter"}` |
| `PUT /mail/v4/filters/{id}` | same | `{"Filter"}` |
| `PUT /mail/v4/filters/{id}/enable`, `…/disable` | — | `{"Code": 1000}` |
| `DELETE /mail/v4/filters/{id}` | — | `{"Code": 1000}` |
| `PUT /mail/v4/filters/order` | `{"FilterIDs": [...]}` | Sets `Priority` by position. |
| `PUT /mail/v4/filters/check` | `{"Sieve", "Version"}` | `{"Issues": [{"from": {"line": I, "ch": I}, "to"?: {"line": I, "ch": I}, "message"?: S, "severity"?: S}]}` (0-based lines); empty means valid. |
| `POST /mail/v4/messages/apply-filters` | see §17.11.5 | `{"Code": 1000}` (asynchronous) |

A simple or tree filter is sent with both `Simple` and `Tree`. An advanced
filter is sent with `Sieve` only, after a successful check. `Source` marks
filters that the client created automatically when the user moved or
labelled messages from a sender.

#### 17.11.2 Simple Model

```json
{ "Operator":   { "label": "...", "value": "all" | "any" },
  "Conditions": [ { "Type": { "value": "subject" | "sender" | "recipient" | "attachments", "label": "..." },
                    "Comparator": { "value": "<comparator>", "label": "..." },
                    "Values": [ "..." ] } ],
  "Actions":    { "FileInto": [ "<folder path, label path, or archive|inbox|spam|trash>" ],
                  "Mark": { "Read": false, "Starred": false },
                  "Vacation": "<HTML auto-reply or empty>",
                  "Redirects": [ { "Address": "<email>", "Copy": false } ] } }
```

Comparators: `contains`, `is`, `starts`, `ends`, `matches`, and their
negations `!contains`, `!is`, `!starts`, `!ends`, `!matches`. The `label`
members are free display text. They MUST be present and non-empty, but are
otherwise ignored.

A simple filter is **valid** if `Operator`, `Conditions` and `Actions` are
present, every condition has `Values`, every comparator is one of the above,
`FileInto` is an array, and both `Mark` members are present. System folders
are named in lower case (`archive`, `inbox`, `spam`, `trash`). Other folders
and labels are named by their `Path` (§7.3).

#### 17.11.3 Tree Construction

The tree is a JSON array of nodes. For `Version` 2 it is built in this order:

1. `{"List": ["include", "environment", "variables", "relational", "comparator-i;ascii-numeric", "spamtest"], "Type": "Require"}`.
2. `{"List": ["fileinto", "imap4flags", <"vacation" if a vacation action exists>], "Type": "Require"}`.
   (For `Version` 1, only this node precedes the condition.)
3. The spam guard, which stops the script for messages the Service rates as
   spam:
   * `{"Text": "# Generated: Do not run this script on spam messages", "Type": "Comment"}`;
   * an `If` node whose `AllOf` tests are an `Environment` test
     (`Name` = `SIEVE_SPAM_ENV`, `Keys` = `["*"]`, `Match` `Matches`, `Format`
     null) and a `SpamTest` test (`Value` = variable string `${1}`, `Format`
     `ASCIINumeric`, `Match` `GreaterEqualsValue` with comparator `ge`,
     `Flags` empty), and whose `Then` is `[{"Type": "Return"}]`.
4. Only if any value or action contains a Sieve variable reference (below):
   `{"Name": "dollar", "Value": "$", "Flags": [], "Type": "Set"}`.
5. A comment node with `Text` = `/**` CRLF ` * @type and|or` followed, for
   each condition, by CRLF ` * @comparator <c>`, then CRLF ` */`. `<c>` is the
   positive comparator with a `!` prefix if negated; for attachment conditions
   it is `default`.
6. `{"If": {"Tests": [...], "Type": "AllOf"|"AnyOf"}, "Then": [...], "Type": "If"}`,
   with `AllOf` for `all` and `AnyOf` for `any`.

**Tests**, one per condition:

| Condition | Test node |
|---|---|
| `sender` | `{"Headers": ["From"], "Keys": V, "Match": {"Type": M}, "Format": {"Type": "UnicodeCaseMap"}, "Type": "Address", "AddressPart": {"Type": "All"}}` |
| `recipient` | As `sender`, with `"Headers": ["To", "Cc", "Bcc"]` |
| `subject` | `{"Headers": ["Subject"], "Keys": V, "Match": {"Type": M}, "Format": {"Type": "UnicodeCaseMap"}, "Type": "Header"}` |
| `attachments` | `{"Headers": ["X-Attached"], "Type": "Exists"}` |

A negated comparator wraps the test as `{"Test": <test>, "Type": "Not"}` and
uses the positive comparator. *M* is `Contains`, `Is` or `Matches`; `starts`
and `ends` use `Matches`. For `starts` and `ends`, each value is first
escaped (prefix every `*` and `?` with `\`, then double every `\`), and then
suffixed (`starts`) or prefixed (`ends`) with `*`. Other comparators use the
values unchanged.

**Variable escaping.** A string that contains `${name}` (with *name* made of
letters, digits, `_` and `.`) is replaced by
`{"Value": <string with each "${name}" replaced by "${dollar}{name}">, "Type": "VariableString"}`.
This applies to condition values, `FileInto` names and the vacation message.

**Actions** (`Then`), in this order:

1. one `{"Name": <folder or label>, "Type": "FileInto"}` per `FileInto` entry;
2. if `Read` or `Starred`: `{"Flags": [<"\\Seen" if Read>, <"\\Flagged" if Starred>], "Type": "AddFlag"}`
   followed by `{"Type": "Keep"}`;
3. if `Vacation` is non-empty:
   `{"Message": <escaped message>, "Args": {"MIMEType": "text/html"}, "Type": "Vacation"}`
   (`"Vacation\\Vacation"` for `Version` 1);
4. one `{"Address": <email>, "Type": "Redirect"}` per redirect.

**Reading filters back.** A stored filter can be shown in simple form only
if converting its tree to simple form and back reproduces the stored tree,
ignoring comment nodes. Otherwise it MUST be treated as an advanced
(Sieve-only) filter.

#### 17.11.4 Example

Appendix E.12 gives the tree for "sender contains `news@example.com` →
archive and mark read".

#### 17.11.5 Applying Filters to Existing Mail

`POST /mail/v4/messages/apply-filters` with:

```json
{ "SearchContext": { "LabelIDs": [ "<label>" ] } | null,
  "Version": 2 | null, "Sieve": "<script>" | null,
  "AllFilters": 0 | 1, "FilterIDs": [ "<id>" ],
  "AllowList": 0 | 1, "BlockList": 0 | 1, "SpamList": 0 | 1 }
```

Either named filters (`FilterIDs`), all filters (`AllFilters` = 1), an ad-hoc
script (`Sieve` with `Version`), or the sender allow, block or spam lists
(§16.5.8) are applied to the messages in `SearchContext` (all mail if null).
The Service runs the job asynchronously, and the results arrive through the
change log.

### 17.12 Address Forwarding

#### 17.12.1 Model

A **forwarding** copies mail received by one of the forwarder's addresses to
a forwardee, optionally filtered by a Sieve tree.

| `Type` | Meaning |
|---|---|
| 0 | Internal, unencrypted (historical) |
| 1 | Internal, end-to-end encrypted (proxy re-encryption) |
| 2 | External, unencrypted |
| 3 | External, encrypted (reserved) |

| `State` | Meaning |
|---|---|
| 0 | Pending (the forwardee has not accepted) |
| 1 | Active |
| 2 | Outdated (the forwarder's key changed; must be re-enabled) |
| 3 | Paused |
| 4 | Rejected |

**Outgoing forwarding** (forwarder's view): `ID`, `CreateTime`, `State`,
`Type`, `ForwarderAddressID`, `ForwardeeEmail` and `Filter`
(`{"Tree", "Version", "Sieve"}` or null).

**Incoming forwarding** (forwardee's view): `ID`, `CreateTime`, `State`,
`Type`, `ForwardeeAddressID`, `ForwarderEmail`, `Filter`, and
`ForwardingKeys` (`[{"PrivateKey", "ActivationToken"}]`, present while the
forwarding awaits acceptance).

#### 17.12.2 Endpoints

| Method & path | Body | Notes |
|---|---|---|
| `GET /mail/v4/forwardings/outgoing?Page=&PageSize=&AddressID=` | — | `{"OutgoingAddressForwardings", "Total"}` |
| `GET /mail/v4/forwardings/outgoing/{id}` | — | `{"OutgoingAddressForwarding"}` |
| `GET /mail/v4/forwardings/incoming?Page=&PageSize=&AddressID=` | — | `{"IncomingAddressForwardings", "Total"}` |
| `GET /mail/v4/forwardings/incoming/{id}` | — | `{"IncomingAddressForwarding"}` |
| `POST /mail/v4/forwardings` | §17.12.3 | `{"OutgoingAddressForwarding"}` |
| `PUT /mail/v4/forwardings/{id}` | `{"ForwardeePrivateKey", "ActivationToken", "ProxyInstances"}` | Re-enables an outdated encrypted forwarding. Returns `{"Code": 1000}`. |
| `PUT /mail/v4/forwardings/{id}/filter` | `{"Tree", "Version"}` | `{"Code": 1000}` |
| `PUT /mail/v4/forwardings/{id}/pause`, `…/resume` | — | `{"Code": 1000}` |
| `PUT /mail/v4/forwardings/{id}/reinvite` | — | Resends the invitation. Returns `{"Code": 1000}`. |
| `DELETE /mail/v4/forwardings/{id}` | — | Deletes (forwarder) or rejects (forwardee). Returns `{"Code": 1000}`. |
| `GET /mail/v4/forwardings/external/{jwt}` | — | *Anonymous.* `{"Type", "State", "ForwarderEmail", "ForwardeeEmail"}` for an external invitation link. |
| `PUT` / `DELETE /mail/v4/forwardings/external/{jwt}` | — | *Anonymous.* Accepts / rejects an external invitation. |

The filter tree uses the node vocabulary of §17.11.3, typically without
`FileInto` actions.

#### 17.12.3 Setting Up a Forwarding

Common body: `{"Type", "ForwarderAddressID", "ForwardeeEmail", "Tree", "Version": 2}`.

* **External** (`Type` 2): before creating it, the client MUST disable
  end-to-end encryption for the forwarder address
  (`PUT /core/v4/addresses/{id}/encryption` with `Encrypt` = 0, §17.6.5),
  because the Service has to read the mail in order to forward it.
* **Internal encrypted** (`Type` 1): the forwardee must have internal keys.
  Look them up with `InternalOnly=1` (§16.6.12), verified by Key Transparency.
  The forwarder's primary v4 address key is used; a primary v6 key MUST first
  lose primary status (§17.6.5). Add the parameters of §17.12.4:
  `"ForwardeePrivateKey"`, `"ActivationToken"` and `"ProxyInstances"`.

**Deleting** the last outgoing forwarding of an address: the client SHOULD
re-enable encryption on the address if it was disabled for forwarding, and
SHOULD restore a v6 primary key if one was demoted.

#### 17.12.4 Proxy Re-encryption Parameters

End-to-end encrypted forwarding follows the OpenPGP forwarding scheme of
draft-wussler-openpgp-forwarding:

1. Generate a passphrase *p*: 32 random octets, hex-encoded.
2. From the forwarder's primary v4 address key, derive a **forwardee key**:
   a new key pair whose Curve25519 encryption subkey(s) carry the forwarding
   KDF parameters, with user ID `<forwardee email> <forwardee email>`,
   protected with *p*. For each forwarder encryption subkey there is one
   **proxy instance**:
   `{"PgpVersion": 4, "ForwarderKeyFingerprint": "<hex>", "ForwardeeKeyFingerprint": "<hex>", "ProxyParam": "<hex>"}`.
   `ProxyParam` is the scalar that transforms the ephemeral ECDH point of a
   PKESK addressed to the forwarder subkey into one that the forwardee subkey
   can use.
3. `ActivationToken` = *p*, encrypted to the forwardee's public keys and
   signed with the forwarder's address key (armored message).
4. `ForwardeePrivateKey` = the armored forwardee key.

The Service applies the proxy parameter to each forwarded message's key
packet. It never sees *p*, the forwardee key or the plaintext.

A **forwarding key** is any key whose encryption subkeys carry the forwarding
KDF parameters. Forwarding keys are never listed in signed key lists, and
are ignored when comparing served keys with a list.

#### 17.12.5 Accepting an Encrypted Forwarding

The forwardee:

1. Unlocks the token of its primary address key (§6.3).
2. Fetches the forwarder's internal keys, verified by Key Transparency.
3. For each `ForwardingKeys` entry, decrypts `ActivationToken` with its own
   address keys and requires a valid signature by the forwarder's keys. It then
   unlocks `PrivateKey` with the result *p*.
4. If the key's user ID differs from the forwardee address (exact,
   case-sensitive comparison), replaces it with `<address> <address>`.
5. Re-protects the key with the **same token as the primary address key**,
   and stores it with `POST /core/v4/keys/address`, using the primary key's
   `Token` and `Signature`, `"Primary": 0`, `"AddressForwardingID": <forwarding ID>`
   and a signed key list (which is unchanged, since forwarding keys are
   excluded).

The forwarding becomes active once the keys are stored. Rejection is
`DELETE /mail/v4/forwardings/{id}`.

### 17.13 Additional Message Operations

| Method & path | Body | Meaning |
|---|---|---|
| `POST /mail/v4/messages/batch` | `{"MessageIDs": [...]}` | `{"Messages": [...]}`: for each ID, `ID`, `ToList`, `CCList`, `BCCList`, `Time`, `Size`, `LabelIDs`, `NumAttachments`, `Subject`, `MIMEType`, `CategoryID`, `Sender` (nullable), `ExternalID` (nullable), `Unread` (**boolean**) and `Body`. `Body` is the encrypted body as **B64 of the binary** OpenPGP message, not armored. Intended for bulk indexing. |
| `POST /mail/v4/messages/batch/read`, `…/batch/unread` | `{"SearchContext": {"LabelIDs": [...]}}` | Marks every message in the given labels. |
| `POST /mail/v4/messages/batch/label` | `{"SearchContext", "AddLabelIDs": [...], "RemoveLabelIDs": [...]}` | |
| `POST /mail/v4/messages/batch/move` | `{"SearchContext", "DestinationLabelID"}` | |
| `PUT /mail/v4/messages/expire` | `{"IDs": [...], "ExpirationTime": I \| null}` | Sets or clears the self-destruct time of received or sent messages. |
| `POST /mail/v4/messages/{id}/force_send` | — | Sends a scheduled message now. |
| `POST /mail/v4/messages/{id}/receipt` | — | Sends the read receipt requested by the sender. The Service composes it. |
| `POST /mail/v4/messages/{id}/unsubscribe` | — | Service-side one-click unsubscribe (RFC 8058). |
| `PUT /mail/v4/messages/delete` | `{"IDs", "CurrentLabelID"?}` | As §8.7. `CurrentLabelID` restricts the deletion to the location shown. |

**Context-wide batch actions.** These run asynchronously on the Service.
When the Inbox is split into categories, the context includes the Inbox
and the selected category labels. While the job runs, listings of the
affected labels may be incomplete. A client SHOULD refresh them after the
change log reports the effects, or after a timeout.

**Unsubscribe methods.** A full message MAY carry `UnsubscribeMethods`:
`{"OneClick": "OneClick"?, "HttpClient": "<URL>"?, "Mailto": {"ToList": [S], "Subject"?, "Body"?}?}`.
If `OneClick` is present, the client SHOULD prefer the Service-side endpoint
above, which does not expose the device (compare §16.8.9). `Mailto`
describes a message the client may send on the user's behalf. `HttpClient`
is a page that the user opens.

**Read receipts.** A received message whose sender requested a receipt
carries `Disposition-Notification-To` in `ParsedHeaders`. Receipts MUST be
sent only with the user's consent.

### 17.14 Newsletter Subscriptions

The Service groups received bulk mail by sender into **subscriptions**:

| Field | Meaning |
|---|---|
| `ID`, `UserId`, `AddressId`, `ListId` | |
| `Name`, `SenderAddress`, `BimiSelector` | Sender identity and logo selector (§16.9.8). |
| `ReceivedMessageCount`, `UnreadMessageCount`, `ReceivedMessages` | `ReceivedMessages` = `{"Total", "Last30Days", "Last90Days"}`. |
| `FirstReceivedTime`, `LastReceivedTime` | Time strings. |
| `LastReadTime` | Unix seconds, or null if nothing from the sender was read. |
| `UnsubscribedTime`, `Unsubscribed` | |
| `UnsubscribeMethods` | As §17.13. |
| `FilterID`, `MarkAsRead`, `MoveToFolder` | The sender-wide filter, if any. |
| `TrackersCount` | Optional. |
| `Spam`, `Hidden`, `DiscussionsGroup` | Booleans. |

| Method & path | Body | Notes |
|---|---|---|
| `GET /mail/v4/newsletter-subscriptions?<query>` | — | `{"NewsletterSubscriptions", "PageInfo": {"Total", "NextPage": {"QueryString"} \| null}}` |
| `POST /mail/v4/newsletter-subscriptions/{id}/unsubscribe` | — | The Service performs the unsubscription. |
| `POST /mail/v4/newsletter-subscriptions/{id}` | `{"Unsubscribed": true\|false}` | Marks the subscription without unsubscribing. Response: `{"NewsletterSubscription"}`. |
| `POST /mail/v4/newsletter-subscriptions/{id}/filter` | `{"ApplyTo": "All"\|"Existing"\|"New", "DestinationFolder"?, "MarkAsRead"?}` | Moves and/or marks the sender's mail. Response: `{"NewsletterSubscription"}`. |
| `DELETE /mail/v4/newsletter-subscriptions/{id}` | — | |

The query uses `PageSize`, `Active` (0 or 1), `Spam` (0 or 1) and one or more
sort keys `Sort[<field>]=ASC|DESC`, where the field is one of
`UnreadMessageCount`, `Name`, `LastReceivedTime`, `LastReadTime`,
`MostFrequent` or `ID`. The next page is requested with the returned
`QueryString` verbatim.

### 17.15 SMTP Submission Tokens

The Service can also act as an SMTP submission server (`SERVICE_SMTP_HOST`)
for software that cannot run an end-to-end client. A token is a per-address
password for that server:

* `GET /mail/v4/smtptokens` →
  `{"SmtpTokens": [{"SmtpTokenID", "AddressID", "Name", "CreateTime", "LastUsedTime"}]}`.
* `POST /mail/v4/smtptokens` with `{"AddressID", "Name"}` →
  `{"SmtpTokenCode": S}`. The code is returned **only once**.
* `DELETE /mail/v4/smtptokens/{id}`.

The SMTP username is the address, and the password is the token code. Mail
submitted this way is encrypted by the Service, not end to end.

### 17.16 Password-Protected Messages: Recipient Side

An EO recipient receives a notification containing a link with a message
identifier *id*. All requests below are *anonymous*.

1. `GET /mail/v4/eo/token/{id}` → `{"Token": "<armored>"}`. This is the
   `EncToken` of §16.10.6.
2. Decrypt `Token` with the message password (SKESK). The result *t* is the
   B64 token text.
3. `GET /mail/v4/eo/message` with headers `Authorization: <t>` and
   `x-eo-uid: <id>` →
   `{"Message": EOMessage, "PublicKey": "<armored sender public key>"}`.
4. Decrypt `Message.Body` with the password. Signatures, if present, are
   verified with `PublicKey`.
5. Attachments: `GET /mail/v4/eo/attachment/{attachmentID}` with the same
   headers returns the data packet. The attachment's `KeyPackets` are a SKESK
   for the password. Decrypt the session key with the password, then the data.

**EOMessage:** `Subject`, `Sender`, `SenderName`, `SenderAddress`,
`Recipient`, `ToList`, `CCList`, `Time`, `ExpirationTime`, `NumAttachments`,
`Attachments` (as §7.4, with `KeyPackets`), `MIMEType`, `Body` (armored,
password-encrypted) and `Replies` (earlier replies of this recipient).

**Reply.** `POST /mail/v4/eo/reply` (`multipart/form-data`, same headers):

| Part | Content |
|---|---|
| `Body` | The reply, encrypted to `PublicKey` (armored). |
| `ReplyBody` | The same reply, encrypted with the message password (armored), so the recipient can read it later. |
| `Filename[]`, `MIMEType[]`, `ContentID[]` | Per attachment. |
| `KeyPackets[]`, `DataPacket[]` | Per attachment: the file encrypted to `PublicKey`, split into key and data packets (binary). |

Inline images quoted from the original message are re-encrypted to
`PublicKey` like attachments. A reply MUST NOT be empty. Response:
`{"Code": 1000, "Reply": {"Attachments": [Attachment], "Body": S, "Time": I}}`.
The reference profile allows at most **5** replies per message and **10**
attachments per reply.

### 17.17 Contacts (Extensions)

| Method & path | Body | Meaning |
|---|---|---|
| `PUT /contacts/v4/contacts/label` | `{"LabelID", "ContactIDs": [...]}` | Adds all emails of the contacts to a contact group. |
| `PUT /contacts/v4/contacts/emails/label` | `{"LabelID", "ContactEmailIDs": [...]}` | Adds specific contact emails to a group. |
| `PUT /contacts/v4/contacts/emails/unlabel` | `{"LabelID", "ContactEmailIDs": [...]}` | Removes them from a group. |
| `GET /contacts/v4/contacts/export?Page=&PageSize=&LabelID=` | — | `{"Contacts": [{"ID", "Cards": [...]}]}`, at most 50 per page. Cards are decrypted and verified as in §15.4.5, and merged into vCards. |
| `DELETE /contacts/v4/contacts` | — | Deletes every contact. |

### 17.18 Optional Account and Mail Services

#### 17.18.1 Breach Alerts

| Method & path | Body | Response / Notes |
|---|---|---|
| `GET /account/v4/breaches[?Recent=true]` | — | `{"Breaches": [Breach], "Samples": [Breach], "IsEligible": boolean, "Count": I}` (breach item schema as §18.14.1). |
| `GET /account/v4/breaches/unread/count` | — | `{"Count": I}` |
| `PUT /account/v4/breaches/state` | `{"ID": S, "State": 1\|2\|3}` | `1` unread, `2` read, `3` resolved. |
| `PATCH /account/v1/breaches/email-notifications` | `{"Enabled": boolean \| 0\|1}` | Toggles breach-alert notification mail. |
| `PUT` / `PATCH /account/v1/breaches/domains/{domainID}/breach-alerts` | — | Organisations: enable (`PUT`) / disable (`PATCH`) breach monitoring for a custom domain. |

#### 17.18.2 Retention Rules (Organisations)

| Method & path | Body | Response |
|---|---|---|
| `GET /account/retention/v1/rule` | — | `{"RetentionRules": [rule]}` |
| `POST /account/retention/v1/rule` | `{"Name", "Products", "Lifetime": I\|null, "Action", "Scopes": [{"ID": S\|null, "EntityType", "EntityID"}]}` | `{"RetentionRule": rule}` |
| `PUT /account/retention/v1/rule/{id}` | same | `{"RetentionRule": rule}` |
| `DELETE /account/retention/v1/rule/{id}` | — | `{"Code": 1000}` |

A **retention rule** object contains `ID`, `OrganizationID`, `Products`
(bitmask; `1` = Mail), `Lifetime` (seconds, or `null` for indefinite),
`Action` (`0` = retain and purge deleted mail, `1` = retain and purge all
mail, `2` = retain all mail), `Name`, `Scopes` (`EntityType`: `1` = user,
`2` = group), `CreateTime`, and `ModifyTime`.

#### 17.18.3 Organisation Sender Rules

As §16.6.10, at the organisation level:

| Method & path | Body | Response |
|---|---|---|
| `GET /mail/v4/orgincomingdefaults?Location=&Page=&PageSize=&Keyword=` | — | `{"Code": 1000, "IncomingDefaults": [IncomingDefault], "Total": I, "GlobalTotal": I}` |
| `POST /mail/v4/orgincomingdefaults[?Overwrite=1]` | `{"Email"?, "Domain"?, "Location"}` | `{"Code": 1000, "IncomingDefault": IncomingDefault}` |
| `PUT /mail/v4/orgincomingdefaults/{id}` | `{"Email"?, "Domain"?, "Location"}` | `{"Code": 1000, "IncomingDefault": IncomingDefault}` |
| `PUT /mail/v4/orgincomingdefaults/delete` | `{"IDs": [S]}` | `{"Code": 1000, "Responses": [result]}` (§16.5.6) |

#### 17.18.4 Bring Your Own Email (BYOE)

An account may connect an external email address directly to the mail service
(address flag 64, §17.6.1):

| Method & path | Body | Response |
|---|---|---|
| `POST /mail/v4/byoe-address/claimable` | `{"Email": S}` | `{"CanBeClaimed": boolean}` |
| `POST /mail/v4/byoe-address` | `{"Email": S}` | `{"Address": Address}` |
| `POST /mail/v4/byoe-address/{addressID}/convert` | — | `{"Address": Address}` (converts an existing external address into a BYOE address) |
| `PUT /mail/v4/byoe-addresses/{addressID}/disconnection` | `{"SignedKeyList": SKL}` | `{"Code": 1000}` |
| `PUT /mail/v4/byoe-addresses/{addressID}/reconnection` | `{"SignedKeyList": SKL}` | `{"Code": 1000}` |

#### 17.18.5 Mail Importer, Sync, External OAuth and Organisation Migration

**External provider OAuth tokens.** Browser authorisation starts via redirect
to `GET /api/oauth-token/v1/authorization/{google|googleworkspace|microsoftbusiness}`:

| Method & path | Parameters / Body | Response |
|---|---|---|
| `GET /oauth-token/v1/tokens` | — | `{"Tokens": [{"ID", "Account", "Provider"}]}` |
| `GET /oauth-token/v1/tokens/features?Account=&Features[]=&Provider=` | query params | `{"Tokens": [token]}` (`ID`, `Account`, `Provider`, `Products`, `Features`) |
| `POST /oauth-token/v1/tokens` | `{"Code", "Provider", "RedirectUri", "Features": [S], "Source": S, "Account"?}` | `{"Token": token}` |
| `DELETE /oauth-token/v1/tokens/{tokenId}` | — | `{"Code": 1000}` |
| `POST /oauth-token/v1/tokens/external` | `{"Code", "Provider", "RedirectUri", "Features": [S], "Source": S}` | *Anonymous/sign-up.* `{"ValidatedOAuthTokenOutput": {"Account": S, "Provider": 0\|1\|2}}` |

`Provider`: `0` = IMAP, `1` = Google, `2` = Outlook/Microsoft.

**Continuous mail sync:**

| Method & path | Body | Response |
|---|---|---|
| `POST /importer/v1/sync` | `{"ImporterID": S, "Product": "Mail", "Source": S}` | `{"Sync": sync}` |
| `GET /importer/v1/sync` | — | `{"Code": 1000, "Syncs": [sync]}` (`ID`, `Account`, `ImporterID`, `Product`, `State`: `0` offline / `1` active / `2` expired, `CreateTime`, `LastImportTime`, `LastRenewTime`) |
| `PUT /importer/v1/sync/{syncId}/resume` | — | `{"Code": 1000}` |
| `DELETE /importer/v1/sync/{syncId}` | — | `{"Code": 1000}` |

**Importers, tasks and reports:**

| Method & path | Parameters / Body | Response |
|---|---|---|
| `GET /importer/v1/mail/importers/authinfo?Email=` | query | `{"Authentication": {"Sasl", "OAuthUrl", "OAuthParams": [S], "ImapHost", "ImapPort", "ImporterID"}}` |
| `POST /importer/v1/importers` | `{"TokenID"?, "Source"?, "Mail"?: {"Account", "ImapHost"?, "ImapPort"?, "Sasl": "PLAIN"\|"XOAUTH2", "Code"?, "AllowSelfSigned"?, "RedirectUri"?}, "Calendar"?, "Contacts"?, "Drive"?}` | `{"ImporterID": S}` |
| `GET /importer/v1/importers` | — | `{"Importers": [importer]}` (`ID`, `TokenID`?, `Account`, `Provider`, `Product`, `Active`, `ModifyTime`, IMAP fields) |
| `GET /importer/v1/importers/{importerID}` | — | `{"Importer": importer}` |
| `PUT /importer/v1/importers/{importerID}` | same as `POST` | `{"Importer"?: importer}` |
| `GET /importer/v1/mail/importers/{importerID}[?Code=]` | optional `Code` | `{"Folders": [{"Source", "Separator", "Size", "Hierarchy"?, "Flags", "Total"?, "DestinationCategory"?, "DestinationFolder"?}]}` |
| `GET /importer/v1/{calendar\|contacts\|drive}/importers/{importerID}` | — | Product-specific source inventory |
| `POST /importer/v1/importers/start` | `{"ImporterID", "Mail"?: {"AddressID", "Code"?, "ImportLabel"?, "StartTime"?, "EndTime"?, "Mapping", "CustomFields"?}, "Calendar"?, "Contacts"?, "Drive"?}` | `{"Code": 1000}` |
| `POST /importer/v1/mail/importers/start/all` | `{"Source", "Account", "Provider", "AutomaticImport": 0\|1, "QuotaThresholdRatio": number\|null, "StartTime"?, "Byoe": 0\|1, "ClaimAddress": 0\|1}` | `{"Code": 1000}` (sign-up / BYOE bulk import) |
| `PUT /importer/v1/importers/cancel`, `…/resume` | `{"ImporterID": S, "Features": [S]}` | `{"Code": 1000}` |
| `GET /importer/v1/reports` | — | `{"Reports": [report]}` (`ID`, `CreateTime`, `EndTime`, `Provider`, `Account`, `State`, `Summary`, `TotalSize`) |
| `POST /importer/v1/reports/{reportID}/undo` | `{"Features": [S]}` | `{"Code": 1000}` |
| `DELETE /importer/v1/{mail\|calendar\|contacts\|drive}/importers/reports/{reportID}` | — | `{"Code": 1000}` |

Importer states: `0` queued, `1` running, `2` done, `3` failed, `4` paused, `5`
cancelled, `6` delayed. Rollback states: `0` cannot rollback, `1` can rollback,
`2` rolling back, `3` rolled back.

**Organisation migration and joining-link storage:**

| Method & path | Parameters / Body | Response |
|---|---|---|
| `GET /importer/v1/organizations` | — | `{"ImporterOrganizations": [orgImporter]}` (`ImporterOrganizationID`, `OrganizationID`, `AdminUserID`, `DomainName`, `ExternalCustomerID`, `Provider`, `State`: `0` initialised / `1` active / `2` completed / `3` finalised, `ImporterConfig`, `CreateTime`, `ModifyTime`) |
| `POST /importer/v1/organizations` | `{"Provider", "Products": ["Mail"\|"Contacts"\|"Calendar"], "ImportOrganizationSettings": boolean, "DomainName"?}` | `orgImporter` object |
| `PATCH /importer/v1/organizations/{importerOrganizationId}` | `{"State": 0\|1\|2\|3}` | `{"Code": 1000}` |
| `GET /importer/v1/organizations/domains?Provider=` | query | `{"DomainsNames": [S]}` |
| `GET /importer/v1/organizations/users?DomainName=&Provider=[&UseCachedData=true]` | query | `{"Users": [{"ID", "Email", "AdminSetName", "Domain", "FirstName", "LastName", "TotalQuota", "UsedQuota", "ProductQuotas", "ImporterOrganizationUser"?, "Eligibility": {"IsEligible", "Reasons"}}], "TooManyUsers"?: boolean}` |
| `POST /importer/v1/organizations/migrations` | `{"ImporterOrganizationId": S, "AddressIds": [S]}` | `{"Code": 1000}` |
| `GET /importer/v1/organizations/connection/status/{provider}` | — | `{"Status": {"IsConnected": boolean}}` |
| `GET /importer/v1/organizations/{importerOrganizationId}/joining-link` | — | `{"JoiningLinkData": {"Token": S, "EncryptedTempPassword": S, "TokenStatus": 0\|1, "TokenExpirationTime": I} \| null}` (§17.22.3) |
| `POST /importer/v1/organizations/{importerOrganizationId}/joining-link` | `{"EncryptedTempPassword": S}` | `{"JoiningLinkData": ...}` (§17.22.3) |
| `GET /importer/v1/organizations/{importerOrganizationId}/reports?UserId=` | query | `{"Reports": [{"UserID", "Product", "Report": {"State", "TotalSize", "NumMessages"?, "NumContacts"?, "NumEvents"?, "Failures"?, "Journal": [...]}}]}` |

#### 17.18.6 Mail AI Writing Assistant and Completions

Optional endpoints supporting on-device and server-side AI writing assistance
in Mail (controlled by `UserSettings.AIAssistantFlags`, §17.4.1):

| Method & path | Request / Headers | Response |
|---|---|---|
| `GET /mail/v4/ai-assistant` | Served on API subdomain | HTML iframe host for the on-device writing assistant. |
| `GET /ai/v1/models` | — | On-device writing assistant: `[{"ModelID", "Priority", "ModelURL", "ModelLibURL", "VRAMRequiredMB", "LowResourceRequired", "RequiredFeatures"}]`. Remote assistant: `{"object": "list", "data": [model]}`. |
| `POST /ai/v1/chat/completions` | Body: `{"model", "messages": [{"role": "system"\|"user"\|"assistant"\|"tool"\|"lumo_tool_call", "content", "encrypted"?}], "stream": boolean, "stream_options"?, "reasoning_effort"?, "tools"?, "tool_choice"?, "response_format"?, "lumo"?: {"client_type": "frontend"\|"lumo_desktop"\|"lumo_mail", "job_id"?, "resumable"?, "target"?, "request_key"?, "request_id"?, "feature_flags"?, "answer_now"?}}`. Optional header `x-lumo-resume-token`. | Server-Sent Events stream (`text/event-stream`). |
| `GET /ai/v1/limits` | — | `{"limits": {"lite"?, "max"?, "images"?}}` |
| `GET /ai/v1/jobs/{jobId}/resume` | Header `x-lumo-resume-token` | Resumes SSE completion stream. |
| `DELETE /ai/v1/jobs/{jobId}` | Header `x-lumo-resume-token` | Cancels/discards a resumable completion job (`{"Code": 1000}`). |
| `POST /ai/v1/feedback` | `{"Category", "Sentiment": "Positive"\|"Negative"\|"Neutral", "Environment": "Local"\|"Remote", "Component": "Mail"\|"Lumo", "Body", "ModelID"?, "RequestedModel"?, "HasGeneratedImages"?, "ToolsUsed"?, "Platform"?, "NativeAppVersion"?, "AppVersion"?, "PromptTokens"?, "CompletionTokens"?, "ShareWithApertus"?, "Prompt"?, "ModelOutput"?, "Conversation"?}` | `{"Code": 1000}` |

### 17.19 Session Extensions

This subsection completes §5, §16.3.2 and §16.4 with the session features
used by full-featured clients.

#### 17.19.1 Path Aliases

The authentication endpoints are also reachable under the `/core/v4/auth`
prefix. The following pairs denote the same operation, and a client MAY use
either form:

| Canonical (§5) | Alias |
|---|---|
| `POST /auth/v4/info` | `POST /core/v4/auth/info` |
| `POST /auth/v4` | `POST /core/v4/auth` |
| `POST /auth/v4/2fa` | `POST /core/v4/auth/2fa` |
| `DELETE /auth/v4` | `DELETE /core/v4/auth` |
| `GET /auth/v4/modulus` | `GET /core/v4/auth/modulus` |
| `POST /auth/v4/jwt` (§17.19.4) | `POST /core/v4/auth/jwt` |
| `GET /auth/v4/scopes` | `GET /core/v4/auth/scopes` (§17.3.2) |

Likewise, some organisation resources (custom domains, member keys and
member sessions) are addressed without the `/core/v4` prefix by the
reference client (`/domains…`, `/members/{id}/keys…`,
`/members/{id}/sessions`). Appendix D gives both forms where they differ.

#### 17.19.2 Info and Auth Request Extensions

In addition to §5.1.1, §5.1.6 and §16.4.13:

| Request | Property | Meaning |
|---|---|---|
| info, auth | `ClaimedAddressID` (S) | Authenticates to the account that a **claimed address** belonged to (below). |
| auth | `PersistentCookies` (IntBool) | Asks for a long-lived session. Clients that hold tokens themselves MAY send 0. |
| auth | `SSOResponseToken` (S) | Completes a single-sign-on login (§17.19.3). Sent **instead of** `Username` and the SRP proof fields. |

**Info response extension.** `ClaimedAddresses` (`[S]`, optional) appears on
both the SRP and the SSO form of the info response. Each entry is an opaque
identifier of a disabled address that an organisation claimed when it
registered the address's domain. The identifiers are deliberately unrelated
to any address ID the account itself sees.

**Claimed-address login.** To sign in to the account that a claimed address
used to belong to, the client:

1. sends the info request with `Username` set to the email the identifiers
   were returned for and `ClaimedAddressID` set to one identifier;
2. completes the SRP exchange (§5.1) with that account's password, sending
   the same `Username` and `ClaimedAddressID` in the auth request.

An SRP challenge can be consumed only once. To try another identifier, the
client MUST restart from the info request. A password that matches no
identifier fails with the last error received (normally 8002).

**Auth response extension.** In addition to §5.1.6, the auth response
carries:

| Field | Meaning |
|---|---|
| `ExpiresIn` | Access-token lifetime in seconds. |
| `TokenType` | `Bearer`. |
| `EventID` | The current core change-log position (§15.3), usable as the initial cursor. |
| `TemporaryPassword` | IntBool. The password was set by an administrator and MUST be replaced (§16.4.4). |
| `LocalID` | Integer slot of the session among the sessions the Service links to the same client installation (§17.19.5). |
| `SSOBackupPasswordDisabled` | Boolean. For SSO accounts: no backup password may be set; keys unlock only through device-bound sessions (§17.20). |
| `FirstLoginAfterConversion` | Boolean. First sign-in after the account was converted (for example from a managed to an SSO account). |
| `HasRecoveryEmail`, `HasRecoveryPhone`, `HasRecoveryPhrase` | Booleans. Summary of the recovery methods set up (§17.5.1). |
| `2FA.TOTP` | IntBool. TOTP is enabled (complements the `Enabled` bitmask). |

The token-refresh response (§5.5.1) carries `AccessToken`, `ExpiresIn`,
`TokenType`, `Scope`, `UID` and `RefreshToken`.

#### 17.19.3 Completing a Single-Sign-On Login

§16.4.13 leaves the hand-back from the identity provider unspecified. The
hand-back delivers a pair (**session UID**, **SSO response token**) to the
client. The delivery channel is platform-specific (for example, a message
from the browser context that ran the identity-provider flow). A client
SHOULD abandon the flow after 10 minutes without a hand-back.

The client then sends `POST /auth/v4` with
`{"SSOResponseToken": "<token>", "PersistentCookies": 0|1}` on the session
identified by the returned UID (header `x-pm-uid`). The response is the auth
response of §17.19.2. It carries no `ServerProof`, since no SRP exchange took
place. Keys are then unlocked through a device-bound session (§17.20) or, if
the organisation allows it, a backup password.

The same request completes an SSO **re-authentication** (§17.3.2 step 2)
when the client obtains the token through `ReauthScope`; the token is then
sent as `SsoReauthToken` in the request that needed the scope.

#### 17.19.4 Token-Based Sessions

`POST /auth/v4/jwt` *(anonymous)* with `{"Token": S, "ClientSecret"?: S}`
exchanges a signed link token for a session. The Service issues such tokens
inside links it sends by email (for example one-click unsubscribe pages or
companion-application set-up). The response is an auth response with a
limited scope. Such a session never unlocks keys.

`GET /core/v4/users/disable/{jwt}` *(anonymous)* disables the account named
by a signed token that the Service sent to its recovery address (the "this
was not me" link of a newly created account).

#### 17.19.5 Session Inventory and Session Revocation

`GET /auth/v4/sessions/local[?Email=<email>]` lists the sessions that the
Service links to the same client installation:
`{"Sessions": [{"UID", "UserID", "LocalID", "Username"?, "DisplayName", "PrimaryEmail"?, "AccessType"}]}`.
`Email` restricts the list to the sessions of one account. A client uses it
to find an existing session for an account before creating a new one.

`AccessType` is a bitmask describing how the session reaches the account:

| Bit | Meaning |
|---|---|
| 1 | Administrator access: an organisation administrator signed in to a member (§D.2). |
| 2 | Delegated access: an emergency contact or service-account manager signed in to the account (§17.21, §D.11). |
| 4 | Organisation access granted through an organisation-wide mechanism. |

0 is a session of the user itself. The same information is derived from the
User object: bit 1 when `OrganizationPrivateKey` is present, bit 2 when the
user flag `delegated-access` is set and bit 4 when `org-access` is set.

`DELETE /auth/v4?Child=1` revokes a session that was obtained through a fork
(§16.4.5, §16.4.6, §17.19.7). A client SHOULD send `Child=1` when it
discards a forked session that it does not need (for example because it
already holds a valid session for the same user).

`DELETE /auth/v4/sessions/external/{jwt}` *(anonymous)* revokes all active
sessions of the account named by the URL-encoded signed JWT (for example from
a "too many devices" sign-out link).

#### 17.19.6 Persisted Session Secrets

A client that stores sessions on a device it does not trust to keep secrets
(for example browser storage) SHOULD NOT store the key password in clear. The
Service offers a per-session **client key** for this purpose:

1. After authentication, generate 32 random octets *C*. Send
   `PUT /auth/v4/sessions/local/key` with `{"Key": "<B64(C)>"}`.
2. Store locally only the **session blob**: the JSON object
   `{"keyPassword": S, "type": "default"}` (or, with an offline key,
   `{"type": "offline", "keyPassword": S, "offlineKeyPassword": S}`),
   encrypted with *C* as described below.
3. To resume, call `GET /auth/v4/sessions/local/key` → `{"ClientKey": "<B64>"}`
   with the stored session's UID, and decrypt the blob. A blob that fails to
   decrypt or parse invalidates the stored session.

The client key never leaves the Service except to an authenticated session;
the blob never leaves the device. Neither alone reveals the key password.

**Blob encryption.** AES-256-GCM with key *C*. Three payload versions exist:

| Version | IV length | Associated data | Plaintext encoding |
|---|---|---|---|
| 1 | 16 octets | none | each character's code unit as one octet |
| 2 | 16 octets | UTF-8 `session` | as version 1 |
| 3 | 12 octets | UTF-8 `session` | UTF-8 |

The serialised form is IV ‖ ciphertext ‖ 16-octet tag, B64-encoded. New blobs
SHOULD use version 3. The version MUST be stored next to the blob.

**Offline key.** A client that must unlock keys without network access MAY
derive an offline key from the clear-text key password: Argon2id
(RFC 9106) with the second recommended parameter set (t = 3, p = 4,
m = 64 MiB, 32-octet tag) and a random 32-octet salt. The B64 result is
`offlineKeyPassword`, and the B64 salt is kept with the blob.

#### 17.19.7 Session Forks

A **fork** creates a new session (the **child**) for the same user from an
existing, authenticated session (the **parent**), without the password. The
parent can hand the child the key password, encrypted under a key that never
reaches the Service, so the child can unlock the keys too. §16.4.5 and
§16.4.6 describe the mobile forms. This subsection is the complete
specification and takes precedence where the two differ in detail.

##### 17.19.7.1 Roles, Flows and Terms

| Term | Meaning |
|---|---|
| **Parent** | The client that holds the authenticated session and pushes the fork. |
| **Child** | The client that pulls the fork and receives the new session. |
| **Selector** | Opaque identifier of a fork (20 characters when generated by `GET /auth/v4/sessions/forks`). Whoever presents it, subject to the checks below, receives the child session. |
| **User code** | 8-character code that a person carries from the child's screen to the parent (§17.19.7.6). |
| **Fork key** *K* | 32 random octets that encrypt the fork payload. Generated by the parent (redirect flow) or by the child (user-code flow). Never sent to the Service. |
| **Fork secret** | 32 random octets, lower-case hex (64 characters), generated and kept by the child (§17.19.7.5). |
| **Fork challenge** | Lower-case hex SHA-256 of the fork secret's ASCII text. |
| **Child client identifier** | The `<platform>-<product>` client identifier of the child (§17.19.7.4). |
| **Independent** | A fork whose child session is not tied to the parent session (below). |

Five flows use the same endpoints:

| Flow | Who creates the selector | Key *K* | Channel to the child | Typical use |
|---|---|---|---|---|
| A. Redirect | Service, on push | Parent | URL fragment of a redirect | A web or desktop application asks an account portal for a session. |
| B. Extension | Service, on push | none | Local messaging to the extension | Browser extension sign-in; the key password travels over the messaging channel. |
| C. User code | Child, with `GET /auth/v4/sessions/forks` | Child | QR code or link carrying the user code and *K* | Sign-in with another device (§16.4.5), desktop sign-in through a browser. |
| D. Companion | Service, on push | Optional | In-process | A companion application on the same device (§16.4.6). |
| E. Self-downgrade | Service, on push | none | In-process | A client turns its own session into a child session of itself (below). |

**Independent forks.** With `Independent` = 1, revoking the parent does not
revoke the child. Forks for another device (flow C) and redirect forks that
request it are independent. Companion and self-downgrade forks are normally
dependent (`Independent` = 0): logging out of the parent ends the child.

**Self-downgrade (flow E).** A client that wants a session with the scope of
a child (for example a background component) pushes a fork with its own
child client identifier and immediately pulls it with the same HTTP client.
The pulled tokens replace the client's credentials.

##### 17.19.7.2 Endpoints and Headers

Every request carries the general headers of §4.2 (`x-pm-appversion`,
`User-Agent`) and, where the platform sends them, `Accept-Language` and
`x-pm-locale` (§16.3.9). The table lists the headers specific to each fork
request. "Session headers" means `x-pm-uid: <UID>` together with either
`Authorization: Bearer <AccessToken>` (token transport) or the session
cookies (cookie transport, §17.19.11).

| Request | Side | Required headers | Body | Success response |
|---|---|---|---|---|
| `GET /auth/v4/sessions/forks` | child (flow C) | `x-pm-appversion` of the **child**. Session headers of an anonymous session if the child holds one (§16.3.2); otherwise none. | — | `{"Selector": S, "UserCode": S}` |
| `POST /auth/v4/sessions/forks` | parent | Session headers of the **parent**; `x-pm-appversion` of the parent. | §17.19.7.3 | `{"Selector": S}`. The response MAY set the cookie `Session-Id` (below). |
| `GET /auth/v4/sessions/forks/{selector}` | child | `x-pm-appversion` of the **child**, whose client identifier MUST equal the `ChildClientID` of the push. `x-pm-fork-secret: <fork secret>` when the push carried a `ForkChallenge`. No session headers are required; a child MAY send those of its anonymous session. | — | §17.19.7.3 |
| `GET /auth/v4/sessions/forks/code/{userCode}` | parent (flow C) | Session headers of the parent. The user code is percent-encoded in the path. | — | `{"IP": S\|null, "CountryCode": S\|null}` |
| `DELETE /auth/v4?Child=1` | either | Session headers of the session to revoke. | — | — |
| `POST /core/v4/auth/cookies` | child, cookie transport | `x-pm-uid` and `Authorization: Bearer` of the new session. | §17.19.11 | sets the session cookies |
| `POST /auth/refresh` | child | §17.19.11 | §17.19.11 | refresh response (§17.19.2) |

**`x-pm-fork-secret`.** Carries the fork secret in clear, over TLS, on the
pull only. It MUST NOT be sent on any other request and MUST NOT be logged.

**`Session-Id` cookie.** The Service identifies a client installation with
the `Session-Id` cookie and assigns `LocalID` values per installation
(§17.19.5). A client that keeps cookies MUST send this cookie on every
request, including fork pulls. The reference mobile client reads the
`Session-Id` value from the `Set-Cookie` header of the push response and
returns it, with the selector, to the component that asked for the fork.

**Pull before confirmation.** In flow C the child polls the pull endpoint
before the parent has pushed. HTTP **422** means "not yet pushed"; any other
error ends the attempt. Network errors during polling are treated as "not
yet pushed".

##### 17.19.7.3 Push and Pull Bodies

**Push** (`POST /auth/v4/sessions/forks`):

| Property | Type | Meaning |
|---|---|---|
| `ChildClientID` | S, REQUIRED | Child client identifier (§17.19.7.4). |
| `Independent` | IntBool, default 0 | §17.19.7.1. |
| `Payload` | S, optional | B64 encrypted fork payload (§17.19.7.7). Omitted when the child must not receive the key password (flow B, flow E, or a flow C without *K*). |
| `ForkChallenge` | S, optional | The child's fork challenge (§17.19.7.5). Absent for independent forks requested without one. |
| `UserCode` | S, flow C | The user code read from the child. The Service binds the fork to the selector that issued the code. |
| `Selector` | S, optional | Push to an existing selector instead of creating one. |
| `ActiveOrganizationID` | S, optional | For users in several organisations: the organisation the child acts in (§17.22.2). |

**Pull** (`GET /auth/v4/sessions/forks/{selector}`) response:

| Field | Meaning |
|---|---|
| `UID` | The child session UID. |
| `UserID` | The user. |
| `LocalID` | The child's slot on this installation (§17.19.5). |
| `AccessToken`, `RefreshToken`, `ExpiresIn`, `TokenType` | Child credentials. |
| `Scopes` | `[S]`: scopes of the child session. |
| `EventID` | S, optional: initial change-log cursor. |
| `Payload` | S or absent: the encrypted fork payload of the push. |

A selector can be pulled **once**. A second pull fails.

**Errors on push.**

| Code | Meaning | Client behaviour |
|---|---|---|
| 10402 | The child application is not valid for this account (for example, not allowed for single-sign-on users). | Report that the product is not available. |
| 10403 | An organisation administrator blocked the product for this user. | Same. |
| 10404 | An access restriction blocks the product. | Same. |
| 10406 | The user reached the maximum number of sessions. | Report it; the user must end another session first. |
| 5003 | Application version not supported. | §4.4. |

##### 17.19.7.4 Child Client Identifier

The child client identifier is `<platform>-<product>[-<qualifier>…]`, where
`<platform>` is one of `web`, `ios`, `android`, `apple_tv`, `android_tv`,
`vega_tv`, `linux`, `windows`, `macos`, `browser`, and each further component
is lower-case letters only (regular expression
`^(web|ios|android|apple_tv|android_tv|vega_tv|linux|windows|macos|browser)-[a-z]+(-[a-z]+)*$`).
It is the part of the child's `x-pm-appversion` value before `@`
(§4.2, §16.3.1). A parent MUST validate an identifier received from an
untrusted source against this syntax; the Service rejects identifiers that
do not exist.

##### 17.19.7.5 Fork Secret and Challenge

The fork challenge binds a fork to the child that asked for it, so that a
leaked selector (for example from a redirect URL in a browser history)
cannot be redeemed by someone else.

1. The child draws the fork secret *f* (32 random octets, lower-case hex)
   and keeps it locally, keyed by the request's `state` (§17.19.7.8).
2. The child computes the challenge *c* = hex(SHA-256(ASCII(*f*))) and sends
   only *c* to the parent (as the `forkChallenge` request parameter).
3. The parent pushes with `"ForkChallenge": c`.
4. The child pulls with `x-pm-fork-secret: f`. The Service checks that the
   SHA-256 of the presented secret equals the stored challenge.

A child SHOULD use a fork challenge for every dependent redirect fork. For
independent forks the challenge MAY be omitted; the child then pulls without
the header.

##### 17.19.7.6 User Codes and Transfer Strings (Flow C)

A user code is 5 random octets in Crockford Base32: exactly 8 characters from
`0-9 A-H J K M N P-T V-Z`. A client MUST reject any other value read from an
untrusted source.

The child builds the **transfer string**
`0:<UserCode>:<B64(K) or empty>:<child client identifier>` (§16.4.5). The
parent MUST check: four colon-separated fields; version `0`; a valid user
code; a non-empty client identifier; *K*, if present, decoding to exactly
32 octets.

**Browser hand-off for desktop applications.** A desktop child without a
camera can send the user to the account portal's desktop sign-in page with
the transfer string in the URL fragment:
`<portal>/desktop/login?app=<product>&pt=offline&pv=3&redirectUrl=<custom scheme URL>&remember=2#payload=<transfer string>`.
The portal MUST check that the child client identifier contains the product
name given in `app`, and that `redirectUrl`, if present, uses one of the
operator's application URL schemes. After the user picks an account and
consents, the portal pushes the fork with `UserCode` and a payload encrypted
under *K* (payload version from `pv`).

**Timers** (reference values):

| Parameter | Value |
|---|---|
| Child poll interval | 3 s (mobile: a "modest interval") |
| Lifetime of one selector | 9 min; then request a new selector and user code |
| Total time before giving up | 27 min |

##### 17.19.7.7 Fork Payload

The payload is the JSON text
`{"type": "default", "keyPassword": S}` or, when the child asked for offline
material (`pt=offline`) and the parent has it,
`{"type": "offline", "keyPassword": S, "offlineKeyPassword": S, "offlineKeySalt": S}`
(§17.19.6). It is encrypted with *K* using the blob encryption of §17.19.6
with associated data UTF-8 `fork` (versions 2 and 3; none for version 1).
The payload version is chosen by the child (`pv`, default 1, values outside
1–3 are treated as 1) and travels with *K*; it is not sent to the Service.

On pull, the child decrypts the payload with *K*. An empty or absent payload
means an empty key password. A payload that fails to decrypt MUST fail the
fork. The child then unlocks the user keys with `keyPassword` used directly
as the salted key passphrase.

##### 17.19.7.8 Redirect Flow (Flow A) in Detail

**1. Child requests a fork.** The child navigates the user to the account
portal at `/authorize` with these query parameters:

| Parameter | Meaning |
|---|---|
| `app` | REQUIRED. The child product. Requests without a known product are invalid. |
| `state` | REQUIRED. Random 32 octets, B64URL-NP. Echoed back; the child keeps request context and the fork secret under it. At most 100 characters are used. |
| `v` | Fork protocol version, currently `2`. |
| `u` | Optional `LocalID` of the session to fork (integer 0–100 000 000). |
| `email` | Optional: prefer a session of this account (ignored if not a valid address). |
| `t` | Optional fork type: `1` switch account, `2` sign up, `3` log in. |
| `independent` | `1` or `true` for an independent fork; default 0. |
| `forkChallenge` | Optional fork challenge (§17.19.7.5). |
| `clientId` | Optional child client identifier overriding the default for `app`. |
| `pt` | Payload type: `offline` or default. |
| `pv` | Payload version: `1`, `2` or `3`. |
| `prompt` | `login` to require re-authentication before the fork. |
| `promptType` | `default`, `offline` or `offline-bypass`. |
| `promptBypass` | `sso` (default: users of single sign-on are not prompted) or `none`. |
| `remember` | Whether the "stay signed in" choice is offered: 0 or 1 offered, 2 or 3 not offered (session always persistent). |
| `redirectUrl` | Optional alternative destination for the fork (validated, below). |
| `uru` | Optional relative return path used if the user abandons the sign-in (must start with `/`). |
| `plan`, `partnerId` | Optional purchase context and partner identifier. |

**2. Parent produces the fork.** The portal resumes the session given by
`u` (or lets the user pick or sign in). If `prompt=login`, it re-authenticates
the user first, except when the session's source is a third-party
authorisation, or when `promptType=offline-bypass` and the session was
persisted less than 30 s ago and holds offline material. It draws *K*,
encrypts the payload, and pushes the fork with the requested `ChildClientID`,
`Independent` and `ForkChallenge`.

**3. Delivery.** The portal redirects the user to the child's fork path
(`/login`) with the result **in the URL fragment**, so it is never sent to a
server:

| Fragment parameter | Meaning |
|---|---|
| `selector` | The selector. |
| `sk` | *K*, B64URL-NP. |
| `state` | The child's `state`. |
| `v` | Fork protocol version. |
| `p` | `1` if the session is persistent. |
| `tr` | `1` if the device is trusted. |
| `t` | Fork type. |
| `pv`, `pt` | Payload version and type. |
| `source` | Session source: 0 password, 1 single sign-on, 2 third-party authorisation, 3 managed-service provider. |

Query parameters of the original request MAY be preserved in the query part.

**Redirect URL validation.** A `redirectUrl` is accepted only if it is one
of:

* `https:` with the same second-level domain as the child's own fork URL
  and either the same host name or that host name prefixed with `new-`;
* a URL in one of the operator's application URL schemes (desktop
  applications); the user MUST confirm the hand-off to the application;
* `http://localhost…`; the user MUST confirm the redirect.

For a custom scheme, the fork URL becomes
`<scheme>://<fork path without leading slash><query><fragment>`. Otherwise
the redirect URL keeps its origin (and its path unless it is `/`) and
receives the fork URL's query and fragment.

**4. Child consumes the fork.**

1. Read the fragment; clear it from the visible URL immediately. A fragment
   without `selector` or a decodable `sk` is invalid.
2. Look up the stored context for `state`. A missing context is not by
   itself an error (protection against forged forks lies in the fork
   challenge, which the Service checks).
3. Pull the fork (§17.19.7.2) with the stored fork secret, if any.
4. If the installation already holds a valid session in the returned
   `LocalID` slot: if it belongs to the same `UserID`, keep it and revoke the
   new child with `DELETE /auth/v4?Child=1`; if it belongs to another user,
   revoke the old one (`Child=1`) and continue with the fork.
5. Decrypt the payload (§17.19.7.7). Fetch the user with the child's
   credentials.
6. In cookie transport, exchange the tokens for cookies (§17.19.11), with
   `Persistent` from `p`.
7. Persist the session (§17.19.6) and continue.

A client MAY refresh the child's tokens once immediately after the pull
(§17.19.11) instead of using the pulled access token; the reference
password-manager client does so.

##### 17.19.7.9 Extension Flow (Flow B)

The parent pushes without `Payload` and delivers
`{"selector", "keyPassword", "offlineKey"?, "persistent", "trusted", "state"}`
to the extension through the browser's extension messaging channel, which
only the target extension receives. The extension pulls the fork as in step
4 above, using the delivered key password instead of a payload.

`offlineKey`, when present, is `{"password": S, "salt": S}`: the B64
offlineKeyPassword and the B64 32-octet salt of §17.19.6 (the same values
as `offlineKeyPassword` and `offlineKeySalt` in a fork payload). It is
absent when the parent session has no offline key.

##### 17.19.7.10 Security Requirements

* *K* and the fork secret MUST NOT be sent to the Service except as
  specified, and MUST NOT be logged.
* The fragment parameters MUST NOT be copied into a query string.
* A parent MUST NOT push a fork for a child client identifier, redirect URL
  or user code it has not validated as above.
* A parent SHOULD show the user where the requesting device is
  (`…/forks/code/{userCode}`) before pushing a flow-C fork.

#### 17.19.8 Anti-Abuse Challenge Iframes and Payload Without Login

Browser clients collect anti-abuse challenge payloads (§16.4.2) by embedding
an unauthenticated challenge iframe hosted on the API subdomain:

* `GET /challenge/v4/html?Type=<I>&Name=<S>[&Lang=<S>&Dir=ltr|rtl&Retry=<I>]`
* `GET /challenge/v5/html?Type=<I>&Name=<S>[&Lang=<S>&Dir=ltr|rtl&Retry=<I>]`

`POST /auth/v4/sessions/payload` with `{"Payload": {…}}` submits an
anti-abuse challenge payload (§16.4.2) for the current session outside of a
login or sign-up request.

#### 17.19.9 Third-Party Application Authorisation and Partner OAuth

The account can authorise third-party applications registered with the
Service (OAuth 2.0 clients):

| Method & path | Body / query | Response |
|---|---|---|
| `GET /oauth/v1/client/{clientID}` | — | `{"Info": {"ClientID", "Name", "Logo", "CreateTime", "ModifyTime"}}` |
| `GET /oauth/v1/last_access?ClientID=` | — | `{"Access": {"Accepted": bool, "LastAccess": I\|null, "AcceptanceTime": I\|null}}` |
| `POST /oauth/v1/fork` | `{"ClientID", "OaSession"}` | `{"Data": {"Code", "RedirectUri"}}` |
| `GET /oauth/partners/{partnerId}/authorize` | — | *Anonymous.* `{"RedirectURL": S}`. Initiates a partner OAuth 2.0 sign-in; the callback yields an `SSOResponseToken` submitted to `POST /core/v4/auth` (§17.19.3). |

`OaSession` is the opaque authorisation-request identifier the Service gave
to the third-party application. The response carries the authorisation code
and the redirect URI to which the code is delivered. A client MUST obtain
the user's consent before calling `POST /oauth/v1/fork`, unless
`Access.Accepted` shows that the user already consented for this client. The
client then sends the user to `RedirectUri`. All three requests carry the
session headers of the user's session (§17.19.7.2).

A session created by a third-party authorisation has session source 2
(§17.19.7.8). It cannot be re-authenticated and MUST NOT be forked to
applications other than the one it was authorised for.

#### 17.19.10 User Object (Complete)

In addition to §7.1, §16.5.10 and §17.5.7, the User object carries:

| Field | Meaning |
|---|---|
| `UsedBaseSpace`, `MaxBaseSpace` | Storage used and allowed for every product except file storage. |
| `UsedDriveSpace`, `MaxDriveSpace` | Storage used and allowed for file storage. |
| `NumAI`, `NumLumo` | Assistant seats assigned to the user. |
| `Idle` | IntBool. The account has been inactive for a long time. |
| `OrganizationPrivateKey` | Present only on sessions where an administrator acts as a member (§D.2). |
| `LockedFlags` | Bitmask: 1 base storage exceeded, 2 file storage exceeded, 4 organisation issue (primary administrator), 8 organisation issue (member), 16 account owns a custom domain. |
| `Billed` | Boolean. The account is billed through an invoice. |
| `HasMultipleSubscriptions` | Boolean (§17.24.3). |
| `ForbiddenProducts` | Products the organisation does not allow this user to use. |
| `AccountRecovery` | §17.5.7. |

`Type`: 1 own account, 2 managed (created by an organisation), 3 external
(identified by an email address not hosted by the Service).

Additional fixed user-flag names: `delegated-access` (the session is a
delegated access, §17.21), `org-access`, `drive-early-access`,
`pass-lifetime` and `pass-from-sl` (product entitlements obtained through
one-time purchases or a partner product).

#### 17.19.11 Cookie-Based Session Transport

Browser clients may hold sessions in HTTP-only cookies instead of keeping
tokens in script-readable storage. In this transport:

* After obtaining tokens (login, fork pull, anonymous session creation), the
  client sends `POST /core/v4/auth/cookies` with headers `x-pm-uid` and
  `Authorization: Bearer <AccessToken>` and body
  `{"UID", "ResponseType": "token", "GrantType": "refresh_token", "RefreshToken", "RedirectURI": <REFRESH_REDIRECT_URI>, "Persistent": 0|1, "State": <random 24-character string>}`.
  The Service answers with cookies that carry the credentials. `Persistent`
  selects long-lived cookies.
* Every later request carries `x-pm-uid` and the cookies, and no
  `Authorization` header.
* Refresh is `POST /auth/refresh` with `x-pm-uid` and **no body**; the
  cookies carry the refresh token and the response renews them.

In token transport, `POST /auth/refresh` with `x-pm-uid` and body
`{"ResponseType": "token", "GrantType": "refresh_token", "RefreshToken", "RedirectURI"}`
is equivalent to §5.5.1.

**Anonymous sessions.** `POST /auth/v4/sessions` (§16.3.2) creates one; web
clients send the header `x-enforce-unauthsession: true` and optional body
`{"ClientSecret"?: S, "Payload"?: ChallengePayload}`. The response assigns the
session to the installation identified by the `Session-Id` cookie. In browser
cookie transport, an anonymous session that never authenticated is replaced
with a new one when it expires rather than refreshed (token-transport clients
MAY refresh anonymous sessions via `POST /auth/v4/refresh`, §16.3.2). Two
contexts of the same installation SHOULD NOT create anonymous sessions
concurrently, because they could be assigned the same `LocalID`.

### 17.20 Device-Bound Session Cryptography

This subsection specifies the cryptography that §16.4.12 leaves implicit.

#### 17.20.1 Device Secret

A **device secret** *D* is 32 random octets, generated on the device and
stored in its secure credential store, together with the device ID and the
`DeviceToken` returned at creation. A device holds at most one secret per
user.

A stored secret MUST decode (B64) to exactly 32 octets. There is no other
accepted format. A stored value that does not decode, or a secret that
fails to decrypt `EncryptedSecret` or to unlock the primary user key, makes
the device **invalid**: the client deletes the local secret, deletes the
device (`DELETE /auth/v4/devices/{id}`) and creates a new one.

* **Encrypted secret.** `EncryptedSecret` = B64(AES-256-GCM(key = *D*,
  plaintext = UTF-8 key password, associated data = UTF-8
  `account.device-secret`)), serialised as 12-octet IV ‖ ciphertext ‖ tag.
* **Confirmation code.** Let *h* = SHA-256 over the octets of B64(*D*) (the
  Base64 text, each character as one octet). The code is the first four
  characters of the Crockford Base32 encoding (upper case, no padding) of:
  * version 1: the lower-case hex text of *h* (as ASCII octets);
  * version 2: *h* itself.

  The version is the device's `ConfirmationCodeVersion` (absent = 1). Other
  values MUST be rejected. New devices currently declare version 1.
* **Activation token.** `ActivationToken` is an armored OpenPGP message
  containing the text B64(*D*), encrypted to the primary key of one of the
  user's addresses. `ActivationAddressID` identifies that address.

#### 17.20.2 AuthDevice Object (Extensions)

In addition to §16.4.12: `Platform` (one of `Web`, `Windows`, `macOS`,
`Linux`, `Android`, `AndroidTV`, `iOS`, `AppleTV`), `ConfirmationCodeVersion`
(1 or 2) and `IsRecovery` (boolean, below). `GET /auth/v4/devices/{id}`
returns `{"AuthDevice"}` for one device. `POST /auth/v4/devices` accepts
`ConfirmationCodeVersion` in addition to `Name` and `ActivationToken`.

#### 17.20.3 Activation by Another Device of the User

1. The new device creates its secret *D*, encrypts B64(*D*) to the primary
   key of the user's primary address (from the public-key lookup), and sends
   `POST /auth/v4/devices` with `ActivationToken`. It displays its
   confirmation code.
2. An active device lists the devices in state 2, decrypts `ActivationToken`
   with the keys of the address `ActivationAddressID`, and recomputes the
   confirmation code from the decrypted secret. The user MUST confirm that
   the code matches the one displayed on the new device. A mismatch MUST
   abort the activation.
3. The active device encrypts its own key password with *D*
   (`EncryptedSecret`, §17.20.1) and sends `POST /auth/v4/devices/{id}`.
4. The new device associates its session (`…/associate`), decrypts
   `EncryptedSecret` with *D*, and unlocks the user keys with the result. If
   the primary user key does not unlock, the device secret is invalid and
   MUST be discarded.

Administrator activation (state 3) follows the same pattern from the
administrator side (§D.4).

#### 17.20.4 Recovery Devices

A member of an organisation who has lost every means to unlock the keys can
ask an administrator to restore access:

1. Create a device secret and send `POST /auth/v4/recovery/devices` with
   `{"Name", "ActivationToken", "ConfirmationCodeVersion"}`. The activation
   token is encrypted to the armored public key of the primary address. The
   created device has `IsRecovery` = true.
2. An administrator activates it (§D.4). Activation replaces the user keys'
   protection with a new key password, which the administrator stores in
   `EncryptedSecret`.
3. The device sends `POST /auth/v4/recovery/devices/{id}/associate` with
   `{"DeviceToken"}` → `{"AuthDevice": {"ID", "EncryptedSecret"}}`, decrypts
   the key password and unlocks the keys.

#### 17.20.5 Association Errors

In addition to §16.4.12 step 3: HTTP 422 with code 2011 (not allowed) on
association also means the device is invalid; the client MUST delete the
local secret.

### 17.21 Delegated Access: Emergency and Recovery Contacts

A user (the **source**) can give another user of the Service (the
**target**) a copy of the source's user keys, wrapped under a token that only
the target can decrypt. Two uses exist:

* **Emergency access:** the target may sign in to the source's account after
  a waiting period, or immediately if the source grants it.
* **Social recovery** (recovery contact): after a password reset, the target
  helps the source recover the old keys and therefore the old data.

Organisation service accounts use the same mechanism (§D.11).

#### 17.21.1 Model

**DelegatedAccess** (outgoing, source's view): `DelegatedAccessID`,
`State`, `Types`, `TargetEmail`, `SourceAddressID`, `TriggerDelay`
(seconds), `AccessibleTime` (I|null), `RecoverableTime` (I|null),
`CreateTime`, `RecoveryToken` (S|null).

**DelegatedAccess** (incoming, target's view): `DelegatedAccessID`,
`State`, `Types`, `SourceEmail`, `TargetAddressID`, `TriggerDelay`,
`AccessibleTime`, `CreateTime`, `RecoveryToken`.

`Types` is a bitmask: 1 emergency access, 2 social recovery, 4 service
account.

| `State` | Meaning |
|---|---|
| 0 | Disabled |
| 1 | Enabled |
| 2 | Accessible (emergency access): the target may now sign in |
| 3 | Recoverable (social recovery): the source asked the target for help |

**Availability.** Incoming access requires that the user has keys and is
signed in as itself (`self` scope, §17.3.2). Outgoing access additionally
requires a private account or an administrator. A source has at most **5**
emergency contacts and **5** recovery contacts.

**Key-change blocking.** While any incoming or outgoing access is in state 2
or 3, a client MUST NOT start optional account-wide key changes (for example
opting in to a new key version), to avoid cutting off an access or a
recovery in progress.

#### 17.21.2 Endpoints

| Method & path | Body | Response |
|---|---|---|
| `GET /account/v1/access/outgoing` | — | `{"DelegatedAccesses": [Outgoing]}` |
| `GET /account/v1/access/outgoing/{id}` | — | `{"DelegatedAccess": Outgoing}` |
| `GET /account/v1/access/incoming` | — | `{"DelegatedAccesses": [Incoming]}` |
| `GET /account/v1/access/incoming/{id}` | — | `{"DelegatedAccess": Incoming}` |
| `POST /account/v1/access` | grant (below), `PersistPasswordScope`? | `{"DelegatedAccess": Outgoing}` **(P)** |
| `PUT /account/v1/access/{id}` | grant (below) | `{"DelegatedAccess": Outgoing}` |
| `PUT /account/v1/access/{id}/delete` | `{"Types"}` | Removes the given types; the access disappears when no type is left. Either side may call it. |
| `PUT /account/v1/access/{id}/reset` | — | Returns the access to state 1. Source: `{"OutgoingDelegatedAccess"}`; target: `{"IncomingDelegatedAccess"}`. |
| `PUT /account/v1/access/{id}/trigger` | — | Target requests emergency access; the waiting period starts. `{"IncomingDelegatedAccess"}` |
| `POST /account/v1/access/{id}/auth` | — | Target signs in (§17.21.4). |
| `PUT /account/v1/access/{id}/recover` | — | Source asks the target for recovery help (state 3). `{"DelegatedAccess": Outgoing}` |
| `GET /account/v1/access/{id}/token` | — | Target: `{"UserKeyToken"}` |
| `PUT /account/v1/access/{id}/token` | `{"RecoveryToken"}` | Target returns the token re-encrypted to the source. `{"DelegatedAccess": Incoming}` |
| `GET /account/v1/access/{id}/keys` | — | Source: `{"UserKeys": [{"UserKeyID", "PrivateKey"}], "RecoveryToken", "SignatureAddressKeyID", "SignedKeyList": SKL\|null}` |

Changes arrive through the core change log as `OutgoingDelegatedAccess` and
`IncomingDelegatedAccess` collections (§17.27).

#### 17.21.3 Creating or Refreshing a Grant

The **grant** body is
`{"Types", "TargetEmail", "SourceAddressID", "UserKeys": [{"UserKeyID", "PrivateKey"}], "UserKeyToken", "TriggerDelay"}`.

1. Look up the target's public keys (internal and external), verified by
   Key Transparency (§17.7.7), bypassing caches. No keys: fail with "address
   does not exist"; no usable key: fail with "address is not set up". The
   first address key is the encryption key.
2. Let *S* be the source's primary address and *k*ₛ its first unlocked key.
3. Draw a token *t*: 32 random octets, lower-case hex (64 characters).
4. `UserKeyToken` = *t* encrypted to the target key and signed with *k*ₛ,
   with the critical signature context `account.key-token.delegated`
   (§17.6.3). Armored.
5. `UserKeys` = every unlocked user key, re-protected with passphrase *t*.
6. `SourceAddressID` = *S*.`ID`.

`PUT /account/v1/access/{id}` with a fresh grant updates an access (for
example a new `TriggerDelay`). **Granting** emergency access immediately is
an update with `TriggerDelay` = 0. After any change of the user keys
(rotation, reactivation, password reset recovery), the source SHOULD refresh
every outgoing access with a fresh grant so that the copies include the
current keys.

#### 17.21.4 Emergency Sign-In (Target)

1. `POST /account/v1/access/{id}/auth` →
   `{"UID", "AccessToken", "RefreshToken", "TokenType", "Scopes", "LocalID", "RefreshCounter", "UserKeyToken"}`.
   This creates a session on the **source's** account.
2. Fetch the source's verified public keys (§17.7.7) by `SourceEmail`. No
   usable key: fail.
3. With the new session, `GET /core/v4/users`. If a valid session for that
   user already exists on the device, the client MAY resume it and revoke
   the new one.
4. Determine the key password:
   * if the User object carries `OrganizationPrivateKey` (the target is an
     administrator of the source's organisation), use the organisation token
     (§D.8);
   * otherwise decrypt `UserKeyToken` with the keys of the target's address
     `TargetAddressID`, requiring a valid signature by the source's keys with
     context `account.key-token.delegated`.
5. Unlock the source's user keys with the key password. If none unlocks,
   fail. The session is a delegated session (user flag `delegated-access`,
   §17.19.5). It MUST NOT be used for key-management operations.

#### 17.21.5 Social Recovery

**Source, step 1.** After a password reset that left old keys inactive
(§17.5.2), the source sends `PUT /account/v1/access/{id}/recover`.

**Target.**

1. Fetch the source's **internal** public keys, verified by Key
   Transparency. The first one is the encryption key.
2. `GET /account/v1/access/{id}/token` → `UserKeyToken`.
3. Decrypt `UserKeyToken` with the keys of `TargetAddressID`, **keeping the
   original signature** (do not verify it; the target may not have the old
   source key). Re-encrypt the same plaintext to the source's encryption key,
   attaching the original signature packets unchanged.
4. `PUT /account/v1/access/{id}/token` with `{"RecoveryToken": "<armored>"}`.

**Source, step 2.**

1. `GET /account/v1/access/{id}/keys`.
2. Find, among the keys of `SourceAddressID`, the Key object
   `SignatureAddressKeyID`. Import its public part.
3. Check the key with the "key to recover" verification of §17.7.7 against
   `SignedKeyList`. If the result is *unverified*, the client MUST warn the
   user and MAY continue only with explicit consent; it then decrypts
   without signature verification.
4. Decrypt `RecoveryToken` with the current address keys of
   `SourceAddressID`. When the key was verified, require a valid signature by
   it with context `account.key-token.delegated`.
5. For each `UserKeys` entry whose `UserKeyID` matches a user Key that is
   currently **not** unlocked, unlock `PrivateKey` with the token.
6. Reactivate the recovered keys (§17.6.7). If none could be reactivated,
   fail with "no keys to recover".
7. Refresh every outgoing access with a fresh grant (§17.21.3).

A client MUST NOT run two social recoveries concurrently, and SHOULD pause
change-log polling while one runs.

### 17.22 Organisation Membership From the User's Side

#### 17.22.1 Invitations to Join an Organisation

An existing account can be invited to join an organisation as a member
(paying for the organisation's plan instead of its own):

| Method & path | Response |
|---|---|
| `GET /core/v4/users/invitations` | `{"UserInvitations": [PendingInvitation]}` |
| `GET /core/v4/users/invitations/{id}` | `{"UserInvitation": PendingInvitation}` |
| `POST /core/v4/users/invitations/{id}/accept` | — |
| `POST /core/v4/users/invitations/{id}/reject` | — |

**PendingInvitation:** `ID`, `InviterEmail`, `OrganizationName`, `MaxSpace`
and `Validation`, an object of booleans that explain whether the invitation
can be accepted now: `Valid`, `IsLifetimeAccount`, `HasSubscription`,
`HasOrgWithMembers`, `HasCustomDomains`, `ExceedsMaxSpace`,
`ExceedsAddresses`, `HasUnpaidInvoice`, `ExceedsMaxAcceptedInvitations`,
`IsExternalUser`. A client MUST NOT call accept unless `Valid` is true.
Changes arrive as the `UserInvitations` change-log collection.

Accepting makes the user a **private** member (the organisation holds no
copy of the keys). The organisation may later ask for key access through
unprivatization (§D.3).

#### 17.22.2 Several Organisations

`GET /core/v4/members/organizations` →
`{"Organizations": [{"OrganizationID", "OrganizationName", "MemberRole", "MemberState", "Status", "MaxMembers", "UsedMembers", "IsPrimary", "AddressIDs"}]}`
lists the organisations the user belongs to. `AddressIDs` are the user's
addresses that belong to each organisation. The fork property
`ActiveOrganizationID` (§17.19.7) selects the organisation a child session
acts in.

`GET /core/v4/members/me` → `{"Member": Member}`: the user's own member
record in the primary organisation (§D.2).

`DELETE /core/v4/organizations/membership` leaves the organisation.

`GET /core/v4/users/apps` → `{"Apps": [S]}`: the product applications this
user may use, after organisation restrictions (`ForbiddenProducts`).

#### 17.22.3 Organisation Joining Links

An administrator can create managed accounts that the future member
activates through a **joining link** instead of a password typed by the
administrator. The link's URL fragment is the B64URL-NP encoding of a URL
query string with these parameters:

| Parameter | Meaning |
|---|---|
| `t` | Redemption token. |
| `p` | Temporary password set by the administrator. |
| `o` | Organisation name (informative). |
| `d` | Domain name (informative). |
| `u` | Username (informative, optional). |

A link without `t` or `p` is invalid. The temporary password is stored on
the Service only encrypted to the organisation key (binary OpenPGP message,
B64) via `POST` and `GET /importer/v1/organizations/{importerOrganizationId}/joining-link`
(§17.18.5), so administrators can re-display the link.

**Redemption** (all requests on an anonymous session):

1. `POST /auth/v4/organizations/loginlink/token` with
   `{"Token": t, "Email": "<the member's email>"}`. The Service sends a
   one-time code to that email.
2. `POST /auth/v4/organizations/loginlink/verify-code` with `{"Code"}` →
   an auth response (§17.19.2) for the member account.
3. With that session: fetch the user, the addresses, the key salts
   (`GET /core/v4/keys/salts`) and the password policies (§16.4.8). Derive
   the salted key passphrase from `p` and the **first** salt, and unlock the
   user and address keys.
4. The member chooses a new password that satisfies the policies. Draw a new
   key salt, re-protect the keys (the key payload of §17.28.9), and send
   `PUT /core/v4/keys/private` with an SRP **verifier** (`Auth`, §16.4.3
   step 4) for the new password merged into the body. No SRP **proof** is
   sent, neither for the temporary password nor for the new one: the
   session obtained in step 2 is sufficient. Because `Auth` is present, the
   account ends in one-password mode (§17.28.9). The organisation key is not
   involved.
5. Continue with the session as after a normal login.

Expiry of the session during step 2 returns the flow to step 1.

### 17.23 Organisation Policies Affecting Users

#### 17.23.1 Password Policies

Paid accounts SHOULD fetch the policies of §16.4.8 before accepting a new
password; a failure to fetch them is treated as "no policies". Policy names
are `AtLeastXCharacters`, `AtLeastOneNumber`, `AtLeastOneSpecialCharacter`,
`AtLeastOneUpperCaseAndOneLowercase`, `DisallowSequences` and
`DisallowCommonPasswords`. Administrators configure them through the
organisation settings (§D.1).

#### 17.23.2 Two-Factor Requirement

`Organization.TwoFactorRequired` (0 none, 1 administrators, 2 everyone) and
`TwoFactorGracePeriod` (seconds, nullable) apply to members. A member
subject to the requirement sees `2FA.ExpirationTime` in its user settings
(§17.4.1). After that time the Service restricts the account until a second
factor is enabled.

#### 17.23.3 Sign-In Identifier Policy

The user setting `loginidentifierpolicy` (§17.4.2) selects which
identifiers the account accepts at sign-in.

### 17.24 Billing and Subscriptions

This subsection extends §16.11 to card, wallet, bank and credit payments.
All amounts are integers in the currency's minor unit (cents). `Currency` is
an ISO 4217 code accepted by the Service. `Cycle` is the term length in
months (1, 3, 6, 12, 15, 18, 24 or 30). `PlanIDs` is an object mapping plan
and add-on names to quantities.

#### 17.24.1 Availability and Plans

| Method & path | Response |
|---|---|
| `GET /payments/v5/status` | `{"CountryCode", "State"?, "ZipCode"?, "VendorStates": {"Card", "Paypal", "Apple", "Google", "Bitcoin", "Ideal": 0\|1}}`: the payment methods offered (wire values are `0\|1` integers; `Cash` is not returned by the Service and is treated as enabled by web clients) and the billing country inferred for the client. |
| `GET /payments/v4/plans[?Currency=&Offer=]` | `{"Plans": [Plan]}` |
| `GET /payments/v4/plans/default[?Currency=]` | `{"Plans": FreePlan}`: limits of the free tier. |
| `GET /payments/v5/init` | `{"User": {"PostedInvoices": [{"ID", "CreateTime", "DueTime"?}]}\|null}`: invoices awaiting payment. |
| `GET /core/v4/org-provisioning/{token}` | *Anonymous.* Resolves a sales-provisioned business signup link (`{"Provisioning": {"OrganizationName", "AdminDisplayName", "AdminEmail", "BillingAddress", "InvoiceEmail", "Taxable": bool, "PaymentMethod": "BankTransfer"\|"Card", "PaymentTermsDays": I}}`). HTTP 404 or 422 means unknown, expired, revoked or already redeemed. |

**Plan:** `ID`, `ParentMetaPlanID`, `Type` (0 add-on, 1 plan, 2 one-time
product), `Name`, `Title`, `State` (0 unavailable, 1 available), `Cycle`,
`Currency`, `Amount`, `Pricing` and `DefaultPricing` (cycle → amount),
`PeriodEnd` (cycle → Unix time), `Offers` (cycle → `{"Name", "Description"}`),
`Quantity`, `Services`, `Features`, `MaxDomains`, `MaxAddresses`,
`MaxSpace`, `MaxCalendars`, `MaxMembers`, `MaxVPN`, `MaxTier`. The free
plan additionally carries `MaxBaseSpace`, `MaxDriveSpace`, `MaxRewardSpace`,
`MaxBaseRewardSpace` and `MaxDriveRewardSpace` (each defaulting to
`MaxSpace` or `MaxRewardSpace` when absent).

#### 17.24.2 Billing Address

`GET` / `PUT /payments/v5/account/billing-information` with
`{"BillingAddress": {"CountryCode", "State"?, "ZipCode"?, "Company"?, "Address"?, "City"?, "FirstName"?, "LastName"?}, "VatId"?}`.
The same body applies to one invoice at
`GET` / `PUT /payments/v5/invoices/{id}/billing-information`. `State` is
REQUIRED for countries with states, and `ZipCode` for countries with
mandatory postal codes.

#### 17.24.3 Subscription

`GET /payments/v4/subscription` → `{"Subscription": Subscription, "UpcomingSubscription": Subscription|null}`.
Accounts with `HasMultipleSubscriptions` that are administrators also call
`GET /payments/v5/subscription?no-redirect=1` →
`{"Subscriptions": [...], "UpcomingSubscriptions": [...]}`; an upcoming
subscription belongs to the subscription whose `ID` equals its
`ParentSubscriptionID`. The subscription is readable only by paid accounts
with the administrator role (`User.Role` = 2, `Subscribed` ≠ 0); every other
account is treated as being on the free tier without calling the endpoint.

**Subscription:** `ID`, `InvoiceID`, `Cycle`, `RenewCycle` (null = same
cycle), `PeriodStart`, `PeriodEnd`, `CreateTime`, `CouponCode`, `Currency`,
`Amount`, `Discount`, `RenewAmount`, `BaseRenewAmount`, `RenewDiscount`,
`Renew` (0 disabled, 1 enabled), `Plans` (plans and add-ons with their
`Quantity` and optional `Offer`), `External` (0 billed by the Service, 1 and
2 billed by a mobile store), `IsTrial`, `TrialType`, and, on upcoming
subscriptions only, `IsPrepaid` (an invoice already exists).

`PeriodEnd` alone does not tell when the account returns to the free tier: a
subscription with `Renew` = 0 and no upcoming subscription ends at
`PeriodEnd`; otherwise it continues.

`GET /payments/v6/subscription/latest` →
`{"Subscription": {"Cycle", "Currency", "PeriodStart", "PeriodEnd", "CreateTime", "CancelTime", "CouponCode", "Plans": [{"Name", "Quantity"}], "External", "IsTrial"}|null}`:
the most recent cancelled subscription.

#### 17.24.4 Price Check

`POST /payments/v5/subscription/check` with
`{"Plans", "Currency", "Cycle", "Codes"?, "CouponCode"?, "Offer"?, "IsTrial"?, "BillingAddress"?, "VatId"?, "ProrationMode"?, "ValidateBillingAddress"?, "ValidateGuards"?, "ProvisioningToken"?}`
returns the price the account would pay:

| Field | Meaning |
|---|---|
| `Amount` | Full price before discounts. |
| `AmountDue` | Amount to charge now, after discounts, proration, credits and taxes. |
| `Proration`, `UnusedCredit`, `Credit`, `Gift`, `CouponDiscount` | Components of the difference. `Credit` is negative when credits are consumed and positive when the change leaves credit. |
| `Coupon` | `{"Code", "Description", "MaximumRedemptionsPerUser"}` or null. |
| `CouponDiscountBreakdown`, `OfferDiscount` | Per-plan discount lines `{"Name", "Amount"}`. |
| `Taxes`, `TaxMode` | `[{"Name", "Rate" (percent), "Amount"}]`; mode 0 exclusive, 1 inclusive, 2 reverse charge. |
| `SubscriptionMode` | 0 regular (prorated, new term starts now), 1 custom billing (pay only for added add-ons until the term ends), 2 scheduled and charged now, 3 scheduled and charged at the next term, 4 trial. |
| `PeriodEnd`, `BaseRenewAmount`, `RenewCycle` | Term end and the price and cycle of the following term. |
| `GuardResult` | Null, or reasons why the selection is not allowed. |

`ProrationMode` 1 asks for exact (per-second) proration. `Codes` carries
coupon and gift codes. A client MUST show `AmountDue` as the price and
MUST pass the same `Amount` and `Currency` to the subscription request.

#### 17.24.5 Payment Tokens

Every charge uses a **payment token** that the Service creates and the
payment processor authorises.

1. `POST /payments/v5/tokens` with
   `{"Amount", "Currency", "Payment": {"Type": "card"|"paypal"|"sepa-direct-debit"|"apple-pay"|"google-pay"|"ideal", "Details"?}}`
   (for `Type` = `"card"`, `Details` MAY carry `{"Bin": S}`),
   `{"Amount", "Currency", "PaymentMethodID"}` for a saved method, or
   `{"Amount", "Currency", "Payment": {"Type": "cryptocurrency", "Details": {"Coin": "bitcoin"}}}`
   → `{"Token", "Status", "ApprovalURL"?, "ReturnHost"?, "Data"?}`. `Data`
   describes the processor's payment intent (`{"ID", "Status": "inited"|"authorized", "Amount", "GatewayAccountID", "ExpiresAt", "PaymentMethodType", "CreatedAt", "ModifiedAt", "UpdatedAt", "ResourceVersion", "Object": "payment_intent", "CustomerID", "CurrencyCode", "Gateway", "ReferenceID", "Email"?}`).
2. If `Status` is 0 (pending) and an `ApprovalURL` is present, the user
   must approve the payment at that URL (for example 3-D Secure or a wallet
   confirmation). The approval happens outside the API client.
3. Poll `GET /payments/v5/tokens/{token}` (or v4 `GET /payments/v4/tokens/{token}`)
   → `{"Status"}` every 5 s while the status is 0, for at most 150 s.

| `Status` | Meaning |
|---|---|
| 0 | Pending |
| 1 | Chargeable: use the token |
| 2 | Failed |
| 3 | Consumed (already used) |
| 4 | Not supported |

A chargeable token is sent as `{"PaymentToken": "<token>"}` (or, in older
endpoints, `{"Payment": {"Type": "token", "Details": {"Token": "<token>"}}}`).

`GET /payments/v5/web-configuration` returns the public configuration of
the card processor (`Site`, `PublishableKey`, `Domain`) that a client needs
to tokenise card data with the processor directly. Browser clients load the
hosted tokenisation iframe from `GET /payments/v5/forms/cards` on the API
subdomain.

#### 17.24.6 Subscribing and Renewal

* `POST /payments/v5/subscription` (with optional header `x-pm-product`) with
  `{"Plans", "Currency", "Cycle", "Amount", "PaymentToken"?, "v"?: 5, "Codes"?, "Offer"?, "StartTrial"?, "BillingAddress", "ProvisioningToken"?}`
  creates or changes the subscription. A VAT number travels inside
  `BillingAddress` as `VatId`. When `AmountDue` is 0 (credits cover it, or a
  trial starts), `PaymentToken` is omitted. The response carries the new
  subscription (and optional `GuardFields`).
* `PUT /payments/v5/subscription/renew` (or `…/subscription/{id}/renew`
  for a secondary subscription) with `{"RenewalState": 1}` re-enables
  renewal, or with
  `{"RenewalState": 0, "CancellationFeedback": {"Reason", "Feedback", "ReasonDetails", "Context"}}`
  disables it. The subscription then ends at `PeriodEnd`.
* **One-time products.** `POST /payments/v5/products/check` with
  `{"ProductType", "Quantity", "Currency", "BillingAddress", "ValidateGuards"?}` →
  `{"Amount", "AmountDue", "Credit", "Currency", "TaxInclusive", "Taxes"}`;
  `POST /payments/v5/products` (with header `x-pm-product`) with
  `{"ProductType", "Quantity", "PaymentToken", "Amount", "Currency", "BillingAddress"}`
  buys it. Wire `ProductType` values include `"pass-lifetime"` and
  `"lumo-credit"`.
* **Assistant credit balance and auto top-up.**
  * `GET /payments/v5/products/lumo-credit` →
    `{"Code": 1000, "Balance": S, "AutoTopUp": {"Enabled": bool, "Threshold": I, "Quantity": I|null, "SpendingLimitEnabled": bool, "SpendingLimit": I|null, "Spent": I, "Status"?: "Failed"|"Paused", "Reason"?: S}}`.
  * `PUT /payments/v5/products/lumo-credit/auto-top-up` with
    `{"Enabled": bool, "Quantity"?: I, "Threshold"?: I, "SpendingLimitEnabled"?: bool, "SpendingLimit"?: I}` → `{"Code": 1000}`.

#### 17.24.7 Payment Methods

| Method & path | Body | Notes |
|---|---|---|
| `GET /payments/v5/methods` | — | `{"PaymentMethods": [Method]}`, in charge order. |
| `GET /payments/v5/methods/{id}` | — | `{"PaymentMethod"}` |
| `POST /payments/v5/methods` (legacy v4: `POST /payments/v4/methods`) | `{"PaymentToken", "v": 5, "Autopay"?}` (v4 uses `{"Payment": {"Type": "token", "Details": {"Token"}}, "Autopay"?}`) | Saves the method behind a chargeable token. |
| `PUT /payments/v5/methods/{id}` | `{"Autopay": 0\|1}` | Whether renewals may charge it automatically. |
| `PUT /payments/v5/methods/order` | `{"PaymentMethodIDs": [...]}` | The first method is the default. |
| `DELETE /payments/v5/methods/{id}` | — | |

**Method:** `ID`, `Type` (`chargebee-card`, `chargebee-paypal`,
`sepa-direct-debit`, `chargebee-ideal`, `apple-pay`, `google-pay`), `Order`,
`Autopay`, `IsDefault` and `Details`: for cards and wallets
`{"Brand", "Last4", "ExpMonth", "ExpYear", "ZIP", "Country", "Name"?}`, for
PayPal `{"BillingAgreementID", "PayerID", "Payer"}`, for bank debit
`{"AccountName", "Country", "Last4"}`. Changes arrive as the
`PaymentsMethods` change-log collection.

#### 17.24.8 Invoices, Transactions and Credits

| Method & path | Body / query | Notes |
|---|---|---|
| `GET /payments/v5/invoices` | `Page`, `PageSize`, `Owner` (0 user, 1 organisation), `State`?, `Type`?, `Document`? (`invoice`, `credit_note`, `currency_conversion`) | `{"Invoices", "Total"}` |
| `GET /payments/v5/invoices/{id}` (v4: `/payments/v4/invoices/{id}`) | — | The invoice as a PDF document (binary). |
| `PUT /payments/v5/invoices/{id}/check` (v4: `/payments/v4/invoices/{id}/check`) | `{"GiftCode"?}` | `{"Amount", "AmountDue", "Credit", "Currency", ...}`: what paying now would cost. |
| `POST /payments/v5/invoices/{id}` (v4: `/payments/v4/invoices/{id}`) | `{"Amount", "Currency", "Payment"?: {"Type": "token", "Details": {"Token"}}}` (or `{"Amount": 0, "Currency"}` for credits only; `"PaymentToken"?` also accepted) | Pays an unpaid invoice. |
| `GET /payments/v5/transactions` | `Page`, `PageSize`, `Owner` | `{"Transactions", "Total"}` |
| `GET /payments/v5/invoices/TX-{transactionID}` | — | Receipt of one transaction (PDF). |
| `POST /payments/v5/credit` | `{"Amount", "Currency", "Payment": {"Type": "token", "Details": {"Token"}}, "v"?: 5}`, `{"Amount", "Currency", "PaymentToken"}`, or `{"GiftCode", "Amount"}` | Buys credit or redeems a gift code. |
| `POST /payments/v5/credit/check` | `{"GiftCode"}` | Validates a gift code (`{"Code": 1000, "Credit": I, "Currency": S}`). |
| `GET /payments/v5/coupons/redemptions?Codes=<c1,c2>` | — | `{"Redemptions": [{"Code", "Redemptions"}]}`: how often the user already used each coupon. |

**Invoice:** `ID`, `Type` (0 other, 1 subscription, 2 cancellation, 3
credit, 4 donation, 5 chargeback, 6 renewal, 7 refund, 8 modification, 9
addition, 10 currency conversion, 12 product, 13 manual), `State` (0 unpaid,
1 paid, 2 void, 3 billed, 4 written off, 5 posted), `Currency`, `AmountDue`,
`AmountCharged`, `CreateTime`, `ModifyTime`, `AttemptTime`, `Attempts`,
`IsExternal`.

**Transaction:** `TransactionID`, `ExternalID`, `CurrencyCode`, `Amount`,
`CreatedAt` (time string), `Type` (0 authorisation, 1 payment, 2 refund, 3
payment reversal, 4 currency conversion, 5 credit, 6 gift card, 7 bank
transfer, 8 bitcoin, 9 cash) and `State` (0 success, 1 voided, 2 failure, 3
timeout, 4 needs attention, 5 refunded, 6 chargeback).

An account with unpaid invoices has `User.Delinquent` > 0 (§16.5.10). Some
operations then fail with the missing scope `delinquent` (§17.3.2).

#### 17.24.9 Entitlements

`GET /core/v5/entitlements` →
`{"UserEntitlements": [E], "OrganizationEntitlements": [E], "MemberEntitlements": [E]}`,
with *E* = `{"Name", "Type" (0 value, 1 switch), "Quantity", "Scope"}`.
`Scope` is 0 (organisation-wide), 1 (assigned to individual members) or 2
(distributed evenly to every member). For a member-assignable entitlement,
only the member entry counts: a missing member entry means the member does
not have it, even if the organisation does.

`GET /payments/v6/plans/entitlements` →
`{"Plans": [{"Name", "Entitlements": [C]}], "Addons": [...]}`, with *C* =
`{"Name", "Type", "Quantity", "Scope", "MergeStrategy" (0 sum, 1 max)}`:
what each plan and add-on grants, and how quantities combine.

Changes arrive through the `OrganizationEntitlements` and
`MemberEntitlements` change-log collections.

### 17.25 Referrals and Trials

| Method & path | Body / query | Response |
|---|---|---|
| `GET /core/v4/referrals` | `Offset`, `Limit`, `b2c2b`? | `{"Referrals": [Referral], "Total", "TotalEarned", "TotalSubscribed", "CreditBalance"}` |
| `GET /core/v4/referrals/status` | — | `{"Status": {"RewardMonths", "RewardMonthsLimit", "EmailsAvailable", "RewardAmount", "RewardAmountLimit"}}` |
| `GET /core/v4/referrals/info` | `b2c2b`? | `{"Currency", "RefereeRewardAmount", "RefereeRewardType": "fixed"\|"percentage", "ReferrerRewardAmount", "MaxRewardAmount"}`: the current referral offer. `b2c2b=true` selects the business programme, whose referrer reward is per seat. |
| `POST /core/v4/referrals[?b2c2b=true]` | `{"Recipients": [email]}` | Sends invitation emails (`b2c2b=true` for business referrals). |
| `GET /core/v4/referrals/identifiers/{identifier}` | — | *Anonymous.* Code 1000 if the identifier is valid. |
| `GET /core/v4/trials/{identifier}` | — | *Anonymous.* `{"TrialPlans": [S], "CreditCardRequiredPlans": [S]}` |
| `POST /core/v4/referrals/register` | `{"ReferralIdentifier", "ReferralID"?, "Plans"?, "Cycle"?, "PaymentToken"?, "BillingAddress"?, "Codes"?, "Currency"?}` | Records that a newly signed-up account was referred, optionally starting the referred plan. |

**Referral:** `ReferralID`, `UserId` and `ReferredUserID` (encrypted
identifiers; the latter null for email invitations not yet accepted),
`Email` (email invitations only), `State` (0 invited, 1 signed up, 2 trial,
3 completed, 4 rewarded), `CreateTime`, `SignupTime`, `TrialTime`,
`CompleteTime`, `RewardTime`, `RewardMonths`, `InvoiceID`,
`ReferredUserSubscriptionCycle`, and, for business referrals,
`RewardAmount` and `RewardDueTime`.

The **referral identifier** is a short Base32 string that identifies the
referring user. Sign-up requests (§16.4.8) carry it as `ReferralIdentifier`
and, for direct email invitations, the invitation's `ReferralID`.

### 17.26 Ancillary Account Endpoints

| Method & path | Body | Meaning |
|---|---|---|
| `PUT /core/v4/users/check` | `{"Token", "TokenType": "email"\|"sms"\|"invite"\|"coupon"\|"payment", "Type"}` | *Anonymous.* Validates a sign-up verification token before account creation. `Type` 1 = mail client, 2 = VPN client. |
| `POST /core/v4/invites/check` | `{"Selector", "Token", "Type"}` | *Anonymous.* Validates a sign-up invitation. |
| `GET /core/v4/system/config` | — | `{"Config": {"oauth.google.client_id": S, "oauth.outlook.client_id": S, "oauth.zoom.client_id": S}}`: public identifiers of the third-party OAuth clients the deployment uses. |
| `GET /core/v4/connection-information` | — | `{"Ip", "CountryCode", "IspProvider", "IsVpnConnection"}` of the requesting connection. |
| `POST /account/v1/born-private/recover` | `{"ParentEmail", "ReservedEmail", "ActivationKey"}` | *Anonymous.* Recovers access to an address that a parent or guardian reserved on behalf of a child, using the activation key issued with the reservation. |
| `PUT /partner/v1/domain` | `{"Token"}` | Claims a domain prepared by a reseller partner. |
| `POST /partner/v1/whitelist` | `{"Token"}` | Registers the account with a partner programme. |
| `GET /core/v4/settings/news/external`, `PATCH` same | partial boolean object (same keys as `PATCH /core/v4/settings/news`, §17.4.2) | Newsletter preferences of an address without a full session, authenticated with the limited session obtained from `POST /core/v4/auth/jwt` (§17.19.4). Returns `{"UserSettings": {"News": I}}`. |
| `POST /core/v4/reports/bug` | `{"ClientType", "Client", "ClientVersion", "Title", "Description", "Email", "Username", "OS", "OSVersion", "Browser"?, "BrowserVersion"?, "BrowserExtensions"?, "DisplayMode"?, "Resolution"?, "DeviceName"?, "DeviceModel"?, "Country"?, "ISP"?, "AsyncAttachments"?: 0\|1}` | Problem report (JSON or `multipart/form-data` with attachments). Returns `{"Code": 1000, "Token"?: S}`. When `AsyncAttachments=1`, upload attachments via `POST /core/v4/reports/bug/attachments` (§16.6.13). |
| `DELETE /core/v4/reports/bug/{ticketID}?RequesterID=&CreatedAt=&BrandID=` | — | Closes a support ticket from a link. |
| `POST /core/v4/reports/cancel-plan` | `{"Reason", "Message", "Email", "OS", "OSVersion", "Browser"?, "BrowserVersion"?, "Client", "ClientVersion", "ClientType", "Tags"}` | Cancellation feedback. |
| `POST /core/v4/reports/sentry/api/{projectId}/envelope/?sentry_key=<key>&sentry_version=7` | Crash-report envelope (`Content-Type: application/x-sentry-envelope`) | Crash-report relay endpoint, called with the session's headers. `<key>` is the public key of the project's DSN; a crash-report SDK is configured with the DSN `https://<key>@<API host>/core/v4/reports/sentry/{projectId}` and derives this path itself. The response is the crash-report server's, not a Service `Code` object. |
| `POST /core/v4/nps/submit`, `POST /core/v4/nps/dismiss` | `{"Score": I, "Comment"?: S}` / — | Satisfaction survey answer or dismissal. |
| `POST /mail/v4/onboarding-survey/submit`, `…/dismiss` | `{"Variant": "T1"\|"T2"\|"T3"\|"T4", "HeardFrom"?, "HeardFromDetail"?, "PlannedUse"?, "PlannedUseDetail"?, "JoinReasons"?: [S], "JoinReasonDetail"?, "PreviousProviders"?: [S], "PreviousProviderDetail"?}` / `{"Variant"}` | Mail onboarding survey submission or dismissal. |
| `GET /core/v4/support/schedulecall` | — | `{"CalendlyLink": S}`: booking link for a support call (business plans). |
| `POST /auth/v4/zendesk/jwt` | — | `{"JWT"}`: signed identity token for the support-chat provider. |
| `GET /core/v4/resources/zendesk?Key=<S>&Version=2` | — | Support-chat iframe page paired with `POST /auth/v4/zendesk/jwt`. |
| `GET /inapp/evaluate`, `POST /inapp/campaign/event` | — / `{"CampaignKey": S, "MessageKey": S, "Action": 1\|2\|3\|4\|5}` | Evaluates active in-app offer/campaign (`{"Code", "Campaign": {"CampaignKey", "MessageKey", "Cta", "MessageBody": {"Variant": "Banner"\|"Modal"\|"Minimizable", ...}, "StartTime", "EndTime"} \| null}`) and reports lifecycle events (`1` seen, `2` minimised, `3` maximised, `4` dismissed, `5` call-to-action clicked). |
| `GET /core/v4/checklist/{type}`, `PUT /core/v4/checklist/check-item` (`{"Item", "Type"}`), `PUT /core/v4/checklist/update-display` (`{"Display", "Type"}`), `POST /core/v4/checklist/seen-completed-list/{type}` | see notes | Server-side onboarding progress. `type`: `1` free mail account, `2` paid mail account, `3` file-storage account, `4` bring-your-own-email account. `Item`: `SendMessage`, `RecoveryMethod`, `DriveUpload`, `DriveShare`, `Import`, `ProtectInbox`, `AccountLogin`, `MobileApp`, `ClaimAddress`. `Display`: `"Full"`, `"Reduced"`, `"Hidden"`. `GET` returns `{"Completed"?, "Code", "Items": [Item], "CreatedAt", "ExpiresAt", "UserWasRewarded", "Visible", "Display"}`. The user flag `onboard-checklist-storage-granted` records that the storage reward was granted. |

Personal data in these requests (problem reports, feedback) is sent in
clear to the Service. A client MUST obtain the user's consent before
sending it.

### 17.27 Core Change-Log Collections for Account Entities

The core change log (§15.3) carries, besides `Users`, `UserSettings` and
`Addresses` (§15.3.7), the collections below. Each entry has `ID` and
`Action` (§15.3.2). For a create or update, the client fetches the object
with the endpoint shown (or, where noted, re-fetches the whole model). For a
delete, it removes the object locally. HTTP 422 on the fetch means the object
is gone.

**Read preconditions.** A client fetches or re-fetches a model only if the
account may read it, and otherwise holds the model's empty or free default:

| Model | Readable when |
|---|---|
| Organisation and its settings | The user is paid, or is an organisation administrator whose account is locked. |
| Members | Permission `account.user.read` (or the administrator role). |
| Domains | Any `account.domain.*` read permission (or the administrator role). |
| Groups | Administrator, or owner of at least one group (§D.9.5). |
| SSO configurations | The user is paid; directory provisioning only when `Organization.IsScimEnabled`. |
| Subscription | The user is paid and an administrator (§17.24.3). |

The preconditions are re-evaluated whenever the user, the organisation or the
permissions change. If a fetch nevertheless fails with HTTP 403, the client
MUST treat the model as not available to this account (empty default), not
as an error, and MUST NOT retry it until the preconditions change.

| Collection | Fetch | Section |
|---|---|---|
| `Organizations`, `OrganizationSettings` | `GET /core/v4/organizations` and `GET /core/v4/organizations/settings` | D.1 |
| `Members` | `GET /core/v4/members/{ID}` | D.2 |
| `Domains` | `GET /core/v4/domains/{ID}` | D.5 |
| `Sso` | re-fetch `GET /core/v4/saml/configs` | D.6 |
| `Groups` | `GET /core/v4/groups/{ID}` | D.9 |
| `GroupMembers` | `GET /core/v4/groups/members/{ID}` | D.9 |
| `GroupOwners` | re-fetch `GET /core/v4/groups/owners/invites` | D.9 |
| `UserInvitations` | `GET /core/v4/users/invitations/{ID}` | 17.22.1 |
| `OutgoingDelegatedAccess` | `GET /account/v1/access/outgoing/{ID}` | 17.21 |
| `IncomingDelegatedAccess` | `GET /account/v1/access/incoming/{ID}` | 17.21 |
| `AuthDevices` | `GET /auth/v4/devices/{ID}` | 17.20 |
| `MemberAuthDevices` | `GET /core/v4/members/devices/{ID}` | D.4 |
| `Subscriptions` | re-fetch the subscription (§17.24.3) | 17.24 |
| `PaymentsMethods` | `GET /payments/v5/methods/{ID}` | 17.24.7 |
| `Invoices` | re-fetch the invoice list | 17.24.8 |
| `OrganizationEntitlements`, `MemberEntitlements` | re-fetch `GET /core/v5/entitlements` | 17.24.9 |

A change of `Organizations` MUST also invalidate the cached organisation key
(§D.8). Other collections in the core log (importer state, assistant
credits) are out of scope.

### 17.28 Sign-In, Sign-Up and Session Handling (Complete Profile)

This subsection gathers everything a full client does to create, use and end
sessions. It completes §5, §16.3, §16.4, §17.3, §17.19 and §17.20, and
supersedes the informative sign-up summary of §16.4.8.

#### 17.28.1 Session Lifecycle

1. **Anonymous session.** Before any sign-in, sign-up or account recovery,
   the client obtains an anonymous session (§16.3.2, §17.19.11). The Service
   assigns it to the client installation (`Session-Id` cookie) and gives it a
   `LocalID`.
2. **Authentication on the anonymous session.** The authenticating request
   (`POST /auth/v4`, `POST /auth/v4/mnemonic`, `POST /core/v4/member/reset`)
   is sent with the anonymous session's `x-pm-uid`. On success the response
   carries the authenticated session's `UID` and tokens. From the moment the
   request is sent, the client MUST NOT reuse the anonymous session for
   another flow, even if the request fails; it creates a new anonymous
   session for the next attempt.
3. **Partial session.** Until every step of the sign-in is complete (second
   factor, key unlock, key setup), the session holds limited scopes. A
   client that abandons a sign-in at this point MUST revoke the session
   (`DELETE /auth/v4`) before starting over.
4. **Full session.** After the steps of §17.28.4, the client persists the
   session (§17.19.6) and uses it. Forked sessions (§17.19.7) follow the same
   rules.
5. **End.** Logout revokes the session (§5.5.2) and deletes local data
   (§16.4.9). A client that holds several accounts and logs out of all of
   them revokes each session.

In browser cookie transport (§17.19.11), only a session that authenticated is
refreshed; an expired anonymous session is replaced with a new one. Native
token-transport clients MAY refresh anonymous sessions via
`POST /auth/v4/refresh` (§16.3.2).

#### 17.28.2 Request-Handling Rules

These rules apply to every authenticated request and refine §4.5–§4.7.

| Condition | Behaviour |
|---|---|
| HTTP 401 | Refresh the session (`POST /auth/refresh`, §17.19.11), then repeat the request; at most 5 attempts in total. Concurrent requests of the same session MUST share one refresh, and so SHOULD separate processes or contexts of the same installation (the reference client serialises refreshes per UID with a cross-context lock held for at most 15 s, and waits 50 ms after a refresh before reusing cookies). |
| Refresh answered with 400, 401 or 422 | The session is dead. Fail every pending and later request of that session with "inactive session" and mark the account signed out. |
| Refresh answered with 409, 429 or 5xx | Transient: fail the original request, keep the session. |
| HTTP 401 with code 8002 on `POST /auth/v4/2fa` | Too many wrong second-factor attempts: the session was invalidated. Do not refresh; restart the sign-in. |
| HTTP 403 with `Details.MissingScopes` | §17.3.2. |
| HTTP 429 | Wait `Retry-After` seconds and repeat, if the value is below 10 s (interactive clients) or the limits of §4.5 (background clients); otherwise fail. Authentication requests SHOULD NOT be retried automatically. |
| Code 5003 | The application version is no longer supported: stop sending requests and require an update. |
| Code 9001 | Human verification (§17.28.3). |
| Code 12100 | Restricted account: report the message. |
| Network failure or timeout | The reference interactive client does not retry automatically and reports the failure; background clients follow §4.5. |

#### 17.28.3 Human Verification (Complete)

A request that needs proof of a human, or of ownership of a contact
address, fails with code **9001** and
`Details: {"HumanVerificationToken": S, "HumanVerificationMethods": [S], "Title"?: S}`.
The client solves one of the offered methods and repeats the **same**
request with:

* `x-pm-human-verification-token: <token>`
* `x-pm-human-verification-token-type: <method>`

| Method | How the token is obtained |
|---|---|
| `captcha` | Load `GET /core/v4/captcha?Token=<HumanVerificationToken>&ForceWebMessaging=1[&Dark=true]` in a web view. When the user solves it, the page posts a message `{"type": "pm_captcha", "token": S}` to its embedder, which MUST check that the message comes from the captcha page's origin. The posted `token` is the verification token. |
| `email` | Send `POST /core/v4/users/code` with `{"Type": "email", "Destination": {"Address": "<email>"}}`. The token is `<email>:<code>` with all white space removed. |
| `sms` | Send `POST /core/v4/users/code` with `{"Type": "sms", "Destination": {"Phone": "<E.164 number>"}}`. The token is `<phone>:<code>` with all white space removed. |
| `ownership-email`, `ownership-sms` | §17.3.3. The token is the returned `Token`. |
| `invite` | `<selector>:<token>` from a sign-up invitation (§17.28.7). |
| `payment` | A chargeable payment token (§17.24.5). |
| `coupon` | A coupon code accepted for verification. |

Code **12087** on the repeated request means the token is wrong or
expired; the client lets the user try again (for codes, re-entering or
requesting a new code). A client that cannot present a method MUST report
that the request needs verification rather than repeat it.

**Relaxed ownership checks.** The header `X-PM-OV: lax` asks the Service to
defer ownership verification. Sign-up clients send it on availability
checks (§17.28.7) and on external sign-up in deferred-verification mode, so
that verification happens once, later in the flow.

#### 17.28.4 Sign-In With a Password (Complete Algorithm)

**Step 1 — Account type.** `POST /auth/v4/info` with
`{"Username", "Intent": "Auto"}`.

* `SSOChallengeToken` in the response → single sign-on (§17.28.5).
* `Modulus` in the response → password sign-in (step 2).
* Code 8100 → repeat with `Intent` = `SSO`; code 8101 → repeat with the
  hosted-login intent (§16.4.13).
* Code **10003** → the account is disabled; report it.

The anti-abuse payload (§16.4.2) is collected while the user types the
username and sent with the auth request of step 2.

**Step 2 — Password-hash version fallback.** The info response's `Version`
may be 0, which means "unknown legacy version". In that case the client
tries the legacy versions in order until one is accepted:

| Attempt | Version | Condition |
|---|---|---|
| 1 | 2 | — |
| 2 | 1 | Only if the username with `-`, `.` and `_` removed, lower-cased, differs from the lower-cased username (otherwise versions 1 and 2 are identical). |
| last | 0 | — |

Each attempt is a full SRP exchange (§5.1); a fresh info request is needed
for every attempt after the first, because an SRP session is consumed by
its attempt. Only code **8002** moves to the next attempt; the error of the
last attempt is final. For any other `Version`, there is exactly one
attempt. The version that succeeded is remembered for step 8.

**Step 3 — Claimed-address fallback.** If the password is rejected (8002)
and the info response listed `ClaimedAddresses`, the client tries each
identifier as in §17.19.2. A candidate whose info request fails, whose SRP
parameters fail validation, or that answers 8100/8101 is skipped. A
network failure, 429 or 9001 stops the whole attempt. If no candidate
accepts the password, the sign-in fails with the last 8002.

**Step 4 — Second factor.** If the auth response's `2FA.Enabled` ≠ 0:

* TOTP (bit 1): `POST /auth/v4/2fa` with `{"TwoFactorCode": "<6 digits or a recovery code>"}`.
* FIDO2 (bit 2): `POST /auth/v4/2fa` with `{"FIDO2": {...}}` (§5.2.2). The
  relying-party identifier is bound to the operator's account portal; a
  client running elsewhere can use FIDO2 only if it presents that relying
  party. If only FIDO2 is enabled and the client cannot use it, it MUST
  tell the user to sign in where security keys are supported.
* A method bit the client does not know, without TOTP: fail with
  "unsupported second factor".
* HTTP 422: wrong code; the user MAY retry. HTTP 401 with 8002: see
  §17.28.2.

**Lost second factor.** On the partial session, the user may instead:

1. enter a TOTP recovery code as `TwoFactorCode`;
2. verify the recovery email or phone: `POST /core/v4/verify/reauth/email`
   (or `…/phone`) → 9001 with an ownership method (§17.3.3); after the
   repeated request succeeds, send `PUT /core/v4/settings/2fa` (removes every
   second factor) and continue with step 5. Code 12087 means a wrong code;
3. enter the recovery phrase: decode it (§17.5.3), run
   `POST /auth/v4/mnemonic/info` and `POST /auth/v4/mnemonic/reauth`
   (§17.5.5) with the phrase secret, then `PUT /core/v4/settings/2fa`. Code
   8002 means a wrong phrase.

**Step 5 — Account data.** `GET /core/v4/users` and `GET /core/v4/keys/salts`.

**Step 6 — Routing.** In this order:

| Condition | Next |
|---|---|
| The account was reached through a claimed address | §17.28.6, "claimed-address completion". |
| No user keys **and** `TemporaryPassword` = 1 | Load the password policies (§17.23.1), ask for a new password, and set up keys with it (§17.28.6). |
| No user keys and **password setup required** (below) | Set up the address and keys with the login password (§17.28.6). |
| No user keys otherwise | Finish (step 8) without a key password. |
| `PasswordMode` = 2 in the **auth response** | Ask for the mailbox password; unlock with it (step 7). |
| Otherwise | Unlock with the login password (step 7). |

**Password setup required** means: the user is private (`Private` = 1) and
has no keys, and either (a) `Type` = 1 and `Services` is 0 or has the mail
bit (1), or (b) the account is external (`Type` = 3, or the "no hosted
address" flag), or (c) the client sets up VPN-only accounts (`Services` has
the VPN bit 4 but not the mail bit) and wants keys for them.

**Step 7 — Unlocking.** Take the **first** user key and the salt whose `ID`
matches it. Derive the salted key passphrase (§6.2). If no salt matches
(accounts from before key salts existed), the raw password is the
passphrase. Unlock the key. A failure is a wrong mailbox password (the
user MAY retry; the reference client waits 500 ms before each attempt).

**Step 8 — Finalisation.**

1. If the account has keys of format version below 3 (§17.6.9), upgrade
   them; if address keys need migration (§17.6.8), migrate them. Failures of
   either MUST NOT prevent the sign-in; they are retried at the next
   sign-in. After a successful upgrade or migration, re-fetch the user and
   addresses.
2. If the version that succeeded in step 2 is below 4, upgrade the verifier
   (`PUT /core/v4/settings/password/upgrade`, §17.3.2).
3. If the installation already holds a valid session of the same user
   (same password or single-sign-on source), the client MAY keep that one
   and revoke the new session.
4. If device recovery is enabled (§17.5.6), try to reactivate inactive keys
   from a local recovery file, and refresh it; the session is then
   **trusted**.
5. Make sure no other stored session uses the same `LocalID`; if one does,
   resume it to check whether it is still valid, and discard it otherwise.
6. Persist the session (§17.19.6) and commit Key Transparency state
   (§17.7.6).

#### 17.28.5 Sign-In With Single Sign-On (Complete)

After the token exchange of §17.19.3, the user has a session but no key
password. With `User` and the auth response:

1. **No user keys.**
   1. `GET /core/v4/members/me/unprivatize` (§D.3.1). Code **10401** means
      the organisation does not use key management for single sign-on; the
      account is a VPN-only single-sign-on account and the sign-in finishes
      without keys.
   2. Otherwise create a device (§17.20.1, `POST /auth/v4/devices`, no
      activation token) and store its secret.
   3. Validate the unprivatization data (§D.3.3) without the revision check.
   4. Choose a **backup password**: entered by the user, or, when
      `SSOBackupPasswordDisabled` is true, a random 32-character string that
      is never shown.
   5. Generate the user key and address keys under the backup password and
      send the key setup with the unprivatization extensions and
      `EncryptedSecret` (§D.3.3), with an SRP verifier for the backup
      password. Finish the sign-in (§17.28.4 step 8) with the backup
      password as clear-text password only if the user chose it.
2. **Keys and a stored device secret.** Associate the device (§17.20.3
   step 4). If it is active, unlock and finish. If the user still has
   `has-temporary-password`, first set a new backup password (step 5).
   If the device is inactive (10301), wait for approval: poll the device
   (the reference client every 10 s, less often in the background). A
   device that is missing from `GET /auth/v4/devices`, or has no
   `ActivationAddressID`, is invalid: delete it locally and continue with
   step 3.
3. **Keys and no usable device.** Create a device with an activation token
   encrypted to the primary key of the first address (§17.20.3 step 1),
   store it, and offer, in this order of preference: approval by another
   active device of the user, approval by an administrator
   (`PUT /auth/v4/devices/{id}/admin`), and the backup password (unless
   disabled by the organisation or the user has a temporary password).
4. **Backup password.** Unlock the keys with it as in §17.28.4 step 7.
   Encrypt the key password with the device secret and activate the device
   (`POST /auth/v4/devices/{id}`). Then finish, or go to step 5.
5. **New backup password** (temporary password, or first sign-in after
   conversion with `FirstLoginAfterConversion`): draw a new key salt,
   re-protect the user keys under the new backup password (or a random one
   when disabled), encrypt the new key password with the device secret, and
   send `PUT /core/v4/keys/private` with
   `{"KeySalt", "UserKeys", "EncryptedSecret"}` and an SRP verifier for the
   backup password merged in. After conversion, the user enters the
   password they had before conversion to unlock in step 4.

A session created through single sign-on has session source 1 (§17.19.7.8).

#### 17.28.6 Address and Key Setup for Accounts Without Keys

**Setting up an address** (accounts without an address):

1. `GET /core/v4/domains/available?Type=signup` → the first domain is used.
2. If `User.Name` is empty: `GET /core/v4/users/available?Name=<username>`
   and then `PUT /core/v4/settings/username` with `{"Username"}`. If
   `User.Name` is set (and is not an email address), it is the username and
   cannot change.
3. `POST /core/v4/addresses/setup` with
   `{"Domain", "DisplayName": "<username>", "Signature": "", "AddressList"?: [...], "MemberID"?: S, "RequesterMemberId"?: S}` → `{"Address"}`.

**Setting up keys** (§16.4.3) uses every address of the account. The setup
request (`POST /core/v4/keys/setup[?AsyncUserInitialization=<0|1>]`) carries
the header `x-pm-product` (§17.28.7) and an SRP verifier for the password, and
returns `{"Code": 1000, "User": User}`. Because a lost response
may hide a successful setup, a client whose setup request failed SHOULD
re-fetch the user and try to unlock the new primary key with the passphrase
it derived; if that succeeds, the setup succeeded.

**Adding an address to an account that has keys** (for example an external
account claiming a hosted address): set up the username and address as
above, then create an address key (§17.6.4) with the unlocked user keys; if
the user keys are v6, also create a v6 address key. Accounts with legacy
address keys create a legacy key instead.

**Claimed-address completion** (after §17.28.4 step 3):

* If the account still has any enabled address (external ones included),
  it only learns where its data lives; finish normally.
* If the account is managed (`Type` = 2), its organisation manages its
  addresses; finish without creating one.
* Otherwise the user must create a hosted address. Offer the claimed
  address's local part (without `+tag`) on the first available domain if
  `GET /core/v4/users/available?Name=<local>@<domain>&ParseDomain=1`
  accepts it, or the existing username if set. Codes 2001, 12106 and 2011
  mean the name is unavailable. With keys, unlock them first and add the
  address as above; without keys, set up the address and keys with the
  login password.

#### 17.28.7 Sign-Up (Complete)

**Sign-up types.**

| Type | Request | Identity |
|---|---|---|
| Hosted | `POST /core/v4/users` | A username on a Service domain. |
| External | `POST /core/v4/users/external` with `Email` | An existing email address elsewhere. |
| Bring your own email | `POST /core/v4/users/external` without `Email` | A custom address connected later. |

Both requests run on an anonymous session, carry an SRP verifier for the
chosen password merged into the body (`Auth`, §16.4.3 step 4), and return
`{"Code": 1000, "User": User}`.

**Request properties.**

| Property | Applies to | Meaning |
|---|---|---|
| `Type` | both | Client type: 1 mail, 2 VPN, 4 file storage, 5 password manager, 6 wallet, 7 workspace, 9 assistant, 10 authenticator. Generic sign-ups use 1. (Legacy mobile clients may send `UserType` on `/users/external`.) |
| `Username` | hosted | The username (local part). |
| `Domain` | hosted | One of the domains from `GET /core/v4/domains/available?Type=signup`. |
| `Email` | both | External account address (required for `/users/external` except BYOE), or optional recovery email on hosted `/users`. |
| `Phone` | hosted | Optional recovery phone number. |
| `Referrer` | both | Optional referral/origin string. |
| `Payload` | both | Anti-abuse payload (§16.4.2). |
| `VisitorId` | both | Opaque marketing-attribution identifier, if the client has one. |
| `TokenPayment` | both | A chargeable payment token when the sign-up includes a purchase. |
| `Token`, `TokenType` | external | In deferred verification with a payment: the payment token, with `TokenType` = `payment`, instead of `TokenPayment`. |
| `TokenPreVerifiedAddress` | external | A token from an invitation that already proved ownership of `Email` (for example a file share or vault invitation). |
| `ReferralIdentifier`, `ReferralID` | hosted | §17.25. |
| `Salt` | both | Optional; reserved. |

**Headers.**

| Header | When |
|---|---|
| `x-pm-product` | Account creation, key setup and purchases. Attributes the account to a product line: `mail`, `calendar`, `drive`, `pass`, `wallet`, `lumo`, `meet`, `vpn`, `spaces`, `business` or `generic` (value names are fixed wire strings). |
| `x-pm-human-verification-token`, `…-type` | When repeating after 9001, or proactively with an `invite` token. |
| `X-PM-Payment-Info-Token` | Availability checks during paid sign-up, and external sign-up in deferred-verification mode with a payment: the payment token. |
| `X-PM-OV: lax` | Availability checks, and external sign-up in deferred-verification mode without a payment. |
| `x-pm-browser` | Optional identifier of the browser vendor, sent only by browsers that integrate the password manager. |

**Verification modes.** In **immediate** mode, the Service answers the
creation request with 9001 and the client solves it (§17.28.3) before the
account exists. In **deferred** mode (external sign-up), ownership is proved
later: by a payment token, or by an ownership challenge after creation.

**Invitations.** A generic sign-up invitation carries a selector and a
token; the client sends them proactively as human verification
`<selector>:<token>` with type `invite`. If the creation fails with 12087,
the client repeats it without the invitation and lets the Service ask for
verification. `POST /core/v4/invites/check` validates an invitation in
advance (§17.26).

**Availability checks** (before creation, all with `X-PM-OV: lax`):
`GET /core/v4/users/available?Name=<username>@<domain>&ParseDomain=1`
for hosted sign-up, and `GET /core/v4/users/availableExternal?Name=<email>`
for external sign-up. Codes 2001, 12106 and 2011 mean "not available".

**After creation**, in this order:

1. **Sign in** with the new credentials: `POST /auth/v4/info` and the SRP
   auth (§5.1) with the full address (hosted) or the email (external) as
   `Username`.
2. **Subscribe** (§17.24.6) if the sign-up includes a paid plan, before
   setting up keys, so that the account is not restricted meanwhile. A
   retried sign-up skips this step if the user is already paid. Sign-ups
   through a referral skip it; the referral registration (step 8) creates
   the subscription.
3. **Locale**: `PUT /core/v4/settings/locale` (failures ignored).
4. **Keys**: if the account has addresses (VPN-only sign-ups have none), set
   up keys with the password (§17.28.6). A client MAY defer this step until
   the user chooses a different password; it must then regain the `locked`
   scope with `PUT /core/v4/users/unlock` and the SRP proof (§17.3.2) if
   more than about 10 minutes have passed.
5. **Persist** the session, with device recovery as in §17.28.4 step 8.
6. **Recovery phrase**: generate a phrase and its request body (§17.5.3);
   the body is sent with `PUT /core/v4/settings/mnemonic` once the user has
   saved the phrase. Failure to generate it does not fail the sign-up.
7. **Recovery methods**: `PUT /core/v4/settings/email` and
   `PUT /core/v4/settings/phone` with the SRP proof for the password merged
   in. For external sign-ups the Service sets the external address as
   recovery email by default; if the user declines a recovery email, the
   client sends an empty `Email`. Code 12007 (recovery email equals the
   account's own address) is ignored for external sign-ups.
8. **Referral**: `POST /core/v4/referrals/register` (§17.25), with the
   payment token and plan when the referred sign-up includes a purchase.
9. **Display name**: `PUT /core/v4/addresses/{firstAddressID}` with
   `{"DisplayName", "Signature"}` (keeping the current signature).
10. **Organisation** (business plans): see below.

**Organisation set-up at sign-up.**

1. List members (§D.2.1) and find the one with `Self` = 1.
2. If the plan includes VPN, set that member's VPN connections to the
   per-user default (`PUT /core/v4/members/{id}/vpn`) so that connections
   remain for other members; on plans where storage is allocated per seat,
   reduce the administrator's quota to one seat.
3. `PUT /core/v4/organizations/name` with the organisation name, truncated
   to the Service's maximum length.
4. Create a passwordless organisation key (§D.8.4) with empty `Members`,
   `AdminInvitations`, `AdminActivations` and `GroupAddressKeyTokens`, and
   `IsKeyReset` = false, sending the SRP proof for the password in the same
   request.

A sales-provisioned sign-up carries a `ProvisioningToken` in the
subscription request (§17.24.6).

#### 17.28.8 Activating an Invited Member Account

A person invited as a member (§D.2.2, invitation mode) receives a link whose
URL fragment is `token=<signed token>`.

1. `POST /auth/v4/jwt` with `{"Token"}` → a session for the new member
   account (§17.19.4). Code **8005**: the link expired. Code **8006**: the
   link was already used; the person must sign in normally.
2. With that session: `GET /core/v4/users`, the member's addresses, the
   organisation data and `GET /core/v4/members/me/unprivatize`.
3. Validate the invitation (§D.3.3) **with** the revision check, for a new
   member.
4. The person chooses a password (subject to the organisation's policies).
   Generate keys under it and send the key setup with the unprivatization
   extensions (§D.3.3) and an SRP verifier.
5. Start a new anonymous session and sign in with the first address and the
   new password (§17.28.4). The key password is already known, so no
   unlock prompt is needed.

#### 17.28.9 Password Modes and Password Changes (Complete)

The Service derives `Password.Mode` from the last key-password change:

| Operation | Requests | Resulting mode |
|---|---|---|
| Elevate | `PUT /core/v4/users/password` with the SRP proof for the current login password (§16.4.7 step 1) | — |
| Change the password, one-password mode | `PUT /core/v4/keys/private` with the re-protected keys **and** an `Auth` verifier for the new password | 1 |
| Change the login password, two-password mode | `PUT /core/v4/settings/password` with `{"Auth", "PersistPasswordScope"}` | 2 (unchanged) |
| Change the mailbox password, two-password mode | `PUT /core/v4/keys/private` with the re-protected keys and **no** `Auth` | 2 |
| Switch to two-password mode | Change the login password with `PersistPasswordScope` = true, then change the mailbox password | 2 |
| Switch to one-password mode | `PUT /core/v4/keys/private` with the re-protected keys and an `Auth` verifier for the (single) new password | 1 |

**Key payload.** Draw a new key salt and derive the new salted key
passphrase. With token-based address keys the body is
`{"KeySalt", "UserKeys": [{"ID", "PrivateKey"}], "OrganizationKey"?}`; with
legacy address keys it is `{"KeySalt", "Keys": [...], "OrganizationKey"?}`,
where `Keys` contains every user key and every address key, re-protected
(address keys with the address's user ID). `OrganizationKey` is included
only for administrators of organisations with a legacy organisation key
(§D.8.1). If none of a set of keys can be re-protected, the change MUST
fail ("no decrypted keys").

**Rules.**

* An account whose user keys cannot be unlocked but that has no keys at all
  changes only its login password.
* Optionally, before a change made through a signed-in password reset, the
  client removes all second factors (`PUT /core/v4/settings/2fa` with
  `{"PersistPasswordScope": true}`).
* After the change, the client replaces the stored key password, refreshes
  the user, user settings, addresses and organisation key, and drops the
  elevated scope (`PUT /core/v4/users/lock`).
* A session forked from a managed-service-provider session (source 3)
  MUST NOT change the password; the change must be made in the main session.
* If persisting the new key password locally fails, the client MUST sign
  out, because the stored session can no longer unlock the keys.

#### 17.28.10 Password Reset of a Managed Member (Informative)

`POST /core/v4/member/reset` with `{"Username", "Token"}` exchanges a reset
code of a member whose keys are held by the organisation for a session
(`{"UID", "LocalID", "Scopes"}`). It is sent on an anonymous session like a
sign-in request (§17.28.1 step 2). The steps that follow are those of the
organisation's key management (§D.2.5).

### 17.29 Error Summary

| Code | HTTP | Context | Meaning / behaviour |
|---|---|---|---|
| 2001 | 422 | password reset | Invalid reset code. |
| 2029 | 422 | recovery methods | No recovery method available. |
| 8002 | 422 | re-authentication, phrase sign-in | Wrong password or phrase; MAY retry. |
| 8100 / 8101 | 422 | info request | Switch to SSO / to SRP (§16.4.13). |
| 9001 | 422 | any | Human or ownership verification (§16.3.4, §17.3.3). |
| 9100 | 403 | any | Scope missing in a way re-authentication cannot fix; report. |
| — | 403 | any | `Details.MissingScopes`: handle as §17.3.2. |
| 9107 | 422 | SSO re-authentication | SSO re-authentication token invalid; restart. |
| 12060 | 422 | TOTP enrolment | Wrong confirmation code. |
| 12087 | 422 | ownership verification | Wrong verification code. |
| 12100 | 422 | any | Account restricted; report the message. |
| — | 422 | KT proof | Stale epoch; refresh the latest epoch and retry once. |
| — | 422 | KT single list / verified epoch | Revision or verified epoch does not exist. |
| 2011 | 422 | device association | Device not allowed; delete the local device secret (§17.20.5). |
| 10300–10303 | 422 | device-bound session | §16.4.12 step 3. |
| — | 401 | claimed-address or SSO login | Session expired during the flow; restart from the info request. |
| — | 409 | member address availability | Address taken (§D.2.1). |
| — | 422 | member address availability | Not a valid address (§D.2.1). |
| — | 422 | Service-provided object fetch after a change-log entry | The object is gone; remove it locally (§17.27). |
| 10003 | 422 | info / sign-in | Account disabled; report it. |
| 8002 | 401 | second factor | Too many wrong codes; the session is invalid; restart the sign-in (§17.28.2). |
| 8005 / 8006 | 422 | token-based session | Link expired / already used (§17.28.8). |
| 10401 | 422 | single sign-on key setup | Key management not enabled for the organisation; VPN-only sign-in (§17.28.5). |
| 2001, 12106, 2011 | 422 | username availability | Name not available (§17.28.6, §17.28.7). |
| 12007 | 422 | recovery email | Equals the account's own address; ignored after external sign-up. |
| 12087 | 422 | account creation | Invalid verification or invitation token (§17.28.7). |

---

## 18. Password-Manager Client Profile

This section specifies an API client for the Service's end-to-end encrypted
password manager, called the **Vault Client** below. The password manager
stores credentials and other secrets as encrypted **items** inside
**vaults**. Vaults and items can be shared with other users, with groups, or
through anonymous links. Related features are also covered: email aliases,
breach monitoring, file attachments and personal access tokens.

The Vault Client authenticates as an ordinary Service account (§5, §16.4)
and uses the account's user and address keys (§6, §17.6). All
password-manager endpoints live under `/pass/v1/`. This profile does not use
the mail data model, except where it says so.

### 18.1 Overview and Scope

| Capability | Section |
|---|---|
| Access registration, extra password, PIN lock and error handling | 18.3 |
| Key hierarchy and symmetric encryption | 18.4 |
| Binary content formats | 18.5 |
| Shares and vaults | 18.6 |
| Folders | 18.7 |
| Items and revisions | 18.8 |
| Sharing and invitations | 18.9 |
| Synchronisation | 18.10 |
| File attachments | 18.11 |
| Secure links | 18.12 |
| Aliases | 18.13 |
| Security monitor | 18.14 |
| Personal access tokens | 18.15 |
| Organisation policies | 18.16 |
| Notifications and miscellaneous endpoints | 18.17 |
| Error summary | 18.18 |

**Out of scope:** form detection, autofill and autosave heuristics;
password and passphrase generation; one-time-code computation from stored
TOTP URIs; import parsers for third-party export formats; export file
formats; local caching and offline unlock; browser-extension, desktop
and SSH-agent integration; and every user-interface behaviour. These are
local features that do not affect the protocol.

### 18.2 Additional Terminology

| Term | Meaning |
|---|---|
| **Share** | A user's (or group's) access grant to a vault or to a single item. Every API path that addresses content goes through a share ID. |
| **Vault** | A container of folders and items, with its own encrypted name and description. |
| **Vault share / item share** | A share whose target is a vault (`TargetType` 1) or a single item (`TargetType` 2). |
| **Share key** | A random 256-bit symmetric key. For a vault share it is the **vault key**; for an item share it is the item key of the shared item. Each new value of the key is a **rotation**, numbered by `KeyRotation`. |
| **Folder key** | A random 256-bit key per folder, wrapped by its parent folder key or by the vault key. |
| **Item key** | A random 256-bit key per item, wrapped by its folder key or by the vault key. |
| **Revision** | One stored version of an item. Every update creates a new revision. |
| **Group share** | A share granted to a group address. Members reach it through their own address keys (§18.4.3). |
| **Secure link** | An anonymous, expiring, read-limited link to one item (§18.12). |
| **Alias** | A forwarding email address managed by the Service's alias service, represented by an item of type alias (§18.13). |
| **Extra password** | An optional second password that protects password-manager access (§18.3.3). |
| **PAT** | A personal access token for command-line and automation clients (§18.15). |

### 18.3 Access, Session Protection and Transport

#### 18.3.1 Conventions

* **Cursor pagination.** Most lists take `Since` (the previous response's
  `LastToken`, or `LastID` where stated; omitted for the first page) and
  optionally `PageSize` (default 100). Iteration stops when the cursor is
  null or empty.
* **Batch limits.** Item trash, untrash, delete, import and move requests
  carry at most **100** items. The reference client sends at most **10**
  items per move request and fetches changed objects in batches of 10.
* **Revision checks.** Writes that change an item carry the item's latest
  known revision. Code **300002** means the revision is not the latest; the
  client MUST re-fetch the item and retry.
* **Key checks.** Code **300001** means the request used an outdated key
  rotation; the client MUST refresh the share keys (§18.6.2) and retry.
* **Removed shares.** Codes **300004** (share disabled) and **2501** (share
  does not exist) mean the share is gone. The client MUST drop the share and
  everything beneath it from its local state.

#### 18.3.2 Access Registration and Plan

`GET /pass/v1/user/access` → `{"Access": {...}}`:

| Field | Meaning |
|---|---|
| `Plan` | Plan capabilities (below). |
| `Monitor` | `{"<PROP_MONITOR_HOSTED>": B, "Aliases": B}`: whether breach monitoring is on for hosted addresses and for aliases. |
| `PendingInvites` | Number of invitations awaiting this user. |
| `WaitingNewUserInvites` | Number of new-user invitations ready for promotion by this user (§18.9.3). |
| `MinVersionUpgrade` | Nullable. If set, the client SHOULD ask the user to upgrade to at least this version. |
| `UserData` | `{"DefaultShareID", "AliasSyncEnabled", "PendingAliasToSync"}`. |

`POST /pass/v1/user/access` (no body) registers the account for the
password manager and returns the same object. `GET /pass/v1/user/access/check`
→ `{"Data": {"ActivationTime"} | null}`.

**Plan** (`Access.Plan`): `Type` (`free`, `plus` or `business`),
`InternalName`, `DisplayName`, `ManageSubscription`, `SubscriptionEnd`,
`SubscriptionCycle`, `SubscriptionRenewal`, `SubscriptionCoupon`,
`SubscriptionOffer`, `HideUpgrade` and `TrialEnd`, plus these capability
fields:

| Field | Meaning |
|---|---|
| `VaultLimit`, `AliasLimit`, `TotpLimit` | Nullable caps; null means unlimited. |
| `ManageAlias` | Alias management (§18.13) is allowed. |
| `StorageAllowed`, `StorageMaxFileSize`, `StorageUsed`, `StorageQuota` | File attachments (§18.11). Sizes in octets. |
| `FolderAllowed`, `FolderMaxCount`, `FolderMaxChildren`, `FolderMaxDepth` | Folders (§18.7). The depth of a top-level folder is 1. |
| `CustomFields` | Custom fields may be added; when false, existing custom fields are read-only. |
| `CreditCardType` | Credit-card items may be created; existing ones stay readable. |
| `ItemHistory` | Previous revisions may be listed and restored. |
| `ItemSharing`, `FolderSharing` | Single items or folders may be shared. |
| `PublicLinkCreationAllowed` | Secure links may be created; existing ones keep working. |
| `CliAllowed`, `SshAgentAllowed`, `AutoTypeAllowed` | Local integrations. |
| `OrganizationPolicies`, `OrganizationActivityLog`, `OrganizationUserReports` | Organisation features (§18.16). |
| `MonitorDarkWeb`, `MonitorMaxCustomEmails`, `MonitorCompromisedPasswords`, `MonitorDeduplication`, `MonitorInactive2FA` | Security-monitor features (§18.14). |

A client MUST NOT offer a feature whose capability is false. It MUST still
display existing data covered by a disabled capability, unless the field
says otherwise.

**Restricted access.** Codes **12100** (the organisation requires a second
factor that the user has not enabled) and **2011** (not allowed) on the
access request mean that the account may not use the password manager.
The client MUST stop and report the condition.

#### 18.3.3 Extra Password

A user can protect password-manager access with an additional password,
verified by SRP (§5.1) against a separate verifier.

* **Enable** (requires a re-authenticated session): `GET /auth/v4/modulus`,
  compute an SRP verifier for the extra password (§16.4.3 step 4), then
  `POST /pass/v1/user/srp` with
  `{"SrpModulusID": "<id>", "SrpVerifier": "<B64>", "SrpSalt": "<B64>"}`.
* **Status:** `GET /pass/v1/user/srp` → `{"HasSRP": B}`.
* **Verify:** `GET /pass/v1/user/srp/info` →
  `{"SRPData": {"Modulus", "ServerEphemeral", "SrpSessionID", "SrpSalt", "Version"}}`.
  Compute the SRP proof (§5.1.3–§5.1.5) for the extra password, then send
  `POST /pass/v1/user/srp/auth` with
  `{"ClientEphemeral", "ClientProof", "SrpSessionID"}` → `{"ServerProof"}`.
  `ServerProof` MUST equal M2. Code **2011** indicates an incorrect extra
  password (retry allowed); code **2026** indicates too many failed attempts
  and triggers forced sign-out.
* **Disable:** verify as above, then `DELETE /pass/v1/user/srp`.

When the extra password is enabled, a newly created session lacks the
password-manager scope. Password-manager requests fail with code **9108**
until the verification above succeeds. On code 9108 the client MUST ask for
the extra password and verify it before retrying.

The extra password is never used for key derivation. The account's key
passphrase (§6.2) still unlocks the user keys.

#### 18.3.4 PIN Lock

A session can carry a Service-enforced lock that requires a short numeric
code after a period of inactivity:

| Request | Body | Response |
|---|---|---|
| `POST /pass/v1/user/session/lock` | `{"LockCode": "<PIN>", "UnlockedSecs": I}` | `{"LockData": {"StorageToken"}}` |
| `DELETE /pass/v1/user/session/lock` | `{"LockCode"}` | `{"LockData": {"StorageToken"}}` |
| `POST /pass/v1/user/session/lock/unlock` | `{"LockCode"}` | `{"LockData": {"StorageToken"}}` |
| `GET /pass/v1/user/session/lock/check` | — | `{"LockInfo": {"Exists": B, "UnlockedSecs": I \| null}}`. While the lock is active, this call also extends the unlocked period. |
| `POST /pass/v1/user/session/lock/force_lock` | — | Locks immediately. |

* The reference PIN is **6 decimal digits**, sent as typed. Its secrecy
  rests on the Service's attempt limit, not on cryptographic strength.
* While the session is locked, password-manager requests fail with HTTP
  **422** and code **300008**. The client MUST then require the PIN.
* After **3** failed unlock attempts, the Service revokes the session, and
  further requests fail with HTTP 401.
* `StorageToken` is a Service-held secret that the client MAY use as key
  material for encrypting its locally persisted session. Because the token is
  released only after a correct PIN, a stolen device cannot decrypt that
  state without it. On unlock (`POST /pass/v1/user/session/lock/unlock`), the
  client MUST verify that the returned `LockData.StorageToken` matches the
  token stored with the persisted session; on a mismatch it MUST force sign-out.
* Unlock answered with HTTP **400** and code 300008 means another client
  removed the lock. The client MUST treat the session as unlocked.
* An organisation MAY impose a maximum lock delay (`ForceLockSeconds`,
  §18.16).

#### 18.3.5 Re-authentication

Destructive or sensitive operations (for example, disabling the extra
password or exporting data) are confirmed locally by one of: the extra
password (§18.3.3), the account password through the `locked` re-authentication
of §17.3.2 (`PUT /core/v4/users/unlock`), or a local offline verifier, which is
out of scope.

### 18.4 Cryptographic Model

#### 18.4.1 Symmetric Primitive

All password-manager symmetric encryption is AES-256-GCM:

* the key is 32 random octets;
* the IV is 12 random octets, freshly drawn for each encryption;
* the authentication tag is 16 octets;
* the serialised ciphertext is IV ‖ ciphertext ‖ tag. In JSON it is B64.

Every encryption carries an **associated-data tag** (UTF-8) that binds the
ciphertext to its purpose. Decryption with any other tag fails.

| Purpose | Associated data |
|---|---|
| Vault content | `vaultcontent` |
| Item content | `itemcontent` |
| Item key (wrapped by a vault, folder or link key) | `itemkey` |
| Folder key (wrapped by a parent folder or vault key) | `AAD_FOLDER_KEY` (§3.1) |
| Folder content | `AAD_FOLDER_CONTENT` |
| Secure-link key (wrapped by an item or vault key) | `linkkey` |
| Share key wrapped for a personal access token | `sharekey` |
| File key (wrapped by an item key) | `filekey` |
| File metadata and chunks, encryption version 1 | `filedata` |
| File metadata, encryption version 2 | `AAD_FILE_METADATA_V2` |
| File chunk, encryption version 2 | `AAD_FILE_DATA_V2`, with `{chunkIndex}` and `{totalChunks}` replaced by decimal integers (§18.11) |
| Access-token audit payload | `AAD_ACTION_PAYLOAD` |

#### 18.4.2 Key Hierarchy

```
user key (OpenPGP) ──encrypts+signs──▶ vault key (rotation r)
                                         ├──AES-GCM "itemkey"────────▶ item key ──"itemcontent"──▶ item content
                                         └──AES-GCM folder-key tag──▶ folder key ──▶ sub-folder keys …
                                                                          └──"itemkey"──▶ item key
item key ──"filekey"──▶ file key ──▶ file metadata, file chunks
item key ──"linkkey"──▶ secure-link key ──"itemkey"──▶ item key   (§18.12)
```

The user key and address keys are the OpenPGP keys of §6.3. They protect
only share keys, invitation keys and access-token keys. Everything else is
symmetric.

#### 18.4.3 Share Keys

**Creating a vault.** Draw a vault key *K*. Encrypt the vault content
(§18.5.1) with *K* and tag `vaultcontent`. Encrypt *K* as binary OpenPGP data
to the **primary user key** and sign it with the same key (binary output,
then B64). Send `POST /pass/v1/vault`:

```json
{ "AddressID": "<owner address>", "ContentFormatVersion": 1,
  "Content": "<B64 AES-GCM>", "EncryptedVaultKey": "<B64 OpenPGP message>" }
```

→ `{"Share": Share}`. The vault key starts at rotation 0. Vault content MUST
NOT be empty.

**Listing share keys.** `GET /pass/v1/share/{shareID}/key?Page=0` →
`{"ShareKeys": {"Keys": [{"KeyRotation", "Key", "UserKeyID", "CreateTime"}], "Total"}}`.
The list is not paginated in practice.

**Opening a user share key.** `Key` is the B64 binary OpenPGP message.
Decrypt it with the user keys, and require a valid signature by the user
keys. A key whose signature does not verify MUST be rejected. A share can be
opened only if the user holds the user key named by `UserKeyID` on the
latest rotation. Otherwise the share is **inactive** (typical after a
password reset, §17.5.2), and the client MUST skip it without error.

**Opening a group share key.** When the share has a `GroupID`, its keys
are encrypted to the group's address key. The Service forwards them to each
member's address keys by proxy re-encryption (§17.12.4). The member:

1. decrypts with its own address keys for `AddressID`, accepting messages
   transformed by forwarding;
2. requires a valid signature by the **group's public keys**, looked up
   by the group email (§16.6.12, `InternalOnly=1`).

The group record (`GET /core/v4/groups/{groupID}`, or listed via
`GET /core/v4/groups` and `GET /core/v4/groups/{groupID}/members`, §D.9)
supplies the group email and the group address keys. A member that can unlock
the group address key
itself does so either through the organisation key (administrators), or
through its primary user key with the required signature context
`account.key-token.address` (§17.6.3). If a group share cannot be opened, the
client SHOULD refresh the user's addresses and keys once, and retry; a newly
added member may have just received the needed address key.

**Opening share content.** For a vault share, decrypt `Content` with the
vault key whose rotation equals `ContentKeyRotation`, using tag
`vaultcontent`. Item shares carry no content.

**Updating a vault.** `PUT /pass/v1/vault/{shareID}` with
`{"ContentFormatVersion": 1, "Content": "<B64>", "KeyRotation": <latest>}` →
`{"Share"}`. The content is encrypted with the latest vault key.

#### 18.4.4 Folder Keys

**Creating.** Draw a folder key *F*. Encrypt the folder content (§18.5.2)
with *F* (tag `AAD_FOLDER_CONTENT`). Encrypt *F* with the parent folder key, or
with the latest vault key for a top-level folder (tag `AAD_FOLDER_KEY`).

**Opening.** Decrypt `FolderKey` with the parent key: the parent folder's
key if `ParentFolderID` is set, otherwise the vault key of rotation
`KeyRotation`. Then decrypt `Content` with *F*. A parent MUST be opened
before its children. A client that receives several folders at once MUST
order them so that parents come first.

**Moving** a folder re-wraps only the moved folder's key under the new
parent. Its sub-folders and items are wrapped by the folder key itself,
which does not change.

#### 18.4.5 Item Keys and Content

**Creating.** Draw an item key *I*. Encrypt the item content (§18.5.3) with
*I* (tag `itemcontent`). Wrap *I* with the folder key of the target folder,
or with the latest vault key for items at the vault root (tag `itemkey`).
The B64 content MUST NOT exceed **53 248** characters (about 40 KiB of
ciphertext). Larger content MUST be rejected locally.

**Opening an item of a vault share.** If `FolderID` is set, unwrap
`ItemKey` with that folder's key. Otherwise unwrap it with the vault key of
rotation `KeyRotation`. Then decrypt `Content`.

**Opening an item of an item share.** The share key of rotation
`KeyRotation` **is** the item key. `ItemKey` is absent.

**Updating.** Fetch the latest item key first:
`GET /pass/v1/share/{shareID}/item/{itemID}/key/latest` →
`{"Key": {"KeyRotation", "Key"}}`. The key is wrapped as above. For item
shares, use the latest share key. Encrypt the new content with it.

**All rotations.** `GET /pass/v1/share/{shareID}/item/{itemID}/key` →
`{"Keys": {"Keys": [{"KeyRotation", "Key"}], "Total"}}` lists every wrapped
rotation of the item key, as needed for moves and invitations.

The rotation of the decrypted key MUST equal the item revision's
`KeyRotation`. Otherwise the item MUST be treated as undecryptable.

#### 18.4.6 Key Rotation

The Service can request that a vault key be rotated. The schema defines
`POST /pass/v1/share/{shareID}/key`:

```json
{ "CurrentKeyRotation": <r>,
  "VaultKey": "<B64: new key encrypted and signed with the primary user key>",
  "ItemKeys": [ { "ItemID", "ItemKey": "<B64: item key wrapped with the new vault key>" } ],
  "VaultKeyForShares": [ { "ShareID", "AddressID", "EncryptedKeyForAddress": "<B64>" } ],
  "ItemKeysForShares": [ { "ShareID", "AddressID", "EncryptedKeyForAddress": "<B64>" } ] }
```

`VaultKeyForShares` gives the new key encrypted to every other member's
address key and signed with the rotator's address key. `ItemKeysForShares`
does the same for the item key of each item share. On success
`POST /pass/v1/share/{shareID}/key` returns
`{"Code": 1000, "ShareKey": {"KeyRotation", "Key", "UserKeyID", "CreateTime"}}`.
Code **300005** means the
payload is incomplete. Keys distributed this way appear to each recipient as
**pending share keys**: `GET /pass/v1/share/{shareID}/key/pending` →
`{"PendingShareKeys": {"Pending": [{"PendingShareKeyID", "AddressID", "RotatorAddressID", "KeyRotation", "EncryptedKey"}]}}`.
The recipient decrypts each with its address key and verifies the signature
of `RotatorAddressID`'s keys. It then promotes the keys with
`POST /pass/v1/share/{shareID}/key/pending` and
`{"Keys": [{"KeyRotation", "EncryptedKey"}]}` → `{"ShareKeys": {...}}`. The
schema does not state what the promoted keys are encrypted to. By analogy
with invitation acceptance (§18.9.4), they SHOULD be encrypted to and signed
with the primary user key.

The reference web client does not initiate rotations. It consumes every
rotation listed by the share-key endpoint.

### 18.5 Content Formats

Vault, folder, item and file-metadata plaintexts are Protocol Buffers
version 3 binary messages. A writer SHOULD preserve unknown fields when it
re-encodes an item. The tables give each field's number, type and meaning.

#### 18.5.1 Vault Content (format version 1)

| # | Type | Meaning |
|---|---|---|
| 1 | string | Name |
| 2 | string | Description |
| 3 | message | Display preferences: field 1 icon (enum: 0 unspecified, 1 custom, 2–31 predefined icons 1–30); field 2 colour (enum: 0 unspecified, 1 custom, 2–11 predefined colours 1–10). |

The default vault created at first sync (§18.10.1) is named `Personal`, with
description `Personal vault`.

#### 18.5.2 Folder Content (format version 1)

| # | Type | Meaning |
|---|---|---|
| 1 | string | Name |

#### 18.5.3 Item Content (format version 8)

**Item** (top level):

| # | Type | Meaning |
|---|---|---|
| 1 | Metadata | Name, note and identifier |
| 2 | Content | Type-specific data |
| 3 | PlatformSpecific | Platform data |
| 4 | repeated ExtraField | Custom fields |

**Metadata:** 1 name (string), 2 note (string), 3 item identifier (string;
8 random lower-case hex characters, assigned at creation and never changed).

**Content** is a one-of. There is no case 1, so that an empty message is
never a valid default:

| # | Item type | Message |
|---|---|---|
| 2 | Note | empty |
| 3 | Login | Login |
| 4 | Alias | empty (the alias data lives in the alias service, §18.13) |
| 5 | Credit card | CreditCard |
| 6 | Identity | Identity |
| 7 | SSH key | SshKey |
| 8 | Wi-Fi | Wifi |
| 9 | Custom | Custom |

**Login:**

| # | Type | Meaning |
|---|---|---|
| 1 | string | Email |
| 2 | string | Password |
| 3 | repeated string | URLs (legacy; see below) |
| 4 | string | TOTP URI (`otpauth://…`) or bare secret |
| 5 | repeated Passkey | Passkeys |
| 6 | string | Username |
| 7 | repeated AutofillUrl | URLs with matching modes |

`AutofillUrl`: 1 URL (string), 2 mode (enum: 0 default, 1 exact, 2 never,
3 starts-with, 4 pattern, 5 regular expression, 6 exact path). Field 7 is
authoritative. For compatibility with older readers, writers MUST also put
the URLs of mode 0 (default) into field 3, and only those. Readers MUST
ignore field 3 when field 7 is non-empty, and otherwise treat every field-3
URL as mode 0.

`Passkey`: 1 key ID (string), 2 content (bytes; the authenticator's
credential record), 3 domain, 4 relying-party ID, 5 relying-party name,
6 user name, 7 user display name, 8 user ID (bytes), 9 creation time
(uint32, Unix seconds), 10 note, 11 credential ID (bytes), 12 user handle
(bytes), 13 creation data (message: 1 OS name, 2 OS version, 3 device name,
4 application version).

**CreditCard:** 1 cardholder name, 2 card type (enum: 0 unspecified,
1 other, 2 Visa, 3 Mastercard, 4 American Express), 3 number, 4 verification
number, 5 expiration date (`YYYY-MM`, month always two digits), 6 PIN.

**Identity:** strings 1 full name, 2 email, 3 phone number, 4 first name,
5 middle name, 6 last name, 7 birthdate, 8 gender, 10 organisation,
11 street address, 12 ZIP or postal code, 13 city, 14 state or province,
15 country or region, 16 floor, 17 county, 19 social-security number,
20 passport number, 21 licence number, 22 website, 23 X handle, 24 second
phone number, 25 LinkedIn, 26 Reddit, 27 Facebook, 28 Yahoo, 29 Instagram,
31 company, 32 job title, 33 personal website, 34 work phone number, 35 work
email. Repeated ExtraField: 9 personal, 18 address, 30 contact and 36 work
details. 37: repeated CustomSection.

**SshKey:** 1 private key (string, OpenSSH format), 2 public key (string),
3 repeated CustomSection.

**Wifi:** 1 SSID, 2 password, 3 security (enum: 0 unspecified, 1 WPA,
2 WPA2, 3 WPA3, 4 WEP), 4 repeated CustomSection.

**Custom:** 1 repeated CustomSection.

**CustomSection:** 1 section name (string), 2 repeated ExtraField.

**ExtraField:** 1 field name (string), then a one-of: 2 TOTP (message:
1 URI), 3 text (message: 1 content), 4 hidden (message: 1 content),
5 timestamp (message: 1 `google.protobuf.Timestamp`; the reference client
stores a calendar date as midnight UTC).

**PlatformSpecific:** 1 Android data (message: 1 repeated allowed app,
each with 1 package name, 2 repeated signing-certificate hashes, 3 app name).

#### 18.5.4 File Metadata

| # | Type | Meaning |
|---|---|---|
| 1 | string | File name |
| 2 | string | MIME type |

#### 18.5.5 Access-Token Audit Payload

A one-of with case 1 = agent action (message: 1 reason, 2 vault name,
3 item name, 4 folder name; all strings). Unknown cases MUST be shown as
unknown actions.

#### 18.5.6 Format Versions

Requests carry `ContentFormatVersion`: **1** for vaults and folders and
**8** for items. A reader MUST accept item content of lower versions. It
SHOULD NOT rewrite an item whose version is higher than it understands.

### 18.6 Shares and Vaults

#### 18.6.1 Share Object

| Field | Meaning |
|---|---|
| `ShareID`, `VaultID` | |
| `AddressID` | The address through which the user holds the share (and, for group shares, the member address). |
| `TargetType`, `TargetID` | 1 vault, 2 item (3 folder in invitations). `TargetID` is the vault or item ID. |
| `Owner`, `Primary` | The user owns the vault; `Primary` is legacy. |
| `ShareRoleID` | `"1"` manager, `"2"` write, `"3"` read. |
| `Permission` | Service-computed permission bitmask; informative. |
| `Shared`, `TargetMembers`, `TargetMaxMembers`, `PendingInvites`, `NewUserInvitesReady` | Sharing state. |
| `CanAutoFill` | Whether items of this share may be used for autofill (false for shares that duplicate access the user already has through another share). |
| `Flags` | 1 = hidden, 2 = sensitive content hidden (read-only members cannot reveal passwords and similar secrets). |
| `GroupID` | Non-null for a group share. |
| `ExpireTime` | Nullable. Access ends at this time. |
| `Content`, `ContentKeyRotation`, `ContentFormatVersion` | Vault shares only (§18.4.3). |
| `CreateTime` | |

**Roles.** *Read* members can view items. *Write* members can also create,
update, move, trash and delete items and folders. *Managers* can also
invite, change roles, remove members and edit the vault. Only the owner can
delete the vault or transfer ownership.

#### 18.6.2 Endpoints

| Method & path | Body | Response / meaning |
|---|---|---|
| `GET /pass/v1/share` | — | `{"Shares": [Share], "Total", "LastToken"}` |
| `GET /pass/v1/share/{id}[?EventToken=]` | — | `{"Share"}`. `EventToken` echoes the token of a change event (§18.10.2). |
| `DELETE /pass/v1/share/{id}` | — | Leave a share. |
| `GET /pass/v1/share/{id}/key?Page=0` | — | Share keys (§18.4.3). |
| `PUT /pass/v1/share/hide` | `{"SharesToHide"?: [...], "SharesToUnhide"?: [...]}` | `{"Shares": [Share], "Total", "LastToken"}`. Hidden vaults are not shown or used for autofill by default. |
| `PUT /pass/v1/share/{id}/hide`, `…/unhide` | — | `{"Share"}` |
| `POST /pass/v1/vault` | §18.4.3 | `{"Share"}` |
| `PUT /pass/v1/vault/{shareID}` | §18.4.3 | `{"Share"}` |
| `DELETE /pass/v1/vault/{shareID}` | — | Deletes the vault and all its content (owner only). |
| `PUT /pass/v1/vault/{shareID}/owner` | `{"NewOwnerShareID"}` | Transfers ownership to a member who holds a manager share. |
| `PUT /pass/v1/vault/{shareID}/primary` | — | Legacy primary-vault marker. |
| `PUT /pass/v1/user/default_share/{shareID}` | — | Default vault for new items created outside a vault context (for example, aliases synchronised from the alias service). |
| `GET /pass/v1/vault/share/{vaultID}` | — | `{"Share": Share \| null}`: the user's share for a vault. |
| `GET /pass/v1/vault/usage/{shareID}` | — | `{"VaultFileStorageInfo": {"VaultID", "TotalSize", "LargestFiles": [{"ItemID", "TotalSize"}]}}` |
| `GET /pass/v1/share/{id}/user` | — | Members of a vault: `{"Shares": [{"ShareID", "UserName", "UserEmail", "Owner", "TargetType", "TargetID", "Permission", "ShareRoleID", "ExpireTime", "CreateTime", "IsGroupShare"}], "Total", "LastToken"}` |
| `GET /pass/v1/share/{id}/user/item/{itemID}` | — | Members with access to one item (same shape). |
| `GET /pass/v1/share/{id}/user/{memberShareID}` | — | `{"Share": member}` |
| `PUT /pass/v1/share/{id}/user/{memberShareID}` | `{"ShareRoleID"?, "ExpireTime"?}` | Change a member's role or expiry. |
| `DELETE /pass/v1/share/{id}/user/{memberShareID}` | — | Remove a member. |

**Duplicate access.** A user can reach the same target through several
shares (for example, directly and through a group). The client SHOULD show
only one share per (`VaultID`, `TargetType`, `TargetID`), selected as
follows:

1. A non-group share on which the user is the vault owner always wins.
2. Otherwise the higher role wins (manager > write > read).
3. On equal roles, a non-group share beats a group share. Between shares
   of the same kind, the older one (lower `CreateTime`) wins.

An item share is shown only if there is no vault share for the same vault,
or if its role is higher than that vault share's role. When hidden shares
are filtered out, every share of a vault that has at least one hidden share
is excluded.

### 18.7 Folders

**FolderData:** `VaultID`, `FolderID`, `ParentFolderID` (null at the top
level), `KeyRotation`, `FolderKey`, `ContentFormatVersion` and `Content`
(§18.4.4).

| Method & path | Body | Response |
|---|---|---|
| `GET /pass/v1/share/{id}/folder[?Since=&PageSize=]` | — | `{"Folders": {"Folders": [FolderData], "Total", "LastToken"}}` |
| `GET /pass/v1/share/{id}/folder/{folderID}` | — | `{"Folder": FolderData}` |
| `POST /pass/v1/share/{id}/folder` | `{"ParentFolderID"?, "ContentFormatVersion": 1, "Content", "KeyRotation", "FolderKey"}` | `{"Folder"}` |
| `PUT /pass/v1/share/{id}/folder/{folderID}` | `{"Content": {"ContentFormatVersion", "Content", "KeyRotation"} \| null}` | `{"Folder"}` |
| `PUT /pass/v1/share/{id}/folder/{folderID}/move` | `{"ParentFolderID": <id or null>, "FolderKeys": [{"KeyRotation", "FolderKey"}]}` | `{"Folder"}` |
| `DELETE /pass/v1/share/{id}/folder` | `{"FolderIDs": [...]}` | Deletes the folders with all sub-folders and items. |
| `PUT /pass/v1/share/{id}/item/folder` | `{"FolderID": <id or null>, "Items": [{"ItemID", "ItemKeys": [{"KeyRotation", "Key"}]}]}` | `{"Items": [item summary]}` (§18.8.1). Moves items into a folder (null = vault root), with every rotation of each item key re-wrapped under the destination key. |

`KeyRotation` in a folder request names the vault-key rotation of the
wrapping chain. Limits on folder count, children and depth come from the
plan (§18.3.2). A deleted folder is reported by the Service without its
descendants. The client MUST remove the descendants locally as well.

### 18.8 Items

#### 18.8.1 Item Revision Object

| Field | Meaning |
|---|---|
| `ItemID`, `Revision` | `Revision` increases with every change. |
| `ContentFormatVersion`, `Content`, `KeyRotation`, `ItemKey` | §18.4.5. |
| `State` | 1 active, 2 trashed. |
| `Flags` | Bitmask, Appendix C.38. |
| `FolderID` | Nullable. |
| `Pinned`, `PinTime` | Per-user pin. |
| `ShareCount` | Number of shares that give access to this item. |
| `AliasEmail`, `AliasOwner` | For alias items: the alias address, and whether this user may manage it. |
| `CreateTime`, `ModifyTime`, `LastUseTime`, `RevisionTime` | Unix seconds. |

**Item summary** (returned by folder-move, trash and untrash operations):
`{"ItemID", "Revision", "State", "Flags", "FolderID"?: S|null, "ModifyTime", "RevisionTime"}`.

#### 18.8.2 Endpoints

| Method & path | Body | Response / meaning |
|---|---|---|
| `GET /pass/v1/share/{id}/item[?Since=&PageSize=&OnlyAlias=]` | — | `{"Items": {"RevisionsData": [ItemRevision], "Total", "LastToken"}}`. The latest revision of every item. |
| `GET /pass/v1/share/{id}/item/{itemID}` | — | `{"Item"}` |
| `POST /pass/v1/share/{id}/item` | `{"KeyRotation", "ContentFormatVersion": 8, "Content", "ItemKey", "FolderID"?}` | `{"Item"}` |
| `PUT /pass/v1/share/{id}/item/{itemID}` | `{"KeyRotation", "LastRevision", "Content", "ContentFormatVersion"}` | `{"Item"}`. `LastRevision` is the revision the edit was based on. |
| `PUT /pass/v1/share/{id}/item/share` | `{"ShareID": <destination>, "Items": [{"ItemID", "DestinationFolderID"?, "ItemKeys": [{"KeyRotation", "Key"}]}]}` | `{"Items": [ItemRevision]}`. Moves items to another vault. Every rotation of each item key is re-wrapped under the destination vault's latest key or under the destination folder's key. |
| `POST /pass/v1/share/{id}/item/trash` | `{"Items": [{"ItemID", "Revision"}]}` | `{"Items": [item summary]}` |
| `POST /pass/v1/share/{id}/item/untrash` | same | `{"Items": [item summary]}` |
| `DELETE /pass/v1/share/{id}/item` | `{"Items": [{"ItemID", "Revision"}], "SkipTrash"?}` | Permanently deletes trashed items. With `SkipTrash` = true, active items too. |
| `GET /pass/v1/share/{id}/item/{itemID}/revision?PageSize=&Since=` | — | `{"Revisions": {"RevisionsData": [...], "Total", "LastToken"}}`: the history, newest first. |
| `DELETE /pass/v1/share/{id}/item/{itemID}/revisions` | — | `{"Item"}`: deletes the history and keeps the latest revision. |
| `POST` / `DELETE /pass/v1/share/{id}/item/{itemID}/pin` | — | `{"Item"}` |
| `PUT /pass/v1/share/{id}/item/{itemID}/flags` | `{"SkipHealthCheck"?, "SkipWeakPasswordCheck"?, "SkipCompromisedPasswordCheck"?, "SkipReusedPasswordCheck"?, "Skip2FACheck"?}` (null = unchanged) | `{"Item"}` |
| `PUT /pass/v1/share/{id}/item/{itemID}/lastuse` | `{"LastUseTime"?}` (default: server time) | `{"Revision": ItemRevision}` |
| `PUT /pass/v1/share/{id}/item/read` | `{"ItemTimes": [{"ItemID", "Timestamp"}]}` (≤ 100 entries) | Records when items were viewed (for activity logs). |
| `POST /pass/v1/share/{id}/item/import/batch` | `{"Items": [{"Item": ItemCreateRequest, "AliasEmail"?, "Trashed"?, "CreateTime"?, "ModifyTime"?}]}` (≤ 100; reference client chunks at 50) | `{"Revisions": {"RevisionsData": [ItemRevision], "Total", "LastToken"}}` |

**Restoring a revision** is an ordinary update whose content is the old
revision's decrypted content, re-encrypted with the latest item key.

**Trash semantics.** Trashed items keep their keys and content. Deleting
from the trash is irreversible. Emptying the trash deletes every trashed
item, grouped by share, in batches of at most 100.

### 18.9 Sharing and Invitations

#### 18.9.1 Invitation Keys

An invitation carries the target keys (every rotation) encrypted to the
invitee:

* **Vault invitation** (`TargetType` 1): every vault-key rotation.
* **Item invitation** (`TargetType` 2): every rotation of the item key.
  From a vault share, the keys come from §18.4.5 "all rotations", unwrapped.
  From an item share, they are its share keys.

Each key is encrypted as binary OpenPGP data to the invitee's primary
**address** public key, and signed with the inviter's primary address key
for the share's `AddressID`. The signature carries the critical signature
context `CTX_INVITE_EXISTING_USER` (§3.1). The invitee's public keys are
fetched with `GET /core/v4/keys/all?Email=<invitee>&InternalOnly=1`
(§16.6.12). Codes 33102 and 33103 mean the invitee is not a Service user, in
which case a new-user invitation applies (§18.9.3).

#### 18.9.2 Inviting Existing Users

`POST /pass/v1/share/{id}/invite/batch` with `{"Invites": [Invite]}` (the
reference client sends at most 10 per request), or
`POST /pass/v1/share/{id}/invite` with one Invite:

```json
{ "Keys": [ { "KeyRotation": 0, "Key": "<B64>" } ],
  "Email": "<invitee>", "TargetType": 1 | 2 | 3, "ShareRoleID": "1" | "2" | "3",
  "ItemID": "<for item invitations>", "FolderID": "<for folder invitations>",
  "SourceNewUserInviteID": "<when promoting, §18.9.3>",
  "Data": "<optional B64 message encrypted with the target key>",
  "ExpirationTime": <optional>, "HideSensitiveContent": <optional; read role only> }
```

`POST /pass/v1/share/{id}/invite/check_address` with `{"Emails": [...]}`
(≤ 10) returns `{"Code": 1000, "Emails": [S]}` — the subset of addresses that
may be invited under the organisation's sharing policy.

#### 18.9.3 Inviting New Users

For an invitee without an account, no public key exists yet. The inviter
sends `POST /pass/v1/share/{id}/invite/new_user/batch` with
`{"NewUserInvites": [...]}`, or `…/invite/new_user` with one entry:

```json
{ "Email": "<invitee>", "TargetType": 1, "ShareRoleID": "3",
  "Signature": "<B64 detached signature>", "ItemID"?, "FolderID"?, "Data"?,
  "ExpirationTime"?, "HideSensitiveContent"? }
```

`Signature` is a binary detached signature, made with the inviter's primary
address key for the share's `AddressID` and carrying the critical context
`CTX_INVITE_NEW_USER`. It covers the octets of the string
`<invitee email>|<B64(latest share key)>`. It lets the eventual invitee
verify that the inviter invited exactly this address to this key.

New-user invitations have `State` 1 (waiting for the invitee to register)
or 2 (registered, ready). Once ready, a manager promotes the invitation by
encrypting every share-key rotation to the new user's address key (§18.9.1)
and sending `POST /pass/v1/share/{id}/invite/new_user/{newUserInviteID}/keys`
with `{"Keys": [...]}`. Clients learn about ready invitations through
`WaitingNewUserInvites` (§18.3.2), `NewUserInvitesReady` on the share, and
the `SharesWithInvitesToCreate` event (§18.10.2).

#### 18.9.4 Receiving Invitations

`GET /pass/v1/invite` → `{"Invites": [InviteData]}`:

| Field | Meaning |
|---|---|
| `InviteToken` | Identifies the invitation in the accept and reject requests. |
| `InviterEmail`, `InvitedEmail`, `InvitedAddressID` | |
| `TargetType`, `TargetID` | |
| `Keys` | Encrypted share keys (§18.9.1). |
| `VaultData` | Vault invitations: `{"Content", "ContentKeyRotation", "ContentFormatVersion", "MemberCount", "ItemCount"}`. |
| `Data` | Optional encrypted message. |
| `FromNewUser` | The invitation was promoted from a new-user invitation. |
| `RemindersSent`, `CreateTime` | |

**Previewing a vault invitation.** Decrypt the key of rotation
`ContentKeyRotation` with the invited address key. Require the inviter's
signature, verified with the inviter's internal public keys and the
required context `CTX_INVITE_EXISTING_USER`. Then decrypt `VaultData.Content`
(tag `vaultcontent`).

**Accepting.** Decrypt and verify every key as above. Re-encrypt each one
to the **primary user key** and sign it with the same key (no context).
Then send `POST /pass/v1/invite/{InviteToken}` with
`{"Keys": [{"KeyRotation", "Key"}]}` → `{"Share"}`. A signature failure MUST
abort acceptance.

**Rejecting:** `DELETE /pass/v1/invite/{InviteToken}`.

**Group invitations.** `GET /pass/v1/invite/group` →
`{"Invites": {"Invites": [...], "Total", "LastID"}}`. Each entry carries the
fields of `InviteData` (omitting `FromNewUser`, with non-optional `VaultData`)
plus `InviteID`, `InvitedGroupID`, `InviterUserID` and `IsGroupOwner`; its keys
are encrypted to the group address. An accepting user unlocks the group
address key (through the organisation key if `IsGroupOwner` is false,
otherwise through its own primary user key with the required context
`account.key-token.address`). It decrypts and verifies the invitation keys
with that group key, re-encrypts and signs them **with the group key**, and
sends `POST /pass/v1/invite/group/{InviteToken}` with `{"Keys"}` →
`{"Code": 1000}` (unlike user-invite acceptance, no `Share` object is
returned). Rejecting is `DELETE /pass/v1/invite/group/{InviteToken}`.

#### 18.9.5 Managing Invitations

| Method & path | Meaning |
|---|---|
| `GET /pass/v1/share/{id}/invite` | `{"Invites": [{"InviteID", "InvitedEmail", "InviterEmail", "ShareRoleID", "TargetType", "TargetID", "RemindersSent", "CreateTime", "ModifyTime"}], "NewUserInvites": [{"NewUserInviteID", "State", "TargetType", "TargetID", "ShareRoleID", "InvitedEmail", "InviterEmail", "Signature", "CreateTime", "ModifyTime"}]}` |
| `POST /pass/v1/share/{id}/invite/{inviteID}/reminder` | Resend the notification email. |
| `DELETE /pass/v1/share/{id}/invite/{inviteID}` | Revoke an invitation. |
| `DELETE /pass/v1/share/{id}/invite/new_user/{newUserInviteID}` | Revoke a new-user invitation. |
| `GET /pass/v1/share/{id}/invite/recommended_emails?PlanPageSize=&PlanSince=&StartsWith=` | `{"Recommendation": {"RecommendedEmails", "PlanInternalName", "GroupDisplayName", "PlanRecommendedEmails", "PlanRecommendedEmailsNextToken"}}` |
| `GET /pass/v1/share/{id}/invite/recommended_emails/suggested?Contains=` | `{"Suggested": [{"Email", "AddressID", "IsGroup"}]}` |
| `GET /pass/v1/share/{id}/invite/recommended_emails/organization?PlanPageSize=&PlanSince=&Contains=` | `{"Recommendation": {"GroupDisplayName", "NextToken", "Entries": [{"Email", "AlreadyHasAccess"}]}}` |

### 18.10 Synchronisation

#### 18.10.1 Initial Synchronisation

A client MUST perform these steps in order. That way no change that happens
during the sync is lost.

1. `GET /pass/v1/user/sync_event` → `{"EventID"}`. Keep it as the cursor.
2. Fetch the access state (§18.3.2) and, for business plans, the
   organisation settings (§18.16).
3. List all shares (§18.6.2), fetch their keys, and open each one
   (§18.4.3). Skip inactive shares and tell the user.
4. If the user owns no active, writable vault and the organisation policy
   allows vault creation (`VaultCreateMode` ≠ 1), create the default vault
   (§18.5.1).
5. For every active share, list all folders and then all items. Open
   folders parents-first, then items.
6. List invitations (§18.9.4), including group invitations if the user
   belongs to groups.
7. Fetch the breach summary (§18.14).

#### 18.10.2 User Change Log

`GET /pass/v1/user/sync_event/{EventID}` → `{"Events": {...}}`:

| Field | Meaning / client action |
|---|---|
| `LastEventID` | The new cursor. |
| `FullRefresh` | Redo §18.10.1 entirely. |
| `SharesCreated` | `[{"ShareID", "EventToken"}]`: fetch the share, open it, then fetch all its folders and items. Discard any stale local data for that share first. |
| `SharesUpdated` | Re-fetch and re-open each share. |
| `SharesDeleted` | Remove each share, its folders, items and keys. |
| `FoldersUpdated` | `[{"ShareID", "FolderID", "EventToken"}]`: fetch each folder (created, renamed or moved), and open them parents-first. |
| `FoldersDeleted` | Remove each folder and its descendants. |
| `ItemsUpdated` | `[{"ShareID", "ItemID", "EventToken"}]`: fetch and open each item. |
| `ItemsDeleted` | Remove each item. |
| `AliasNoteChanged` | Re-fetch the alias details of each item (§18.13). |
| `InvitesChanged`, `GroupInvitesChanged` | Non-null: re-list invitations. |
| `PendingAliasToCreateChanged` | Non-null: re-read the alias-sync state (§18.13.5). |
| `BreachUpdate` | Non-null: re-fetch the breach summary. |
| `OrganizationInfoChanged` | Non-null: re-fetch the organisation settings and apply `ForceLockSeconds`. |
| `SharesWithInvitesToCreate` | Shares with new-user invitations ready for promotion (§18.9.3). |
| `RefreshUser` | Re-fetch the access state. |
| `EventsPending` | More events follow; poll again at once with `LastEventID`. |

**Processing rules.**

* Apply created shares first, then updated folders, then all other
  changes. Opening an item requires its folder key, which requires the vault
  key.
* Fetches happen in batches (10 per batch in the reference client).
* An object that no longer exists (codes 300004 or 2501), or that cannot
  be decrypted, is skipped without blocking the cursor.
* If any other fetch fails, the client MUST NOT advance the cursor. The
  same events are then retried on the next poll.
* If a created share cannot be opened, refresh the user's addresses and
  keys once and retry (§18.4.3).

The reference client polls the change log periodically and after its own
writes. It does not subscribe to the change-notification channel of
§17.3.4.

#### 18.10.3 Per-Share Change Log (Legacy)

Older clients poll each share separately:
`GET /pass/v1/share/{id}/event` → `{"EventID"}`, then
`GET /pass/v1/share/{id}/event/{EventID}` →
`{"Events": {"UpdatedShare", "UpdatedItems": [ItemRevision], "DeletedItemIDs": [...], "AliasNoteChangedItemsIDs": [...], "LastUseItems": [{"ItemID", "LastUseTime"}], "NewKeyRotation", "LatestEventID", "EventsPending", "FullRefresh"}}`.
`NewKeyRotation` non-null means the share keys must be re-fetched before
the updated items are opened. New clients SHOULD use §18.10.2.

### 18.11 File Attachments

Files are stored encrypted in chunks and linked to items. A file belongs to
the revisions between the one where it was added and the one where it was
removed.

**Upload.**

1. Draw a file key *L*. Encode the file metadata (§18.5.4) and encrypt it with
   *L*. For encryption version 2 (current) the tag is `AAD_FILE_METADATA_V2`;
   for version 1 it is `filedata`.
2. Split the plaintext into chunks of **4 MiB** (the last one may be
   shorter). *n* is the number of chunks.
3. `POST /pass/v1/file` with
   `{"Metadata": "<B64>", "ChunkCount": n, "EncryptionVersion": 2}` →
   `{"File": {"FileID"}}`. The file is now **pending**.
4. For each chunk *i* = 0 … *n*−1: encrypt it with *L*. Version 2 uses
   `AAD_FILE_DATA_V2` with `{chunkIndex}` = *i* and `{totalChunks}` = *n*;
   version 1 uses `filedata`. Send `POST /pass/v1/file/{FileID}/chunk` as
   `multipart/form-data` with the parts `ChunkIndex` (decimal) and
   `ChunkData` (the binary ciphertext).
5. Link the pending files to an item revision:
   `POST /pass/v1/share/{id}/item/{itemID}/link_files` with
   `{"ItemRevision": <latest revision>, "FilesToAdd": [{"FileID", "FileKey": "<B64: L wrapped with the latest item key, tag filekey>"}], "FilesToRemove": [<FileID>, ...]}`
   → `{"Item"}`. At most **10** files are added and **100** removed per
   request. Linking creates a new item revision.

Metadata of a pending file can be replaced with
`PUT /pass/v1/file/{FileID}/metadata` and `{"Metadata": "<B64>"}` →
`{"Code": 1000, "File": {"FileID"}}`. Metadata of a linked file is replaced
with `PUT /pass/v1/share/{id}/item/{itemID}/file/{fileID}/metadata` and
`{"Metadata": "<B64>"}` (re-encrypted with the same file key) →
`{"Code": 1000, "File": File}`.

**Listing.** `GET /pass/v1/share/{id}/item/{itemID}/files[?Since=]` lists the
current files. `…/revisions/files` lists files of every revision. Both return
`{"Files": {"Files": [File], "Total", "LastID"}}` (cursor: `LastID`).

**File:** `FileID`, `Size`, `Metadata`, `FileKey`, `ItemKeyRotation`,
`Chunks` (`[{"ChunkID", "Index", "Size"}]`), `EncryptionVersion`,
`RevisionAdded`, `RevisionRemoved` (null while present), `PersistentFileUID`
(stable across restores), `CreateTime` and `ModifyTime`.

**Download.** Unwrap `FileKey` with the item key of rotation
`ItemKeyRotation`, then decrypt `Metadata`. Fetch each chunk in `Index`
order with
`GET /pass/v1/share/{id}/item/{itemID}/file/{fileID}/chunk/{ChunkID}`
(clients MAY send `Content-Type: application/octet-stream`; binary response).
Decrypt each chunk with its index and the total chunk count, and concatenate
the results.

**Restore** files from older revisions: re-wrap each file key with the
latest item key, then send
`POST /pass/v1/share/{id}/item/{itemID}/file/restore` with
`{"FilesToRestore": [{"FileID", "FileKey"}], "ItemKeyRotation"}` (≤ 50) →
`{"Result": {"Item", "Files"}}`. For a single file, send
`POST …/file/{fileID}/restore` with `{"FileKey", "ItemKeyRotation"}` →
`{"Result": {"Item", "File"}}`.

Item flag 8 is set while the item has files, and flag 16 once it has had
any. Upload size and quota are limited by the plan (§18.3.2).

### 18.12 Secure Links

A secure link gives anonymous, read-only access to one item. The decryption
key travels in the URL fragment, so the Service never receives it.

**Creating.**

1. Obtain the latest item key *I* (§18.4.5).
2. Draw a link key *S*. Encrypt *I* with *S* (tag `itemkey`) →
   `EncryptedItemKey`. Encrypt *S* with *I* (tag `linkkey`) →
   `EncryptedLinkKey`.
3. `POST /pass/v1/share/{id}/item/{itemID}/public_link`:

```json
{ "Revision": <latest>, "ExpirationTime": <duration in seconds, 3600 … 2592000>,
  "MaxReadCount": <optional>, "EncryptedItemKey": "<B64>", "EncryptedLinkKey": "<B64>",
  "LinkKeyShareKeyRotation": <item key rotation>, "LinkKeyEncryptedWithItemKey": true }
```

   → `{"PublicLink": {"Url", "PublicLinkID", "ExpirationTime"}}`.
4. The shareable link is `<Url>#<B64URL-NP(S)>`.

Older links have `LinkKeyEncryptedWithItemKey` = false. For those,
`EncryptedLinkKey` is wrapped with the **vault key** of rotation
`LinkKeyShareKeyRotation` instead of the item key.

**Managing.** `GET /pass/v1/public_link` →
`{"PublicLinks": [{"LinkID", "ReadCount", "MaxReadCount", "ExpirationTime", "ShareID", "ItemID", "LinkURL", "EncryptedLinkKey", "LinkKeyShareKeyRotation", "Active", "LinkKeyEncryptedWithItemKey", "Flags"}]}`.
The owner can rebuild a full link by unwrapping `EncryptedLinkKey`.
`DELETE /pass/v1/public_link/{LinkID}` removes one link;
`DELETE /pass/v1/public_link/inactive` removes all expired and exhausted
links. `Flags` bits: 1 = link key wrapped with the item key, 2 = the link's
author is a business customer.

**Opening** (*anonymous*). The token is the last path segment of the link
URL, and *S* is the B64URL decoding of the fragment.

1. `GET /pass/v1/public_link/content/{token}` →
   `{"PublicLinkContent": {"Contents", "ItemKey", "FilesToken", "ContentFormatVersion", "ReadCount", "MaxReadCount", "ExpirationTime", "LinkKeyEncryptedWithItemKey", "Flags"}}`.
   `ReadCount` is the number of times the content has been read.
2. Decrypt `ItemKey` with *S* (tag `itemkey`), then `Contents` with the item
   key (tag `itemcontent`).
3. If `FilesToken` is set: `GET /pass/v1/public_link/files/{FilesToken}` →
   `{"Files": {"Files": [File], "Total", "LastID"?}}`. For each file, unwrap
   `FileKey` with the item key (tag `filekey`) and decrypt `Metadata`. Fetch
   the chunks with
   `GET /pass/v1/public_link/files/{FilesToken}/{FileID}/{ChunkID}`
   (`Content-Type: application/octet-stream`).

A link is unavailable once it has expired, or once `ReadCount` has reached
`MaxReadCount`.

### 18.13 Aliases

Aliases are forwarding addresses run by the Service's alias service. An
alias is represented by an item of type alias, whose `AliasEmail` holds the
address. Alias settings live in the alias service, not in the item content.

#### 18.13.1 Creating Aliases

1. `GET /pass/v1/share/{id}/alias/options` →
   `{"Options": {"Suffixes": [{"Suffix", "SignedSuffix", "IsCustom", "IsPremium", "Domain"}], "Mailboxes": [{"ID", "Email"}], "CanCreateAlias"}}`.
   Signed suffixes are valid for **10 minutes**. `IsCustom` marks the user's
   own domains, and `IsPremium` marks domains reserved for paid plans.
2. Build an alias item (§18.5.3, content case 4; the name and note go in
   the metadata). Encrypt it as in §18.4.5.
3. `POST /pass/v1/share/{id}/alias/custom` with
   `{"Prefix": "<local part prefix>", "SignedSuffix": "<from options>", "MailboxIDs": [I], "AliasName"?, "Item": ItemCreateRequest}`
   → `{"Item"}`. The resulting address is prefix ‖ suffix.

To create a login and its alias together, send
`POST /pass/v1/share/{id}/item/with_alias` with
`{"Alias": <custom alias request>, "Item": <login ItemCreateRequest>}` →
`{"Bundle": {"Alias", "Item"}}`. `POST …/alias/random` with an
ItemCreateRequest creates an alias with a Service-chosen address and returns
`{"Code": 1000, "Item": ItemRevision}`.

#### 18.13.2 Alias Details and Contacts

| Method & path | Body | Response / meaning |
|---|---|---|
| `GET /pass/v1/share/{id}/alias/{itemID}` | — | `{"Alias": {"Email", "Modify", "Mailboxes", "AvailableMailboxes", "Note", "Name", "DisplayName", "Stats": {"ForwardedEmails", "RepliedEmails", "BlockedEmails"}, "ContactCount"}}`. Statistics cover the last 14 days. |
| `POST /pass/v1/share/{id}/alias/bulk/get` | `{"ItemIDs": [...]}` (≤ 100) | `{"Aliases": [...]}` |
| `PUT /pass/v1/share/{id}/alias/{itemID}/status` | `{"Enable": B}` | `{"Item"}`. Disabled aliases carry item flag 4. |
| `POST /pass/v1/share/{id}/alias/{itemID}/mailbox` | `{"MailboxIDs": [I]}` | `{"Item": details}` |
| `PUT /pass/v1/share/{id}/alias/{itemID}/name` | `{"Name"}` | Sender name used when replying through the alias. |
| `PUT /pass/v1/share/{id}/alias/{itemID}/note` | `{"Note"}` | Note stored in the alias service (distinct from the encrypted item note). |
| `GET /pass/v1/share/{id}/alias/{itemID}/contact[?Since=<LastID>]` | — | `{"Contacts": [{"ID", "Name", "Blocked", "ReverseAlias", "Email", "CreateTime", "RepliedEmails", "ForwardedEmails", "BlockedEmails"}], "Total", "LastID"}`. `LastID` is an integer; **`LastID = 0`** (not `null`) terminates pagination. |
| `POST /pass/v1/share/{id}/alias/{itemID}/contact` | `{"Email", "Name"?}` | `{"Contact": {"ID", "Name"?, "Blocked", "ReverseAlias", "Email", "CreateTime"}}` (without stats fields). `ReverseAlias` is the address to write to, so that mail reaches the contact as coming from the alias. |
| `GET` / `DELETE /pass/v1/share/{id}/alias/{itemID}/contact/{contactID}` | — | `GET` returns `{"Contact": ...}` (including stats fields); `DELETE` removes the contact. |
| `PUT /pass/v1/share/{id}/alias/{itemID}/contact/{contactID}/blocked` | `{"Blocked": B}` | `{"Contact"}` (without stats fields) |

#### 18.13.3 Mailboxes

A mailbox is a real address that receives alias mail.

| Method & path | Body | Response / meaning |
|---|---|---|
| `GET /pass/v1/user/alias/mailbox` | — | `{"Mailboxes": [{"MailboxID", "Email", "PendingEmail", "Verified", "IsDefault", "AliasCount", "CanBeEdited"}]}` |
| `POST /pass/v1/user/alias/mailbox` | `{"Email"}` | `{"Mailbox"}`; a verification code is sent to the address. |
| `POST /pass/v1/user/alias/mailbox/{id}/verify` | `{"Code"}` | `{"Mailbox"}` |
| `GET /pass/v1/user/alias/mailbox/{id}/verify` | — | `{"Mailbox"}`; resends the code. |
| `PUT /pass/v1/user/alias/mailbox/{id}/email` | `{"Email"}` | `{"Mailbox"}`; starts an email change (pending until verified). |
| `DELETE /pass/v1/user/alias/mailbox/{id}/email` | — | Cancels a pending change. |
| `DELETE /pass/v1/user/alias/mailbox/{id}` | `{"TransferMailboxID"?}` | Deletes the mailbox, optionally moving its aliases. |
| `PUT /pass/v1/user/alias/settings/default_mailbox_id` | `{"DefaultMailboxID"}` | `{"Settings"}` |

#### 18.13.4 Domains and Settings

* `GET /pass/v1/user/alias/domain` →
  `{"Domains": [{"Domain", "IsCustom", "IsPremium", "MXVerified", "IsDefault"}]}`.
* `GET /pass/v1/user/alias/settings` → `{"Settings": {"DefaultAliasDomain", "DefaultMailboxID"}}`.
  `PUT …/settings/default_alias_domain` takes `{"DefaultAliasDomain": S | null}`
  (`null` clears it) → `{"Settings": {"DefaultAliasDomain", "DefaultMailboxID"}}`.
* **Custom domains.** `GET /pass/v1/user/alias/custom_domain[?LastID=]` →
  `{"CustomDomains": {"Domains": [{"ID", "Domain", "VerificationRecord", "OwnershipVerified", "MxVerified", "DkimVerified", "SpfVerified", "DmarcVerified", "AliasCount", "CreateTime"}], "LastID", "Total"}}`.
  The cursor MAY be non-null on the last page, so iteration stops once
  `Total` domains have been read. `POST …/custom_domain` with `{"Domain"}`
  creates a domain → `{"CustomDomain": CustomDomain}`. `POST …/custom_domain/{id}`
  re-runs DNS verification →
  `{"CustomDomainValidation": {"OwnershipVerified", "MxVerified", "MxErrors", "SpfVerified", "SpfErrors", "DkimVerified", "DkimErrors", "DmarcVerified", "DmarcErrors", "VerificationErrors"}}`.
  `GET …/custom_domain/{id}` → `{"CustomDomain": CustomDomain}` and
  `DELETE …/custom_domain/{id}` are also available.
* **Domain settings.** `GET …/custom_domain/{id}/settings` →
  `{"Settings": {"ID", "CatchAll", "Mailboxes", "DefaultDisplayName", "RandomPrefixGeneration"}}`.
  The setters all return `{"Settings": ...}` and take:
  `PUT …/settings/catch_all` with `{"CatchAll"}`,
  `…/settings/mailboxes` with `{"MailboxIDs"}`, `…/settings/name` with
  `{"Name": S | null}`, and `…/settings/random_prefix` with
  `{"RandomPrefixGeneration"}`.
* `GET /pass/v1/user/alias/count` → `{"AliasCount": {"Total"}}`.

#### 18.13.5 Synchronising Aliases Created Elsewhere

Aliases created directly in the alias service have no item until they are
synchronised:

* `GET /pass/v1/alias_sync/status` → `{"SyncStatus": {"Enabled", "PendingAliasCount"}}`.
* `POST /pass/v1/alias_sync/sync` with `{"DefaultShareID"?}` enables
  synchronisation into the given vault.
* `GET /pass/v1/alias_sync/pending[?Since=]` →
  `{"PendingAliases": {"Aliases": [{"PendingAliasID", "AliasEmail", "AliasNote"}], "Total", "LastToken"}}`.
* For each pending alias, the client builds and encrypts an alias item
  (name = the alias email; note = `AliasNote` or empty — the reference web
  client leaves the encrypted item note empty and reads the note from the alias
  service) and sends `POST /pass/v1/alias_sync/share/{shareID}/create` with
  `{"Items": [{"PendingAliasID", "Item": ItemCreateRequest}]}` (≤ 100) →
  `{"Revisions": {"RevisionsData": [ItemRevision], "Total", "LastToken"}}`.
* `GET /pass/v1/user/alias/missing` → `{"MissingAlias": [{"Email", "Note"}]}`
  lists aliases that have lost their item.

### 18.14 Security Monitor

#### 18.14.1 Breach Alerts

| Method & path | Body | Response / meaning |
|---|---|---|
| `GET /pass/v1/breach` | — | `{"Breaches": {"EmailsCount", "DomainsPeek": [{"Domain", "BreachTime"}], "Addresses": [{"AddressID", "Email", "Flags", "BreachCounter", "LastBreachTime"}], "CustomEmails": [CustomEmail], "HasCustomDomains"}}`. Address and custom-email `Flags` bit 1 = monitoring disabled. |
| `GET /pass/v1/breach/address/{addressID}/breaches` | — | `{"Breaches": BreachList}` |
| `PUT /pass/v1/breach/address/{addressID}/monitor` | `{"Monitor": B}` | |
| `POST /pass/v1/breach/address/{addressID}/resolved` | — | Marks all of the address's breaches resolved. |
| `GET /pass/v1/breach/custom_email` | — | `{"Emails": {"CustomEmails": [CustomEmail]}}` |
| `POST /pass/v1/breach/custom_email` | `{"Email"}` | `{"Email": CustomEmail}`; a verification code is sent. |
| `PUT /pass/v1/breach/custom_email/{id}/verify` | `{"Code"}` | `{"Email"}` |
| `POST /pass/v1/breach/custom_email/{id}/resend_verification` | — | |
| `PUT /pass/v1/breach/custom_email/{id}/monitor` | `{"Monitor": B}` | `{"Email"}` |
| `PUT /pass/v1/breach/custom_email/{id}/resolved` | — | `{"Email"}` |
| `PUT /pass/v1/breach/custom_email/{id}/breaches/{breachID}/resolve` | — | |
| `GET /pass/v1/breach/custom_email/{id}/breaches` | — | `{"Breaches": BreachList}` |
| `DELETE /pass/v1/breach/custom_email/{id}` | — | |
| `GET /pass/v1/share/{id}/alias/{itemID}/breaches` | — | `{"Breaches": BreachList}` |
| `POST /pass/v1/share/{id}/alias/{itemID}/breaches/resolved` | — | |
| `POST /pass/v1/share/{id}/alias/{itemID}/breaches/{breachID}/resolve` | — | |
| `PUT /pass/v1/user/monitor` | `{"<PROP_MONITOR_HOSTED>"?: B, "Aliases"?: B}` | `{"Monitor"}` |

**CustomEmail:** `CustomEmailID`, `Email`, `Verified`, `BreachCounter`,
`Flags`, `LastCheckTime`, `LastBreachTime`.

**BreachList:** `{"IsEligible", "Count", "Breaches": [Breach], "Samples": [Sample]}`.
Users without dark-web monitoring receive only `Samples` (ID, email, state,
severity, name, creation time and source).

**Breach:** `ID`, `Email` (as it appeared in the breach), `ResolvedState`
(1 unread, 2 read, 3 resolved), `Severity` (0.0–1.0: below 0.33 low, below
0.67 medium, otherwise high), `Name`, `CreatedAt` and `PublishedAt` (ISO
8601), `Source` (`{"IsAggregated", "Domain", "Category": {"Code", "Name"}, "Country": {"Code", "Name", "FlagEmoji"}}`),
`Size`, `ExposedData` (`[{"Code", "Name", "Values"?}]`), `PasswordLastChars`,
`Actions` (`[{"Code", "Name", "Desc", "Urls"}]`; codes include `stay_alert`,
`password_exposed`, `password_source`, `passwords_all`, `2fa` and `aliases`)
and `BreachedCombos` (`[{"ID", "Domain", "Username", "PasswordLastChars"}]`).

Item flag 2 marks items whose login email appears in a breach.

#### 18.14.2 Compromised-Password Check

The client checks stored passwords against a corpus of known-leaked
passwords without revealing them (k-anonymity). The requests go to
`CREDENTIAL_CHECK_BASE_URL` (§3.1) without credentials:

1. *H* = upper-case hex SHA-1 of the UTF-8 password. *P* = *H*[0..6),
   *T* = *H*[6..40).
2. `GET <base>/split/sha1/<P[0..2)>/<P[2..4)>/<P[4..6)>/<P>.gz` with header
   `Add-Padding: true` and, if known, `If-None-Match` with the previous ETag.
3. 304: unchanged. 404: no entry with this prefix. 200: a gzip-compressed
   text body of one entry per line, `<suffix>[:<count>]`.
4. The password is compromised if the upper-cased suffix set contains *T*.
5. `GET <base>/split/sha1/last_change` returns a decimal timestamp of the last
   corpus change. A client MAY use it to skip re-checking unchanged buckets.

Only the 6-character prefix leaves the device.

#### 18.14.3 Local Health Checks

Weak, reused and second-factor-less passwords are detected locally. A user
can exclude an item from all checks or from individual ones with the item
flags of §18.8.2. Business clients report aggregate counts to the
organisation with `POST /pass/v1/organization/report/client_data` and
`{"ReusedPasswords", "Inactive2FA", "ExcludedItems", "WeakPasswords", "CompromisedPasswords"?: I}`.
No item data is sent.

### 18.15 Personal Access Tokens

Personal access tokens (PATs) let non-interactive clients read selected
vaults. The token key is a symmetric key that only the user and the token
holder know.

1. Draw a 32-octet token key *A*. Encrypt *A* as binary OpenPGP data to the
   primary user key and sign it with that key.
2. `POST /account/v4/personal-access-token` with
   `{"Name", "Products": ["<PAT_PRODUCT>"], "PersonalAccessTokenKey": "<B64>", "ExpireTime": <Unix seconds>, "Flags": {"<PROP_PAT_AGENT_FLAG>": true} | null}`
   → `{"PersonalAccessToken": {"PersonalAccessTokenID", "Name", "PersonalAccessTokenKey", "ExpireTime", "CreateTime", "ModifyTime", "TokenMask", "Token", "Flags"}}`.
   `Token` is returned only at creation. The agent flag marks tokens used by
   automated agents, whose actions are audited.
3. The credential handed to the token holder is
   `<Token>::<B64URL-NP(A)>`. The Service never sees *A* in clear.
4. **Grant vault access:** wrap every rotation of the vault key with *A*
   (tag `sharekey`), then send
   `POST /pass/v1/personal-access-token/{patID}/access` with
   `{"ShareID": <user's share>, "TargetType": 1, "ShareRoleID": "3", "Keys": [{"KeyRotation", "Key"}]}`
   → `{"Access": {"ShareID"}}`. Item grants use `TargetType` 2 and
   `TargetID`.
5. `GET /pass/v1/personal-access-token/{patID}/access[?Since=&PageSize=]` →
   `{"Shares": [{"ShareID", "VaultID", "TargetID", "TargetType", "ShareRoleID", "ExpireTime", "CreateTime", "ParentShareID"}], "LastToken"}`.
   `DELETE …/access/{ShareID}` revokes one grant; the `ShareID` here is the
   token-scoped share from the list, not the user's own share.
6. `GET /account/v4/personal-access-token?IncludeExpired=1&Product=<PAT_PRODUCT>`
   → `{"Code": 1000, "PersonalAccessTokens": {"PersonalAccessTokens": [PersonalAccessToken], "Total": I, "LastToken": S | null}}`
   (note the double-nested `PersonalAccessTokens` key; `TokenMask` is an
   integer). `DELETE /account/v4/personal-access-token/{patID}` deletes one.

**Audit records.** Token holders record their actions with
`POST /pass/v1/pat/monitor` and
`{"Records": [{"VaultID", "ObjectID"?, "Action", "Payload"}]}`. `Action` is an
event code (Appendix C.43), and `Payload` is the B64 AES-GCM encryption under
*A* (tag `AAD_ACTION_PAYLOAD`) of an audit payload (§18.5.5). The owner reads
them with `GET /pass/v1/pat/monitor/{patID}?PageSize=100[&Since=]` →
`{"Actions": {"Records": [{"PatMonitorRecordID", "VaultID", "ObjectID", "Action", "Payload", "ActionTime"}], "NextSince"}}`,
after unwrapping *A* from `PersonalAccessTokenKey` with the user keys (a
valid signature is required). A page shorter than `PageSize` is the last
one, even if `NextSince` is non-null.

### 18.16 Organisation Policies

`GET /pass/v1/organization` → `{"Organization": {"CanUpdate", "Settings": {...}}}`:

| Setting | Values |
|---|---|
| `ShareMode` | 0 unrestricted, 1 only inside the organisation |
| `ShareAcceptMode` | Same values; who may accept invitations from outside |
| `ItemShareMode`, `PublicLinkMode` | 0 disabled, 1 allowed |
| `ExportMode` | 0 unrestricted, 1 administrators only |
| `VaultCreateMode` | 0 allowed, 1 administrators only, 2 administrators only, plus the personal vault |
| `AliasCreateMode` | 0 all members, 1 nobody |
| `CanStoreTotp`, `CanStorePasskey` | 0 allowed, 1 disabled |
| `ForceLockSeconds` | Maximum PIN-lock delay (§18.3.4); 0 = not enforced |
| `PasswordPolicy` | `{"RandomPasswordAllowed", "RandomPasswordMinLength", "RandomPasswordMaxLength", "RandomPasswordMustIncludeNumbers", "RandomPasswordMustIncludeSymbols", "RandomPasswordMustIncludeUppercase", "MemorablePasswordAllowed", "MemorablePasswordMinWords", "MemorablePasswordMaxWords", "MemorablePasswordMustCapitalize", "MemorablePasswordMustIncludeNumbers"}`. For the `Must…` fields, true requires the property, false forbids it, and null leaves it to the user. |

Clients MUST enforce these policies locally. The Service MAY additionally
enforce the policies it can observe (for example, sharing and vault
creation).

| Method & path | Body | Response / Notes |
|---|---|---|
| `PUT /pass/v1/organization/settings` | any subset of the settings above, except `PasswordPolicy` | Administrators. Returns `{"Organization": {"CanUpdate": bool, "Settings": ...}}`. |
| `PUT /pass/v1/organization/settings/password_policy` | `PasswordPolicy` | Administrators. Returns `{"Organization": {"CanUpdate": bool, "Settings": ...}}`. |
| `GET /pass/v1/organization/report[?Page=&PageSize=]` | — | `{"Report": {"MemberReports": [{"PrimaryEmail", "CustomEmailBreachCount": {"BreachEmailCount", "TotalBreachCount"}, "AddressBreachCount": {"BreachEmailCount", "TotalBreachCount"}, "ItemsReport": {"OwnedVaultCount", "OwnedItemCount", "AccessibleItemCount", "AccessibleVaultCount"}, "MonitorReport": {"UserID", "OrganizationID", "ReusedPasswords", "Inactive2FA", "ExcludedItems", "WeakPasswords", "ReportTime", "ClientVersion"}\|null, "LastActivityTime"}], "TotalMemberCount"}}` |
| `GET /pass/v1/organization/report/user_shares` | — | `{"Report": ...}`: per-member sharing usage report. |
| `GET /pass/v1/organization/urlpause[?Since=]` | — | `{"Entries": {"Entries": [{"EntryID", "Url", "Values", "CreateTime"}], "Total", "LastID"}}` |
| `POST /pass/v1/organization/urlpause` | `{"Url", "Values"}` | `{"Entry"}` |
| `PUT` / `DELETE /pass/v1/organization/urlpause/{id}` | top-level `Values` fields directly (`{"AutofillEnabled", ...}`) / — | |

URL-pause `Values`:
`{"AutofillEnabled", "Autofill2faEnabled", "AutofillAutosuggestEnabled", "AutosaveEnabled", "PasskeysEnabled"}`.
These organisation-wide switches disable local autofill features on matching
sites.

### 18.17 Notifications, Cross-Profile Calls and Static Assets

* **In-app notifications.** `GET /pass/v1/notification[?CountryCode=<ISO>]` →
  `{"Notifications": {"Notifications": [{"ID", "NotificationKey", "StartTime", "EndTime", "State", "Priority", "Content": {"ImageUrl", "DisplayType", "Title", "Message", "Theme", "Cta": {"Text", "Type": "internal_navigation"|"external_link", "Ref"}, "PromoContents": {"StartMinimized": bool, "ClosePromoText", "MinimizedPromoText", "LightThemeContents": {"BackgroundImageUrl", "ContentImageUrl", "ClosePromoTextColor"}, "DarkThemeContents": {"BackgroundImageUrl", "ContentImageUrl", "ClosePromoTextColor"}} | null}}], "Total", "LastID"}}`.
  `State`: 0 unread, 1 read, 2 dismissed. `DisplayType`: 0 banner, 1 modal,
  2 promotion. `PUT /pass/v1/notification/{id}` with `{"State"}`.
  `PUT /pass/v1/user/inapp_notifications_disabled` with
  `{"InAppNotificationsDisabled": B}`. A client MUST show only notifications
  inside [`StartTime`, `EndTime`), and MUST open `external_link` targets only
  over `https`.
* **Coupons.** `POST /pass/v1/user/coupon/redeem` with `{"Coupon"}`.
* **Cross-profile endpoints used by the Vault Client:**
  * `GET /feature/v2/frontend` (§16.6.13; browser extensions pass `browserFamily` and `webExtensionId`);
  * `GET /core/v4/images/logo?Domain=<domain>&Size=32&Mode=light&MaxScaleUpFactor=4` (§16.6.11) for item favicons;
  * `POST` / `DELETE /core/v4/settings/highsecurity` (§17.4.2) from the security monitor;
  * `GET /core/v4/groups`, `GET /core/v4/groups/{id}`, `GET /core/v4/groups/{id}/members` (§D.9) for group shares;
  * `GET /payments/v5/methods` (§17.24.7) for business trial payment checks;
  * `GET /account/organization/events/pass`, `…/pass/event-types`, `…/export/pass` (§D.13) for organisation activity logs.
* **Unauthenticated static assets and client updates (OPTIONAL, under `PASS_STATIC_BASE_URL`, §3.1):**
  * `GET <base>/pass/agent-data/agent-instructions.md` (web fallback `/assets/agent-instructions.md`): Markdown instructions for automated agents using personal access tokens (§18.15).
  * `GET <base>/PassDesktop/{platform}/{arch}/version.json` → `{"Releases": [{"Version", "RolloutPercentage", "CategoryName": "Stable"|"Beta"|"EarlyAccess", "File"?: [{"Url"}]}]}` and `GET <base>/PassDesktop/{platform}/{arch}[/beta]/RELEASES.json` (macOS auto-update feed): desktop application update manifests.
  * `GET <base>/pass/popular-services/services.json` → `[{"title", "urls"}]`: extension onboarding service list.
  * *Extension autofill / passkey assets (out of scope per §18.1):* `HEAD`/`GET <base>/pass/auto-detection/public_suffix_list.dat`, `HEAD`/`GET <base>/pass/auto-detection/rules.json`, `HEAD`/`GET <base>/pass/model-registry/model-registry.json`, `GET <base>/pass/model-artifacts/{modelId}/model-artifact.zip`, and W3C Related Origin Requests `GET https://{rpId}/.well-known/webauthn` → `{"origins": [S]}`.

### 18.18 Error Summary

| Code | HTTP | Meaning / behaviour |
|---|---|---|
| 2001 | 422 | Invalid value. |
| 2011 | 422 | Not allowed (on `/user/access`: password manager unavailable for this account; on `/user/srp/auth`: incorrect extra password, retry allowed). |
| 2026 | 422 | SRP failure / too many failed extra-password attempts; treat the session as invalid and force sign-out. |
| 2501 | 422 | Object or share does not exist; drop it locally. |
| 8002 | 422 / 401 | With 422: wrong password. With 401: session invalid; mark inactive immediately without refreshing. |
| 9108 | — | Extra password required (§18.3.3). |
| 10021 | 422 | Invalid cookies during cookie-auth upgrade; treat the session as inactive. |
| 12100 | 422 | Organisation requires a second factor (on the access request). |
| 300001 | 422 | Not the latest key rotation; refresh share keys and retry. |
| 300002 | 422 | Not the latest revision; re-fetch and retry. |
| 300003 | 422 | Invalid signature. |
| 300004 | 422 | Share disabled; drop it locally. |
| 300005 | 422 | Key-rotation payload incomplete. |
| 300006 | 422 | Missing keys. |
| 300007 | 422 | Plan resource limit exceeded (vaults, aliases, TOTP, folders, storage). |
| 300008 | 422 / 400 | Session locked (§18.3.4); with 400 on unlock, the lock was removed elsewhere. |

## 19. Calendar Client Profile

This section specifies the complete behaviour of a **Calendar Client**. A
Calendar Client is an API client that owns, shares, reads and writes
end-to-end encrypted calendars on the Service. It sends and answers
invitations, schedules reminders, imports and exports iCalendar data,
publishes calendars through links, subscribes to external feeds, joins
holiday calendars, and publishes booking pages. The read-only mobile profile
(§15.5, §15.6) is a strict subset of this section. Where the two differ, this
section governs a Calendar Client, and §15 remains valid for clients that
implement only that subset.

The profile reuses the transport (§4), sessions (§5), key unlocking (§6),
recipient send preferences (§13.12, §16.10.5), package construction (§13.13,
§16.10.6), the direct-send endpoint (§15.6.15), email canonicalisation
(§15.4.10) and the canonical-address endpoint (§17.8).

### 19.1 Overview and Scope

| Area | Purpose | § |
|---|---|---|
| Data model | Calendars, members, settings, keys, passphrases, events, alarms. | 19.3 |
| Endpoints | Complete endpoint reference for the calendar domain. | 19.4 |
| Calendar lifecycle | Creating, configuring, hiding, leaving and deleting calendars. | 19.5 |
| Calendar keys | Generation, set-up, unlocking, reactivation and reset. | 19.6 |
| Event parts | Splitting an event into signed, encrypted and clear parts. | 19.7 |
| Event cryptography | Session keys, part encryption, signature verification, comment encryption. | 19.8 |
| Reading events | Window queries, UID queries, materialisation, recurrence expansion. | 19.9 |
| Writing events | The batched synchronisation endpoint. | 19.10 |
| Editing semantics | Sequence, DTSTAMP, recurring-event scopes, deletion. | 19.11 |
| Alarms | Notification triggers, defaults and the alarm schedule. | 19.12 |
| Organizer invitations | Sending, updating and cancelling invitations. | 19.13 |
| Attendee invitations | Parsing, accepting, updating and replying. | 19.14 |
| Sharing | Sharing a calendar with other Service users. | 19.15 |
| Public links | Read-only iCalendar feeds of a calendar. | 19.16 |
| Subscriptions | Calendars mirrored from an external iCalendar URL. | 19.17 |
| Holiday calendars | Joining operator-managed calendars from a directory. | 19.18 |
| Availability | Busy-time lookups for other users. | 19.19 |
| Import / export | iCalendar file import and export. | 19.20, 19.21 |
| Booking pages | Publicly bookable time slots. | 19.22 |
| Video conferencing | Conference links attached to events. | 19.23 |
| Change logs | Per-calendar and calendar-domain change feeds. | 19.24 |
| Time zones | Supported zones and VTIMEZONE retrieval. | 19.25 |

**Relationship to SRP.** No operation in this section performs an SRP
exchange of its own. Every request uses a session that was established by
the login of §5.1–§5.4, and follows the refresh rules of §4.7. Deleting an
owned calendar (§19.5.6) and removing a member (§19.15.4) are
password-confirmed operations: the Service MAY answer them with a scope
error, in which case the client MUST re-authenticate with SRP to obtain the
`password` scope (§17.3.2) and retry. Leaving a holiday calendar through its
dedicated endpoint (§19.18) does not need password confirmation.

**Key material.** Calendar data is protected by **calendar keys** (§19.6).
Each calendar key is locked with a **calendar passphrase**, and the
passphrase is encrypted to the Address key of every member. Event content is
encrypted with per-event session keys that are wrapped to the calendar key or,
for invitations between Service users that have not yet been answered, to an
Address key. Invitation mail, replies and comments use the Address key ring
of the acting address.

### 19.2 Additional Terminology

| Term | Meaning |
|---|---|
| **Calendar** | A container of events. Every calendar has a type (§19.3.1). |
| **Member** | A user's membership of a calendar. A member links a calendar to one Address of that user and carries the user's private view of the calendar (name, colour, visibility). |
| **Owner** | The user whose address created the calendar. The owner's email is the calendar's `Owner.Email`. |
| **Owned calendar** | A calendar whose owner email equals the email of the user's own member. |
| **Shared calendar** | A personal calendar that the user can access as a member but does not own. |
| **Calendar key** | An OpenPGP key that belongs to a calendar. Exactly one active key is primary. |
| **Calendar passphrase** | A random secret that locks the calendar keys. Each member holds an encrypted copy. |
| **Passphrase session key** | The OpenPGP session key of a member's encrypted passphrase. It is re-wrapped to new members when the calendar is shared (§19.15). |
| **Part** | One iCalendar fragment of an event, stored with a protection type (Appendix C.8). |
| **Shared session key** | The session key of the parts that every participant can read. |
| **Calendar session key** | The session key of the encrypted part that is private to one calendar. |
| **Series** | A recurring event: an event with an `RRULE`. |
| **Occurrence** | One instance of a series, produced by recurrence expansion (§19.9.6). |
| **Single edit** | A separate event with the same `UID` as a series and a `RECURRENCE-ID`. It overrides one occurrence. |
| **Orphan single edit** | A single edit whose series is not in the calendar. It is handled as a non-recurring event. |
| **Personal single edit** | A single edit that exists only in the organizer's calendar and was not sent to attendees. |
| **Internal invitation** | An invitation in which organizer and attendee are both Service users. The Service links their events through a shared event ID. |
| **Shared event ID** | The Service identifier common to all copies (organizer and attendees) of one event. |
| **Linked event** | An event created in a calendar from an existing shared event ID, without uploading its shared parts again. |
| **Attendee token** | A 40-hex-digit identifier of an attendee within one event (§19.7.5). |
| **Placeholder event** | An event without attendees that a client creates first, so that it can learn the shared event ID and shared session key before it sends invitations (§19.13.2). |
| **Breaking change** | A change of the start, the end or the recurrence rule of an event. |
| **Public link** | A URL that serves a calendar as an iCalendar feed to anyone who has it (§19.16). |
| **Booking page** | A public page from which anyone can book one of the owner's time slots (§19.22). |

### 19.3 Data Model

All times are Unix seconds unless stated otherwise. Booleans are IntBool
(§2) unless stated otherwise.

#### 19.3.1 Calendar Types and Taxonomy

| `Type` | Name | Writable | Notes |
|---|---|---|---|
| 0 | Personal | Depends on permissions | Owned or shared. |
| 1 | Subscribed | Never | Mirrors an external iCalendar URL (§19.17). |
| 2 | Holidays | Never | Operator-managed calendar from the holiday directory (§19.18). |

A client MUST treat any other type as **unknown**. It MUST NOT write to an
unknown calendar and SHOULD NOT display its events as editable.

Classification of one calendar:

1. Type 1 → *subscribed*.
2. Type 0 → *owned personal* if `Owner.Email` equals `Members[0].Email`;
   otherwise *shared*.
3. Type 2 → *holidays*.
4. Otherwise → *unknown*.

When calendars are presented in a list, the RECOMMENDED order is: owned
personal, subscribed, holidays, shared, unknown. Within each group, order by
ascending member `Priority`.

#### 19.3.2 Calendar Object

A calendar as returned by the list and get endpoints:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | Calendar ID. |
| `Type` | I | §19.3.1. |
| `Owner` | Object | `{"Email": S}`: the email of the owner's member. |
| `Members` | []Member | In list responses, only the **current user's** member(s). The first entry is the member that the client acts through. |

The **visual properties** of a calendar (`Name`, `Description`, `Color`,
`Display`, `Email`, `Flags`, `Permissions`, `Priority`) are those of
`Members[0]`. They are per member: two members of one calendar MAY give it
different names and colours.

**Member**:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | Member ID. |
| `CalendarID` | S | |
| `AddressID` | S | The member's address. Only meaningful for the current user's own members. |
| `Email` | S | The member's address email. |
| `Name` | S | ≤ 100 characters. |
| `Description` | S | ≤ 255 characters. |
| `Color` | S | `#RRGGBB`. Compared case-insensitively. |
| `Display` | I | 0 = hidden, 1 = visible. |
| `Flags` | I | Member status bits (§19.3.3). |
| `Permissions` | I | Permission bits (§19.3.4). |
| `Priority` | I | Ordering hint, ascending. |

A member's address is found by comparing the member `Email` with the emails
of the user's addresses. Clients MUST NOT assume that `AddressID` alone is
enough when the member list comes from another user.

#### 19.3.3 Member Status Flags

| Bit | Value | Name | Meaning |
|---|---|---|---|
| 0 | 1 | Active | The calendar is usable. |
| 1 | 2 | Update passphrase | The member has inactive keys that it can reactivate (§19.6.4). |
| 2 | 4 | Reset needed | The member can no longer decrypt the passphrase and the calendar keys must be reset (§19.6.5). |
| 3 | 8 | Incomplete set-up | The calendar was created but its keys were never set up (§19.6.2). |
| 4 | 16 | Lost access | The member lost access to the passphrase. |
| 5 | 32 | Self-disabled | Disabled because the member's own address was disabled. |
| 6 | 64 | Super-owner-disabled | Disabled by the owner (for example when the owner's address was disabled). |

Derived states:

* **Disabled**: bit 5 or bit 6 is set. A disabled calendar MUST be treated
  as read-only. Its events MAY be deleted.
* **Needs user action**: bit 1 or bit 2 is set.
* **Probably active**: `Flags` is absent (a calendar just received through
  a change log), or bit 0 is set and the calendar is not disabled.

When the list endpoint is called with `ReturnFlags=0`, member flags are
omitted. A client that needs them MUST read the calendar bootstrap
(§19.3.7), which always carries the member flags.

#### 19.3.4 Permissions

`Permissions` is a bit set:

| Value | Name |
|---|---|
| 1 | Super-owner |
| 2 | Owner |
| 4 | Admin |
| 8 | Read member list |
| 16 | Write |
| 32 | Read |
| 64 | Availability (busy time only) |

Presets used when sharing:

| Preset | Value | Bits |
|---|---|---|
| Owns | 127 | all |
| Edit | 112 | Write + Read + Availability |
| Full view | 96 | Read + Availability |
| Limited | 64 | Availability |

* A calendar is **writable** if it is personal and has the Write bit.
* Key reactivation (§19.6.4) uses the member that has the Admin bit.
* A member with only Availability cannot read event content.

#### 19.3.5 Calendar Settings

One settings object per calendar:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `CalendarID` | S | |
| `DefaultEventDuration` | I | Minutes. Default 30. |
| `DefaultPartDayNotifications` | []Notification | Applied to timed events that use defaults (§19.12). |
| `DefaultFullDayNotifications` | []Notification | Applied to all-day events that use defaults. |
| `MakesUserBusy` | I | 1 = events of this calendar count as busy in availability lookups (§19.19); 0 = they do not. |

Each default list holds at most 5 entries. **Notification** is
`{"Type": I, "Trigger": S}` with types from Appendix C.11 and a trigger as
in §19.12.1.

#### 19.3.6 Calendar User Settings

Account-wide calendar preferences (`GET /calendar/v1/user-settings`, `PUT /calendar/v1/user-settings`):

| Field | Type | Default | Notes |
|---|---|---|---|
| `DefaultCalendarID` | S or null | null | Must be an owned, active, personal calendar. Subscribed calendars MUST NOT be default. |
| `WeekLength` | I | 7 | 5 or 7. |
| `DisplayWeekNumber` | I | 1 | |
| `AutoDetectPrimaryTimezone` | I | 1 | |
| `PrimaryTimezone` | S | `UTC` | IANA zone. Used when a time zone must be guessed (§19.20). |
| `DisplaySecondaryTimezone` | I | 0 | |
| `SecondaryTimezone` | S or null | null | |
| `ViewPreference` | I | 1 | Appendix C.48. |
| `InviteLocale` | S or null | null | Locale for the text of outgoing invitation mail. null = the user's interface locale. |
| `AutoImportInvite` | I | 0 | 1 = the Service adds received invitations to the default calendar automatically. |
| `AutoAddConferenceLink` | Object or I | — | `{"Provider": I or null, "DisplayNotification": I}` on read; a provider code (Appendix C.57) on write. |

A `PUT` carries only the fields to change. The response is
`{"Code":1000,"CalendarUserSettings":{…}}`.

#### 19.3.7 Calendar Bootstrap

`GET /calendar/v2/{calendarID}/bootstrap` returns everything needed to use
one calendar:

```json
{
  "Code": 1000,
  "Keys": [ CalendarKey, … ],
  "Passphrase": {
    "ID": "<passphrase id>",
    "Flags": 1,
    "MemberPassphrases": [
      { "MemberID": "<member id>", "Passphrase": "<armored message>",
        "Signature": "<armored detached signature>" }
    ],
    "Invitations": [ … ]
  },
  "Members": [ Member, … ],
  "CalendarSettings": CalendarSettings
}
```

* `Members` holds the members that belong to the current user. It usually
  has one entry. The mobile v1 bootstrap (§15.5.1) is the same object
  without `CalendarSettings` and is restricted to exactly one member.
* `MemberPassphrases` holds one entry per member of the current user.
* `Passphrase.Invitations` lists pending share invitations for this
  passphrase (`CalendarID`, `PassphraseID`, `InvitationID`, `Status`,
  `CreateTime`, `ExpirationTime`, `Permissions`, `Email`).

**CalendarKey**:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | |
| `CalendarID` | S | |
| `PrivateKey` | S | Armored private key locked with the passphrase identified by `PassphraseID`. |
| `PassphraseID` | S | |
| `Flags` | I | Bit 0 = active, bit 1 = primary (Appendix C.10). |

**Passphrase** (also returned by `GET /calendar/v1/{id}/passphrases` as
`{"Passphrases": [Passphrase]}`): `ID`, `CalendarID`, `Flags` (1 = current
passphrase), `MemberPassphrases` as above. Older passphrases belong to
inactive keys (§19.6.4).

#### 19.3.8 Event Object

A **full event** has three groups of fields.

*Shared data:*

| Field | Type | Notes |
|---|---|---|
| `ID` | S | Event ID. Unique only **within one calendar**. A client MUST key events by (calendar ID, event ID). |
| `SharedEventID` | S | Common to all copies of the event (§19.2). |
| `CalendarID` | S | |
| `CreateTime`, `ModifyTime` | I | |
| `Permissions` | I | Event permission bits (Appendix C.50). |
| `IsOrganizer` | I | 1 if this copy is the organizer's. |
| *`PROP_INTERNAL_INVITE_FLAG`* | I | 1 for an internal invitation (§3.1). |
| `IsPersonalSingleEdit` | B (JSON boolean) | §19.2. |
| `Author` | S | Email of the last writer. |
| `Color` | S or null | Personal colour override. |

*Metadata (clear text, computed by the Service from the signed parts):*

| Field | Type | Notes |
|---|---|---|
| `UID` | S | iCalendar `UID`. |
| `StartTime`, `EndTime` | I | UTC. For all-day events, midnight UTC of the dates. |
| `StartTimezone`, `EndTimezone` | S | IANA zone of `DTSTART` / `DTEND`; `UTC` when absent. |
| `FullDay` | I | 1 for all-day events. |
| `RRule` | S or null | The `RRULE` value. |
| `RecurrenceID` | I or null | `RECURRENCE-ID` as Unix seconds. |
| `Exdates` | []I | `EXDATE` values as Unix seconds. |

*Blob (only in full events):*

| Field | Type | Notes |
|---|---|---|
| `SharedKeyPacket` | S or null | Shared session key wrapped to the calendar key (B64). |
| `AddressKeyPacket` | S or null | Shared session key wrapped to an Address key (B64), for auto-added internal invitations. |
| `AddressID` | S or null | The address of `AddressKeyPacket`. |
| `CalendarKeyPacket` | S or null | Calendar session key wrapped to the calendar key (B64). |
| `SharedEvents` | []Part | Shared signed and shared encrypted parts. |
| `CalendarEvents` | []Part | Calendar signed and calendar encrypted parts. |
| `AttendeesEvents` | []Part | Zero or one encrypted attendee part. |
| `AttendeesInfo` | Object | `{"Attendees": []Attendee, "MoreAttendees": I}`. |
| `Notifications` | []Notification or null | Personal alarms. null = calendar defaults. |

`Part` is as in §15.5.1. `Author` of a part is the email of the address
whose key signed it.

**Attendee** (clear, per attendee):

| Field | Type | Notes |
|---|---|---|
| `ID` | S | Attendee ID, used in the attendee update endpoint. |
| `Token` | S | §19.7.5. |
| `Status` | I | Appendix C.9. |
| `UpdateTime` | I or null | Time of the attendee's latest answer, as given by the client that wrote it. |
| `Comment` | Object or null | `{"Message": S, "Type": I}`; `Type` 0 = clear text, 1 = encrypted and signed (§19.8.6). |

**Attendee pagination.** When `AttendeesInfo.MoreAttendees` is 1, the
remaining attendees MUST be fetched with
`GET /calendar/v1/{calendarID}/events/{eventID}/attendees?Page=<n>`, starting
at page 1 (page 0 is the list embedded in the event). Each response is
`{"Attendees": [...], "MoreAttendees": I}`. Append pages until
`MoreAttendees` is 0. Every endpoint that returns an `Event` can return a
truncated attendee list, and a client MUST complete it before it relies on
attendee data.

A **metadata-only event** (`MetaDataOnly=1`, and in change logs) has the
shared data and metadata, without the blob.

#### 19.3.9 Alarm Object

An **alarm** is one scheduled notification, computed by the Service from the
event and its notifications:

| Field | Type | Notes |
|---|---|---|
| `ID` | S | Unique within one calendar. |
| `CalendarID` | S | |
| `EventID` | S | |
| `MemberID` | S | |
| `Occurrence` | I | Time at which the alarm fires (UTC). |
| `Trigger` | S | The trigger that produced it. |
| `Action` | I | Notification type (Appendix C.11). |

#### 19.3.10 Limits

| Limit | Value |
|---|---|
| Calendars per user (any type), free plan | 3 |
| Calendars per user, paid mail plan | 25 |
| Calendars per user, duo / family plan | 50 / 150 |
| Members and pending invitations per calendar | 49 |
| Public links per calendar | 5 |
| Attendees per event | 100 |
| Notifications per event / default notifications per calendar | 10 / 5 |
| `UID` length | 191 characters |
| Calendar name / description | 100 / 255 characters |
| Event title / location / description | 255 / 255 / 3000 characters |
| Public link purpose (clear text) | 500 characters |
| Representable dates | 1970-01-01 to 2037-12-31 |
| `SEQUENCE` | 0 to 2³¹ − 1 |
| Recurrence `COUNT` | ≤ 49 for events the user creates; ≤ 499 for received invitations |
| Recurrence `INTERVAL` | daily ≤ 999, weekly ≤ 4999, monthly ≤ 999, yearly ≤ 99 |
| Events per import file / file size | 15 000 / 10 MiB |

A user always keeps at least one owned personal calendar. The calendar limit
is reached when the number of calendars of any type is at or above the plan
limit **and** the user owns at least one personal calendar. A client SHOULD
NOT create a calendar when the limit is reached. A client MUST NOT create a
new calendar while an owned personal calendar has inactive keys that can be
reactivated (§19.6.4), and SHOULD reactivate them first.

### 19.4 Endpoint Reference

Paths are relative to `API_BASE_URL`. Unless stated otherwise, a successful
response has `Code` 1000; batch endpoints answer `Code` 1001 with one result
per item.

#### 19.4.1 Calendars, Members and Settings

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/calendar/v1` | Query `OrderBy=0`, `ReturnFlags=0\|1` | `{"Calendars": [Calendar]}` |
| POST | `/calendar/v1` | §19.5.3 | `{"Calendar": Calendar}` |
| GET | `/calendar/v1/{calID}` | — | `{"Calendar": Calendar without Members}` |
| DELETE | `/calendar/v1/{calID}` | — | Deletes an owned calendar and all its events. |
| DELETE | `/calendar/v1/{calID}/managed` | — | Leaves a holiday calendar. |
| GET | `/calendar/v2/{calID}/bootstrap` | — | §19.3.7 |
| PUT | `/calendar/v1/{calID}/settings` | Subset of §19.3.5 | `{"CalendarSettings": …}` |
| GET | `/calendar/v1/{calID}/members` | Query `Page`, `PageSize` (optional) | `{"Members": [Member]}` |
| GET | `/calendar/v1/{calID}/members/all` | — | `{"Members": [Member]}`: every member, any user. |
| PUT | `/calendar/v1/{calID}/members/{memberID}` | Subset of `Name`, `Description`, `Color`, `Display` | `{"Member": Member}` |
| PUT | `/calendar/v1/{calID}/members/{memberID}/permission` | `{"Permissions": I}` | — |
| DELETE | `/calendar/v1/{calID}/members/{memberID}` | — | Removes a member, or leaves a shared calendar when it is the user's own member. |
| GET, PUT | `/calendar/v1/user-settings` | §19.3.6 | `{"CalendarUserSettings": …}` |

#### 19.4.2 Keys and Passphrases

| Method | Path | Request | Response |
|---|---|---|---|
| POST | `/calendar/v1/{calID}/keys` | §19.6.2 | `{"Key": CalendarKey, "Passphrase": Passphrase}` |
| GET | `/calendar/v1/{calID}/keys/all` | — | `{"Keys": [CalendarKey]}` including inactive keys |
| GET | `/calendar/v1/{calID}/passphrases` | — | `{"Passphrases": [Passphrase]}` |
| PUT | `/calendar/v1/{calID}/keys/{keyID}` | `{"PrivateKey": S}` | `{"Key": CalendarKey}` (reactivation, §19.6.4) |
| POST | `/calendar/v1/keys/reset` | `{"CalendarKeys": {"<calID>": SetupData, …}}` | §19.6.5 |

#### 19.4.3 Events

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/calendar/v1/{calID}/events` | Window query (§19.9.1), UID query (§19.9.2) or `Page`/`PageSize` | `{"Events": [Event], "More": I}` |
| GET | `/calendar/v1/events` | `UID`, optional `RecurrenceID`, `CalendarType`, `Page`, `PageSize` | `{"Events": [Event]}` across all the user's calendars |
| GET | `/calendar/v1/{calID}/events/{eventID}` | — | `{"Event": Event}` |
| GET | `/calendar/v1/{calID}/events/ids` | `Limit`, `AfterID` | `{"IDs": [S]}` |
| GET | `/calendar/v1/{calID}/events/count` | — | `{"Total": I}` |
| GET | `/calendar/v1/{calID}/events/{eventID}/attendees` | `Page` | `{"Attendees": [Attendee], "MoreAttendees": I}` |
| PUT | `/calendar/v1/{calID}/events/sync` | §19.10 | `{"Code":1001, "Responses": […]}` |
| PUT | `/calendar/v1/{calID}/events/{eventID}/personal` | `{"Color": S\|null, "Notifications": […]\|null}` | `{"Event": Event}` |
| PUT | `/calendar/v1/{calID}/events/{eventID}/attendees/{attendeeID}` | `{"Status": I, "UpdateTime": I, "Comment": Comment\|null}` | `{"Event": Event}` |
| PUT | `/calendar/v1/{calID}/events/{eventID}/upgrade` | `{"SharedKeyPacket": S}` | `{"Event": Event}` |
| PUT | `/calendar/v1/{calID}/events/{eventID}/attendee_delete_single_edit` | `{"CalendarEventContent": [Part]}` | `{"Event": Event}` (§19.11.9) |
| GET | `/calendar/v1/{calID}/alarms` | `Start`, `End`, `PageSize` | `{"Alarms": [Alarm]}` (§19.12.2) |

The personal-part endpoint follows the presence rules of §15.5.2.1: in this
profile, `Notifications` is always sent (array or null) and `Color` is always
sent.

#### 19.4.4 Sharing, Links, Subscriptions and Directory

| Method | Path | Request | Response |
|---|---|---|---|
| POST | `/calendar/v1/{calID}/members` | §19.15.1 | `{"Invitations": [Invitation]}` |
| GET | `/calendar/v1/{calID}/invitations` | — | `{"Invitations": [Invitation]}` (owner view) |
| GET | `/calendar/v1/invitations` | — | `{"Invitations": [Invitation]}` (invitee view) |
| GET | `/calendar/v1/{calID}/invitations/{invID}` | — | `{"Invitation": Invitation}` |
| PUT | `/calendar/v1/{calID}/invitations/{invID}` | `{"Permissions": I}` | — |
| DELETE | `/calendar/v1/{calID}/invitations/{invID}` | — | Revokes a pending invitation. |
| PUT | `/calendar/v1/{calID}/invitations/{addressID}/accept` | `{"Signature": S}` | §19.15.3 |
| PUT | `/calendar/v1/{calID}/invitations/{addressID}/reject` | — | §19.15.3 |
| POST | `/calendar/v1/{calID}/invitations/{addressID}/join` | §19.18 | `{"Calendar": …, "CalendarSettings": …}` |
| POST | `/calendar/v1/{calID}/urls` | §19.16.1 | `{"CalendarUrl": CalendarUrl}` |
| GET | `/calendar/v1/{calID}/urls` | — | `{"CalendarUrls": [CalendarUrl]}` |
| PUT | `/calendar/v1/{calID}/urls/{urlID}` | `{"EncryptedPurpose": S\|null}` | — |
| DELETE | `/calendar/v1/{calID}/urls/{urlID}` | — | — |
| GET | `/calendar/v1/url/{urlID}/calendar.ics` | Query `CacheKey`, optional `PassphraseKey` | iCalendar feed, unauthenticated (§19.16.3) |
| POST | `/calendar/v1/subscription/validate` | `{"URL": S, "Mode": I}` | `{"ValidationResult": {"Result": I}}` |
| GET | `/calendar/v1/{calID}/subscription` | — | `{"CalendarSubscription": …}` |
| GET | `/calendar/v1/directory?Type=2` | — | `{"Calendars": [DirectoryCalendar]}` |
| GET | `/calendar/v1/{email}/busy-schedule` | §19.19 | `{"BusySchedule": …}` |
| POST | `/calendar/v1/videoconferences` | `{"Provider": I}` | `{"VideoConference": {"ID", "URL", "Password"?}}` |

#### 19.4.5 Booking Pages

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/calendar/v1/booking` | Session | The user's booking pages. |
| POST | `/calendar/v1/booking` | Session | Create a booking page (§19.22.2). |
| GET | `/calendar/v1/booking/{bookingUID}` | Session | Owner view of one page. |
| PUT | `/calendar/v1/booking/{bookingUID}` | Session | Update a page. |
| DELETE | `/calendar/v1/booking/{bookingUID}` | Session | Delete a page. |
| GET | `/calendar/v1/booking/external/{bookingUID}` | None or session | Public view with slots in `[Start, End)`. |
| GET | `/calendar/v1/booking/external/{bookingUID}/next-slot` | None or session | First free slot at or after `StartTime`. |
| POST | `/calendar/v1/booking/external/{bookingUID}/slots/{slotID}/confirm` | None or session | Book a slot (§19.22.4). |

#### 19.4.6 Change Logs and Time Zones

| Method | Path | Response |
|---|---|---|
| GET | `/calendar/v1/{calID}/modelevents/latest` | `{"CalendarModelEventID": S}` |
| GET | `/calendar/v1/{calID}/modelevents/{eventID}` | §19.24.1 |
| GET | `/calendar/v6/events/latest` | `{"EventID": S}` |
| GET | `/calendar/v6/events/{eventID}` | §19.24.2 |
| GET | `/calendar/v1/timezones` | `{"Timezones": [S]}` |
| GET | `/calendar/v1/vtimezones?Timezones[]=…` | `{"Timezones": {"<tzid>": "BEGIN:VTIMEZONE…"}}` |

### 19.5 Calendar Lifecycle

#### 19.5.1 Listing Calendars

`GET /calendar/v1?OrderBy=0&ReturnFlags=1` returns all calendars of the
user, in ascending order, with member flags. A client that uses
`ReturnFlags=0` for speed MUST read the bootstrap of each calendar before it
relies on member flags.

#### 19.5.2 First Calendar

A user that has no calendar gets one as follows:

1. Pick the first **active** address (address status enabled, receiving and
   sending allowed). If there is none, fail.
2. Unlock its primary Address key. If it cannot be unlocked, fail.
3. Create the calendar (§19.5.3) with a default name, a colour, an empty
   description and `Display` 1.
4. Set up the keys (§19.6.2).
5. In parallel with step 4, write the user settings `PrimaryTimezone` (the
   device time zone) and `AutoDetectPrimaryTimezone` 1.

The member flags returned by step 4 (`Passphrase.Flags`) replace the
member flags of the created calendar.

#### 19.5.3 Creating a Calendar

`POST /calendar/v1`:

| Field | Presence | Notes |
|---|---|---|
| `Name` | REQUIRED | ≤ 100 characters. |
| `Description` | REQUIRED | May be empty; ≤ 255 characters. |
| `Color` | REQUIRED | `#RRGGBB`. |
| `Display` | REQUIRED | 0 or 1. |
| `AddressID` | REQUIRED | The owner's address. It MUST be active and its primary key MUST be unlocked. |
| `URL` | OPTIONAL | Present only for a subscribed calendar (§19.17). |
| `IsImport` | OPTIONAL | 1 when the calendar is created to receive an import. |

The response carries the new calendar with its single member. The calendar
is unusable until its keys are set up. A Calendar Client MUST then:

1. Set up the keys (§19.6.2). If this fails, the calendar is left with the
   Incomplete set-up flag. The client MUST report a hard failure and SHOULD
   retry the key set-up later (for example after a reload).
2. Write the calendar settings with `PUT /calendar/v1/{calID}/settings`.
3. If the user has no default calendar and the new calendar is not
   subscribed: set `DefaultCalendarID` to the first owned, active, personal
   calendar, or to the new calendar if there is none.
4. Re-read the bootstrap.

Failures of steps 2–4 are not fatal. The calendar exists and the settings can
be written again later.

#### 19.5.4 Updating a Calendar

A calendar has two independently writable objects:

* the **member** (`Name`, `Description`, `Color`, `Display`), written with
  `PUT /calendar/v1/{calID}/members/{memberID}` for the user's own member;
* the **settings** (§19.3.5), written with
  `PUT /calendar/v1/{calID}/settings`.

A client SHOULD send each request only if one of its fields changed. Colours
are compared case-insensitively. Two notification lists are equal if they
have the same length and every entry of one has an entry with the same
`Type` and `Trigger` in the other.

The user's own member is chosen as follows: if an event author is known, the
member whose `Email` equals the author's address; otherwise the first member
whose email matches one of the user's addresses.

#### 19.5.5 Visibility

Hiding or showing a calendar is a member update with only `Display`.

#### 19.5.6 Deleting and Leaving

| Calendar | Request | Effect |
|---|---|---|
| Owned personal or subscribed | `DELETE /calendar/v1/{calID}` | Deletes the calendar, its events, members, invitations and links. Password-confirmed. |
| Shared (user is a member) | `DELETE /calendar/v1/{calID}/members/{ownMemberID}` | The user leaves. The calendar stays for others. |
| Holidays | `DELETE /calendar/v1/{calID}/managed` | The user leaves. No password confirmation. |

If the deleted calendar was the default one, the client SHOULD set
`DefaultCalendarID` to the first remaining owned, active, personal calendar,
or to null if there is none. That update MUST NOT block the deletion.

### 19.6 Calendar Key Management

#### 19.6.1 Key and Passphrase Generation

1. **Passphrase**: 32 octets from a CSPRNG, B64-encoded (44 ASCII
   characters). The B64 text, not the raw octets, is the OpenPGP passphrase.
2. **Key**: an OpenPGP key with user ID `Calendar key` (name only, no
   email), algorithm Curve25519 (EdDSA primary key with an ECDH subkey).
   The key carries no personal data so that an exported key cannot be
   linked to the user.
3. Export the private key armored and locked with the passphrase.

#### 19.6.2 Key Set-up

The **set-up data** object binds a passphrase to an owner address. With the
owner's primary Address key (private *a*, public *A*):

1. Generate a session key *k* for *A*.
2. Encrypt the passphrase text (UTF-8, trailing spaces preserved) with *k*,
   signing with *a*, producing a **detached** signature. Keep only the
   symmetrically encrypted data packet → `DataPacket` (B64).
3. Encrypt *k* to *A* → `KeyPacket` (B64 of the PKESK packet).
4. The detached signature from step 2, armored → `Signature`.

`POST /calendar/v1/{calID}/keys`:

```json
{
  "AddressID": "<owner address id>",
  "Signature": "<armored detached signature over the passphrase>",
  "PrivateKey": "<armored locked calendar private key>",
  "Passphrase": { "DataPacket": "<B64>", "KeyPacket": "<B64>" }
}
```

`KeyPacket` MUST be present. The Service joins `KeyPacket ‖ DataPacket`
into the member's armored `Passphrase` message. The response holds the new
`Key` (active and primary) and `Passphrase` (whose `Flags` are the new member
flags).

#### 19.6.3 Unlocking

1. Read the bootstrap (§19.3.7).
2. Build a map from member ID to the user's address, by matching member
   `Email` with address `Email`.
3. For each `MemberPassphrases` entry, in order, whose member maps to an
   address:
   1. Unlock that Address key ring (§6.3).
   2. Decrypt `Passphrase` with it and verify `Signature` as a detached
      signature over the decrypted text, with the same key ring. The
      signature MUST be valid.
   3. Also extract the **passphrase session key** (the session key of the
      `Passphrase` message). It is needed for sharing (§19.15.1).
   4. If either step fails, fail. Otherwise stop at the first entry.
4. If no entry matched, fail ("no passphrase").
5. Import every key in `Keys` whose `PassphraseID` equals `Passphrase.ID`
   with the decrypted passphrase. Keys that fail to import are dropped
   silently.
6. The **primary calendar key** is the imported key whose `Flags` has
   bit 1. If there is none, operations that need it fail.

Unlocked keys, the passphrase and the passphrase session key SHOULD be cached
per calendar for the session and MUST be dropped whenever the bootstrap is
re-read (§19.6.6).

#### 19.6.4 Reactivating Inactive Keys

After the user regains old Address keys (for example after a password reset
followed by key recovery), a calendar MAY report the Update passphrase flag.
Its inactive keys (`Flags` 0) are locked with **older** passphrases that the
member can still decrypt. To reactivate:

1. In parallel: `GET /calendar/v1/{calID}/keys/all`,
   `GET /calendar/v1/{calID}/passphrases`, `GET /calendar/v1/{calID}/members`.
2. Select the member that has the Admin permission bit and an email that
   matches one of the user's addresses. If there is none, fail.
3. Unlock that address's key ring.
4. Decrypt and verify (as in §19.6.3 step 3.2) the member's entry of the
   passphrase whose `Flags` is 1: this is the **current passphrase**.
5. For each key with `Flags` 0:
   1. Find its passphrase by `PassphraseID`, then the member's entry in it.
   2. Decrypt and verify that passphrase.
   3. Import the key with it, re-export it locked with the **current**
      passphrase.
   4. `PUT /calendar/v1/{calID}/keys/{keyID}` with
      `{"PrivateKey": "<armored>"}`.
   Failures of one key MUST NOT stop the others.
6. Re-read the calendar list and the bootstraps without cache. The member
   flags are not delivered through the change log for this operation.

#### 19.6.5 Resetting Keys

When a calendar reports Reset needed, its passphrase cannot be decrypted any
more and its events are lost. Only **owned** calendars can be reset:

1. For each owned calendar to reset, take its member's address and generate
   new set-up data (§19.6.1, §19.6.2) with that address's primary key.
2. `POST /calendar/v1/keys/reset` with
   `{"CalendarKeys": {"<calID>": <set-up data>, …}}`.

The reset endpoint MUST also be called when the user has shared or holiday
calendars that need cleaning but no owned calendar to reset; the map is then
empty. A reset ends the sharing of the reset calendars: other members and
existing public links can no longer decrypt anything with the new keys.
Before resetting, a client SHOULD determine whether any owned calendar is
shared: it is shared if it has at least one public link, more than one
member, or a pending or accepted share invitation. It SHOULD warn the user
that the sharing will end.

After a reset or reactivation, re-read the calendar list and every bootstrap
without cache.

#### 19.6.6 Bootstrap Invalidation

A client MUST re-read a calendar bootstrap, and drop its key cache, when:

* the per-calendar change log reports a `CalendarKeys` entry for the
  calendar (§19.24.1);
* the calendar-domain change log reports a change of the calendar or of one
  of its members (§19.24.2);
* it resets or reactivates keys;
* the calendar is deleted (then the cache entry is removed).

### 19.7 Event Part Model

#### 19.7.1 Property Placement

A client that writes an event MUST split the `VEVENT` properties into parts
exactly as follows. `UID` and `DTSTAMP` are copied into every part that is
written.

| Part | Protection | Properties |
|---|---|---|
| Shared signed | Signed (2) | `UID`, `DTSTAMP`, `DTSTART`, `DTEND`, `RECURRENCE-ID`, `RRULE`, `EXDATE`, `ORGANIZER`, `SEQUENCE`, `X-PM-CONFERENCE-ID` |
| Shared encrypted | Encrypted and signed (3) | `UID`, `DTSTAMP`, `CREATED`, `DESCRIPTION`, `SUMMARY`, `LOCATION`, `X-PM-CONFERENCE-URL`, **and every property not listed elsewhere in this table** |
| Calendar signed | Signed (2) | `UID`, `DTSTAMP`, `EXDATE`, `STATUS`, `TRANSP` |
| Calendar encrypted | Encrypted and signed (3) | `UID`, `DTSTAMP`, `COMMENT` |
| Attendees encrypted | Encrypted and signed (3) | `UID`, `ATTENDEE` (each with `X-PM-TOKEN`, without `PARTSTAT`) |
| Attendees clear | JSON `Attendees` | One `{Token, Status, Comment}` per attendee |
| Personal | JSON `Notifications`, `Color` | Alarms (`VALARM` children) and colour |

Rules:

1. The shared signed and shared encrypted parts are **always** written
   (except in the attendee calendar-switch case of §19.8.4).
2. A calendar part is written only if it contains a property other than
   `UID` and `DTSTAMP`. The calendar encrypted part, and therefore the
   calendar session key, exists only when `COMMENT` is set.
3. The attendee parts are written only if the event has attendees.
4. `VALARM` components are never stored in parts. They are converted to
   `Notifications` (§19.12.1).
5. The colour (an internal property) is never stored in parts. It is sent as
   `Color`.
6. Video-conference data that is not iCalendar (a conference title
   encrypted for the conference service) is sent as
   `VideoConferencingData.MeetEncryptedTitle` and never stored in parts.
7. A receiver MUST tolerate parts written by other clients with different
   placement, and MUST merge them as in §19.9.4.

#### 19.7.2 Part Serialisation

Each part is a complete iCalendar object:

```
BEGIN:VCALENDAR<CRLF>
VERSION:2.0<CRLF>
PRODID:<ICAL_PRODID><CRLF>
BEGIN:VEVENT<CRLF>
…properties…<CRLF>
END:VEVENT<CRLF>
END:VCALENDAR
```

* Lines are separated by CRLF and folded as in RFC 5545. There is **no**
  CRLF after `END:VCALENDAR`.
* `PRODID` identifies the writer of the latest modification.
* Signatures are computed over the exact UTF-8 octets of this text, in
  binary mode (§19.8.3). A writer MUST NOT normalise line endings or strip
  trailing spaces before signing.
* When reading, the content between the first nested `BEGIN:` and the last
  `END:VCALENDAR` is parsed as the `VEVENT`. Unfolding errors SHOULD be
  recovered from (for example by re-folding over-long lines) before the
  part is rejected.

#### 19.7.3 Attendee Parts

For each `ATTENDEE`:

* The **encrypted** copy keeps the value and every parameter except
  `PARTSTAT`, and always has `X-PM-TOKEN` (§19.7.5).
* The **clear** entry is `{"Token": <token>, "Status": <PARTSTAT as code>,
  "Comment": <comment or null>}`. `PARTSTAT` maps to codes as in Appendix
  C.9; any other value (including `DELEGATED`) maps to 0.

When reading, each encrypted `ATTENDEE` gets the `PARTSTAT` of the clear
entry with the same token. Attendees without a matching clear entry are kept
as they are. A decrypted comment is exposed as the attendee parameter
`X-PM-COMMENT` (internal; never sent in invitations, see §19.13.4).

**Supported attendee parameters.** Before an attendee is written, it is
reduced to: the `mailto:` value of its email; `CN` (default: the email,
truncated to the contact-name limit); `ROLE` only if `REQ-PARTICIPANT` or
`OPT-PARTICIPANT`; `RSVP=TRUE` only if the input says true; `PARTSTAT`;
`X-PM-TOKEN` only if it is 40 characters. The email of an attendee or
organizer is the first of these that is a valid address: the `mailto:` value,
the `EMAIL` parameter, the `CN` parameter; otherwise the `mailto:` value.

#### 19.7.4 Organizer

An event with attendees MUST have an `ORGANIZER`. If a client saves an event
with attendees and no organizer, it MUST add `ORGANIZER` with the email and
`CN` of the address of the calendar member that writes the event.

#### 19.7.5 Attendee Token

```
token = lowercase-hex( SHA-1( UID ‖ canonical-email ) )
```

* `UID` is the event's `UID` value. `‖` is string concatenation.
* `canonical-email` is the Service canonical form of the attendee's email,
  obtained from `GET /core/v4/addresses/canonical` (§17.8) in batches of at
  most 100 emails. If the Service returns no canonical form and the client
  is processing a received invitation, the email as given is used.
* The concatenated string is converted to octets one character per octet
  (ISO-8859-1). Clients SHOULD reject or escape non-Latin-1 input.
* An attendee that already has a 40-character token keeps it.

The token identifies an attendee across organizer and attendee copies of an
event, and is the key of the clear attendee list. Two attendees with the
same token are **equivalent** (same mailbox). When tokens are not available,
equivalence is decided by the email canonicalised by guess (§15.4.10).

#### 19.7.6 Event UIDs

* **New events.** `UID` = B64URL-NP of 21 random octets (28 characters),
  followed by `@` and `CALENDAR_UID_DOMAIN` (§3.1).
* **Imported or invitation events without a usable UID.** A **hash UID** is
  derived from the octets of the source component *C*:
  * without an original UID: `sha1-uid-<hex SHA-1(C)>`;
  * with an original UID *u*:
    `original-uid-<u'>-sha1-uid-<hex SHA-1(C)>`, where *u'* is the
    **last** *n* characters of *u*, with
    *n* = 191 − 13 − 49 − 1 = 128.
  * A legacy form `sha1-uid-<hex>-original-uid-<u'>` exists. Readers MUST
    accept both forms. The **original UID** of a hash UID is *u'*, or empty.
* **"This and future" split** (§19.11.7). With the original `UID` written
  as `<pre>@<post>` (or `<pre>` without `@`) and the occurrence's local
  start date-time *t* (in the event's zone):
  1. Remove from the end of `<pre>` every suffix of the form
     `_R<8 digits>` or `_R<8 digits>T<6 digits>`.
  2. Append `_R<YYYY><MM><DD>` for an all-day event, or
     `_R<YYYY><MM><DD>T<hh><mm><ss>` for a timed event. `MM` is the month
     number counted **from 00** (January = `00`); all fields are
     zero-padded to two digits except the four-digit year.
  3. Re-append `@<post>`.
  4. Keep only the last 191 characters.
* Any UID longer than 191 characters is truncated to its **last** 191
  characters.

### 19.8 Event Cryptography

#### 19.8.1 Session Keys

| Session key | Encrypts | Wrapped to | Field |
|---|---|---|---|
| Shared | Shared encrypted part, attendees encrypted part, RSVP comments | Primary calendar key; or an attendee's Address key | `SharedKeyPacket`; `AddressKeyPacket` |
| Calendar | Calendar encrypted part | Primary calendar key | `CalendarKeyPacket` |

Both are AES-256 session keys generated for the primary calendar public key.
The shared session key is preserved for the whole life of an event, including
moves between calendars, so that attendees can keep decrypting it.

#### 19.8.2 Decryption Keys

* **Auto-added internal invitation** (`AddressKeyPacket` and `AddressID`
  both present): the decryption keys are the Address key ring of `AddressID`.
* Otherwise: every unlocked key of the event's calendar.

The shared session key is the decryption of `AddressKeyPacket` if present,
else of `SharedKeyPacket`. The calendar session key is the decryption of
`CalendarKeyPacket`, if present, with the same keys.

A client that cannot unlock a calendar (for example an auto-added invitation
in a calendar that the user does not own) MUST skip the event rather than
fail the whole read.

#### 19.8.3 Part Decryption and Verification

**Author keys.** For every distinct `Author` of a signed or encrypted-and-signed
part in `SharedEvents` and `CalendarEvents`, canonicalise the email with the
Service scheme (§15.4.10) and obtain its **verification keys**: the pinned
keys of a signed contact card if any, otherwise the keys published by the
Service (§16.9.4). A failure to obtain keys MUST NOT fail the read; the
author then has no keys.

**Per part:**

| Type | Processing | Verification status |
|---|---|---|
| 0 | `Data` is the text. | not verified |
| 1 | B64-decode, decrypt with the session key. No verification. | not verified |
| 2 | `Signature` MUST be present. Verify it over the UTF-8 octets of `Data` (binary mode). | see below |
| 3 | `Signature` MUST be present; the session key MUST be available. Decrypt in binary mode, then verify the signature over the decrypted octets. | see below |

**Legacy verification.** Some older writers signed in OpenPGP *text* mode,
which normalises line endings to CRLF and strips trailing spaces. If binary
verification gives *invalid* and the text either contains a space followed by
CRLF, or contains a bare LF outside CRLF pairs, the reader MUST retry the
verification in text mode with trailing-space stripping. The retry result
replaces the binary result.

**Status of one part:** not verified if the author has no keys or there is no
signature; successful if the signature is valid; failed otherwise.

**Status of an event:** failed if any part failed; successful if every part
succeeded; otherwise not verified. A failed status MUST be reported to the
user and MUST NOT by itself prevent display.

Attendee parts are decrypted with the shared session key in the same way.

#### 19.8.4 Encryption

Inputs: the `VEVENT` to store; the primary calendar public key *C* of the
**target** calendar; the primary private key *a* of the writer's address;
optionally the existing shared and calendar session keys.

1. Split the event into parts (§19.7.1).
2. Session keys:
   * **Create**: generate a new shared session key, and a new calendar
     session key if a calendar encrypted part exists. Exception: an attendee
     who accepts an internal invitation reuses the session key received in
     the invitation (§19.14.4).
   * **Update in the same calendar**: reuse both existing session keys. Do
     **not** send `SharedKeyPacket` or `CalendarKeyPacket` again. If a
     calendar encrypted part is needed and there is no calendar session key
     yet, generate one and send its packet.
   * **Move to another calendar**: decrypt the existing session keys with
     the **old** calendar's keys (or the old address keys for an auto-added
     invitation), and wrap them to the **new** calendar key *C*. Send both
     packets.
3. For each signed part: compute a binary detached signature over its UTF-8
   octets with *a*, armored → `Signature`; the text → `Data`; `Type` 2.
4. For each encrypted part: encrypt its UTF-8 octets with the relevant
   session key, signing with *a* (detached, binary). `Data` = B64 of the
   symmetrically encrypted data packet only; `Signature` = armored detached
   signature; `Type` 3.
5. Wrap each session key that must be sent to *C* → B64 key packet.
6. **Attendee moving an invitation to another calendar.** An attendee is not
   allowed to change shared content. When an attendee moves an event, the
   shared signed part, the shared encrypted part, the attendees encrypted
   part and the clear attendee list MUST NOT be sent. Only key packets,
   calendar parts and the personal part are sent.

The resulting blob fields:

| Field | Content |
|---|---|
| `SharedKeyPacket` | Step 5, only on create or move. |
| `SharedEventContent` | `[shared signed (2), shared encrypted (3)]`. |
| `CalendarKeyPacket` | Step 5, only when the calendar session key is new or moved. |
| `CalendarEventContent` | The calendar parts that exist, signed first. |
| `AttendeesEventContent` | `[attendees encrypted (3)]`, if attendees. |
| `Attendees` | Clear attendee list, if attendees. |
| `Notifications` | null if the event uses the calendar defaults; otherwise the list (possibly empty). |
| `Color` | The colour, or null. |
| `VideoConferencingData` | `{"MeetEncryptedTitle": S}` or null. |
| `RemovedAttendeeAddresses` | Emails of attendees removed in this update (§19.13.3). |
| *`PROP_ADDED_INTERNAL_ATTENDEES`* | §19.8.5. |
| `CancelledOccurrenceContent` | §19.11.9. |

#### 19.8.5 Key Packets for Added Internal Attendees

When an organizer adds attendees who are Service users, it MUST give each of
them access to the event:

1. For each newly invited attendee email, obtain the recipient's send
   preferences (§16.10.5).
   * If the attendee is a Service user with end-to-end encryption for mail,
     use the first key of the send preferences.
   * If the attendee is a Service user whose mail preferences report
     encryption as disabled (for example because of external forwarding),
     resolve its keys again **for a non-mail purpose**: internal keys that
     are flagged as not usable for mail encryption (§16.6.12) are then still
     accepted. Use the resulting send key if the address is internal.
   * Genuinely external attendees get no key.
2. Wrap the **shared session key** to that key.
3. Send *`PROP_ADDED_INTERNAL_ATTENDEES`* = `[{"Email": S, "AddressKeyPacket": "<B64>"}]` (the JSON property name is a deployment constant, §3.1).

"Newly invited" means: for a new invitation, every attendee; for an update,
only the added attendees. The Service uses these packets to add the event to
the attendees' default calendars as an auto-added invitation (§19.14.8).

#### 19.8.6 RSVP Comments

An attendee MAY attach a free-text comment to an answer.

**Encryption** (in the attendee update request and the clear attendee list):

1. Encrypt the comment as text with the event's **shared session key**,
   signed by the primary key of the attendee's address. The signature MUST
   carry a **critical** signature context (§17.6.3) with the value
   `calendar.rsvp.comment.<UID>`, where `<UID>` is the event `UID` (which is
   the same for the series, single edits and all participants).
2. `Comment` = `{"Message": "<B64 of the binary OpenPGP message>", "Type": 1}`.

A clear-text comment (`Type` 0) has `Message` as plain text. New clients
SHOULD NOT write clear-text comments.

**Decryption.** Decrypt `Message` with the shared session key. If
verification keys of the attendee are known, verification MUST require the
context `calendar.rsvp.comment.<UID>`. A comment that fails to decrypt is
dropped; it MUST NOT fail the read.

**Re-encryption by the organizer.** When an organizer saves a recurring event
in a way that produces new session keys (for example a new single edit) and
the change is **not** breaking and not made by an attendee, attendee comments
SHOULD be carried over: decrypt each encrypted comment with the old shared
session key, keep its **original signature** packets, and re-encrypt the text
with the new shared session key together with those signature packets. The
comment stays verifiable as the attendee's. Clear-text comments are copied
as they are. On a breaking change, comments are reset (not carried over).

#### 19.8.7 Re-wrapping Auto-added Invitations

An event with `AddressKeyPacket` (§19.8.2) MUST be re-wrapped to the calendar
key before the attendee first changes it (answer, personal part or move):
decrypt the shared session key with the address keys, wrap it to the primary
calendar key of the event's calendar, and call
`PUT /calendar/v1/{calID}/events/{eventID}/upgrade` with
`{"SharedKeyPacket": "<B64>"}`. The response carries the updated event, which
replaces the local copy. See also §15.5.5.

### 19.9 Reading Events

#### 19.9.1 Window Queries

`GET /calendar/v1/{calID}/events` with:

| Parameter | Notes |
|---|---|
| `Start`, `End` | Window in Unix seconds. Negative values are not accepted; clamp to 0. |
| `Timezone` | The viewer's zone. The Service uses it to place all-day events. |
| `Type` | 0 = timed events starting inside the window; 1 = timed events starting before the window; 2 = all-day events starting inside; 3 = all-day events starting before. |
| `Page`, `PageSize` | `PageSize` = 100. Pages start at 0. |
| `MetaDataOnly` | 1 = return events without blobs. |

A complete window needs **all four** types. For each type, fetch pages until
the response has `More` = 0. Types 1 and 3 return long or recurring events
that started before the window and may still overlap it. The client MUST
expand recurring events itself (§19.9.6) and MUST NOT trust the recurring
view of a window until all four types are fully loaded, because single edits
may arrive in any page.

A client MAY load metadata only, and fetch a full event with
`GET /calendar/v1/{calID}/events/{eventID}` when it needs the content.

#### 19.9.2 Events by UID

* **In one calendar**: `GET /calendar/v1/{calID}/events?UID=<uid>[&RecurrenceID=<t>]&Page=<n>&PageSize=<m>`.
  Fetch pages until a short page. For each event, complete the attendee list
  (§19.3.8).
* **Across calendars**: `GET /calendar/v1/events?UID=…&CalendarType=0…`
  (personal calendars only). Filter the result to the calendars the client
  is interested in.

Without `RecurrenceID`, the result is the series and all its single edits.
The **series** is the event whose decoded shared signed part has no
`RECURRENCE-ID`; every other event is a single edit. A single edit without a
series is an orphan (§19.2).

#### 19.9.3 Enumerating All Events

`GET /calendar/v1/{calID}/events/count` gives the total. Event IDs are
enumerated with `GET /calendar/v1/{calID}/events/ids?Limit=100[&AfterID=<last>]`,
passing the last ID of the previous page as `AfterID`. Each ID is then
fetched individually.

#### 19.9.4 Materialisation

1. Decrypt all parts (§19.8.3).
2. Parse each shared part, then each calendar part, and merge their
   properties into one `VEVENT`. Parts carry disjoint properties except
   `UID` and `DTSTAMP`, so the merge order matters only for malformed data;
   this profile lets a later part override an earlier one, and the mobile
   profile (§15.5.6) lets the first one win. Parts that do not decode to a
   `VEVENT` are ignored.
3. Alarms: from `Notifications`, or from the calendar defaults for the
   event's kind (all-day or timed) when `Notifications` is null
   (§19.12.1). A notification that would fire after the start is dropped,
   except a "0 minutes after" trigger.
4. Attendees: from the attendee parts and the clear list (§19.7.3).
5. Colour: from `Color`.
6. Self relation (§19.9.5).

#### 19.9.5 Self Relation

Given the materialised `ORGANIZER` and `ATTENDEE` list and the user's
addresses (excluding external addresses), comparing Service-canonical emails:

1. No `ORGANIZER`: the event is not an invitation. The user is neither
   organizer nor attendee.
2. An address matches the organizer: the user is the **organizer** through
   that address.
3. Otherwise search the attendees, first among **active** addresses, then
   among inactive ones. Within a group, prefer an attendee who has already
   answered (`PARTSTAT` other than `NEEDS-ACTION`); otherwise take the first
   match. The user is an **attendee** through that address and attendee.
4. Otherwise the user is neither.

**Edit rights** follow from the relation:

| Calendar | Event | User may change shared content | May reply | May delete | May move to another calendar |
|---|---|---|---|---|---|
| Not writable | any | no | no | no | no |
| Owned, writable | not an invitation | yes | — | yes | yes |
| Owned, writable | organizer | yes, if the organizer address is active | — | yes | no |
| Owned, writable | attendee | no (personal part only) | yes, unless cancelled | yes | yes, except single edits |
| Shared, writable | not an invitation | yes | — | yes | yes |
| Shared, writable | invitation | no | no | no | no |

A member of a shared calendar MUST NOT create events with attendees in it.

#### 19.9.6 Recurrence Expansion

Recurrence is expanded on the client, per RFC 5545, with these rules:

* Expansion happens in the zone of `DTSTART` (floating for all-day events).
  `EXDATE` values are compared with occurrence starts in UTC.
* A single edit replaces the occurrence whose start equals its
  `RECURRENCE-ID`. A single edit with `STATUS:CANCELLED` hides that
  occurrence.
* The **occurrence number** is the 1-based index of an occurrence in the
  expansion (counting excluded dates as not present).
* `UNTIL` for timed events is a UTC date-time; for all-day events it is a
  date.
* Expansion MUST stop at the representable date limit (§19.3.10).

**Supported rules.** For events the user creates or imports:

| `FREQ` | Allowed parts | Additional rules |
|---|---|---|
| `DAILY` | `COUNT`, `INTERVAL`, `UNTIL`, `WKST` | |
| `WEEKLY` | as daily, plus `BYDAY` | |
| `MONTHLY` | as daily, plus `BYMONTHDAY`, `BYDAY`, `BYSETPOS` | At most one value each. `BYDAY` and `BYSETPOS` both present or both absent (a `BYDAY` with a numeric prefix such as `2TU` counts as both). The position is one of −1, 1, 2, 3, 4. With them, `BYMONTHDAY` MUST be absent. |
| `YEARLY` | as daily, plus `BYMONTHDAY`, `BYMONTH`, `BYYEARDAY` | At most one value each. `BYMONTHDAY` requires `BYMONTH`. |

For received invitations every RFC 5545 rule part is accepted, with the same
frequency limits, `COUNT` ≤ 499, and a yearly rule with `BYMONTHDAY` but no
`BYMONTH` rejected. A rule MUST also be **consistent**: `BYYEARDAY` only with
`YEARLY`; not both `COUNT` and `UNTIL`; and `DTSTART` MUST itself be the
first occurrence of the rule (ignoring `COUNT`, `UNTIL` and `EXDATE`). A rule
with no occurrence at all is invalid.

**WKST.** When a client creates an event, or explicitly changes its rule, it
derives `WKST` from the user's week start (Appendix C.14). `WKST` is written
only when the week start is not Monday **and** it is significant: a `WEEKLY`
rule with `BYDAY`, or a `YEARLY` rule with `BYWEEKNO`. In every other case
`WKST` is removed. When the rule is not explicitly changed, the existing
`WKST` (default `MO`) is kept and the same reduction is applied.

### 19.10 Writing Events

All creations, content updates, moves and deletions go through one batched
endpoint. Attendee answers, personal parts, key-packet upgrades and attendee
single-edit deletions have dedicated endpoints (§19.4.3).

#### 19.10.1 Request

`PUT /calendar/v1/{calID}/events/sync`:

```json
{
  "MemberID": "<the writer's member of calID>",
  "IsImport": 0,
  "Events": [ Operation, … ]
}
```

* `calID` is the calendar the operations apply to. For a move, it is the
  **target** calendar.
* `IsImport` is 1 only for imports (§19.20).
* All operations in one request MUST belong to the same calendar and member.
  A save that touches two calendars (a move) is sent as two requests: first
  the target calendar, then the source calendar.

There are four operation shapes:

| Shape | Recognised by | Purpose |
|---|---|---|
| Create | `Event` without `ID`, without `SharedEventID` | New event. |
| Linked create | `Event` with `SharedEventID` and `UID` | Create from an existing shared event (move, internal invitation). |
| Update | `ID` and `Event` | Change an event in this calendar. |
| Delete | `ID` only (optionally `DeletionReason`) | Delete an event. |

#### 19.10.2 Create

```json
{
  "Overwrite": 0,
  "Event": {
    "Permissions": 1,
    "IsPersonalSingleEdit": false,
    "SharedKeyPacket": "<B64>",
    "SharedEventContent": [Part, Part],
    "CalendarKeyPacket": "<B64>",
    "CalendarEventContent": [Part, …],
    "AttendeesEventContent": [Part],
    "Attendees": [{"Token": S, "Status": I, "Comment": Comment|null}],
    "Notifications": null,
    "Color": null,
    "VideoConferencingData": null,
    "<PROP_ADDED_INTERNAL_ATTENDEES>": [{"Email": S, "AddressKeyPacket": S}]
  }
}
```

* `SharedKeyPacket` and `SharedEventContent` are REQUIRED.
* `Permissions` MUST be 1.
* `Overwrite` 1 replaces an existing event with the same `UID` (and
  `RECURRENCE-ID`) in the calendar instead of failing. Imports use 1;
  interactive creation uses 0.
* `Part.Author` is not sent; the Service derives it.

#### 19.10.3 Update

```json
{
  "ID": "<event id>",
  "Event": {
    "Permissions": 1,
    "IsOrganizer": 1,
    "IsBreakingChange": 0,
    "IsPersonalSingleEdit": false,
    "SharedEventContent": [Part, Part],
    "CalendarEventContent": [Part, …],
    "CalendarKeyPacket": "<B64, only if new>",
    "AttendeesEventContent": [Part],
    "Attendees": […],
    "Notifications": […]|null,
    "Color": S|null,
    "VideoConferencingData": {…}|null,
    "RemovedAttendeeAddresses": ["<email>", …],
    "<PROP_ADDED_INTERNAL_ATTENDEES>": […],
    "CancelledOccurrenceContent": [Part]
  }
}
```

* `SharedEventContent` is REQUIRED (except for attendees, §19.8.4 step 6).
  `SharedKeyPacket` MUST NOT be sent.
* `IsOrganizer` is 0 when the writer is an attendee of the event, else 1.
* `IsBreakingChange` is 1 when the start, end or rule changed (§19.11.3).
* `IsPersonalSingleEdit` is sent when it changes (for example when a
  personal single edit is now propagated to attendees); otherwise the
  existing value is echoed.

#### 19.10.4 Linked Create

A linked create adds an event to `calID` from an existing shared event:

```json
{
  "Overwrite": 0,
  "Event": {
    "SharedEventID": "<shared event id>",
    "UID": "<UID>",
    "SourceCalendarID": "<old calendar, for a move>",
    "SharedKeyPacket": "<B64: the shared session key wrapped to calID's key>",
    "IsOrganizer": 0,
    …calendar parts, personal part…
  }
}
```

Uses:

1. **Moving an event to another calendar** (§19.11.4): linked create in the
   target with `SourceCalendarID`, then a delete in the source with
   `DeletionReason` 1. The shared parts are sent again by an organizer and
   omitted by an attendee.
2. **Accepting an internal invitation** (§19.14.4): linked create with the
   `SharedEventID` from the invitation, **without** `SharedEventContent` and
   `AttendeesEventContent`, with `IsOrganizer` 0.

#### 19.10.5 Delete

`{"ID": "<event id>", "DeletionReason": 0}`. `DeletionReason` 0 = normal,
1 = the event is being moved to another calendar (the Service does not
notify attendees or cancel linked copies).

#### 19.10.6 Response

```json
{
  "Code": 1001,
  "Responses": [
    { "Index": 0, "Response": { "Code": 1000, "Event": Event } },
    { "Index": 1, "Response": { "Code": 2001, "Error": "<message>" } }
  ]
}
```

`Index` is the position in `Events`. An operation succeeded iff its `Code` is
1000 and, for non-deletes, `Event` is present. The returned event replaces
the local copy; if its `MoreAttendees` is 1, the attendee list MUST be
completed.

#### 19.10.7 Rate Limits

The synchronisation endpoint is rate-limited (about 40 requests per 10 s). The
attendee, personal-part and single-edit-deletion endpoints share a per-session
budget of about 25 000 requests per 15 minutes. A client that sends many
requests MUST honour HTTP 429 and `Retry-After` (§4.6).

### 19.11 Editing Semantics

#### 19.11.1 SEQUENCE

* **New event**: `SEQUENCE:0`.
* **Update**: if the old event has no `SEQUENCE`, write 0. Otherwise let *s*
  be max(0, old `SEQUENCE`). If the all-day flag is unchanged, the UTC
  start and end are unchanged, and the new rule is equal to or a **subset** of
  the old rule, keep the new value if one is set, else *s*. In every other
  case write *s* + 1.
* **Cancelling one occurrence** (§19.11.9) or sending CANCEL (§19.13.3):
  *s* + 1, or 0 if absent.
* A single edit's `SEQUENCE` MUST NOT be smaller than its series'.
* Values outside 0 … 2³¹ − 1 are normalised on import: negative → 0, too
  large → value mod 2³¹.

Rule *B* is a subset of rule *A* if every occurrence of *B* is an occurrence
of *A* (for example the same rule with an earlier `UNTIL` or a smaller
`COUNT`). Rule equality ignores `WKST` when the frequency does not make it
significant, and treats a missing `INTERVAL` as 1.

#### 19.11.2 DTSTAMP

`DTSTAMP` works as the "last invitation-relevant change" time. It is set to
the current Service time (UTC) on creation, and on update **only** if the
invitation data changed: the start or end (in UTC), the rule, or the
trimmed, tag-stripped, unescaped text of `SUMMARY`, `DESCRIPTION`,
`LOCATION`, `X-PM-CONFERENCE-ID` or `X-PM-CONFERENCE-URL`. Otherwise the old
`DTSTAMP` is kept.

#### 19.11.3 Breaking Changes

A change is **breaking** if the UTC start or end of the edited occurrence
changes, or the rule changes (§19.11.1 equality). Consequences:

* `IsBreakingChange` = 1 in the update.
* When `SEQUENCE` increases and the method is REQUEST, every attendee's
  `PARTSTAT` is reset to `NEEDS-ACTION` (§19.13.3).
* RSVP comments are not carried over (§19.8.6).

#### 19.11.4 Non-recurring Events

A non-recurring event, or an orphan single edit, is saved with one update
(or create). A move to another calendar is:

1. Request to the **target** calendar: linked create (§19.10.4) with the
   new content, `SourceCalendarID`, the shared session key wrapped to the
   target key, and (if any) the calendar session key wrapped to the target
   key.
2. Request to the **source** calendar: delete with `DeletionReason` 1.

A client MUST NOT add attendees and move the event in the same save; it
SHOULD ask the user to move first.

#### 19.11.5 Recurring Events: Scope

Editing or deleting an occurrence of a series offers up to three scopes:

| Scope | Effect |
|---|---|
| This occurrence | Creates or updates a single edit (edit), or adds an `EXDATE` (delete). |
| This and future | Ends the series before this occurrence and starts a new series. |
| All | Changes the whole series. |

Scope restrictions:

* **All only**: the series has a single occurrence; the calendar changes;
  only the personal part can be changed and the item is not a single edit;
  attendees are added or removed; for a delete, the calendar is disabled, or
  an attendee deletes the series itself.
* **This only**: only the personal part can be changed and the item is a
  single edit; an attendee deletes a single edit.
* **This and future** is offered only if the occurrence is not the first one,
  if truncating the series before it still leaves at least one occurrence,
  and the event has no attendees (and none are being added or removed). For a
  delete, it is not offered when the delete cancels an invitation.

A client that does not yet support organizer single edits of events with
attendees MUST restrict an organizer to *All* for such events.

#### 19.11.6 This Occurrence

1. The new component gets `RECURRENCE-ID` = the occurrence's original start
   (in the series' `DTSTART` zone, or a date for all-day series), and loses
   `RRULE` and `EXDATE`.
2. If a single edit already exists for that occurrence, update it;
   otherwise create it. `SEQUENCE` follows §19.11.1, compared against the
   occurrence as derived from the series; it MUST NOT be below the series'
   value. The series itself is updated with the same `SEQUENCE` if needed.
3. An attendee who only changes the answer for one occurrence uses the
   attendee update endpoint on the single edit (§19.14.5); it does not create
   a single edit itself.
4. An attendee who only changes alarms uses the personal-part endpoint.

#### 19.11.7 This and Future

1. **Truncate the series**: if its rule has `COUNT`, set `COUNT` to
   (occurrence number − 1) (drop `RRULE` entirely if this is < 1); otherwise
   set `UNTIL` to 23:59:59 of the **previous local day** in the series zone
   (as UTC for timed events, as a date for all-day events). Update `DTSTAMP`.
2. **Delete** every single edit whose `RECURRENCE-ID` is at or after the
   occurrence.
3. **Create the new series** (for an edit only) from the edited component:
   new `UID` (§19.7.6 "this and future"), no `RECURRENCE-ID`, no `EXDATE`.
   Rule: if the user kept the original `COUNT`, the new `COUNT` is
   (original `COUNT` − (occurrence number − 1)), dropping the rule if < 1; if
   the rule has `UNTIL` earlier than the new start, move `UNTIL` to the end of
   the new start's local day.

Steps 1–3 go in one request: deletes, then the update, then the create.

#### 19.11.8 All

Let *orig* be the series, *old* the edited occurrence, *new* the edited
component. The new series component is *new* with *orig*'s `UID` and without
`RECURRENCE-ID`. Its dates are chosen by one of three modes:

| Mode | When | Result |
|---|---|---|
| Keep single modifications | The writer is the organizer **or** an attendee, and the start/end of the occurrence did not change and the rule is equal | `DTSTART` = *orig*'s; `DTEND` = *orig*'s start + (new duration); *orig*'s `EXDATE` kept. |
| Keep original date, use new time | The local start day is the same as *old*'s, *orig* has a rule, and the rule is equal | Date of *orig*'s start with the new time of day and new zone; end shifted by the new duration; `EXDATE` dropped. |
| Use new start date | Otherwise | *new* as is; `EXDATE` dropped; if `UNTIL` is before the new start, move it to the end of the new start's local day. |

Then:

* **Single edits.** An organizer deletes every single edit of the series,
  except in "keep single modifications" mode where non-breaking changes are
  **propagated** to each single edit instead: each changed property among
  title, location, description, conference properties, organizer and
  attendees is copied from *new* into the single edit (and only those that
  differ between *orig* and *new*); alarms are not propagated. Propagated
  single edits whose attendees are notified get their own invitation update;
  single edits that are now without attendees get a CANCEL. An attendee
  never deletes single edits; it keeps them in sync with the organizer.
* **Answer reset.** When an attendee changes the answer of the whole series,
  every non-cancelled single edit whose answer differs from the new one and
  is not `NEEDS-ACTION` is reset to `NEEDS-ACTION`, and its alarms are
  removed (personal part `Notifications: []`, colour echoed). See also
  §15.6.12.
* A move to another calendar with scope *All* deletes the series from the
  source with `DeletionReason` 1 after the linked create in the target.

#### 19.11.9 Deleting

| Scope | Organizer or plain event | Attendee |
|---|---|---|
| Non-recurring | Delete. If it has attendees, send CANCEL first (§19.13.3). | If the user chose to notify the organizer: send a DECLINE reply, update the answer to `DECLINED` (silently), then delete. |
| This occurrence, series item | Add `EXDATE` for the occurrence (unless already present; keep `EXDATE` sorted and unique by UTC) and update the series. If cancelling an invitation: send CANCEL for a cancelled occurrence (§19.13.3) and, when the occurrence has Service-user attendees, include `CancelledOccurrenceContent` in the series update. | Not offered (attendees delete only single edits). |
| This occurrence, single edit | Delete the single edit and add `EXDATE` to the series. For an invitation: CANCEL that single edit. | Reply DECLINE if notifying; then, for an internal invitation, call the attendee single-edit deletion endpoint; otherwise delete the single edit. |
| This and future | §19.11.7 steps 1–2. | Not offered. |
| All | Delete the series and all single edits. For an invitation: CANCEL the series and every non-personal single edit. | Reply DECLINE if notifying; delete the series and the **cancelled** single edits only (unless the calendar is disabled, then all); reset the answers of the remaining single edits and drop their alarms. |

**Cancelled occurrence content.** `CancelledOccurrenceContent` is
`[shared signed part]` of a component built from the occurrence:
`RECURRENCE-ID` = its start, `STATUS:CANCELLED`, `SEQUENCE` incremented. It
lets the Service mark the occurrence cancelled in the attendees' copies.

**Attendee single-edit deletion.**
`PUT /calendar/v1/{calID}/events/{singleEditID}/attendee_delete_single_edit`
with `{"CalendarEventContent": [<calendar signed part>]}`. The part contains
`UID`, `DTSTAMP`, `STATUS`, `TRANSP` and the series' `EXDATE` list
**including** the deleted occurrence, signed by the attendee's primary
address key. The Service removes the single edit and records the exclusion
in the attendee's copy of the series.

Operations that update answers or personal parts of events that are about to
be deleted MUST be sent **before** the synchronisation request that deletes
them.

#### 19.11.10 Personal-Part-Only Edits

When the user cannot change shared content (§19.9.5) but changes alarms or
colour, the client uses the personal-part endpoint:

```json
{ "Notifications": null | [Notification…], "Color": "#RRGGBB" | null }
```

`Notifications` is null when the event uses calendar defaults. An empty
array removes all alarms. When the event is an auto-added invitation, the
client MUST first re-wrap it (§19.8.7).

#### 19.11.11 Defaults for New Events

* Duration: the calendar's `DefaultEventDuration`.
* Alarms: calendar defaults (`Notifications` null).
* Calendar: `DefaultCalendarID` if it is writable and active, else the first
  writable, active calendar.
* Time zone: `PrimaryTimezone`.

### 19.12 Alarms

#### 19.12.1 Notification Triggers

`Trigger` is an RFC 5545 duration relative to the event start: `-` before,
no sign after. `Type` 0 is an email notification sent by the Service; `Type`
1 is a device notification shown by the client.

**Timed events.** A trigger has exactly one non-zero unit: weeks, days, hours
or minutes (for example `-PT15M`, `-PT2H`, `-P1D`, `-P1W`). On write, a
trigger with several units MUST be normalised to the largest unit that
divides it exactly, else minutes.

**All-day events.** The trigger is relative to **00:00 local time** of the
start day, and combines a day/week offset with a time of day:

* "*n* days before at *hh:mm*": if *hh:mm* is 00:00, `-P<n>D`; otherwise
  `-P<n−1>DT<24−hh−(mm>0)>H<(60−mm) mod 60>M`, i.e. the duration from
  *hh:mm* on day *start − n* to midnight of the start day. For example "1 day
  before at 09:00" is `-PT15H`, and "2 days before at 09:00" is `-P1DT15H`.
* "*n* weeks before at *hh:mm*": analogous with weeks; a non-midnight time
  borrows one day, producing `-P<n−1>W6DT…`.
* "On the day at *hh:mm*": `PT<hh>H<mm>M` (positive).
* A positive all-day trigger of one day or more is "in the future" and is
  not supported.

Limits per unit: minutes ≤ 9 999, hours ≤ 999, days ≤ 6 999, weeks ≤ 999.
Seconds MUST be 0. Duplicate notifications (same type and same total
minutes) MUST be removed, keeping the most readable form. At most 10 per
event.

**Defaults** for a new calendar: timed `[{1,-PT15M},{0,-PT15M}]`; all-day
`[{1,-PT15H},{0,-PT15H}]` (device and email at 15 minutes before, or at 09:00
the day before).

**Conversion from VALARM** (import, invitations): `ACTION:EMAIL` → type 0;
every other action (`DISPLAY`, `AUDIO`, unknown) → type 1. An absolute
trigger (`VALUE=DATE-TIME`) is converted to a duration from `DTSTART`, in
minutes, split into weeks/days/hours/minutes. Alarms are dropped if: the
action is not `DISPLAY`, `EMAIL` or `AUDIO`; the trigger is missing or
malformed; exactly one of `DURATION`/`REPEAT` is present; the trigger is
relative to the end (`RELATED=END`); the trigger is in the future; or a unit
is out of range. At most 10 are kept.

**Conversion to VALARM** (export, §19.21): type 0 → `ACTION:EMAIL` with
`SUMMARY` and `DESCRIPTION` set to the event title and one `ATTENDEE` with
the calendar's member email; type 1 → `ACTION:DISPLAY` with `DESCRIPTION`
set to the event title.

#### 19.12.2 Alarm Schedule

The Service computes alarms; device notifications are fired by the client.

1. `GET /calendar/v1/{calID}/alarms?Start=<s>&End=<e>&PageSize=100`.
2. Results are ordered by `Occurrence`. If a page is full, repeat with
   `Start` = the last alarm's `Occurrence`, de-duplicating by ID. Stop after
   a short page or after 100 iterations.
3. A RECOMMENDED look-ahead is 2 days, refreshed before it runs out.
4. Change-log entries `CalendarAlarms` (§19.24.1) add, replace or remove
   alarms. Creates and updates outside the current window, or with
   `Occurrence` −1, are ignored. Alarm IDs are unique only within a
   calendar.

To show the notification, the client needs the event start. For an alarm
with `Occurrence` *o* and trigger *d* in the viewer's zone *z*:

```
event = o − d
event = event − (offset_z(o) − offset_z(event))
```

The correction compensates for a DST change between the alarm and the event.

### 19.13 Invitations: Organizer

#### 19.13.1 Deciding What to Send

On save, compare the new component with the old one (none for a create).
Attendees are compared by the email canonicalised by guess.

| Condition | Action |
|---|---|
| Create without attendees, or neither version has attendees | Send nothing. |
| Create with attendees | SEND_INVITATION to all. |
| Invitation data changed (§19.11.2) and the old version had attendees | SEND_UPDATE (REQUEST) to remaining attendees, REQUEST to added attendees, CANCEL to removed attendees. |
| Invitation data changed and the old version had no attendees | SEND_INVITATION to all. |
| Only attendees added or removed | REQUEST to added attendees, CANCEL to removed attendees. Remaining attendees get nothing. |
| A role changed | Counts as a modification for remaining attendees. |
| Nothing relevant changed | Send nothing. |
| Delete of an event with attendees | CANCEL to all, if the organizer address is active. |

The organizer address MUST be active to send anything. If the event belongs
to an address that is no longer active, cancellation is not possible and the
event is deleted without notice.

Before sending, a client SHOULD warn the user about **equivalent attendees**
(§19.7.5) among the newly invited attendees (or all attendees for an update).

**Send-preference errors.** Resolve send preferences (§16.10.5) for every
recipient first. Recipients whose preferences have an error are removed from
the recipient list and from the event's attendees before the event is saved,
after the user is informed.

#### 19.13.2 New Invitations

To invite attendees to a new event:

1. Remove attendees with send-preference errors.
2. **Placeholder event.** Create the event **without** attendees (§19.10.2).
   From the response, read `SharedEventID` and decrypt the shared session
   key.
3. **Send** the REQUEST (§19.13.4, §19.13.5) to all attendees. The invitation
   component carries `X-PM-SHARED-EVENT-ID` (the shared event ID) and
   `X-PM-SESSION-KEY` (B64 of the shared session key octets). Service-user
   attendees use them to link and decrypt the event.
4. **Update** the placeholder event with the attendees, the clear attendee
   list and *`PROP_ADDED_INTERNAL_ATTENDEES`* (§19.8.5).

The same placeholder flow is used when an existing event without attendees
gets its first attendees in a single-edit context.

#### 19.13.3 Updates and Cancellations

* Before an update is sent, read the shared session key of the existing
  event and its `SharedEventID`; both are put in the invitation components.
* A REQUEST whose `SEQUENCE` is higher than the previous one resets every
  attendee's `PARTSTAT` to `NEEDS-ACTION` in the saved event.
* Removed attendees are listed in `RemovedAttendeeAddresses` of the update;
  the Service removes their linked copies.
* A CANCEL to all attendees increments `SEQUENCE` (RFC 5546) and carries
  `X-PM-SHARED-EVENT-ID`.
* For a cancelled occurrence of a series, the CANCEL component is the
  occurrence with `RECURRENCE-ID`, `STATUS:CANCELLED` and an incremented
  `SEQUENCE`; for a single edit, it is the single edit.
* Several REQUEST and CANCEL messages produced by one save are sent
  concurrently. A failure to send MUST be reported but MUST NOT roll back the
  calendar change that already happened.

#### 19.13.4 Invitation iCalendar Objects

Every outgoing invitation object is:

```
BEGIN:VCALENDAR
PRODID:<ICAL_PRODID>
VERSION:2.0
METHOD:<REQUEST|CANCEL|REPLY>
CALSCALE:GREGORIAN
<VTIMEZONE…>
BEGIN:VEVENT
…
END:VEVENT
END:VCALENDAR
```

**VTIMEZONE.** Include one `VTIMEZONE` for each distinct `TZID` used by
`DTSTART`, `DTEND`, `RECURRENCE-ID` and `EXDATE`, fetched with
`GET /calendar/v1/vtimezones` (§19.25).

**`DTEND`** is omitted when it is redundant: for a timed event when end =
start; for an all-day event when it lasts one day.

**REQUEST.** The full component, without `VALARM` children, colour,
conference title and *`ICAL_INTERNAL_REPLY_PROP`*. `SUMMARY` MUST be present (empty
if none). `DTSTAMP` is the event's `DTSTAMP`. `X-PM-SHARED-EVENT-ID` and
`X-PM-SESSION-KEY` are added (§19.13.2).

**CANCEL** and **REPLY** use a reduced component. Kept properties: `UID`,
`DTSTART`, `DTEND`, `COMMENT`, `SEQUENCE`, `RECURRENCE-ID`, `ORGANIZER`,
`RRULE`, `LOCATION`, `SUMMARY`, `DTSTAMP`; for CANCEL also
`X-PM-SHARED-EVENT-ID`; for REPLY also *`ICAL_INTERNAL_REPLY_PROP`* and `EXDATE`.
`ATTENDEE`:

* CANCEL: every addressee, value only, no parameters.
* REPLY: exactly the replying attendee, with only `PARTSTAT` (REQUIRED).

A REPLY for a single edit drops `RRULE` when `RECURRENCE-ID` is present. A
REPLY for an internal invitation adds the property *`ICAL_INTERNAL_REPLY_PROP`* (§3.1) with `VALUE=BOOLEAN` and value `TRUE`.

#### 19.13.5 Invitation Mail

Invitation mail is sent with the direct-send endpoint
(`POST /mail/v4/messages/send/direct`, §15.6.15) from the organizer's (or
replying attendee's) address:

| Element | Value |
|---|---|
| `Message.Sender` | `{Address, Name}` of the address (`Name` = display name or email). For a reply, `Address` is the plus-alias form of §15.6.15. |
| `Message.ToList` | Addressees `{Address, Name}` where `Name` = `CN` or email. `CCList` and `BCCList` empty. |
| `Message.Subject` | §19.13.6. |
| `Message.Body` | Plain-text body (§19.13.6), `MIMEType` `text/plain`. |
| `Message.Flags` | The sign flag when the mail setting `Sign` is on. |
| Attachment | `invite.ics`, MIME type `text/calendar; method=<METHOD>`. |
| `AttachmentKeys` | B64 of the attachment key packets. |
| `AutoSaveContacts` | The mail setting, except 0 for REPLY (the organizer may be a group address). |
| `ParentID`, `Action` | For a reply sent from a received message: its ID and 0 (reply). |
| `Packages` | Built from per-recipient send preferences (§13.12, §13.13) for the body and the attachment. |

**Attachment encryption.** Encrypt the ICS octets with a fresh session key,
wrap the session key to the address's primary encryption key, sign with the
address's signing keys (v4 keys only; v6 signatures are omitted for
compatibility), detached. `Contents` = B64 of **data packet ‖ key packets ‖
signature**. This concatenation is not a valid OpenPGP message; the Service
splits it by packet type.

For a REPLY, if the organizer's send preferences have an error, the send
MUST fail. For REQUEST and CANCEL, recipients with errors were already
removed (§19.13.1).

#### 19.13.6 Subject and Body

The text is localised in `InviteLocale` (or the user's locale). Its exact
wording is not part of the protocol, but the following structure is
RECOMMENDED so that receivers recognise it:

| Method | Subject |
|---|---|
| REQUEST, new | `Invitation for an event on <date>` (all-day) or `… starting on <date>` |
| REQUEST, update | `Update for an event on <date>` / `… starting on <date>` |
| CANCEL | `Cancellation of an event on <date>` / `… starting on <date>` |
| REPLY | `Re: Invitation for an event on <date>` / `… starting on <date>` |

Bodies list `TITLE:`, `TIME:`, `LOCATION:`, `DESCRIPTION:` and `NOTE:` (the
`COMMENT`) sections. An update lists only the changed fields. A reply states
`<email> accepted / tentatively accepted / declined your invitation to
<title>`. A cancellation states that the event (or occurrence) was cancelled.

#### 19.13.7 Processing Replies

When the organizer opens a REPLY (or a COUNTER whose attendee `PARTSTAT` is
`ACCEPTED`, `TENTATIVE` or `DECLINED`) received by mail:

1. Find the event by `UID` (§19.14.2). Replies to single edits are not
   applied.
2. Do nothing if the calendar is disabled, the reply is outdated or from the
   future (§19.14.3), the event is cancelled, the sender is not an attendee,
   or the reply is an internal reply (*`ICAL_INTERNAL_REPLY_PROP`* is `TRUE`; the Service
   applies those itself).
3. The answer time is the reply's `DTSTAMP`, else the message time. If the
   attendee's `UpdateTime` is set and not earlier, do nothing.
4. Otherwise update the attendee with the attendee endpoint
   (`{"Status": <code>, "UpdateTime": <answer time>}`).

A sender who is not among the attendees is a **party crasher**. When the
organizer's copy cannot be decrypted, the check uses tokens: compute the
sender's token (§19.7.5) and look for it in the clear attendee list.

### 19.14 Invitations: Attendee

This section extends §15.6 with the operations that create and change events
from received invitations.

#### 19.14.1 Parsing a Received Invitation

The `text/calendar` attachment (or inline part) is parsed as a `VCALENDAR`:

1. `METHOD` MUST be one of `PUBLISH`, `REQUEST`, `REPLY`, `CANCEL`,
   `COUNTER`, `DECLINECOUNTER`, `ADD`, `REFRESH`; otherwise *invalid method*.
   `CALSCALE`, if present, MUST be `GREGORIAN`.
2. Take the first `VEVENT`; if there is none, fail. Note whether there are
   several.
3. `DTSTART` is REQUIRED.
4. Fill a missing or non-UTC `DTSTAMP` (§19.20.3), using the message time as
   fallback. Some providers put `UID` and `SEQUENCE` on the `VCALENDAR`
   instead of the `VEVENT`; copy them to the `VEVENT` if missing there.
5. **PUBLISH** is an import, not an invitation: the `UID` is replaced with a
   hash UID (§19.7.6) of the attachment octets, and the legacy hash form is
   also computed for lookups.
6. Any other method MUST have a `UID`. If there is no `ORGANIZER`, use the
   original recipient (for `REPLY`, `COUNTER`, `REFRESH`) or the sender (for
   other methods) as organizer.
7. Apply the normalisation of §19.20.3 in invitation mode. In invitation
   mode, alarms and colour are dropped, the `X-PM-*` properties listed in
   §19.13.4 are kept, `ORGANIZER` is reduced as in §19.7.3, attendees with
   invalid emails are dropped, and **duplicate attendee emails** make the
   invitation unsupported.
8. A provider that does not update `DTSTAMP` between versions SHOULD have its
   `DTSTAMP` replaced by the message time. (The reference profile does this
   for a known provider whose `UID`s carry a provider-specific property.)

From the component, read: `X-PM-SHARED-EVENT-ID`, `X-PM-SESSION-KEY` and
*`ICAL_INTERNAL_REPLY_PROP`*. Together they form the **internal invitation data**.

#### 19.14.2 Locating the Event

1. Query by `UID` across personal calendars (§19.9.2), keeping only the
   user's calendars. When a legacy hash UID was computed (PUBLISH), query it
   as well and use whichever returns events.
2. With a `RECURRENCE-ID`, also query with `RecurrenceID` = its Unix time.
3. If the occurrence is not found but the series is: for a UID not generated
   by this Service, retry with the `RECURRENCE-ID` re-expressed in the
   series' zone and all-day form (some providers send a wrong value for
   all-day single edits). If still not found, use the series.
4. The calendar is the event's calendar, or, when no event exists, the
   default calendar. If its keys need reactivation, try to reactivate them
   (§19.6.4) and continue in any case.
5. An event that is a single edit when none was sought, or another single
   edit, is ignored.

#### 19.14.3 Invitation State

With *I* the invitation component and *E* the stored event (if any):

* **Outdated**: *E* exists, and (*I* is a single edit only if *E* is) and
  either `SEQUENCE(I) < SEQUENCE(E)`, or the time difference is negative:
  for attendees, `DTSTAMP(I) − DTSTAMP(E)`; for organizers,
  `DTSTAMP(I) − UpdateTime` of the attendee (falling back to the `DTSTAMP`
  difference).
* **From the future** (organizer only): `SEQUENCE(I) > SEQUENCE(E)`.
* **Internal**: for REQUEST and CANCEL, the invitation's shared event ID
  equals *E*'s `SharedEventID` (or, without *E*, a shared event ID is
  present); for REPLY, *`ICAL_INTERNAL_REPLY_PROP`* is true.
* **Re-invite**: attendee mode, method REQUEST, *E* exists, not outdated, and
  *E* is cancelled.
* **Party crasher** (attendee): the receiving address is not among the
  attendees. The receiving address is the message's original recipient; if
  none of the user's internal addresses matches it but one is a catch-all
  address, that address is used. For a bring-your-own-email address, the
  user's default internal address is used to answer, because such addresses
  have no calendar.

A party crasher MAY still answer: the client adds itself as an attendee with
`PARTSTAT:NEEDS-ACTION` at the end of the attendee list and answers as that
attendee.

#### 19.14.4 Accepting a New Invitation

When the user answers an invitation that is not in any calendar:

1. Add the answer: set the user's attendee `PARTSTAT`.
2. Alarms: for `ACCEPTED` or `TENTATIVE`, add the calendar's default alarms
   (and mark the event as using defaults); for `DECLINED`, no alarms.
3. Attendees: for an internal invitation, keep **only** the user's attendee
   in the component; otherwise keep all, with the user's answer.
4. Assign tokens (§19.7.5), ignoring canonicalisation errors.
5. Encrypt (§19.8.4) for the target calendar. For an internal invitation,
   use the shared session key from `X-PM-SESSION-KEY` instead of a new one.
6. Send one operation to the sync endpoint:
   * internal invitation: linked create with `SharedEventID`, `UID`,
     `IsOrganizer` 0, and without `SharedEventContent` and
     `AttendeesEventContent`;
   * otherwise: create with `IsOrganizer` 0, `Permissions` 1.
   `Overwrite` is 1 when the user explicitly replaces an existing copy.
7. Send the REPLY (§19.14.7): for an external invitation **before** step 6
   (if it fails, the calendar is not changed); for an internal invitation
   **after** step 6.

#### 19.14.5 Changing an Answer

When the event exists:

1. If it is an auto-added invitation, re-wrap it (§19.8.7).
2. Update the attendee: `PUT …/attendees/{attendeeID}` with
   `{"Status": <code>, "UpdateTime": <now>, "Comment": <comment or null>}`.
3. For a series answer, reset the single edits (§19.11.8 "Answer reset").
4. Alarms: compute the alarm transition (§15.6.13); when alarms change, call
   the personal-part endpoint with the event's current colour. Accepted ↔
   tentative needs no change.
5. Send the REPLY: for an external invitation before step 2, for an internal
   invitation after step 2.

Failures of steps 3 and 4 MUST NOT fail the answer.

#### 19.14.6 Applying an Updated Invitation

**REQUEST for an existing event** (attendee mode). Do nothing if the calendar
is disabled, the invitation is outdated, the event is cancelled, the user is
not an attendee in either version, or the invitation is internal (the Service
updates linked copies itself). Otherwise:

1. If *I* is a single edit and *E* is the series: the action is **reset
   answer**, creating a single edit, provided that the series has exactly one
   occurrence at `RECURRENCE-ID`; otherwise nothing.
2. Otherwise compare *I* with *E*. If `DTSTAMP` changed: if `SEQUENCE`
   increased, **reset answer**; else if the dates, title, description,
   location, rule or the other attendees changed, **keep answer**; else
   nothing. If `DTSTAMP` did not change, nothing.
3. For reset or keep: build the new component from *I*, with *E*'s alarms,
   the attendee's answer (`NEEDS-ACTION` on reset), alarms adjusted by
   §15.6.13, a fresh `DTSTAMP`, and tokens. For an internal invitation keep
   only the user's attendee.
4. Save: create a single edit (create operation; linked create when the
   invitation has a shared event ID), or update *E* after deleting its single
   edits, in one request.

**CANCEL** (attendee mode). If *E* exists and is not already cancelled, or
*E* is absent but the series exists and the occurrence is not already
excluded:

* For a single-edit cancel of a series: create a single edit from *I* without
  `RRULE`, with `STATUS:CANCELLED` (only if the series has that occurrence).
* Otherwise: update *E* with *I*'s `DTSTAMP` and `SEQUENCE` and
  `STATUS:CANCELLED`.
* Remove all alarms (as for a declined answer).

#### 19.14.7 Reply

The REPLY is built per §19.13.4 from the stored (or invitation) component,
with the user's attendee and the new `PARTSTAT`, and sent per §19.13.5 to the
organizer's email, with `ParentID` set to the invitation message when
available. The `COMMENT`, if any, carries the user's note. The mobile reply
of §15.6.15 is a conforming subset.

#### 19.14.8 Auto-added Invitations

When an organizer includes *`PROP_ADDED_INTERNAL_ATTENDEES`* (§19.8.5), the Service adds
a copy of the event to each Service-user attendee's default calendar, with
the shared session key wrapped to the attendee's Address key
(`AddressKeyPacket`, `AddressID`). Such a copy:

* is decrypted with the Address key ring of `AddressID` (§19.8.2);
* is invisible (not decryptable) for other members of a shared calendar,
  who MUST skip it;
* MUST be re-wrapped to the calendar key before the attendee changes it
  (§19.8.7);
* is updated by the Service when the organizer changes the event, without
  any mail processing by the attendee.

### 19.15 Sharing with Service Users

#### 19.15.1 Inviting Members

Only the owner (Admin bit) shares a calendar. For each invitee email:

1. Canonicalise with the Service scheme and reject: the user's own
   addresses, existing members and pending invitations, and duplicates in
   the request.
2. Resolve the invitee's keys **for a non-mail purpose** (internal keys
   flagged as not usable for mail encryption are accepted, §16.6.12),
   without caching. The invitee MUST be a Service user with a send key;
   otherwise reject ("not a Service account" or "sharing unsupported").
3. The total of members and pending invitations MUST stay ≤ 49.

Then, with the owner's unlocked passphrase session key *p* (§19.6.3) and the
primary private key *a* of the owner's member address:

4. **Signature**: a detached signature over the raw octets of *p* (the
   session key, not the passphrase), by *a*, with a **critical** signature
   context `calendar.sharing.invite`, armored.
5. For each invitee: wrap *p* to the invitee's key → B64 key packet.
6. `POST /calendar/v1/{calID}/members`:

```json
{
  "AddressID": "<owner's member address id>",
  "Signature": "<armored signature from step 4>",
  "Members": [
    { "Email": "<invitee>", "PassphraseKeyPacket": "<B64>", "Permissions": 96 }
  ]
}
```

`Permissions` is one of the presets of §19.3.4 (Full view by default, or
Edit). The response lists the created invitations. The Service combines each
key packet with the existing passphrase data packet, so the invitee receives
an ordinary armored passphrase message.

#### 19.15.2 Invitation Object

| Field | Notes |
|---|---|
| `CalendarInvitationID` | |
| `CalendarID` | |
| `Email` | Invitee address. |
| `Permissions` | |
| `Status` | 0 pending, 1 accepted, 2 rejected. |
| `CreateTime`, `ExpirationTime` | Expired when the current Service time ≥ `ExpirationTime` (0 = never). |
| `Passphrase` | Armored passphrase message for the invitee. |
| `PassphraseID` | |
| `Signature` | Armored signature from §19.15.1 step 4 (older inviters: a signature over the passphrase text). |
| `Calendar` | `{"Name", "Color", "SenderEmail"}` (invitee view). |

The owner sees the calendar's invitations with
`GET /calendar/v1/{calID}/invitations`. Accepted invitations correspond to
members and SHOULD be hidden there; rejected ones MAY be shown and deleted.
The invitee lists its pending invitations with
`GET /calendar/v1/invitations`, keeping status 0 and dropping expired ones.

#### 19.15.3 Accepting or Rejecting

**Accept** (invitee, through the address whose email was invited):

1. Decrypt the session key *p* of `Passphrase` with that Address key ring.
2. Obtain the inviter's **pinned** keys (signed contact card, §15.4.7) for
   `Calendar.SenderEmail`. If there are any, verify `Signature` over *p*
   requiring context `calendar.sharing.invite`. If that fails, try verifying
   `Signature` as a detached signature over the decrypted passphrase text
   (older inviters). If both fail, the client MUST refuse to accept unless
   the user explicitly overrides. Without pinned keys, no verification is
   possible; the client SHOULD tell the user.
3. Decrypt the passphrase text with *p*.
4. Sign the passphrase text with the primary key of the address: detached,
   armored.
5. `PUT /calendar/v1/{calID}/invitations/{addressID}/accept` with
   `{"Signature": "<armored>"}`. The member's passphrase entry thereafter
   carries this signature and verifies as in §19.6.3.

**Reject**: `PUT /calendar/v1/{calID}/invitations/{addressID}/reject`.

#### 19.15.4 Managing Members

* Change a member's permissions:
  `PUT /calendar/v1/{calID}/members/{memberID}/permission` with
  `{"Permissions": I}`.
* Change a pending invitation's permissions:
  `PUT /calendar/v1/{calID}/invitations/{invID}` with `{"Permissions": I}`.
* Remove a member: `DELETE /calendar/v1/{calID}/members/{memberID}`.
* Revoke an invitation: `DELETE /calendar/v1/{calID}/invitations/{invID}`.

Removing a member does not rotate the calendar key or the passphrase. The
removed user may have retained the passphrase and old event data. A client
that needs to cut off a removed member cryptographically MUST reset the keys
(§19.6.5), which also ends all other sharing of the calendar.

### 19.16 Public Links

A public link serves a calendar as an iCalendar feed to anyone who has the
URL. It has an access level: **limited** (0) exposes only busy time;
**full** (1) exposes the events.

#### 19.16.1 Creating a Link

With the calendar's unlocked passphrase (B64 text) *P*, its passphrase ID,
and the member address's public keys:

1. **Passphrase key** *K*: 32 random octets (an AES-256 session key).
2. **Encrypted passphrase** (full access only):
   `B64( K ⊕ B64decode(P) )`. *P* decodes to 32 octets; the XOR is octet by
   octet. For limited access it is null.
3. **Cache key** *c*: 16 random octets, URL-safe Base64 **with** padding.
4. **Cache key salt** *s*: 8 random octets, B64.
5. **Cache key hash**: `B64( SHA-256( s ‖ c ) )`, where `s` and `c` are
   their ASCII texts.
6. **Encrypted cache key**: *c* (text) encrypted to the address public keys,
   armored.
7. **Encrypted purpose** (optional): a user label (≤ 500 characters),
   trailing spaces stripped, encrypted to the same keys, armored.

`POST /calendar/v1/{calID}/urls`:

```json
{
  "AccessLevel": 1,
  "CacheKeySalt": "<s>",
  "CacheKeyHash": "<hash>",
  "EncryptedPassphrase": "<B64> | null",
  "EncryptedPurpose": "<armored> | null",
  "EncryptedCacheKey": "<armored>",
  "PassphraseID": "<passphrase id> | null"
}
```

`PassphraseID` is null for limited access. A calendar has at most 5 links.

#### 19.16.2 CalendarUrl Object and Link Reconstruction

`CalendarUrlID`, `CalendarID`, `PassphraseID` (optional), `AccessLevel`,
`EncryptedPurpose`, `EncryptedCacheKey`, `EncryptedPassphrase`, `CreateTime`.

The owner rebuilds the URL at any time:

1. Decrypt `EncryptedCacheKey` with the address keys → *c*.
2. If `EncryptedPassphrase` is set: *K* = `B64decode(EncryptedPassphrase) ⊕
   B64decode(P)`.
3. URL = `CALENDAR_PUBLIC_LINK_BASE_URL` + `/calendar/v1/url/<CalendarUrlID>/calendar.ics?CacheKey=<pct(c)>`,
   plus `&PassphraseKey=<pct(B64URL(K))>` for full access, where
   `B64URL` is URL-safe Base64 with padding and `pct` is percent-encoding.

The purpose is decrypted with the same keys; if that fails, it is shown as
the encrypted text. A purpose can be changed with
`PUT …/urls/{urlID}` and `{"EncryptedPurpose": …}`.

#### 19.16.3 Serving

The feed endpoint is unauthenticated. The Service checks
`SHA-256(salt ‖ CacheKey)` against the stored hash, and for full access
recovers the passphrase as `PassphraseKey ⊕ EncryptedPassphrase`, unlocks the
calendar key and decrypts the events on the fly. A full-access link
therefore gives the Service transient access to the calendar content when
the feed is fetched (§21). Deleting a link
(`DELETE …/urls/{urlID}`) invalidates it. Link changes appear in the
per-calendar change log as `CalendarURL`.

### 19.17 Subscribed Calendars

A subscribed calendar mirrors an external iCalendar URL. The Service fetches
and stores it; the client cannot write to it.

1. **Validate**: `POST /calendar/v1/subscription/validate` with
   `{"URL": "<url>", "Mode": 1}` (0 = download only, 1 = download and
   parse). `ValidationResult.Result` is a status code (Appendix C.52). HTTP
   422 means an invalid URL. Other failures of the validation call SHOULD be
   treated as success.
2. **Create**: §19.5.3 with `URL` set and `Name` = the URL truncated to 100
   characters, then key set-up and settings. A subscribed calendar is never
   the default calendar.
3. **Status**: `GET /calendar/v1/{calID}/subscription` →
   `{"CalendarSubscription": {"CalendarID", "CreateTime", "LastUpdateTime",
   "Status", "URL"}}`. `LastUpdateTime` 0 means the first synchronisation is
   still running. A calendar not updated for more than 12 hours SHOULD be
   reported as not synchronised. Status changes arrive as
   `CalendarSubscriptions` in the per-calendar change log.

### 19.18 Holiday Calendars

Holiday calendars are operator-managed calendars that users join.

**Directory.** `GET /calendar/v1/directory?Type=2` →
`{"Calendars": [DirectoryCalendar]}`:

| Field | Notes |
|---|---|
| `CalendarID` | |
| `Country`, `CountryCode` | |
| `Language`, `LanguageCode` | |
| `Timezones` | Zones in which the calendar is relevant. |
| `Hidden` | Not offered for selection. |
| `Passphrase` | The calendar passphrase in clear (B64 text). |
| `SessionKey` | `{"Key": "<B64>", "Algorithm": "<name>"}`: the passphrase session key. |

**Suggestion (RECOMMENDED).** Filter by the user's time zone; if the
calendars belong to one country, pick it; otherwise pick the first country
whose code matches the region of the user's preferred languages. Within the
country, pick the calendar whose language matches the interface language,
then the preferred languages, else the first by language name.

**Joining.** With the primary address and its first (primary) key:

1. Wrap `SessionKey` to the address public key, and sign the session key
   octets with the address private key under the critical context
   `calendar.sharing.invite` (as in §19.15.1).
2. Sign the `Passphrase` text with the address private key, detached,
   armored.
3. `POST /calendar/v1/{calID}/invitations/{addressID}/join`:

```json
{
  "PassphraseKeyPacket": "<B64 from step 1>",
  "Signature": "<armored from step 2>",
  "Color": "#RRGGBB",
  "DefaultFullDayNotifications": [Notification…],
  "Priority": 3
}
```

The response carries `Calendar` (`ID`, `Type` 2) and `CalendarSettings`. If
the user chose a `MakesUserBusy` value different from the returned one, write
it with the settings endpoint. Leaving: §19.5.6.

### 19.19 Availability

`GET /calendar/v1/{email}/busy-schedule` with query `Start`, `End` (Unix
seconds), `Timezone`, `Type` (0–3, as in §19.9.1), `Page` (from 0) and
`PageSize` (≤ 100, default 100). The email is percent-encoded in the path.

```json
{
  "BusySchedule": {
    "IsDataAccessible": true,
    "BusyTimeSlots": [ { "Start": 1700000000, "End": 1700003600 } ],
    "More": false
  }
}
```

* All four types are needed for a complete window; page while `More` is
  true.
* `IsDataAccessible` false means that the requester may not see this
  user's busy time. `BusyTimeSlots` is then null.
* Only events in calendars whose `MakesUserBusy` is 1 are counted.

### 19.20 Import

#### 19.20.1 File Checks

| Check | Error |
|---|---|
| File extension `ics`, `ical`, `ifb` or `icalendar`, or MIME type `text/calendar` | not an iCalendar file |
| Size ≤ 10 MiB | too big |
| Not empty | empty |
| Parses as `VCALENDAR` | corrupted / invalid calendar |
| `METHOD` absent or one of the methods of §19.14.1 | invalid method |
| At least one component; at most 15 000 | no events / too many |

#### 19.20.2 Component Handling

Per component: parse errors → skipped with an error; `VTODO`, `VJOURNAL`,
`VFREEBUSY` → unsupported; `VTIMEZONE` → ignored (unsupported zone noted);
anything else that is not a `VEVENT` → unsupported; `VEVENT` without
`DTSTART` → error.

A `UID` is generated as a hash UID (§19.7.6) when the event has no `UID` or
the file's method is not `PUBLISH`.

#### 19.20.3 Normalisation

Applied to every imported event, and in invitation mode to invitations:

* `UID`: truncated to the last 191 characters.
* `DTSTAMP`: converted to UTC; if it has an unsupported `TZID` or is
  missing, the current time.
* `SUMMARY`, `DESCRIPTION`, `LOCATION`: trimmed, empty values removed,
  truncated to 255 / 3000 / 255 characters.
* `SEQUENCE`: §19.11.1.
* Date-times:
  * all-day values become dates;
  * a UTC time of a non-recurring event in a file with a supported
    `X-WR-TIMEZONE` is converted to that zone;
  * a floating time takes the `X-WR-TIMEZONE` zone; without it, the zone of
    the file's `VTIMEZONE` or, for imports, the user's primary zone;
    otherwise (invitations) the event is unsupported;
  * an unsupported `TZID` (§19.25) makes the event unsupported.
* `DTSTART` and `DTEND` MUST be well-formed (date, UTC, or with `TZID`)
  and within the representable range.
* `DTEND` is kept only if the duration is positive (an all-day event with
  `DTSTART` = `DTEND` is accepted as one day). Without `DTEND`, a `DURATION`
  is converted to `DTEND`. Mixed all-day / timed start and end is an error.
* `EXDATE` without `RRULE` is an error. `EXDATE` values are converted to
  the form and zone of `DTSTART`.
* `RECURRENCE-ID` together with `RRULE` is unsupported, except in a REPLY
  (where the `RRULE` is ignored). `RECURRENCE-ID` is dropped when a hash UID
  was generated.
* `RRULE`: `UNTIL` is adjusted (all-day: a date, guessed in the zone if it
  was a date-time; timed: 23:59:59 of that day in the start zone, as UTC;
  an `UNTIL` before the start becomes the start), then the rule MUST be
  supported, consistent and have occurrences (§19.9.6).
* Imports only: alarms converted per §19.12.1 and de-duplicated; colour
  mapped to the nearest supported colour if the client supports event
  colours.

#### 19.20.4 Submission

1. Events with `RECURRENCE-ID` are processed **after** all other events.
   Each needs its series, either from this import or from the calendar
   (`GET /calendar/v1/events?UID=…`, filtered to the target calendar). No
   series → error; a series without `RRULE` → unsupported. The
   `RECURRENCE-ID` is converted to the series' form and zone.
2. Alarms: an event with alarms uses them; an event without alarms gets the
   calendar defaults (marked as using defaults).
3. Encrypt each event as a create (§19.8.4) with the importing member's
   address key and the calendar key.
4. Submit batches of 10 creates with `IsImport` 1 and `Overwrite` 1, waiting
   at least 300 ms between requests. On HTTP 429, pause all submissions for
   the largest `Retry-After` received, re-queue the batch, and continue with
   1.5× the previous delay.
5. Per-operation errors are reported per event; a failed request reports
   every event of its batch as failed.

### 19.21 Export

1. `GET /calendar/v1/{calID}/events/count` → total.
2. Enumerate IDs in pages of 100 (§19.9.3) and fetch each event.
3. Decrypt and materialise each event (§19.9.4). Auto-added invitations in
   calendars the user does not own are skipped.
4. Make each event publishable: add `SUMMARY` (empty if none); add the
   VALARM fields of §19.12.1; normalise `SEQUENCE`.
5. A failure to decrypt is reported per event. It is classified as "lost
   after password reset" when any event signature was made by one of the
   calendar's **inactive** keys, else as a decryption error.
6. Output:

```
BEGIN:VCALENDAR
PRODID:<ICAL_PRODID>
VERSION:2.0
METHOD:PUBLISH
CALSCALE:GREGORIAN
X-WR-TIMEZONE:<user's primary zone>
X-WR-CALNAME:<calendar name>
X-WR-CALDESC:<description, if any>
<VTIMEZONE for every zone used>
<VEVENT…>
END:VCALENDAR
```

### 19.22 Booking Pages

A booking page lets anyone book one of the owner's time slots. Its content
is end-to-end encrypted with a key derived from a secret that only appears
in the booking link.

#### 19.22.1 Key Derivation

* **Secret** *S*: 32 random octets.
* **Booking UID**: HKDF-SHA-256(IKM = *S*, salt = empty, info =
  `bookings.booking_id`), 32 octets. It is sent B64-encoded in owner
  requests and as URL-safe Base64 in the paths of the public endpoints.
* **Booking key salt**: 32 random octets, B64.
* **Booking key password**: B64 of HKDF-SHA-256(IKM = *S*, salt = booking key
  salt, info = `bookings.booking_key.<calendarID>`), 32 octets.
* **Link**: `BOOKING_PAGE_BASE_URL` + `/bookings#` + B64URL-NP(*S*). The
  secret is in the fragment and MUST NOT be sent to the Service.

#### 19.22.2 Creating and Editing

`POST /calendar/v1/booking`:

| Field | Content |
|---|---|
| `CalendarID` | Target calendar (writable, active). |
| `BookingUID` | §19.22.1. |
| `BookingKeySalt` | §19.22.1. |
| `EncryptedSecret` | *S* encrypted to the owner's primary address key, signed by it with critical context `bookings.secret.<calendarID>`; binary message, B64. |
| `EncryptedContent` | The content JSON (below), encrypted with the booking key password (symmetric, password-based), signed by the address key with critical context `bookings.content.<BookingUID>`; binary, B64. |
| `CalendarKeySignature` | Detached signature by the address key, critical context `bookings.calendarKey.<BookingUID>`, over the text of the calendar's primary public key SHA-256 fingerprints joined by `;`; binary, B64. |
| `Slots` | `[{"StartTime", "EndTime", "Timezone", "RRule", "DetachedSignature"}]`. |
| `MinimumNoticeMode` | Appendix C.55. |
| `ConflictCalendarIDs` | Calendars whose events block slots. |

**Content JSON** (keys in this exact order, no whitespace):
`{"description":"…","location":"…","summary":"…","<BOOKING_CONFERENCE_FLAG_KEY>":<bool>}`.
The last key is the "generate a conference link" flag; its name is a
deployment constant (§3.1) that sorts after `summary`. Missing strings are
empty.

**Slot signature**: detached binary signature, critical context
`bookings.slot.<BookingUID>`, over the text
`{"EndTime":<n>,"RRule":<"FREQ=WEEKLY" or null>,"StartTime":<n>,"Timezone":"<tz>"}`
(keys in this order). `RRule` is `FREQ=WEEKLY` for a recurring page, else
null. `DetachedSignature` is its B64.

**Edit**: `PUT /calendar/v1/booking/{bookingUID}` with `EncryptedContent`,
`EncryptedSecret`, `CalendarKeySignature`, `Slots`, `MinimumNoticeMode`,
`ConflictCalendarIDs`, computed from the decrypted secret and the stored
salt.

**Owner view**: `GET /calendar/v1/booking` and `GET …/{bookingUID}` return
`ID`, `CalendarID`, `BookingUID`, `BookingKeySalt`, `EncryptedSecret`,
`EncryptedContent`, `CreateTime`, `ModifyTime`, `MinimumNoticeMode`,
`ConflictCalendarIDs` (and slots). The owner decrypts `EncryptedSecret` with
its address keys, verifying the context `bookings.secret.<calendarID>`.

#### 19.22.3 Public View

`GET /calendar/v1/booking/external/{bookingUID}?Start=<s>&End=<e>` returns:

| Field | Notes |
|---|---|
| `CalendarID`, `BookingUID`, `BookingKeySalt` | |
| `CalendarPublicKey` | Armored primary calendar public key. |
| `CalendarKeySignature` | §19.22.2. |
| `EncryptedContent` | §19.22.2. |
| `Duration` | Slot length in seconds, or null. |
| `Timezone` | Or null. |
| `DisplayName`, `Email` | Owner. |
| `AvailableSlots` | `[{"ID", "StartTime", "EndTime", "Timezone", "RRule", "DetachedSignature", "BookingKeyPacket"}]`, already excluding conflicts and minimum notice. |
| `Version` | 2. |

The visitor derives the password from the link secret and decrypts the
content. If verification keys for `Email` are available, the content, the
slot signatures and the calendar-key signature MUST be verified with the
required contexts, and a failure MUST be shown. The next free slot after a
time is `GET …/next-slot?StartTime=<t>` → `{"NextSlot": Slot}`.

#### 19.22.4 Booking a Slot

1. **Session key**: generate a shared session key for the calendar public
   key (and, if the visitor is a logged-in Service user with a default
   calendar, also for that calendar's primary key).
   * `SharedKeyPacket`: the session key wrapped to the calendar public key.
   * `AttendeeSharedKeyPacket` (optional): the session key wrapped to the
     visitor's default calendar key, only if the visitor is logged in, has a
     default calendar, and the entered email is one of the visitor's own
     internal, active addresses. With a disabled address, booking MUST be
     refused.
2. **Event**: new `UID` (§19.7.6); `DTSTART`/`DTEND` in the slot zone;
   `SUMMARY` = `<page summary> (<visitor name>)`; `LOCATION` = the page
   location or a generated conference link; `DESCRIPTION` = the page
   description; `ORGANIZER` = the owner; one `ATTENDEE` = the visitor with
   `ROLE=REQ-PARTICIPANT`, `RSVP=TRUE`, `PARTSTAT=NEEDS-ACTION` and its
   token; `SEQUENCE:0`; `DTSTAMP`; `X-PM-BOOKINGUID` = the booking UID.
3. **Parts** (each a `VCALENDAR` with `VERSION` and `PRODID` and one
   `VEVENT`):
   * time part (clear): `UID`, `X-PM-BOOKINGUID`, `DTSTART`, `DTEND`,
     `SEQUENCE`, `ORGANIZER`, `DTSTAMP`, `RRULE` if any;
   * content part (encrypted with the session key, unsigned): `UID`,
     `X-PM-BOOKINGUID`, `SUMMARY`, `LOCATION`, `DTSTAMP`, `DESCRIPTION`;
   * attendee part (encrypted, unsigned): `UID`, `X-PM-BOOKINGUID`,
     `ATTENDEE`, `ORGANIZER`, `DTSTAMP`.
4. `POST /calendar/v1/booking/external/{bookingUID}/slots/{slotID}/confirm`:

```json
{
  "TimePart": "<clear ics>",
  "ContentPart": "<B64 binary message>",
  "AttendeeData": "<B64 binary message>",
  "AttendeeToken": "<token>",
  "SharedKeyPacket": "<B64>",
  "AttendeeSharedKeyPacket": "<B64>",
  "EmailData": {
    "Name": "<visitor>", "Email": "<visitor>",
    "Subject": "<REQUEST subject>", "Body": "<REQUEST body>",
    "Title": "<title>", "Location": "…", "Description": "…",
    "Ics": "<METHOD:REQUEST ics with VTIMEZONEs>",
    "Type": "external"
  },
  "MeetingLinkName": "<conference link name> | null"
}
```

The Service creates the event in the owner's calendar and mails the
invitation to the visitor. Because the visitor may be anonymous, this
confirmation mail is not end-to-end encrypted.

### 19.23 Video Conferencing

An event may carry a conference:

| Property | Part | Content |
|---|---|---|
| `X-PM-CONFERENCE-ID` | Shared signed | Meeting ID; parameter `X-PM-PROVIDER` = provider code (Appendix C.57). |
| `X-PM-CONFERENCE-URL` | Shared encrypted | Join URL; optional parameters `X-PM-PASSWORD` and `X-PM-HOST` (host email). |

When a conference is present, the client also appends a human-readable block
with the URL, meeting ID, password and host to `DESCRIPTION`, after removing
any previous such block, and truncates the description so that the result
fits the limit. Readers that find no conference properties MAY recognise a
conference link in `DESCRIPTION` or `LOCATION`.

* **Third-party provider** (code 1): `POST /calendar/v1/videoconferences` with
  `{"Provider": 1}` → `{"VideoConference": {"ID", "URL", "Password"?}}`. The
  user must have connected the provider account through external OAuth
  (§17.18.5).
* **Operator conference service** (code 2): meetings are created with that
  service's API. The meeting title, encrypted with the meeting's own key, is
  sent as `VideoConferencingData.MeetEncryptedTitle` in the event write.
* `AutoAddConferenceLink` (§19.3.6) asks clients to add a link
  automatically when the first attendee is added to an event that has none.
* Removing the conference removes both properties and the description block.

### 19.24 Change Logs

#### 19.24.1 Per-Calendar Change Log

Each calendar has its own change log. A client keeps one cursor per
calendar.

1. `GET /calendar/v1/{calID}/modelevents/latest` →
   `{"CalendarModelEventID": S}`.
2. Poll `GET /calendar/v1/{calID}/modelevents/{cursor}`:

```json
{
  "CalendarModelEventID": "<next cursor>",
  "More": 0,
  "Refresh": 0,
  "CalendarEvents": [ {"ID": S, "Action": I, "Event": Event-without-blob} ],
  "CalendarAlarms": [ {"ID": S, "Action": I, "Alarm": Alarm} ],
  "CalendarURL": [ {"ID": S, "Action": I, "CalendarUrl": CalendarUrl} ],
  "CalendarSubscriptions": [ {"ID": S, "Action": I, "CalendarSubscription": …} ],
  "CalendarKeys": [ {"ID": S, "Key": CalendarKey} ],
  "CalendarSettings": [ {"CalendarSettings": CalendarSettings} ]
}
```

`Action` is 0 delete (only `ID`), 1 create, 2 update. Rules:

* Event and alarm IDs are scoped to the calendar of the log.
* Event entries carry metadata only; a client fetches full events as needed.
* A `CalendarKeys` entry invalidates the bootstrap (§19.6.6).
* A `CalendarSettings` entry replaces the settings in the cached bootstrap.
* `More` = 1: poll again immediately. `Refresh` non-zero: discard cached
  events and alarms of the calendar and reload them.
* When a calendar is deleted, its log is abandoned.

#### 19.24.2 Calendar-Domain Change Log

The calendar domain joins the split change logs of §15.3:

| Domain | Latest | Fetch | Depends on |
|---|---|---|---|
| calendar | `GET /calendar/v6/events/latest` | `GET /calendar/v6/events/{id}` | core |

The envelope is that of §15.3.2 with the collections `Calendars`,
`CalendarMembers` and `CalendarUserSettings`, whose entries are `{ID,
Action}` markers. Processing:

* `Calendars`: delete → drop the calendar, its bootstrap, its key cache and
  its per-calendar log; create/update → fetch `GET /calendar/v1/{calID}` and
  `GET /calendar/v1/{calID}/members` and rebuild the calendar.
* `CalendarMembers`: find the calendar that holds the member and refetch it
  as above (unless the same response already lists it).
* `CalendarUserSettings`: refetch `GET /calendar/v1/user-settings`.
* A failure to fetch an entry falls back to re-reading the full calendar
  list.

#### 19.24.3 Legacy Unified Change Log

In the unified change log (§12.2), the same information arrives with full
objects: `Calendars` entries with `Calendar` (with `Members` on create),
`CalendarMembers` entries with `Member`, and `CalendarUserSettings` as an
object to merge. The client applies them directly, with the same cache
invalidation.

### 19.25 Time Zones

* `GET /calendar/v1/timezones` returns the IANA zone names the Service
  accepts. A client MUST NOT write a `TZID` outside this list. Zones that the
  client cannot interpret SHOULD be dropped from the list.
* Common aliases and Windows zone names in received data SHOULD be mapped to
  supported IANA names; unmappable zones make the event unsupported
  (§19.20.3).
* `GET /calendar/v1/vtimezones?Timezones[]=<tz1>&Timezones[]=<tz2>…` returns
  `VTIMEZONE` definitions. Each name is percent-encoded. A request MUST name
  between 1 and 10 zones; larger sets are split into batches. Zones that do
  not parse are skipped.

### 19.26 Error Summary

| Area | Condition | Behaviour |
|---|---|---|
| Keys | No member passphrase matches an address | Calendar unusable; report. |
| Keys | Passphrase signature invalid | Fail; MUST NOT import the key. |
| Keys | Key set-up fails after create | Hard failure; calendar has Incomplete set-up; retry later. |
| Keys | Reset needed | Offer reset (owned) or leave (shared). |
| Events | Session key cannot be decrypted | Event shown as undecryptable; export classifies it (§19.21). |
| Events | Part signature invalid | Verification failed; event still shown. |
| Events | Sync operation `Code` ≠ 1000 | That operation failed; the others may have succeeded. |
| Events | HTTP 429 | Back off per `Retry-After`. |
| Events | Truncated attendee list | Fetch remaining pages before use. |
| Invitations | Organizer address inactive | Do not send; cancellation disabled. |
| Invitations | Recipient send-preference error | Remove recipient (REQUEST/CANCEL); fail (REPLY). |
| Invitations | Duplicate attendee emails in received invitation | Unsupported. |
| Invitations | Mail send fails after calendar change (internal) | Report; calendar keeps the change. |
| Invitations | Mail send fails before calendar change (external) | Abort; calendar unchanged. |
| Sharing | Invitee not a Service user / no key | Reject that invitee. |
| Sharing | Invitation signature fails with pinned keys | Refuse unless the user overrides. |
| Sharing | Member limit | Reject excess invitees. |
| Import | File-level checks (§19.20.1) | Reject the file. |
| Import | Event-level normalisation fails | Skip the event with a typed error. |
| Subscriptions | Validation result ≠ OK | Do not create; show the status. |
| Bookings | Signature verification fails | Show a warning; booking still possible. |
| Bookings | Visitor email is a disabled own address | Refuse. |

---

## 20. File-Storage Client Profile

This section specifies the complete behaviour of a **File-Storage Client**.
A File-Storage Client is an API client that stores, lists, reads and writes
end-to-end encrypted files and folders on the Service. It also manages file
revisions, the trash, sharing with other users, public links, synchronised
devices, the photo library and albums, and the change feed of each storage
volume. The Service never sees file content, file names, folder names or
extended metadata in clear: every one of them is encrypted and signed on the
client with OpenPGP keys arranged in a tree that mirrors the folder tree.

The profile reuses the transport (§4), sessions and SRP (§5), key salts,
passphrases and key unlocking (§6), public-key lookup (§6.4), SRP verifier
generation (§16.4.3 step 4), signature contexts (§17.6.3) and the core change
log (§17.27).

### 20.1 Overview and Scope

| Area | Purpose | § |
|---|---|---|
| Transport | Base URL, identification, rate limits, storage requests, unauthenticated variants. | 20.3 |
| Data model | Volumes, shares, nodes, revisions, blocks, thumbnails, extended attributes, roles. | 20.4 |
| Endpoints | Complete endpoint reference for the file-storage domain. | 20.5 |
| Cryptographic model | Key tree, OpenPGP profile, every encryption and signature, verification rules. | 20.6 |
| Bootstrap | Main volume, root share, root folder, locked-volume recovery. | 20.7 |
| Reading the tree | Children listing, batch loading, unlocking, trash listing, folder size. | 20.8 |
| Folder creation | Creating folders. | 20.9 |
| Rename, move, copy | Re-encrypting names and passphrases for a new parent. | 20.10 |
| Trash and deletion | Trashing, restoring, permanent deletion, draft deletion. | 20.11 |
| Upload | Draft creation, block encryption, verification tokens, storage upload, commit. | 20.12 |
| Download | Block retrieval, integrity checks, manifest verification, thumbnails. | 20.13 |
| Revisions | Listing, restoring and deleting revisions. | 20.14 |
| Sharing with users | Shares, invitations, external invitations, members. | 20.15 |
| Public links | Password-protected links, SRP access, anonymous sessions, bookmarks. | 20.16 |
| Devices | Synchronised-computer roots. | 20.17 |
| Photos and albums | Photo volume, timeline, duplicates, tags, favourites, albums. | 20.18 |
| Document nodes | Collaborative documents and spreadsheets stored as nodes. | 20.19 |
| Change events | Per-volume event feed and the core-feed trigger. | 20.20 |
| Settings and ancillary | User settings, entitlements, onboarding, recently-accessed reporting. | 20.21 |
| Abuse reporting | Reporting shares and public links. | 20.22 |
| Maintenance | Share-key migration, missing hash keys, health checks. | 20.23 |
| Organisation volumes | Volumes owned by an organisation (OPTIONAL). | 20.24 |
| Errors | Error-code summary. | 20.25 |

**Relationship to SRP.** An authenticated File-Storage Client uses the
session established by §5.1–§5.4 and refreshed by §4.7. File-storage
operations do not perform a user-password SRP exchange of their own. Two
operations use SRP with a *different* secret, the public-link password:

1. **Creating or updating a public link** (§20.16.2). The client generates an
   SRP verifier for the link password exactly as for an account password
   (§16.4.3 step 4) and sends it to the Service. The Service never learns
   the password.
2. **Opening a public link** (§20.16.4). The client runs the SRP exchange of
   §5.1.3–§5.1.5 against the link (password-hash version taken from the
   handshake, salt `UrlPasswordSalt`, password = link password). Link
   verifiers are created with version 4, which does not involve a username.
   A successful exchange yields a link-scoped session.

**Key material.** Every node (file, folder, album) owns an OpenPGP **node
key**. A node key is locked with a random **node passphrase**, and the node
passphrase is encrypted to the parent's node key. At the top of each tree,
the root folder's passphrase is encrypted to a **share key**, and the share
passphrase is encrypted to an Address key of the user (§6.3). File content is
encrypted with one per-file **content session key** that is wrapped to the
file's node key. Names are encrypted to the parent's node key, so moving a
node re-wraps the name and passphrase to the new parent without touching the
content.

**Out of scope.** The real-time collaboration protocol of document nodes, the
local search index, local caches and their encryption, thumbnail image
synthesis, and any presentation behaviour. Where a local choice affects the
wire, this section says so.

### 20.2 Additional Terminology

| Term | Meaning |
|---|---|
| **Volume** | A storage container owned by one user (or organisation). A user has at most one active regular volume and at most one active photo volume (§20.4.2). |
| **Share** | An entry point into a volume's node tree with its own share key. Every root folder hangs below a root share. A standard share grants other users access to a subtree (§20.4.3). |
| **Root share** | A share of type Main, Device or Photo. It sits at a volume root and is encrypted to the owner's Address key. |
| **Standard share** | A share of type 2 created on a non-root node to share it with users or through a public link. It is encrypted to both the node key of its root node and an Address key. |
| **Context share** | For a given node and user: the share closest to the volume root through which the user reaches the node. Its membership address is the **context address**, used for every signature the user makes on nodes below it. |
| **Node** (link) | A file, folder or album in a volume. The wire calls it a **link**; this document uses both terms. |
| **Node key** | The OpenPGP private key of one node. |
| **Node passphrase** | The random secret that locks a node key. |
| **Hash key** | A random secret of a folder or album. HMAC key for the lookup hashes of its children's names (§20.6.7). |
| **Lookup hash** | Hex HMAC-SHA-256 of a child name under the parent's hash key. The Service uses it to detect name collisions without seeing names. |
| **Content session key** | The OpenPGP session key that encrypts all blocks and thumbnails of a file. Its encrypted form is the **content key packet**. |
| **Revision** | One version of a file's content: an ordered list of blocks plus thumbnails and extended attributes. States: draft, active, obsolete. |
| **Block** | One encrypted chunk of file content, at most 4 MiB of plaintext (§20.4.5). |
| **Manifest** | The concatenation of the SHA-256 digests of a revision's encrypted thumbnails and blocks. The uploader signs it (§20.6.11). |
| **Extended attributes** (XAttr) | An encrypted, signed JSON object carrying the claimed modification time, size, block sizes, digest and media metadata of a file or folder (§20.4.7). |
| **Draft** | A node or revision in the Draft state, created by an upload and not yet committed. |
| **Storage URL** | A short-lived bare URL plus token at which one block or thumbnail is uploaded or downloaded. Storage URLs are not under `API_BASE_URL`. |
| **Verification code** | A Service-issued secret per draft revision. XORed with the head of each encrypted block, it proves the block was encrypted with the right content session key (§20.12.4). |
| **Public link** (share URL) | A password-protected URL that gives access to the subtree of a standard share (§20.16). |
| **Generated password** | The 12-character random part of a public-link password that travels in the URL fragment. |
| **Custom password** | An optional extra password chosen by the link creator and appended to the generated password. |
| **Anonymous node** | A node created through a public link by a visitor without an account. Its signatures are made with node keys instead of Address keys, and its signature e-mail is null. |
| **Device** | A synchronised computer. Each device has its own root share and root folder on the main volume (§20.17). |
| **Photo** | A file node in the photo volume with capture-time metadata (§20.18). **Related photos** are secondary files (for example the video part of a live photo) attached to a **main photo**. |
| **Album** | A node of type 3 in the photo volume that references photos without owning them (§20.18.6). |
| **Content hash** | Hex HMAC-SHA-256 of the lower-case hex SHA-1 of a photo's plaintext under a folder or album hash key. Used for photo de-duplication. |
| **Bookmark** | A saved public link, stored on the Service with its password encrypted to the user (§20.16.8). |
| **Client UID** | An opaque identifier a client attaches to drafts so that it can recognise its own drafts after a failure. It MAY be persistent per installation or per revision. |

### 20.3 Transport Profile

#### 20.3.1 Base URL and Requests

1. File-storage endpoints are served under `FILE_API_BASE_URL` (§3.1). If the
   deployment does not configure it, `API_BASE_URL` is used. Paths in this
   section are relative to that base.
2. Requests follow §4.1. JSON bodies use `Content-Type: application/json`.
   Multipart bodies (§20.12.7) MUST NOT set `Content-Type` manually other than
   with the generated boundary.
3. The authenticated headers of §4.2 (`x-pm-uid`, `Authorization`) apply. A
   client MAY send `Accept: <API_ACCEPT_MEDIA_TYPE>` and SHOULD send a
   `Language` header with the user's language tag (default `en`); the Service
   localises the `Error` string with it.
4. **Timeouts.** Metadata requests SHOULD time out after 30 s. Storage
   requests (§20.3.5) SHOULD time out after 600 s.

#### 20.3.2 Client Identification

Every request MUST carry `x-pm-appversion` (§4.2). A first-party build uses
its assigned product token. A client that is not a first-party build MUST
identify itself honestly with:

```
external-<FILE_PRODUCT_TOKEN>-<name>@<major>.<minor>.<patch>[-<channel>][+<suffix>]
```

* `<name>`: the project identifier, lower-case letters and underscores.
* `<channel>`: `stable`, `beta` or `alpha`.
* `<suffix>`: optional build metadata such as a short commit hash.

A client MUST NOT present the identifier of another application. The
Service MAY block specific versions that are known to corrupt data, and MAY
rate-limit or block clients that do not follow §20.3.3.

#### 20.3.3 Operational Requirements

The following rules protect the Service. They apply to every
File-Storage Client:

1. **Use the change feed.** Keep local state current with the event feed of
   §20.20. A client MUST NOT poll listing endpoints or re-traverse the tree
   recursively to detect changes.
2. **Cache.** Decrypted node metadata and unlocked keys SHOULD be cached and
   invalidated by events, so that the same node is not fetched or decrypted
   repeatedly.
3. **Bound parallelism.** Respect the limits of §20.3.6.
4. **Back off.** Respect §20.3.4.

#### 20.3.4 Retries and Rate Limits

The general rules of §4.5–§4.7 apply, with the following file-storage
profile, which the reference client implements:

| Condition | Behaviour |
|---|---|
| Caller cancellation | Fail immediately, no retry. |
| Client reports offline | Wait 5 s and retry indefinitely. After 10 consecutive offline failures, pause transfers until a request succeeds. |
| Request timeout | Wait 1 s and retry; at most 3 attempts in total. |
| Transient network error | Wait 5 s and retry; at most 3 attempts in total. |
| Any other transport exception | Retry once after 1 s. |
| HTTP 429 | Wait `retry-after` seconds (default 10 s) and retry. After **50** consecutive 429 responses, refuse to send further requests for **60 s** and surface a throttled condition. |
| HTTP ≥ 500 | Retry once after 1 s. After **10** consecutive 5xx responses, refuse further requests for **60 s**. |
| HTTP 401 | Refresh the session (§4.7). For a public-link session, redo the link handshake (§20.16.4) and retry once. |

A JSON response is successful only if the HTTP status is 2xx **and** `Code`
is 1000, 1001 or 1002. `1002` means the Service accepted the request for
asynchronous processing (revision restore, emptying a large trash).

Because a retried mutation may already have been applied, clients MUST make
retried mutations safe: a commit retried after an ambiguous failure is
checked with §20.12.9, and a create retried after an ambiguous failure is
reconciled through the conflict details of §20.4.12.

#### 20.3.5 Storage Requests

Block and thumbnail content moves directly between the client and storage
URLs returned by the API.

* **Download:** `GET <BareURL>` with header `pm-storage-token: <Token>`. The
  response body is the raw encrypted block. No session headers are sent and
  no cookies or credentials are attached.
* **Upload:** `POST <BareURL>` with header `pm-storage-token: <Token>` and a
  `multipart/form-data` body with exactly one part named `Block` (file name
  `blob`) holding the encrypted block octets.
* HTTP 404 from a storage URL means the token has expired or was consumed.
  The client MUST obtain a fresh URL (§20.12.6, §20.13.3) and retry. Other
  statuses ≥ 400 carry an API Error object (§4.4).
* Download tokens are valid for `DownloadTokenExpirationTimeInSec` (1800 s);
  upload tokens for `UploadTokenExpirationTimeInSec` (10 800 s).
* Storage requests are subject to the 429 and 5xx rules of §20.3.4.

#### 20.3.6 Concurrency Limits

| Resource | Limit (reference client) |
|---|---|
| Metadata requests in flight per client | 15 |
| Node IDs per details request | 100 |
| Thumbnail IDs per thumbnail request | 30 (Service maximum) |
| Concurrent file uploads | 5 |
| Blocks uploading per file | 5 (reduced to 1 after an upload timeout) |
| Encrypted blocks buffered per file | 15 |
| Concurrent file downloads | 5 |
| Blocks downloading per file | 10 |
| Thumbnail downloads in flight | 10 |
| Blocks per revision page when downloading | 20 |
| Recently-accessed items per report | 50 |

#### 20.3.7 Unauthenticated (Public-Link) Variants

A public-link session (§20.16.4) uses the same endpoints as an authenticated
client, with one rewrite: every path that starts with `/drive/` is sent as
`/drive/unauth/…` instead, except paths that start with `/drive/urls/` or
`/drive/v2/urls/`, which are sent unchanged. For example,
`/drive/v2/volumes/{volumeID}/links` becomes
`/drive/unauth/v2/volumes/{volumeID}/links`. The available unauthenticated
endpoints are listed in §20.5.13.

### 20.4 Data Model

#### 20.4.1 Identifiers and Encodings

* Volume, share, link, revision, thumbnail, device and share-URL IDs are
  opaque strings (encrypted IDs, typically URL-safe Base64). Member,
  invitation and external-invitation IDs are shorter opaque strings. Clients
  MUST treat all IDs as opaque and case-sensitive.
* A node is identified globally by the pair (VolumeID, LinkID). LinkIDs are
  unique only within a volume. A revision is identified by (VolumeID, LinkID,
  RevisionID); a thumbnail by (VolumeID, LinkID, ThumbnailID). A client MAY
  compose these pairs into local identifiers of its own choosing.
* Field encodings used below:

| Notation | Encoding |
|---|---|
| **PGPMessage** | Armored OpenPGP message. |
| **PGPSignature** | Armored OpenPGP detached signature. |
| **PGPPrivateKey** | Armored, passphrase-locked OpenPGP private key. |
| **BinaryString** | B64 of raw octets. |
| **HexBinaryString** | Lower-case hexadecimal of raw octets. |
| **Email** | An e-mail address of one of the user's addresses (or of another user). |

* Times are Unix seconds. File-storage endpoints use JSON booleans
  (`true`/`false`) unless a field is documented as an integer flag.

#### 20.4.2 Volume

| Field | Type | Meaning |
|---|---|---|
| `VolumeID` | ID | Volume identifier. `ID` is a deprecated alias. |
| `CreateTime`, `ModifyTime` | int | Times. `CreationTime` is a deprecated alias of `CreateTime`. |
| `UsedSpace` | int | Bytes counted against the quota. |
| `DownloadedBytes`, `UploadedBytes` | int | Traffic counters. |
| `State` | int | 1 Active, 3 Locked. |
| `Type` | int | 1 Regular, 2 Photo, 3 Organisation. |
| `Share` | object | The volume's main root share: `{ "ShareID", "ID" (deprecated alias), "LinkID" }`. `LinkID` is the root folder. |
| `RestoreStatus` | int or null | Locked-volume restore progress: 0 done, 1 in progress, −1 failed. |
| `MaxSpace` | int or null | Deprecated. |

A **locked** volume belonged to keys the user can no longer unlock (address
deleted or keys reset by a password reset). Its root shares are locked until
restored with recovered keys (§20.7.4) or deleted.

#### 20.4.3 Share

**Share types:** 1 Main (root of the regular volume), 2 Standard
(collaborative share on a non-root node), 3 Device (root of a device), 4
Photo (root of the photo volume), 5 Organisation (root of an organisation
volume).

**Share states:** 1 Active, 2 Deleted, 3 Restored, 6 Locked.

**Share listing entry** (`GET /drive/shares`):

| Field | Meaning |
|---|---|
| `ShareID`, `VolumeID`, `LinkID` | Identity and root node. |
| `Type`, `State`, `VolumeType` | As above. |
| `Creator` | E-mail of the share creator. |
| `Locked` | true if the user's membership is locked. |
| `CreateTime`, `ModifyTime` | Times. |
| `LinkType` | Deprecated. Node type of the root (1 folder, 2 file, 3 album). |
| `PermissionsMask`, `Flags`, `BlockSize`, `VolumeSoftDeleted`, `CreationTime` | Deprecated. |

**Share bootstrap** (`GET /drive/shares/{shareID}`) adds:

| Field | Meaning |
|---|---|
| `Key` | PGPPrivateKey: the share key. |
| `Passphrase` | PGPMessage: the share passphrase. The Service returns it with the key packet(s) that the requesting user can decrypt (see below). |
| `PassphraseSignature` | PGPSignature over the passphrase, by the creator's Address key. |
| `AddressID` | The requesting user's address of the membership. Null when the user reaches the share only through an ancestor. |
| `AddressKeyID` | Deprecated. |
| `Memberships` | The user's own memberships of this share (MemberResponse objects, §20.4.11). |
| `PossibleKeyPackets` | Deprecated. `[{AddressID, AddressKeyID, KeyPacket, State}]`. |
| `RootLinkRecoveryPassphrase` | PGPMessage or null: the root folder passphrase encrypted to the share key, kept for recovering locked volumes (§20.7.4). |
| `EditorsCanShare` | true if editors may re-share this standard share. |

The Service stores each share passphrase as one data packet and several key
packets: one per member Address key, plus (for standard shares) one to the
node key of the shared node. When a member fetches the share, `Passphrase`
contains the key packet(s) relevant to that member followed by the data
packet, so that it decrypts with the member's Address keys.

**Primary root bootstrap** (`GET /drive/v2/shares/my-files`,
`GET /drive/v2/shares/photos`):

```json
{
  "Code": 1000,
  "Volume": { "VolumeID": "…", "UsedSpace": 0 },
  "Share": {
    "ShareID": "…", "CreatorEmail": "…", "Key": "<PGPPrivateKey>",
    "Passphrase": "<PGPMessage>", "PassphraseSignature": "<PGPSignature>",
    "AddressID": "…",
    "InviterSharePassphraseKeyPacketSignature": null,
    "InviteeSharePassphraseSessionKeySignature": null
  },
  "Link": { "Link": {…LinkDto…}, "Folder": {…}, "Sharing": null, "Membership": null, "File": null, "Album": null }
}
```

HTTP 422 with code 2501 means the volume does not exist yet (§20.7.1).

#### 20.4.4 Node

The current node representation is returned by
`POST /drive/v2/volumes/{volumeID}/links` (and its photo-volume twin) as a
list of **details objects**, one per node, each with these members:

| Member | Present for | Content |
|---|---|---|
| `Link` | all | LinkDto (below). |
| `Folder` | folders | `{ "NodeHashKey": PGPMessage, "XAttr": PGPMessage or null, "IsImported": bool }` |
| `File` | files | FileDto (below). |
| `Album` | albums | AlbumDto (§20.18.6). |
| `Photo` | photos (photo volume) | PhotoFileDto (§20.18.2). |
| `Sharing` | shared nodes | `{ "ShareID", "ShareURLID": ID or null }`; null if the node is not a share root. |
| `Membership` | share roots the user is a member of | MembershipDto (§20.4.11); null for the owner and for non-members. |

**LinkDto:**

| Field | Type | Meaning |
|---|---|---|
| `LinkID` | ID | Node identifier. |
| `Type` | int | 1 Folder, 2 File, 3 Album. |
| `ParentLinkID` | ID or null | Parent. Null for volume roots, and for share roots reached only through that share (the user has no access to the parent). |
| `State` | int | 0 Draft, 1 Active, 2 Trashed. |
| `CreateTime` | int | Creation time. |
| `ModifyTime` | int | Last Service-side modification (for files: last revision commit). The real modification time is in the extended attributes. |
| `TrashTime` | int or null | When the node was trashed. |
| `Name` | PGPMessage | Encrypted name (§20.6.6). |
| `NameHash` | Hex or null | Lookup hash of the name under the parent's hash key. Null for roots. |
| `NodeKey` | PGPPrivateKey | Node key. |
| `NodePassphrase` | PGPMessage | Node passphrase, encrypted to the parent key. |
| `NodePassphraseSignature` | PGPSignature | Signature over the passphrase plaintext. |
| `SignatureEmail` | Email or null | Address that signed the passphrase (and, for folders, the hash key and XAttr). Null for anonymous nodes. |
| `NameSignatureEmail` | Email or null | Address that signed the name. Null when signed anonymously. |
| `OwnedBy` | object | `{ "Email": owner e-mail for personal volumes, "Organization": name for organisation volumes }`. Both null in public-link contexts. |
| `DirectPermissions` | int or null | The user's direct permission bits on this node (§20.4.8), null if none. |
| `ThirdParty` | bool | Best-effort flag: created by a third-party client. |
| `Sdk` | bool | Created through the reference client library. |

**FileDto:**

| Field | Type | Meaning |
|---|---|---|
| `ActiveRevision` | object or null | ActiveRevisionDto (below). Null for drafts. |
| `TotalEncryptedSize` | int | Sum of all revision sizes counted against the quota (blocks and thumbnails, excluding zero-rated revisions). |
| `ContentKeyPacket` | BinaryString | The content session key encrypted to the node key (§20.6.8). |
| `ContentKeyPacketSignature` | PGPSignature or null | Signature over the session key (§20.6.8). |
| `MediaType` | string or null | MIME type of the file. |

**ActiveRevisionDto:**

| Field | Type | Meaning |
|---|---|---|
| `RevisionID` | ID | Revision identifier. |
| `CreateTime` | int | Commit time. |
| `EncryptedSize` | int | Encrypted size of all blocks and thumbnails. |
| `ManifestSignature` | PGPSignature or null | §20.6.11. |
| `XAttr` | PGPMessage or null | Extended attributes (§20.4.7). |
| `SignatureEmail` | Email or null | Address that signed the manifest, blocks and XAttr. Null for anonymous uploads. |
| `Thumbnails` | array | `[{ "ThumbnailID", "Type", "Hash": BinaryString (SHA-256 of the encrypted thumbnail), "EncryptedSize" }]` |
| `ChecksumVerified` | bool | The uploader verified the content SHA-1 against an expected value. |
| `IsImported` | bool | Created by the import service on the user's behalf. |
| `ThirdParty`, `Sdk` | bool | As for LinkDto. |
| `Photo` | object or null | Deprecated; use the photo-volume representation. |

**Legacy representation.** The deprecated endpoints that address nodes
through a share (§20.5.14) return an **ExtendedLink** object instead. It
carries the same cryptographic fields under different names: `Hash`
(= `NameHash`), `MIMEType`, `Size` (encrypted size of the active revision),
`TotalSize`, `Trashed` (= `TrashTime`), `Attributes` (always 1),
`Permissions` (always 7), `SignatureAddress` (deprecated alias of
`SignatureEmail`), `XAttr`, and the sub-objects `FileProperties`
(`ContentKeyPacket`, `ContentKeyPacketSignature`, `ActiveRevision` with `ID`,
`CreateTime`, `Size`, `ManifestSignature`, `SignatureEmail`, `State`,
`Thumbnails`, `Photo`, `ChecksumVerified`), `FolderProperties`
(`NodeHashKey`), `AlbumProperties`, `PhotoProperties`, `DocumentProperties`
(`Size`), `SharingDetails` (`ShareID`, `ShareUrl`), and the deprecated
`Shared`, `ShareIDs`, `ShareUrls`, `NbUrls`, `ActiveUrls`, `UrlsExpired`. A
new client SHOULD use the details representation and MUST be able to read
both if it uses any legacy endpoint.

#### 20.4.5 Revision and Blocks

**Revision states:** 0 Draft, 1 Active, 2 Obsolete. A file has exactly one
active revision once committed. Committing a new revision makes the previous
active revision obsolete. Obsolete revisions are retained according to the
user's retention setting (§20.21.1) and entitlements.

**Revision** (`GET …/revisions/{revisionID}`):

| Field | Type | Meaning |
|---|---|---|
| `ID` | ID | Revision identifier. |
| `State` | int | As above. |
| `Size` | int | Encrypted size in octets. |
| `CreateTime` | int or null | Creation time. |
| `ManifestSignature` | PGPSignature or null | §20.6.11. |
| `XAttr` | PGPMessage or null | §20.4.7. |
| `SignatureEmail` | Email or null | Signer of manifest, blocks and XAttr. `SignatureAddress` is a deprecated alias. |
| `Thumbnails` | array | `[{ "ThumbnailID", "Type", "Hash", "Size" }]`. |
| `Blocks` | array | Block descriptors of the requested page (detailed revision only). |
| `Photo` | object or null | Photo metadata (photo volume). |
| `ClientUID` | string or null | Client UID of the creator. |
| `ChecksumVerified`, `IsImported`, `ThirdParty`, `Sdk` | bool | As for ActiveRevisionDto. |
| `Thumbnail`, `ThumbnailHash`, `ThumbnailSize` | — | Deprecated. |

**Block descriptor:**

| Field | Meaning |
|---|---|
| `Index` | 1-based position. Indices are consecutive starting at 1. |
| `Hash` | BinaryString: SHA-256 of the **encrypted** block. |
| `BareURL`, `Token` | Storage URL for download (null when `NoBlockUrls` was requested). `URL` is deprecated. |
| `EncSignature` | Deprecated. PGPMessage: encrypted detached signature of the plaintext block (§20.6.9). |
| `SignatureEmail` | Deprecated. |

**Constants (Service):**

| Constant | Value |
|---|---|
| Plaintext block size used by clients | 4 MiB (4 194 304 octets); every block except the last MUST be exactly this size. |
| `BlockMaxSizeInBytes` (encrypted) | 5 300 000 |
| `ThumbnailMaxSizeInBytes` (encrypted, types 1 and 3) | 69 632 |
| HD thumbnail maximum (encrypted, type 2) | 1 052 672 |
| `DraftRevisionLifetimeInSec` | 14 400 (an uncommitted draft revision expires after 4 h) |
| `ExtendedAttributesMaxSizeInBytes` | 65 535 |
| `UploadTokenExpirationTimeInSec` | 10 800 |
| `DownloadTokenExpirationTimeInSec` | 1 800 |
| Small-upload maximum | 128 KiB of encrypted content plus thumbnails (§20.12.7) |

#### 20.4.6 Thumbnails

| Type | Name | Content |
|---|---|---|
| 1 | Preview | Image whose longest edge is at most 512 px. Encrypted size ≤ 69 632 octets. |
| 2 | HD preview | Image whose longest edge is at most 1920 px. Encrypted size ≤ 1 052 672 octets. Generated for images whose longest edge exceeds 1920 px, or whose format is not JPEG or WebP. Not generated for videos. |
| 3 | Machine-learning | Reserved for on-device analysis. Encrypted size ≤ 69 632 octets. |

Thumbnails are JPEG or WebP. The reference client encodes at decreasing
qualities (0.7, 0.5, 0.3, 0.1, 0) until the output is below 90 % of the
limit. A revision has at most one thumbnail per type. Thumbnail content is
encrypted with the file's content session key (§20.6.10) and is part of the
manifest (§20.6.11).

#### 20.4.7 Extended Attributes

Extended attributes are a UTF-8 JSON object, encrypted and signed as in
§20.6.9 and limited to 65 535 octets. All members are claims by the
uploader; a reader MUST treat them as untrusted metadata.

**Folder:**

```json
{ "Common": { "ModificationTime": "2025-03-01T10:20:30.000Z" } }
```

**File:**

```json
{
  "Common": {
    "ModificationTime": "2025-03-01T10:20:30.000Z",
    "Size": 10485765,
    "BlockSizes": [4194304, 4194304, 2097157],
    "Digests": { "SHA1": "<40 lower-case hex digits>" }
  },
  "Media":    { "Width": 4032, "Height": 3024, "Duration": 12.5 },
  "Location": { "Latitude": 46.2, "Longitude": 6.15 },
  "Camera":   {
    "CaptureTime": "2025-03-01T10:20:30+02:00",
    "Device": "<camera model>",
    "Orientation": 1,
    "SubjectCoordinates": { "Top": 10, "Left": 20, "Bottom": 30, "Right": 40 }
  },
  "iOS.photos": { "ICloudID": "<string>", "ModificationTime": "<ISO 8601>" }
}
```

| Member | Rules |
|---|---|
| `Common.ModificationTime` | ISO 8601 UTC timestamp of the source file's last modification. Omitted if unknown or invalid. |
| `Common.Size` | Plaintext size in octets. |
| `Common.BlockSizes` | Plaintext size of each block, in index order. Every entry MUST be > 0; an empty file has no entries. |
| `Common.Digests.SHA1` | Lower-case hex SHA-1 of the whole plaintext. |
| `Media` | Width and height in pixels; duration in seconds (audio and video). |
| `Location` | Decimal degrees. |
| `Camera.CaptureTime` | ISO 8601. If the source metadata carries a UTC offset, the wall-clock time with that offset; otherwise the UTC instant. |
| `Camera.Orientation` | EXIF orientation (1–8). |
| `Camera.SubjectCoordinates` | Subject area in pixels: a point (x, y) gives Top = Bottom = y, Left = Right = x; a circle (x, y, d) gives a square of half-side ⌊d/2⌋; a rectangle (x, y, w, h) gives half-sides ⌊w/2⌋ and ⌊h/2⌋ around (x, y). |
| other members | Platform-specific; preserved but not interpreted. A writer MUST NOT put platform-specific data inside `Common`. |

**Parsing rules.** A reader MUST ignore a member that has the wrong JSON
type, and MUST ignore the whole object if it is not valid JSON (the file
remains usable). `BlockSizes` containing a non-positive entry MUST be
ignored. For files created before 2025-01-01, `BlockSizes` MUST be sorted in
descending order before use, because one historical writer did not keep the
last (smaller) block at the end. Some historical writers emitted a trailing
`0` entry for files that are an exact multiple of the block size; such a list
fails the positivity rule and is ignored.

#### 20.4.8 Permissions and Roles

Permissions are bit sets: 4 read, 2 write, 16 administer.

| Value | Role | Grants |
|---|---|---|
| 4 | Viewer | Read the subtree. |
| 6 | Editor | Viewer plus create, rename, move, upload, trash. |
| 22 | Admin | Editor plus manage the share: invitations, members, public link. |

Public links accept only 4 and 6. A role on a share applies to the whole
subtree. A node's **direct role** is: Admin if the node is in a volume the
user owns; otherwise the role of the user's membership on the node's share
root (`Membership.Permissions`); nodes below a share root **inherit** the
role of the nearest ancestor share root. A client MUST NOT offer operations
the role does not allow; the Service enforces them (code 2011).

`EditorsCanShare` on a standard share lets members with role Editor invite
others and manage the public link. Only the volume owner and Admin members
may change it.

#### 20.4.9 Device

| Field | Meaning |
|---|---|
| `Device.DeviceID` | Device identifier. |
| `Device.VolumeID` | The main volume holding the device root. |
| `Device.Type` | 1 Windows, 2 macOS, 3 Linux. |
| `Device.SyncState` | 0 Disabled, 1 Enabled. |
| `Device.LastSyncTime` | Last synchronisation time, or null. |
| `Device.CreateTime`, `Device.ModifyTime` | Times. `CreationTime` is deprecated. |
| `Share.ShareID`, `Share.LinkID` | The device root share and root folder. |
| `Share.Name` | Deprecated clear-text name. Current devices carry their name as the encrypted name of the root folder (§20.17). |

#### 20.4.10 Public Link (Share URL)

| Field | Meaning |
|---|---|
| `ShareURLID`, `ShareID`, `Token` | Identity. `Token` is the path component of the public URL. |
| `PublicUrl` | Absolute URL of the link, without fragment. |
| `CreateTime`, `ExpirationTime`, `LastAccessTime` | Times. `ExpirationTime` is null for links that never expire. |
| `MaxAccesses`, `NumAccesses` | Access limit (0 = unlimited) and counter of started downloads. |
| `CreatorEmail` | Address that created the link. |
| `Permissions` | 4 or 6. |
| `Flags` | Bit 0 (1): custom password set. Bit 1 (2): generated password included. Values: 0 legacy random password, 1 legacy custom password, 2 generated password, 3 generated plus custom password. |
| `Password` | PGPMessage: the full link password encrypted to the creator's Address key (§20.16.2). |
| `UrlPasswordSalt`, `SRPVerifier`, `SRPModulusID` | SRP verifier data for the link password. |
| `SharePasswordSalt` | BinaryString: salt for deriving the share-passphrase key from the password. |
| `SharePassphraseKeyPacket` | BinaryString: share passphrase session key encrypted with the password-derived key. |
| `Name` | Deprecated. |

#### 20.4.11 Members and Invitations

**Member** (share administration view, `GET /drive/v2/shares/{shareID}/members`):
`{ "MemberID", "InviterEmail", "Email", "Permissions", "KeyPacket",
"KeyPacketSignature", "SessionKeySignature", "CreateTime" }`.

**Membership** (own view, inside a share bootstrap):
`{ "MemberID", "ShareID", "AddressID", "AddressKeyID", "Inviter",
"Permissions", "KeyPacket", "KeyPacketSignature", "SessionKeySignature",
"State" (1 active, 2 deleted, 3 locked), "CreateTime", "ModifyTime" }`. A
locked membership belongs to a disabled address or to keys made inactive by a
password reset; it cannot decrypt until the keys are recovered.

**MembershipDto** (inside node details): `{ "ShareID", "MembershipID",
"AddressID", "Permissions", "InviteTime", "InviterEmail",
"MemberSharePassphraseKeyPacket", "InviterSharePassphraseKeyPacketSignature",
"InviteeSharePassphraseSessionKeySignature", "SharePassphrase",
"SharePassphraseSignature", "ShareCreatorEmail", "ShareKey" }`.

| Field | Meaning |
|---|---|
| `KeyPacket` / `MemberSharePassphraseKeyPacket` | BinaryString: the share passphrase session key encrypted to the member's Address key. |
| `KeyPacketSignature` / `InviterSharePassphraseKeyPacketSignature` | Signature by the inviter over the key packet octets, context `drive.share-member.inviter`. |
| `SessionKeySignature` / `InviteeSharePassphraseSessionKeySignature` | Signature by the member over the raw session key, context `drive.share-member.member`. |

**Invitation** (to a user who has an account): `{ "InvitationID",
"InviterEmail", "InviteeEmail", "Permissions", "KeyPacket",
"KeyPacketSignature", "CreateTime", "State" }`. State: 1 pending, 2 rejected,
3 deleted. The inviter never learns that an invitation was rejected; it
remains listed.

**External invitation** (to an e-mail address without an account):
`{ "ExternalInvitationID", "InviterEmail", "InviteeEmail", "Permissions",
"ExternalInvitationSignature", "State", "CreateTime" }`. State: 1 pending, 2
user registered (the invitee created an account and the invitation can be
converted, §20.15.7), 4 deleted.

**Share target types** (used in listings): 0 root (main, device or photo), 1
folder, 2 file, 3 album, 4 photo, 5 document or spreadsheet. A client MUST
NOT derive the node type or media type from the target type.

#### 20.4.12 Multi-Status and Conflict Responses

**Multi-status.** Batch endpoints answer `{"Code": 1001, "Responses":
[{ "LinkID", "Response": {"Code", "Error"?, "Details"?} }]}`. Each item
succeeds or fails independently; an item succeeded if its `Code` is 1000.
`delete_multiple` on share URLs uses `ShareURLID` instead of `LinkID`.

**Name conflict.** Creating, moving, copying or renaming into a name already
used under the same parent fails with code **2500** and:

```json
{
  "Code": 2500,
  "Error": "…",
  "Details": {
    "ConflictLinkID": "…",
    "ConflictRevisionID": "… or null",
    "ConflictDraftRevisionID": "… or null",
    "ConflictDraftClientUID": "… or null"
  }
}
```

`ConflictDraftRevisionID` is set when the conflicting node is a draft;
`ConflictDraftClientUID` is that draft's client UID. `RevisionID` is a
deprecated alias of `ConflictDraftRevisionID`.

**Share conflict.** Creating a second share on the same node fails with code
2500 and `Details: { "ConflictLinkID", "ConflictShareID" }`.

### 20.5 Endpoint Reference

Paths are relative to `FILE_API_BASE_URL`. `{vol}`, `{share}`, `{link}`,
`{rev}` stand for VolumeID, ShareID, LinkID and RevisionID. Responses always
include `"Code"`; it is omitted below. "MS" denotes a multi-status response
(§20.4.12). "LinkIDs" denotes the body `{"LinkIDs": [ID, …]}`.

#### 20.5.1 Volumes

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| GET | `/drive/volumes` | — | `{"Volumes": [Volume]}` | The user's own volumes (zero to two), including locked ones. `Page`/`PageSize` are deprecated. |
| POST | `/drive/volumes` | `{"AddressID", "AddressKeyID", "ShareKey", "SharePassphrase", "SharePassphraseSignature", "FolderName", "FolderKey", "FolderPassphrase", "FolderPassphraseSignature", "FolderHashKey"}` | `{"Volume": Volume}` | Creates the regular volume, its main share and root folder (§20.7.2). If a locked regular volume exists, it is re-activated with the new root instead. `VolumeName`, `ShareName` are deprecated. |
| GET | `/drive/volumes/{vol}` | — | `{"Volume": Volume}` | |
| PUT | `/drive/volumes/{vol}/restore` | `{"SignatureAddress", "AddressKeyID", "MainShares": [...], "Devices": [...], "PhotoShares": [...]}` | — | Restores locked root shares (§20.7.4). |
| PUT | `/drive/volumes/{vol}/delete_locked` | — | — | Deletes the locked root shares of the volume. |

#### 20.5.2 Shares

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| GET | `/drive/v2/shares/my-files` | — | Primary root bootstrap (§20.4.3) | 422/2501 if no active regular volume. |
| GET | `/drive/v2/shares/photos` | — | Primary root bootstrap | 422/2501 if no photo volume. |
| GET | `/drive/shares` | query `AddressID?`, `ShowAll=0\|1`, `ShareType?` | `{"Shares": [ShareListEntry]}` | By default only shares with an active membership; `ShowAll=1` adds locked and disabled ones. |
| GET | `/drive/shares/{share}` | — | Share bootstrap (§20.4.3) | |
| POST | `/drive/volumes/{vol}/shares` | `{"AddressID", "RootLinkID", "ShareKey", "SharePassphrase", "SharePassphraseSignature", "PassphraseKeyPacket", "NameKeyPacket"}` | `{"Share": {"ID", "EditorsCanShare"}}` | Creates a standard share (§20.15.1). 2500 with share-conflict details if one exists. `Name` is deprecated. |
| DELETE | `/drive/shares/{share}` | query `Force=0\|1` | — | Standard shares only. Without `Force`, fails with 2005 while members, invitations or URLs remain. |
| PUT | `/drive/shares/{share}/editors-can-share` | `{"Value": bool}` | — | Volume owner or Admin only. |
| GET | `/drive/volumes/{vol}/links/{link}/context` | — | `{"ContextShareID"}` | The highest share the user can access above the node. 2501 if none. |
| GET | `/drive/v2/volumes/{vol}/shares` | query `AnchorID?` | `{"Links": [{"ShareID", "LinkID", "ContextShareID"}], "AnchorID", "More"}` | Shared by me: standard shares that still have members, invitations or URLs. |
| GET | `/drive/v2/sharedwithme` | query `AnchorID?` | `{"Links": [{"VolumeID", "ShareID", "LinkID", "ShareTargetType"}], "AnchorID", "More"}` | Shares the user can access as a non-owner. |
| GET | `/drive/v2/user-link-access` | query `LinkID`, `VolumeID?`, `ShareID?` | `{"ContextShare": {"VolumeID", "ShareID", "LinkID"} or null, "Invitations": [PendingInvitationItem] or null}` | Resolves how the user can reach a node referenced by a copied URL: an existing context share, or pending invitations. |

#### 20.5.3 Nodes: Reading

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/v2/volumes/{vol}/links` | LinkIDs (≤ 100) | `{"Links": [Details]}` | Node details (§20.4.4). Order is not guaranteed. MUST NOT be used for photo volumes; use §20.5.10. |
| GET | `/drive/v2/volumes/{vol}/folders/{link}/children` | query `AnchorID?`, `FoldersOnly=0\|1` | `{"LinkIDs": [ID], "AnchorID", "More"}` | Child IDs page by page. Continue with the returned `AnchorID` while `More` is true. 2032: sharing temporarily disabled and the user is not the owner. |
| POST | `/drive/v2/volumes/{vol}/links/{link}/checkAvailableHashes` | `{"Hashes": [Hex], "ClientUID": [string] or null}` | `{"AvailableHashes": [Hex], "PendingHashes": [{"Hash", "RevisionID", "LinkID", "ClientUID"}]}` | Filters the given lookup hashes to those free under parent `{link}`. Drafts that hold a hash are listed in `PendingHashes`, except drafts whose client UID is in the request. |
| GET | `/drive/volumes/{vol}/folders/{link}/calculate-descendents-size` | — | `{"VolumeID", "LinkID", "DescendentsSize", "DescendentsCount"}` | Includes active and trashed descendants. Heavily rate-limited. 200301: folder too deep. 2001: not a folder. |
| POST | `/drive/volumes/{vol}/links/fetch_metadata` | `{"LinkIDs", "Thumbnails": 0}` | `{"Links": [ExtendedLink]}` | Legacy representation. |

#### 20.5.4 Nodes: Writing

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/v2/volumes/{vol}/folders` | `{"ParentLinkID", "Name", "Hash", "NodeKey", "NodePassphrase", "NodePassphraseSignature", "NodeHashKey", "SignatureAddress", "XAttr"}` | `{"Folder": {"ID"}}` | §20.9. The reference client sends the signer as `SignatureEmail`; the Service accepts either name. Errors: 2500 (conflict), 2501 (parent not active), 2011, 2511 (parent is a photo), 200300, 200301. |
| PUT | `/drive/v2/volumes/{vol}/links/{link}/rename` | `{"Name", "Hash", "NameSignatureEmail", "OriginalHash", "MIMEType"?}` | — | §20.10.1. `Hash` is ignored for roots. 2000: the node changed since it was read (`OriginalHash` mismatch). |
| PUT | `/drive/v2/volumes/{vol}/links/{link}/move` | `{"ParentLinkID", "Name", "Hash", "OriginalHash", "NameSignatureEmail", "NodePassphrase", "NodePassphraseSignature"?, "SignatureEmail"?, "ContentHash"?}` | — | §20.10.2. |
| PUT | `/drive/volumes/{vol}/links/move-multiple` | `{"ParentLinkID", "NameSignatureEmail", "SignatureEmail"?, "Links": [{"LinkID", "Name", "NodePassphrase", "Hash", "OriginalHash", "ContentHash"?, "NodePassphraseSignature"?, "MIMEType"?}]}` | MS | Batch move into one parent. |
| POST | `/drive/volumes/{vol}/links/{link}/copy` | `{"TargetVolumeID", "TargetParentLinkID", "Name", "Hash", "NodePassphrase", "NameSignatureEmail", "NodePassphraseSignature"?, "SignatureEmail"?, "Photos"?, "ContentKeyPacketSignature"?, "NodeHashKey"?}` | `{"LinkID"}` | §20.10.3. Errors: 200002 quota, 200300, 200301, 2011, 2000 (root), 2501. |
| POST | `/drive/v2/volumes/{vol}/trash_multiple` | LinkIDs | MS | §20.11. |
| PUT | `/drive/v2/volumes/{vol}/trash/restore_multiple` | LinkIDs | MS | |
| POST | `/drive/v2/volumes/{vol}/trash/delete_multiple` | LinkIDs | MS | Permanent deletion of trashed nodes. Owner (or organisation admin) only. |
| GET | `/drive/v2/volumes/{vol}/trash` | query `Page`, `PageSize` | `{"TrashedLinkIDs": [ID]}` | Personal volumes: owner only. Organisation volumes: nodes the user can write. |
| GET | `/drive/volumes/{vol}/trash` | query `Page`, `PageSize` | `{"Trash": [{"ShareID", "LinkIDs", "ParentIDs"}]}` | Deprecated owner-only form; still used by the reference client. |
| DELETE | `/drive/volumes/{vol}/trash` | — | — | Empties the trash. 1000 when done synchronously; HTTP 202 with code 1002 when queued. |
| POST | `/drive/v2/volumes/{vol}/delete_multiple` | LinkIDs | MS | Permanently deletes **draft** nodes. |
| POST | `/drive/v2/volumes/{vol}/remove-mine` | LinkIDs | MS | Public-link contexts: permanently removes the caller's own recent nodes (§20.11.4). |

#### 20.5.5 Files, Revisions and Blocks

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/v2/volumes/{vol}/files` | `{"ParentLinkID", "Name", "Hash", "MIMEType", "NodeKey", "NodePassphrase", "NodePassphraseSignature", "ContentKeyPacket", "ContentKeyPacketSignature", "SignatureAddress", "ClientUID", "IntendedUploadSize"}` | `{"File": {"ID", "RevisionID", "ClientUID"}}` | Creates a draft file with a draft revision (§20.12.2). Errors: 2500 with conflict details, 2501, 2011, 200300, 200301, 200701. |
| POST | `/drive/v2/volumes/{vol}/files/{link}/revisions` | `{"CurrentRevisionID", "ClientUID", "IntendedUploadSize"}` | `{"Revision": {"ID"}}` | Creates a draft revision on an existing file (§20.12.3). Only one draft at a time; 2500 with conflict details otherwise. 200700: document nodes have no revisions. |
| GET | `/drive/v2/volumes/{vol}/links/{link}/revisions/{rev}/verification` | — | `{"VerificationCode": BinaryString, "ContentKeyPacket": BinaryString}` | §20.12.4. |
| POST | `/drive/blocks` | `{"AddressID", "VolumeID", "LinkID", "RevisionID", "BlockList": [{"Index", "EncSignature", "Verifier": {"Token"}}], "ThumbnailList": [{"Type"}]}` | `{"UploadLinks": [{"Index", "BareURL", "Token"}], "ThumbnailLinks": [{"ThumbnailType", "BareURL", "Token"}]}` | Requests storage URLs (§20.12.6). `AddressID` is null for anonymous uploads. Deprecated: `ShareID`, `Thumbnail`, `ThumbnailHash`, `ThumbnailSize`, per-block `Hash` and `Size`, response `ThumbnailLink`, `URL`. |
| PUT | `/drive/v2/volumes/{vol}/files/{link}/revisions/{rev}` | `{"ManifestSignature", "SignatureAddress", "XAttr", "ChecksumVerified", "Photo"}` | — | Commits the draft revision (§20.12.8). Deprecated and ignored: `BlockList`, `BlockNumber`, `ThumbnailToken`, `State`. 200303: related photo whose main photo is already in an album. |
| DELETE | `/drive/v2/volumes/{vol}/files/{link}/revisions/{rev}` | — | — | Deletes a draft or obsolete revision. 2511 if active; 200700 for documents. Members with write permission may delete drafts only. |
| GET | `/drive/v2/volumes/{vol}/files/{link}/revisions` | — | `{"Revisions": [Revision]}` | Without blocks. |
| GET | `/drive/v2/volumes/{vol}/files/{link}/revisions/{rev}` | query `FromBlockIndex?`, `PageSize?`, `NoBlockUrls=true\|false` | `{"Revision": Revision with Blocks}` | §20.13.2. |
| POST | `/drive/v2/volumes/{vol}/files/{link}/revisions/{rev}/restore` | — | 1000 or 1002 | Makes an obsolete revision active again; 1002 when queued. |
| POST | `/drive/v2/volumes/{vol}/files/small` | multipart: `Metadata` (JSON), `ContentBlock`?, `ThumbnailBlockType_1`?, `_2`?, `_3`? | `{"LinkID", "RevisionID"}` | Single-request upload of a new small file (§20.12.7). 200003: over 128 KiB. |
| POST | `/drive/v2/volumes/{vol}/files/{link}/revisions/small` | multipart as above | `{"LinkID", "RevisionID"}` | Single-request new revision. |
| POST | `/drive/volumes/{vol}/thumbnails` | `{"ThumbnailIDs": [ID] (≤ 30)}` | `{"Thumbnails": [{"ThumbnailID", "BareURL", "Token"}], "Errors": [{"ThumbnailID", "Error", "Code"}]}` | Storage URLs for thumbnails (§20.13.6). |

#### 20.5.6 Sharing with Users

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/v2/shares/{share}/invitations` | `{"Invitation": {"InviterEmail", "InviteeEmail", "Permissions", "KeyPacket", "KeyPacketSignature", "ExternalInvitationID"?}, "EmailDetails": {"Message"?, "ItemName"?} or null}` | `{"Invitation": Invitation}` | Admin (or Editor with `EditorsCanShare`). |
| GET | `/drive/v2/shares/{share}/invitations` | — | `{"Invitations": [Invitation]}` | |
| PUT | `/drive/v2/shares/{share}/invitations/{inv}` | `{"Permissions"}` | — | Pending or rejected invitations. |
| DELETE | `/drive/v2/shares/{share}/invitations/{inv}` | — | — | |
| POST | `/drive/v2/shares/{share}/invitations/{inv}/sendemail` | — | — | Re-sends the notification e-mail. |
| GET | `/drive/v2/shares/invitations` | query `AnchorID?`, `PageSize` (default 150), `ShareTargetTypes[]?` | `{"Invitations": [{"VolumeID", "ShareID", "InvitationID", "ShareTargetType"}], "AnchorID", "More"}` | Pending invitations addressed to the user. |
| GET | `/drive/v2/shares/invitations/{inv}` | — | `{"Invitation", "Share": {"ShareID", "VolumeID", "Passphrase", "ShareKey", "CreatorEmail", "ShareTargetType"}, "Link": {"Type", "LinkID", "Name", "MIMEType"}}` | Details of an invitation addressed to the user. |
| POST | `/drive/v2/shares/invitations/{inv}/accept` | `{"SessionKeySignature"}` | — | §20.15.4. 200201: already a member through another address. |
| POST | `/drive/v2/shares/invitations/{inv}/reject` | — | — | |
| POST | `/drive/v2/shares/{share}/external-invitations` | `{"ExternalInvitation": {"InviterAddressID", "InviteeEmail", "Permissions", "ExternalInvitationSignature"}, "EmailDetails"}` | `{"ExternalInvitation": ExternalInvitation}` | §20.15.6. |
| GET | `/drive/v2/shares/{share}/external-invitations` | — | `{"ExternalInvitations": [ExternalInvitation]}` | |
| PUT | `/drive/v2/shares/{share}/external-invitations/{inv}` | `{"Permissions"}` | — | |
| DELETE | `/drive/v2/shares/{share}/external-invitations/{inv}` | — | — | |
| POST | `/drive/v2/shares/{share}/external-invitations/{inv}/sendemail` | — | — | |
| GET | `/drive/v2/shares/external-invitations` | query `AnchorID?`, `PageSize?` | `{"ExternalInvitations": [{"VolumeID", "ShareID", "ExternalInvitationID"}], "AnchorID", "More"}` | Registered-user external invitations addressed to the user. |
| GET | `/drive/v2/shares/{share}/members` | — | `{"Members": [Member]}` | Admin only. |
| PUT | `/drive/v2/shares/{share}/members/{member}` | `{"Permissions"}` | — | Cannot exceed the caller's permissions. |
| DELETE | `/drive/v2/shares/{share}/members/{member}` | — | — | Admins remove anyone; others only themselves (leaving a share). |
| POST | `/drive/v2/shares/{share}/security` | `{"Hashes": [string]}` | `{"Results": [{"Hash", "Safe"}], "Errors": [{"Hash", "Error"}]}` | Malware check of file digests (§20.13.7). |

#### 20.5.7 Public Links (Owner Side)

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/shares/{share}/urls` | `{"CreatorEmail", "Permissions", "Flags", "UrlPasswordSalt", "SharePasswordSalt", "SRPVerifier", "SRPModulusID", "SharePassphraseKeyPacket", "Password", "MaxAccesses", "ExpirationTime"?, "ExpirationDuration"?}` | `{"ShareURL": ShareURL}` | §20.16.2. At most one URL per share. Expiration at most 90 days ahead. |
| GET | `/drive/shares/{share}/urls` | — | `{"ShareURLs": [ShareURL]}` | Zero or one entry. `Links` is deprecated and empty. |
| PUT | `/drive/shares/{share}/urls/{url}` | any subset of `{"Permissions", "Flags", "ExpirationTime", "ExpirationDuration", "UrlPasswordSalt", "SharePasswordSalt", "SRPVerifier", "SRPModulusID", "SharePassphraseKeyPacket", "Password", "MaxAccesses"}` | `{"ShareURL": ShareURL}` | Only sent fields change. Password, `SharePassphraseKeyPacket` and the SRP fields MUST change together. `ExpirationTime: null` removes the expiration. |
| DELETE | `/drive/shares/{share}/urls/{url}` | — | — | |
| POST | `/drive/shares/{share}/urls/delete_multiple` | `{"ShareURLIDs": [ID]}` | MS keyed by `ShareURLID` | |
| GET | `/drive/volumes/{vol}/urls` | query `Page`, `PageSize` | `{"ShareURLContexts": [{"ContextShareID", "ShareURLs", "LinkIDs"}], "More"}` | All URLs in a volume; `LinkIDs` holds the related nodes and their ancestors up to the context share. |

#### 20.5.8 Public Links (Visitor Side)

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| GET | `/drive/urls/{token}/info` | — | `{"Modulus", "ServerEphemeral", "UrlPasswordSalt", "SRPSession", "Version", "Flags", "VendorType", "DirectAccess", "IsDoc" (deprecated)}` | Starts the SRP handshake (§20.16.4). `DirectAccess` = `{"VolumeID", "LinkID", "DirectPermissions", "PublicPermissions"}` when the caller is signed in and already has direct access. |
| POST | `/drive/urls/{token}/auth` | `{"ClientEphemeral", "ClientProof", "SRPSession"}` | `{"UID", "ServerProof", "AccessToken"?, "ExpiresIn"?, "TokenType"?, "Share": {"VolumeID", "LinkID", "SharePasswordSalt", "SharePassphrase", "ShareKey", "PublicPermissions"}}` | Completes the handshake. Access token only for a new session. 2026: wrong password. |
| GET | `/drive/urls/{token}/links/{link}/path` | — | `{"ParentLinkIDs": [ID]}` | Ancestors of a node within the link. |
| POST | `/drive/urls/{token}/security` | `{"Hashes"}` | as §20.5.6 | 2028: feature disabled, rate-limited or blocked; 9001: human verification. |
| GET | `/drive/urls/{token}` | — | `{"Token": TokenInfo}` | Deprecated bootstrap (§20.16.9). |
| POST | `/drive/urls/{token}/links/fetch_metadata` | LinkIDs | `{"Links": [ExtendedLink]}` | Deprecated. |
| PUT | `/drive/urls/{token}/links/{link}/rename` | `{"Name", "Hash", "OriginalHash", "NameSignatureEmail"?, "MIMEType"?, "AuthorizationToken"?}` | — | Deprecated. |
| POST | `/drive/urls/{token}/documents` | as §20.19 | `{"Document", "AuthorizationToken"}` | Deprecated anonymous document creation. |

#### 20.5.9 Bookmarks

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/v2/urls/{token}/bookmark` | `{"BookmarkShareURL": {"EncryptedUrlPassword", "AddressID", "AddressKeyID"}}` | `{"BookmarkShareURL": {"UserID", "Token", "ShareURLID", "EncryptedUrlPassword", "State", "CreateTime", "ModifyTime"}}` | §20.16.8. 200001/200800: bookmark limit; 2500: already saved. |
| DELETE | `/drive/v2/urls/{token}/bookmark` | — | — | |
| GET | `/drive/v2/shared-bookmarks` | — | `{"Bookmarks": [{"EncryptedUrlPassword", "CreateTime", "Token": TokenInfo}]}` | Active bookmarks of the caller. |

#### 20.5.10 Photos and Albums

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| POST | `/drive/photos/volumes` | `{"Share": {"AddressID", "AddressKeyID", "Key", "Passphrase", "PassphraseSignature"}, "Link": {"Name", "NodeKey", "NodePassphrase", "NodePassphraseSignature", "NodeHashKey"}}` | `{"Volume": PhotoVolume}` | Creates the photo volume, its photo share and root (§20.18.1). 2500: one exists. |
| POST | `/drive/photos/volumes/{vol}/links` | LinkIDs | `{"Links": [PhotoDetails]}` | Details for photo-volume nodes. |
| GET | `/drive/volumes/{vol}/photos` | query `Desc` (default true), `PageSize` (default 500), `PreviousPageLastLinkID?`, `MinimumCaptureTime?`, `Tag?` | `{"Photos": [{"LinkID", "CaptureTime", "Hash", "ContentHash", "Tags", "RelatedPhotos": [{"LinkID", "CaptureTime", "Hash", "ContentHash"}]}]}` | Timeline by capture time. |
| POST | `/drive/volumes/{vol}/photos/duplicates` | `{"NameHashes": [Hex]}` | `{"DuplicateHashes": [{"Hash", "ContentHash", "LinkState", "ClientUID", "LinkID", "RevisionID"}]}` | §20.18.4. |
| PUT | `/drive/photos/volumes/{vol}/links/{link}/capture-time` | `{"CaptureTime"}` | — | Updates only the clear-text capture time. |
| POST / DELETE | `/drive/photos/volumes/{vol}/links/{link}/tags` | `{"Tags": [int]}` | — | Adds / removes tags (§20.18.5). |
| POST | `/drive/photos/volumes/{vol}/links/{link}/favorite` | `{"PhotoData": {…} or null}` | `{"LinkID", "VolumeID", "RelatedPhotos": [{"LinkID"}]}` | §20.18.5. |
| PUT | `/drive/photos/volumes/{vol}/links/transfer-multiple` | `{"ParentLinkID", "NameSignatureEmail", "SignatureEmail"?, "Links": [{"LinkID", "Name", "NodePassphrase", "Hash", "OriginalHash", "ContentHash", "NodePassphraseSignature"?}]}` | MS | Moves photos between the timeline root and albums. Main photos MUST be sent with all related photos (2000). |
| PUT | `/drive/photos/volumes/{vol}/recover-multiple` | as transfer-multiple | MS | Recovers photos from a legacy photo share. |
| GET | `/drive/photos/volumes/{vol}/albums` | query `AnchorID?` | `{"Albums": [{"LinkID", "VolumeID", "ShareID", "Locked", "LastActivityTime", "PhotoCount", "CoverLinkID"}], "AnchorID", "More"}` | |
| POST | `/drive/photos/volumes/{vol}/albums` | `{"Locked", "Link": {"Name", "Hash", "NodePassphrase", "NodePassphraseSignature", "SignatureEmail", "NodeKey", "NodeHashKey", "XAttr"}}` | `{"Album": {"Link": {"LinkID"}}}` | 200300: album limit. |
| PUT | `/drive/photos/volumes/{vol}/albums/{link}` | `{"CoverLinkID"?, "Link"?: {"Name", "Hash", "OriginalHash", "NameSignatureEmail", "XAttr"?}}` | — | Rename and/or set the cover. |
| DELETE | `/drive/photos/volumes/{vol}/albums/{link}` | query `DeleteAlbumPhotos=0\|1` | — | 200302: the album holds photos that are not in the owner's timeline (`Details.ChildLinkIDs`); repeat with `DeleteAlbumPhotos=1` to delete them too. |
| GET | `/drive/photos/volumes/{vol}/albums/{link}/children` | query `AnchorID?`, `Sort=Captured\|Added`, `Desc`, `Tag?`, `OnlyChildren`, `IncludeTrashed` | `{"Photos": [{"LinkID", "CaptureTime", "Hash", "ContentHash", "RelatedPhotos", "AddedTime", "IsChildOfAlbum", "Tags"}], "AnchorID", "More"}` | |
| POST | `/drive/photos/volumes/{vol}/albums/{link}/add-multiple` | `{"AlbumData": [{"LinkID", "Hash", "Name", "NameSignatureEmail", "NodePassphrase", "ContentHash", "NodePassphraseSignature"?, "SignatureEmail"?}]}` | MS | Same-volume photos only. 200300: album full. `Details.Missing` lists related photos not sent. |
| POST | `/drive/photos/volumes/{vol}/albums/{link}/remove-multiple` | LinkIDs | MS | |
| POST | `/drive/photos/volumes/{vol}/albums/{link}/duplicates` | `{"NameHashes"}` | as photo duplicates | |
| GET | `/drive/photos/albums/shared-with-me` | query `AnchorID?` | `{"Albums": [...], "AnchorID", "More"}` | |
| GET / POST | `/drive/photos/volumes/{vol}/tags-migration` | POST: `{"Finished", "Anchor": {"LastProcessedLinkID", "LastProcessedCaptureTime", "CurrentTimestamp", "ClientUID"}}` | GET: `{"Finished", "Anchor": {"LastProcessedLinkID", "LastProcessedCaptureTime", "LastMigrationTimestamp", "LastClientUID"} or null}` | §20.18.5. |
| PUT | `/drive/photos/volumes/{vol}/links/{link}/revisions/{rev}/xattr` | `{"SignatureEmail", "XAttr"}` | — | Repairs missing XAttr written by one historical client; the signer MUST equal the revision's. |
| DELETE | `/drive/volumes/{vol}/photos/share/{share}` | — | — | Deletes an empty legacy photo share. |

#### 20.5.11 Devices

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| GET | `/drive/devices` | — | `{"Devices": [{"Device": {…}, "Share": {"ShareID", "LinkID", "Name"}}]}` | Newest first. |
| GET | `/drive/v2/devices` | — | `{"Devices": [{"Device": {"DeviceID", "CreateTime", "ModifyTime", "Type"}, "ShareID", "LinkID"}]}` | |
| POST | `/drive/devices` | `{"Device": {"Type", "SyncState"}, "Share": {"AddressID", "AddressKeyID", "Key", "Passphrase", "PassphraseSignature"}, "Link": {"Name", "NodeKey", "NodePassphrase", "NodePassphraseSignature", "NodeHashKey"}}` | `{"Device": {"DeviceID", "ShareID", "LinkID"}}` | §20.17. `Device.VolumeID` and `Share.Name` are deprecated. |
| PUT | `/drive/devices/{device}` | `{"Device": {"SyncState"?, "LastSyncTime"?} or null, "Share": {"Name"} or null}` | — | `Share.Name` (deprecated) is only ever set to `""`. |
| DELETE | `/drive/devices/{device}` | — | — | Deletes the device and its tree. |

#### 20.5.12 Events, Settings and Ancillary

| Method | Path | Request | Response | Notes |
|---|---|---|---|---|
| GET | `/drive/volumes/{vol}/events/latest` | — | `{"EventID"}` | |
| GET | `/drive/v2/volumes/{vol}/events/{event}` | — | `{"Events": [{"EventID", "EventType", "Link": {"LinkID", "ParentLinkID", "IsShared", "IsTrashed"}}], "ConvertibleExternalInvitations": [{"LinkID"}], "EventID", "More", "Refresh", "DisableSdkQuotaChecks"}` | §20.20. |
| GET | `/drive/volumes/{vol}/events/{event}` | — | `{"Events": [{"EventID", "EventType", "CreateTime", "Link": ExtendedLink or {"LinkID"}, "ContextShareID", "FromContextShareID", "Data"}], "EventID", "More": 0\|1, "Refresh": 0\|1}` | Previous event format. |
| GET | `/drive/me/settings` | — | `{"UserSettings": {...}, "Defaults": {...}}` | §20.21.1. |
| PUT | `/drive/me/settings` | at least one of `{"Layout", "Sort", "RevisionRetentionDays", "PhotoTags", "DocsCommentsNotificationsEnabled", "DocsCommentsNotificationsIncludeDocumentName", "DocsFontPreference"}` | as GET | |
| GET | `/drive/entitlements` | — | `{"Entitlements": {"MaxRevisionCount", "MaxRevisionDays", "PublicCollaboration"}}` | |
| GET | `/drive/me/active` | — | `{"Active": true}` | Activity ping (§20.21.3). |
| POST | `/drive/recently-accessed-items` | `{"RecentlyAccessedItems": [{"VolumeID", "LinkID", "AccessTime"}]}` | — | ≤ 50 per request. `/drive/photos/recently-accessed-items` for photos. |
| GET | `/drive/v2/onboarding` | — | `{"HasPendingInvitations", "IsFreshAccount"}` | |
| GET / POST | `/drive/v2/onboarding/fresh-account` | — | `{"EndTime", "Quota"}` | GET reads, POST starts the free-upload window (§20.21.4). |
| GET | `/drive/v2/checklist/get-started` | — | `{"Items", "CreatedAt", "ExpiresAt", "UserWasRewarded", "Seen", "Completed", "RewardInGB", "Visible"}` | |
| POST | `/drive/v2/checklist/get-started/seen-completed-list` | — | — | |
| GET / POST | `/drive/health/hash-check` | GET query `ClientUID`; POST `{"ClientUID", "RefreshedItemCount", "InspectedItemCount", "FailedItemCount", "State"}` | GET `{"Check": bool}` | §20.23.3. |
| POST | `/drive/report/share` | ShareAbuseReport (§20.22) | — | |
| GET | `/drive/sanitization/mhk` | — | `{"NodesWithMissingNodeHashKey": [{"LinkID", "VolumeID", "ShareID"}]}` | Deprecated (§20.23.2). |
| POST | `/drive/sanitization/mhk` | `{"NodesWithMissingNodeHashKey": [{"LinkID", "VolumeID", "PGPArmoredEncryptedNodeHashKey"}]}` | — | Deprecated. |
| GET | `/drive/migrations/shareaccesswithnode/unmigrated` | — | `{"ShareIDs"}` | §20.23.1. 422/2000 if no active volume. |
| POST | `/drive/migrations/shareaccesswithnode` | `{"PassphraseNodeKeyPackets": [{"ShareID", "PassphraseNodeKeyPacket"}], "UnreadableShareIDs": [ID]}` | `{"ShareIDs", "Errors": [{"ShareID", "Error", "Code"}]}` | ≤ 50 entries in total. |

#### 20.5.13 Unauthenticated Variants

Under a public-link session (§20.3.7) the following are available with the
`/drive/unauth/` prefix, with the same bodies as their authenticated
counterparts: `v2/volumes/{vol}/links`, `v2/volumes/{vol}/folders/{link}/children`,
`v2/volumes/{vol}/folders`, `v2/volumes/{vol}/files`,
`v2/volumes/{vol}/files/{link}/revisions`,
`v2/volumes/{vol}/files/{link}/revisions/{rev}` (GET, PUT, DELETE),
`v2/volumes/{vol}/links/{link}/revisions/{rev}/verification`,
`v2/volumes/{vol}/links/{link}/rename`,
`v2/volumes/{vol}/links/{link}/checkAvailableHashes`,
`v2/volumes/{vol}/delete_multiple`, `v2/volumes/{vol}/remove-mine`,
`v2/volumes/{vol}/documents`, `v2/volumes/{vol}/files/small`,
`v2/volumes/{vol}/files/{link}/revisions/small`, `blocks`,
`volumes/{vol}/thumbnails`, `report/share`.

#### 20.5.14 Deprecated Share-Addressed Forms

Older clients address nodes through a share instead of a volume. These
forms remain served but MUST NOT be used by new implementations except
where noted:

| Deprecated form | Replacement |
|---|---|
| `GET /drive/shares/{share}/links/{link}` | `POST /drive/v2/volumes/{vol}/links` |
| `POST /drive/shares/{share}/links/fetch_metadata` (response also has `Parents`) | same |
| `GET /drive/shares/{share}/folders/{link}/children` (query `Page`, `PageSize` ≤ 150, `Sort` = `MIMEType`\|`Size`\|`ModifyTime`\|`CreateTime`\|`Type`, `Desc`, `ShowAll`, `FoldersOnly`, `Thumbnails`; response `{"Links": [ExtendedLink], "AllowSorting"}`) | `GET /drive/v2/volumes/{vol}/folders/{link}/children` |
| `POST /drive/shares/{share}/folders` | `POST /drive/v2/volumes/{vol}/folders` |
| `POST /drive/shares/{share}/files` | `POST /drive/v2/volumes/{vol}/files` |
| `POST /drive/shares/{share}/documents` | `POST /drive/v2/volumes/{vol}/documents` |
| `PUT /drive/shares/{share}/links/{link}/rename` | v2 rename |
| `PUT /drive/shares/{share}/links/{link}/move` (body also accepts `SignatureAddress`, `NewShareID`) | v2 move |
| `POST /drive/shares/{share}/links/{link}/checkAvailableHashes` | v2 form |
| `…/shares/{share}/files/{link}/revisions[/{rev}[/restore]]`, `…/shares/{share}/links/{link}/revisions/{rev}/verification` | v2 forms |
| `GET /drive/shares/{share}/files/{link}/revisions/{rev}/thumbnail?Type=` → `{"ThumbnailLink", "ThumbnailBareURL", "ThumbnailToken"}` | `POST /drive/volumes/{vol}/thumbnails` |
| `POST /drive/shares/{share}/folders/{link}/trash_multiple`, `…/delete_multiple` | v2 volume forms |
| `GET`/`DELETE /drive/shares/{share}/trash`, `PUT …/trash/restore_multiple`, `POST …/trash/delete_multiple` | v2 volume forms |
| `GET /drive/shares/{share}/events/latest`, `GET /drive/shares/{share}/events/{event}` | volume events |
| `PUT /drive/volumes/{vol}/links/transfer-multiple` | photo-volume form |
| `POST /drive/volumes/{vol}/photos/share` (answers "update app") | `POST /drive/photos/volumes` |
| `GET`/`POST /drive/photos/migrate-legacy` | none (migration finished) |
| `POST /drive/report/url` | `POST /drive/report/share` |
| `GET /drive/shares/{share}/map` (query `SessionName`, `LastIndex`, `PageSize` ≤ 500; response `{"SessionName", "More", "Total", "Links": [{"Index", "LinkID", "ParentLinkID", "Type", "Name", "Hash", "State", "Size", "MIMEType", "CreateTime", "ModifyTime", "NodeKey", "NodePassphrase", "NodePassphraseSignature", "NodeSignatureEmail"}]}`) | none; full-tree map for local search, does not scale |

**Next-generation forms.** Paths under `/drive/v3/…` (folders, files, small
uploads, documents, albums, revision commit) carry a different cryptographic
model (binary key material, `NameHash` plus a salted manifest hash). They are
not specified here. A client implementing this section MUST use the v2 forms
and MUST expect that the Service may announce a migration to the new model;
clients that implement only this model will then stop interoperating.

### 20.6 Cryptographic Model

#### 20.6.1 Key Tree

```
Address key (user, §6.3)
 └─ share key ............ passphrase encrypted to the Address key(s) of the members
     └─ root node key ..... passphrase encrypted to the share key
         ├─ folder node key ... passphrase encrypted to the parent node key
         │   ├─ hash key ...... encrypted to and signed by the folder node key
         │   └─ child node keys …
         └─ file node key ..... passphrase encrypted to the parent node key
             └─ content session key ... key packet encrypted to the file node key
                 ├─ blocks
                 └─ thumbnails
```

* Every name is encrypted to the **parent** node key (the share key for a
  root node). Every passphrase is encrypted to the **parent** node key.
* A standard share placed on node *N* has its passphrase encrypted to both
  *N*'s node key and the creator's Address key, and carries key packets that
  re-wrap *N*'s passphrase session key and name session key to the share key
  (§20.15.1). A member who can unlock the share can therefore unlock *N* and
  everything below it without access to *N*'s parent.
* An album is a node like a folder. A photo inside an album additionally
  carries a copy of its name and passphrase encrypted to the album key
  (§20.18.6), so album members can unlock photos they cannot reach through
  the timeline.

#### 20.6.2 OpenPGP Profile

1. **Node and share keys** are generated as ECC keys: an Ed25519 (legacy
   EdDSA) primary key with a Curve25519 encryption subkey, user ID
   `Drive key` (literal, no e-mail), exported armored and locked with the
   node passphrase.
   * **File node keys** are generated with AEAD protection enabled, so that
     their preferences advertise SEIPD v2 (AEAD). Folder, album, root and
     share keys are generated without it.
2. **Passphrases and hash keys** are 32 random octets encoded as B64 (44
   characters). The B64 *string* is the passphrase. For a hash key, the HMAC
   key is the octets of the B64 string, **not** the decoded 32 octets
   (§20.6.7).
3. **Encryption mode.** Only content (blocks and thumbnails) may use AEAD:
   the content session key is generated following the file node key's
   preferences, which yields an AES-256 session key with AEAD (GCM, SEIPD v2)
   for keys generated per item 1, and a classic SEIPD v1 key otherwise. Every
   other message in this section (passphrases, names, hash keys, XAttr,
   share-URL passwords, bookmarks, encrypted block signatures) MUST be
   encrypted with SEIPD v1 regardless of key preferences.
4. **AEAD session keys.** A version-6 PKESK that wraps an AEAD session key
   does not carry the symmetric algorithm. A reader that decrypts such a key
   packet MUST treat the session key as AES-256 with GCM.
5. **Compression.** XAttr messages are compressed. No other message is
   compressed.
6. **Literal data.** Names, passphrases and XAttr are UTF-8 text. Writers
   SHOULD encode them as binary literal data. Some writers use text mode and
   strip trailing whitespace before signing; readers MUST accept both, and
   writers MUST NOT rely on trailing whitespace in names surviving.
7. **Signature verification never blocks access.** Unless a step says
   otherwise, a failed or missing signature does not prevent decryption; the
   client records the result and MAY warn the user (§20.6.13). Decryption
   failures do block access to the affected field.

#### 20.6.3 Signing Identity

Every signature a user makes on a node is made with the **primary key of the
context address**: the address of the user's membership on the root share
that contains the node (the main share for the user's own files, the
standard share for nodes shared with the user, the photo share for photos).
The e-mail of that address is sent as `SignatureEmail`, `SignatureAddress`
or `NameSignatureEmail`.

In an **anonymous** context (a public-link visitor without an account,
§20.16.6) there is no address. Then:

| Signature | Signing key |
|---|---|
| Node passphrase, node name | The **parent** node key. |
| Content (manifest, blocks, XAttr), hash key | The node's **own** node key. |

and every signature-e-mail field is sent as `null`.

Volume roots (main, device, photo) are bootstrapped with the user's chosen
address (normally the primary address) and its primary key.

#### 20.6.4 Generating a Node Key

Input: parent key *K*ₚ (a node key, or a share key for a root), signing key
*S*.

1. Draw the passphrase *P* (§20.6.2 item 2).
2. Generate the node key per §20.6.2 item 1 and lock it with *P* → `NodeKey`.
3. Generate a session key *k*ₚ for encryption to *K*ₚ (SEIPD v1).
4. Encrypt *P* with *k*ₚ, wrapped to *K*ₚ, and sign the plaintext *P* with
   *S* as a **detached** signature → `NodePassphrase` (armored message
   without embedded signature) and `NodePassphraseSignature`.

*k*ₚ is the **passphrase session key**. It MUST be preserved: moving or
sharing the node re-uses it (§20.10.2, §20.15.1).

#### 20.6.5 Unlocking a Node Key

1. Determine the parent key (§20.8.3).
2. Decrypt the session key of `NodePassphrase` with the parent key, then
   decrypt the passphrase and verify `NodePassphraseSignature` with the
   verification keys of `SignatureEmail` (§20.6.12), or with the parent key
   if `SignatureEmail` is null and the parent key is available.
3. Unlock `NodeKey` with the passphrase.

#### 20.6.6 Names

* **New node:** encrypt the UTF-8 name to the parent key with a fresh session
  key, with an **embedded** signature by the name signer (§20.6.3) →
  armored `Name`. `NameSignatureEmail` names the signer (null when
  anonymous).
* **Existing node (rename, move, copy, share):** first decrypt the session
  key of the current `Name` with the current parent key. Encrypt the new
  (or same) name with **that same session key**, wrapped to the target parent
  key, signed by the current signer. Shares and album references hold copies
  of the name session key, so a writer MUST NOT change it.
* **Decryption:** decrypt with the parent key and verify the embedded
  signature with the keys of `NameSignatureEmail` (or, if null, the parent
  key). If `NameSignatureEmail` is absent on an old node, readers fall back to
  `SignatureEmail`.
* **Validation:** a decrypted name MUST be non-empty and at most 255
  characters; otherwise the node is presented with an "invalid name" error
  but remains accessible. Writers MUST enforce the same rule, and SHOULD
  also reject `/`, `\` and C0 control characters, which other clients
  replace when writing to a local file system.

#### 20.6.7 Hash Keys and Lookup Hashes

* **Generate:** draw a B64 secret *H* (§20.6.2 item 2). Encrypt the octets
  of *H* to the folder's own node key with an embedded signature by the same
  node key → `NodeHashKey`. Albums and root folders get one too.
* **Decrypt:** decrypt with the node key; verify with the node key, and
  also accept a signature by the keys of `SignatureEmail` (historical writers
  signed with the Address key).
* **Lookup hash** of a child name *n* under parent hash key *H*:

```
Hash(n) = lower_hex( HMAC-SHA-256( key = octets(H), message = UTF-8(n) ) )
```

The Service rejects a second child with the same hash under one parent
(2500). Names are compared exactly; clients MUST NOT normalise case or
Unicode form before hashing.

* **Content hash** of a photo (§20.18.3):
  `lower_hex(HMAC-SHA-256(octets(H), lower_hex(SHA-1(plaintext))))`, where *H*
  is the hash key of the folder or album that holds the photo.

#### 20.6.8 Content Key

1. Generate the content session key *c* for the file node key, following
   the key's AEAD preference (§20.6.2 item 3).
2. `ContentKeyPacket` = B64 of a PKESK wrapping *c* to the file node key
   (binary key packet only, no data packet).
3. `ContentKeyPacketSignature` = armored detached signature by the **file
   node key** over the raw session-key octets of *c*.

**Verification on read.** Decrypt *c* from `ContentKeyPacket` with the node
key. Verify the signature with the node key **or** the keys of the node's
`SignatureEmail`. If that fails, also try verifying it over the
`ContentKeyPacket` octets (one historical writer signed the packet instead
of the key). For nodes created before 2023-01-01 in the user's own volume,
if verification still reports an invalid signature, retry with the keys of
all the user's addresses (historical nodes were signed with an Address key
that later changed by rename or move) before reporting a failure.

#### 20.6.9 Extended Attributes

Encrypt the XAttr JSON (§20.4.7) to the node's **own** node key (fresh
session key, SEIPD v1, compressed), with an embedded signature by the
**content signer**: the context Address key for files and folders, or the
own node key when anonymous.

Verify file XAttr with the keys of the revision's `SignatureEmail` (node key
if null); verify folder XAttr with the keys of the node's `SignatureEmail`
(node key if null). Because XAttr and the manifest are signed together, a
reader MAY use the XAttr verification result as an early indication of the
manifest result.

#### 20.6.10 Blocks and Thumbnails

**Block *i*** (plaintext *b*ᵢ, at most 4 MiB):

1. Encrypt *b*ᵢ with the content session key *c* (no PKESK in the output,
   AEAD per *c*). This is the encrypted block *e*ᵢ (binary OpenPGP message
   consisting only of the encrypted data packet).
2. Make a detached signature *s*ᵢ over *b*ᵢ with the content signer.
3. **Deprecated but still required by the Service for authenticated
   uploads:** `EncSignature` = armored message that encrypts the octets of
   *s*ᵢ with session key *c* (SEIPD v1) and includes a PKESK of *c* to the
   file node key. Anonymous uploads MAY omit it.
4. Readers MUST NOT require block signatures; integrity is established by
   the block hash and the manifest (§20.13.4).

**Thumbnail** (plaintext *t*): encrypt *t* with *c* (no PKESK, AEAD per *c*)
with an **embedded** signature by the content signer. Readers MAY skip
verification of thumbnail signatures.

#### 20.6.11 Manifest

```
Manifest = SHA-256(e_thumb[type 1]) ‖ SHA-256(e_thumb[type 2]) ‖ … ‖ SHA-256(e_1) ‖ SHA-256(e_2) ‖ … ‖ SHA-256(e_n)
```

* Thumbnail digests come first, ordered by ascending thumbnail type; block
  digests follow in ascending index order. Each digest is the raw 32 octets
  of SHA-256 over the **encrypted** data as uploaded.
* `ManifestSignature` = armored detached signature over the manifest octets
  by the content signer.
* A file with no blocks and no thumbnails (an empty file, or a document node)
  has an empty manifest; its signature is a signature over zero octets.

#### 20.6.12 Verification Keys for an E-mail

To verify a signature attributed to e-mail *m*, a client tries these sources
in order and uses the first that yields at least one key:

1. Public keys of the user's own **enabled** addresses whose canonical form
   (§15.4.10) equals that of *m*.
2. Public keys of *m* from public-key lookup (§6.4).
3. Public keys of the user's own **disabled** addresses matching *m*.

If none yields a key, the signature is reported as "verification keys not
available", which is distinct from an invalid signature. A share passphrase
is verified against the keys of the share `Creator`/`CreatorEmail`.

#### 20.6.13 Verification Results and Historical Tolerances

Each verified field yields one of: valid, invalid, unsigned, keys not
available. A client SHOULD expose, per node, the claimed author of the key,
the name and the content, together with whether that authorship was
verified. The following historical gaps MUST be tolerated (treated as valid):

| Field | Tolerated case |
|---|---|
| Name | Unsigned, node created before 2021-01-01. |
| Hash key | Unsigned, node created before 2021-08-01. |
| Hash key | Signed with an Address key instead of the node key. |
| Content key packet | Signed over the key packet instead of the session key; signed with an Address key; see §20.6.8 fallback for nodes before 2023-01-01. |
| XAttr block sizes | Unordered, file created before 2025-01-01 (§20.4.7). |

When a field fails to **decrypt**, the client MUST still present the node
with the fields it could decrypt (for example, an unreadable name is shown
as a placeholder) and MUST NOT write back metadata derived from the failed
field.

### 20.7 Bootstrap

#### 20.7.1 Locating the Main Volume

1. `GET /drive/v2/shares/my-files`. On success, decrypt the share key:
   decrypt `Share.Passphrase` with the keys of address `Share.AddressID`,
   verify `Share.PassphraseSignature` with the keys of `Share.CreatorEmail`,
   and unlock `Share.Key`. The root folder is `Link`.
2. On 422 with code 2501, the user has no active regular volume: create one
   (§20.7.2). A user may own a **locked** volume at the same time; creating a
   volume re-activates it with the new root (§20.4.2).
3. The context address for the user's own files is `Share.AddressID`.

The photo volume is located the same way with `GET /drive/v2/shares/photos`
and created with §20.18.1.

#### 20.7.2 Creating the Main Volume

With the chosen address *A* (primary address by default) and its primary
key *K*ₐ:

1. Generate the share key (§20.6.4) with parent key *K*ₐ and signer *K*ₐ:
   `ShareKey`, `SharePassphrase`, `SharePassphraseSignature`.
2. Generate the root node key with parent key = share key and signer *K*ₐ:
   `FolderKey`, `FolderPassphrase`, `FolderPassphraseSignature`.
3. `FolderName` = the literal name `root` encrypted to the share key and
   signed by *K*ₐ (§20.6.6).
4. `FolderHashKey` = a new hash key for the root node key (§20.6.7).
5. `POST /drive/volumes` with `AddressID` = *A*, `AddressKeyID` = ID of
   *K*ₐ and the values above.

The response's `Volume.Share.ShareID` and `Volume.Share.LinkID` are the main
share and root folder. The root folder's display name is not its decrypted
name; clients name it locally.

#### 20.7.3 Root Share Decryption Rules

* A **root share** (types 1, 3, 4) has its passphrase encrypted to the
  owner's Address key. It is decrypted with the keys of the share's
  `AddressID`.
* A **standard share** (type 2) has its passphrase encrypted to the root
  node key and to the creator's Address key, plus one key packet per member.
  An owner or admin decrypts it with the node key (first) or the address
  keys; a member decrypts it with the keys of its membership address.
* A share bootstrap without `AddressID` cannot be decrypted through
  membership; the client MUST reach it through an ancestor node instead.

#### 20.7.4 Locked Volumes (OPTIONAL)

When a password reset or address deletion makes the keys of a volume
unreachable, its root shares become locked (`Locked` = true,
`GET /drive/shares?ShowAll=1`). If the user later recovers an old key
(§17.5), the client MAY restore the data:

1. For each locked root share, load the bootstrap. Find the recovered
   address key that made `PassphraseSignature`.
2. Decrypt the share passphrase session key from the concatenation of the
   `PossibleKeyPackets[].KeyPacket` octets with that key, then decrypt
   `Passphrase` with the session key and verify the signature with the same
   key. Unlock `Key`.
3. Decrypt `RootLinkRecoveryPassphrase` with the share key to obtain the old
   root folder's passphrase.
4. Build the restore request against the user's **current** main (or photo)
   volume root *R* (node key *K*ᵣ, hash key *H*ᵣ) and current address key
   *K*ₐ:
   * `MainShares[]` (locked main shares): the old root becomes a normal
     folder under *R*: `{"LockedShareID", "Name", "Hash", "NodePassphrase",
     "NodePassphraseSignature", "NodeHashKey"?}` where `Name` is a fresh
     folder name (for example "Restored files" plus a date, with a counter
     suffix for the second and later ones) encrypted to *K*ᵣ and signed by
     *K*ₐ; `Hash` its lookup hash under *H*ᵣ; and the passphrase is the old
     root passphrase re-encrypted to *K*ᵣ and signed by *K*ₐ. `NodeHashKey`
     is sent only to re-sign a hash key that was unsigned or Address-signed.
   * `Devices[]` and `PhotoShares[]`: `{"LockedShareID", "ShareKeyPacket",
     "PassphraseSignature"}` where `ShareKeyPacket` = B64 of the share
     passphrase session key wrapped to *K*ₐ, and `PassphraseSignature` = a
     new detached signature by *K*ₐ over the share passphrase.
5. `PUT /drive/volumes/{lockedVolumeID}/restore` with `SignatureAddress`
   (e-mail of *K*ₐ's address), `AddressKeyID` and the lists above.

Alternatively `PUT /drive/volumes/{vol}/delete_locked` discards the locked
data. Volume events carry `Data.FLAG_RESTORE_COMPLETE` or
`FLAG_RESTORE_FAILED` (previous event format) when an asynchronous restore
finishes.

### 20.8 Reading the Tree

#### 20.8.1 Listing a Folder

1. `GET /drive/v2/volumes/{vol}/folders/{link}/children[?AnchorID=…]`
   repeatedly until `More` is false or `AnchorID` is null. Add
   `FoldersOnly=1` to list subfolders only.
2. Load details for the returned IDs in batches of at most 100 with
   `POST /drive/v2/volumes/{vol}/links` (photo volumes:
   `POST /drive/photos/volumes/{vol}/links`). Results are unordered; match
   them by `LinkID`. IDs missing from the response no longer exist.
3. Listings MAY contain nodes that are not active. A client SHOULD hide
   drafts (State 0) from normal listings and show trashed nodes (State 2)
   only in a trash view.

#### 20.8.2 Decrypting a Node

Given details *D* and the parent key (§20.8.3):

1. Unlock the node key (§20.6.5). If this fails, present the node as
   undecryptable with its name if the name decrypts.
2. Decrypt the name (§20.6.6) in parallel.
3. Folders and albums: decrypt the hash key (§20.6.7) and, if present, the
   folder XAttr (§20.6.9).
4. Files: decrypt the content key (§20.6.8) and, if the active revision has
   `XAttr`, decrypt it with the revision's `SignatureEmail` keys.
5. Share roots with `Membership`: verify the inviter's signature on
   `MemberSharePassphraseKeyPacket` (context `drive.share-member.inviter`,
   keys of `InviterEmail`) and the member's own signature on the session key
   (context `drive.share-member.member`, keys of the address
   `Membership.AddressID`).

Decrypted nodes and their unlocked keys (node key, passphrase, passphrase
session key, name session key, hash key, content session key) SHOULD be
cached and invalidated by events (§20.20).

#### 20.8.3 Parent Key Resolution

* If the node has `ParentLinkID`, the parent key is the parent's node key,
  obtained recursively (load and unlock the parent first).
* Otherwise the node is a share root reached through `Sharing.ShareID` (or a
  volume root): the parent key is that share's key (§20.7.3).
* A node without parent and without share is an error.
* **Photos in albums.** A photo whose `ParentLinkID` is null but that lists
  albums is unlocked with the node key of one of its albums (the passphrase
  copy encrypted to the album key, §20.18.6). Try each album until one
  works.

#### 20.8.4 Context Share and Hierarchy

The context share of a node is found by walking up the parent chain to the
first node that has `Sharing.ShareID` and to which the user has membership
(or the volume root share). `GET /drive/volumes/{vol}/links/{link}/context`
returns the same information from the Service. The context address
(§20.6.3) is the `AddressID` of the user's membership on that share; for the
user's own volume it is the root share's `AddressID`.

#### 20.8.5 Trash Listing

`GET /drive/volumes/{vol}/trash?Page=N&PageSize=M` returns trashed node IDs
grouped by share, with their parent IDs; the client loads and decrypts them
as in §20.8.1. Increase `Page` until a page is empty. The newer
`GET /drive/v2/volumes/{vol}/trash` returns a flat `TrashedLinkIDs` list and
also works for organisation volumes.

#### 20.8.6 Folder Size

`GET /drive/volumes/{vol}/folders/{link}/calculate-descendents-size` counts
active and trashed descendants visible to the user. It is expensive and
rate-limited; a client MUST NOT call it routinely and MUST handle 429.

### 20.9 Creating a Folder

Input: parent folder *F* (node key *K*_F, hash key *H*_F), name *n*,
optional modification time *t*.

1. Validate *n* (§20.6.6). Refuse if *F* has no hash key (not a folder).
2. Generate the node key (§20.6.4) with parent key *K*_F and the name and
   passphrase signer of §20.6.3.
3. `Name` = *n* encrypted to *K*_F (§20.6.6); `Hash` = Hash(*n*) under
   *H*_F.
4. `NodeHashKey` = a new hash key for the new node key (§20.6.7).
5. If *t* is known, `XAttr` = `{"Common":{"ModificationTime": t}}`
   encrypted per §20.6.9 (signer: Address key, or the new node key when
   anonymous).
6. `POST /drive/v2/volumes/{vol}/folders` with `ParentLinkID`, `Name`,
   `Hash`, `NodeKey`, `NodePassphrase`, `NodePassphraseSignature`,
   `NodeHashKey`, the signer e-mail (null when anonymous) and `XAttr`.

On 2500 the name is taken; `Details.ConflictLinkID` identifies the existing
node. A client MAY pick an alternative name with §20.12.11.

### 20.10 Rename, Move and Copy

#### 20.10.1 Rename

1. Validate the new name *n*′. Volume roots MUST NOT be renamed, except
   device roots (§20.17.3).
2. Decrypt the name session key of the node with the parent key. Encrypt
   *n*′ with that session key to the parent key, signed by the name signer
   (§20.6.6). `Hash` = Hash(*n*′) under the parent hash key.
3. `PUT /drive/v2/volumes/{vol}/links/{link}/rename` with `Name`, `Hash`,
   `NameSignatureEmail` (null when anonymous) and `OriginalHash` = the
   node's current `NameHash`. For files, `MIMEType` MAY be sent to update the
   media type.
4. Code **2000** means `OriginalHash` no longer matches: the node changed
   since it was read. The client MUST refresh the node and MUST NOT retry
   blindly. Code 2500 means the new name is taken.

#### 20.10.2 Move

Input: node *N* with parent *P*, target folder *T* (node key *K*_T, hash key
*H*_T) in the same volume.

1. Refuse volume roots and targets without a hash key. Refuse nodes whose
   name could not be decrypted.
2. Decrypt the name session key with *P*'s key and re-encrypt the same name
   with it to *K*_T, signed by the name signer (§20.6.6).
3. `Hash` = Hash(name) under *H*_T. `OriginalHash` = current `NameHash`.
4. Re-encrypt the **same passphrase** with the **same passphrase session
   key** to *K*_T and sign it (detached) with the signer → `NodePassphrase`,
   and a fresh `NodePassphraseSignature`. Reusing the session key is
   REQUIRED: shares on the node hold a copy of it.
5. `PUT /drive/v2/volumes/{vol}/links/{link}/move` with `ParentLinkID`,
   `Name`, `Hash`, `OriginalHash`, `NameSignatureEmail`, `NodePassphrase`.
   **Only** if the node's key is currently anonymous (its `SignatureEmail`
   is null), also send `NodePassphraseSignature` and `SignatureEmail`, which
   adopts the node under the mover's identity. Otherwise these two fields
   MUST be omitted and the original passphrase signature is kept.
6. For photos moved within the photo volume, `ContentHash` (§20.6.7) under
   *H*_T MUST be sent.

Moving into a different share's subtree is allowed within one volume; the
Service updates context shares. Batch moves into one parent MAY use
`PUT /drive/volumes/{vol}/links/move-multiple`.

#### 20.10.3 Copy

Copy duplicates a node (including all revisions' content for files, or the
whole subtree for folders) on the Service, possibly into another volume the
user can write.

1. Validate the optional new name.
2. Prepare `Name`, `Hash`, `NodePassphrase` and the optional anonymous
   signature fields exactly as for a move to target *T* (§20.10.2 steps 2–5).
3. `POST /drive/volumes/{sourceVol}/links/{link}/copy` with
   `TargetVolumeID`, `TargetParentLinkID` and those fields.
4. For historical nodes signed by the user's Address key instead of the
   node key, the request MAY also carry a re-made
   `ContentKeyPacketSignature` (files) or a re-signed `NodeHashKey`
   (folders), both signed with the node key.
5. When copying a photo, `Photos` = `{"ContentHash", "RelatedPhotos":
   [{"LinkID", "Name", "NodePassphrase", "Hash", "ContentHash"}]}` with every
   related photo prepared the same way (§20.18.6).

The response `LinkID` is the copy in the target volume. Document nodes
cannot be copied to another user's volume (2011).

### 20.11 Trash and Deletion

#### 20.11.1 Trash and Restore

* `POST /drive/v2/volumes/{vol}/trash_multiple` with LinkIDs moves nodes to
  the trash. Children follow their trashed ancestor.
* `PUT /drive/v2/volumes/{vol}/trash/restore_multiple` restores nodes to
  their original parent. A child cannot be restored while its parent stays
  trashed. A client restoring several nodes SHOULD restore the most recently
  trashed first and SHOULD do so sequentially, so that parents are restored
  before children.
* Requests MUST be grouped per volume. Results are multi-status.

#### 20.11.2 Permanent Deletion

* `POST /drive/v2/volumes/{vol}/trash/delete_multiple` deletes trashed
  nodes permanently (volume owner or organisation admin).
* `DELETE /drive/volumes/{vol}/trash` empties the trash of a volume. The
  user's photo volume has its own trash and MUST be emptied separately.

#### 20.11.3 Draft Deletion

`POST /drive/v2/volumes/{vol}/delete_multiple` permanently deletes draft
nodes (created by uploads that never committed). It refuses active nodes.

#### 20.11.4 Removing Own Nodes from a Public Link

A public-link session cannot trash. `POST /drive/v2/volumes/{vol}/remove-mine`
(unauthenticated form in anonymous sessions) permanently deletes nodes the
caller created by mistake, subject to: anonymous callers created the node in
the same link session; signed-in callers match the node's signature e-mail;
the node was created less than one hour ago; folders are empty; every
revision of a file was created by the caller.

### 20.12 Upload

#### 20.12.1 Overview

An upload creates a draft (a new draft file, or a new draft revision of an
existing file), uploads encrypted blocks and thumbnails to storage URLs, and
commits the draft with a signed manifest and encrypted extended attributes.
Until the commit, the content is invisible to other clients, and the draft
expires after `DraftRevisionLifetimeInSec`.

Files whose expected size is known and below 128 KiB MAY use the
single-request path of §20.12.7 instead.

#### 20.12.2 Creating a Draft File

Input: parent folder *F* (node key *K*_F, hash key *H*_F), name *n*, media
type, expected size *s* (if known).

1. Validate *n*. Refuse if *F* has no hash key.
2. Generate the file node key with AEAD protection (§20.6.2 item 1,
   §20.6.4) with parent key *K*_F and the name/passphrase signer.
3. `Name` = *n* encrypted to *K*_F; `Hash` = Hash(*n*) under *H*_F.
4. Generate the content key (§20.6.8): `ContentKeyPacket`,
   `ContentKeyPacketSignature`.
5. `IntendedUploadSize`: if *s* is known and greater than 100 000, *s*
   rounded **down** to a multiple of 100 000; otherwise null. (The value
   lets the Service pre-check quota without learning the exact size.)
6. `POST /drive/v2/volumes/{vol}/files` with `ParentLinkID`, `Name`,
   `Hash`, `MIMEType`, `NodeKey`, `NodePassphrase`,
   `NodePassphraseSignature`, `ContentKeyPacket`,
   `ContentKeyPacketSignature`, `SignatureAddress` (signer e-mail, null when
   anonymous), `ClientUID` (or null) and `IntendedUploadSize`.
7. The response gives `File.ID` (LinkID) and `File.RevisionID` (the draft
   revision).

**Conflicts.** On code 2500 inspect `Details` (§20.4.12):

* If `ConflictDraftRevisionID` is set and `ConflictDraftClientUID` equals
  this client's client UID, the conflict is this client's own abandoned
  draft: delete it (`POST /drive/v2/volumes/{vol}/delete_multiple` with
  `ConflictLinkID`) and retry once. A client MAY also do this for a draft of
  another client when the user explicitly chooses to override it.
* Otherwise a node with that name exists. The caller decides: pick another
  name (§20.12.11), upload a new revision of `ConflictLinkID` (§20.12.3), or
  abort.

A client that does not send a client UID MUST NOT treat any conflicting
draft as its own.

#### 20.12.3 Creating a Draft Revision

For a new version of an existing file *N*:

1. Load and unlock *N*: node key, content session key and content key
   packet are reused; no new keys are generated.
2. `POST /drive/v2/volumes/{vol}/files/{link}/revisions` with
   `CurrentRevisionID` = the active revision, `ClientUID` and
   `IntendedUploadSize` (as above).
3. Only one draft revision may exist per file. On 2500 with
   `ConflictDraftRevisionID`, a client MAY delete that draft
   (`DELETE …/revisions/{draft}`) if it is its own, then retry.
4. The signer is the context address of *N* (§20.6.3).

#### 20.12.4 Block Verification Data

Before uploading blocks, fetch
`GET /drive/v2/volumes/{vol}/links/{link}/revisions/{rev}/verification`:

* `VerificationCode`: B64 of a 32-octet secret *v* bound to the draft.
* `ContentKeyPacket`: the file's content key packet as stored.

Decrypt the content session key *c*′ from that `ContentKeyPacket` with the
file node key. For every encrypted block *e*:

1. **Self-check.** Decrypt *e* with *c*′ (signature not checked). If this
   fails, the block is corrupt (for example, a memory bit-flip) and MUST be
   re-encrypted; a second failure aborts the upload with an integrity error.
   Using *c*′ rather than the locally held key also proves that the block
   was encrypted with the key the Service holds for the file.
2. **Verifier token.** `Verifier.Token` = B64(*v* ⊕ *e*[0 .. 31]), where
   *e* is zero-padded to 32 octets if shorter. The Service checks the token
   against the uploaded data and rejects mismatches.

#### 20.12.5 Encrypting Content

1. Read the plaintext in chunks of exactly 4 MiB (the last chunk may be
   shorter; an empty file has no chunks). Index chunks from 1.
2. While reading, compute SHA-1 over the whole plaintext.
3. Encrypt each chunk (§20.6.10) to obtain *e*ᵢ and `EncSignature`ᵢ, and
   compute SHA-256(*e*ᵢ) for the manifest.
4. Encrypt each thumbnail (at most one per type, non-empty, §20.4.6) and
   compute SHA-256 of each encrypted thumbnail.
5. A client SHOULD bound memory by keeping at most 15 encrypted blocks
   buffered per file and SHOULD retry a failed block encryption once.

#### 20.12.6 Requesting Storage URLs and Uploading

1. `POST /drive/blocks` with `AddressID` (the signer's address ID, null when
   anonymous), `VolumeID`, `LinkID`, `RevisionID`, a `BlockList` of the
   blocks ready to upload (`Index`, `EncSignature`, `Verifier.Token`) and a
   `ThumbnailList` (`Type`) of thumbnails not yet requested. Blocks MAY be
   requested in several calls as they become ready; indices MUST be
   consecutive from 1 over the whole revision.
2. Upload each block to its `UploadLinks[]` entry and each thumbnail to its
   `ThumbnailLinks[]` entry (§20.3.5).
3. **Retries.** On a storage timeout, reduce the parallel block uploads to 1
   and retry. On 404 (expired token), request a new URL for that block
   alone and retry. Other failures are retried up to 3 times; blocks MAY be
   re-encrypted for the retry.

#### 20.12.7 Small-File Upload (OPTIONAL)

When the expected size is known and below 128 KiB, a client MAY create and
commit the file in one request. The Service rejects requests whose
encrypted content plus thumbnails exceed 128 KiB (code 200003).

1. Generate node keys, name, hash and content key exactly as in §20.12.2.
2. **Verification code:** the **last 32 octets** of the binary
   `ContentKeyPacket` (no verification request is made). For a new revision
   of an existing file, it is the last 32 octets of the file's stored
   content key packet, read from the node details.
3. Encrypt the content as a single block (none for an empty file), compute
   its verifier token (§20.12.4), encrypt thumbnails, compute the manifest,
   and encrypt the XAttr (§20.12.8 step 2).
4. **New file:** `POST /drive/v2/volumes/{vol}/files/small` with a
   `multipart/form-data` body:
   * part `Metadata` (`application/json`): `{"ParentLinkID", "Name",
     "NameHash", "NodePassphrase", "NodePassphraseSignature",
     "SignatureEmail", "NodeKey", "MIMEType", "ContentKeyPacket",
     "ContentKeyPacketSignature", "ManifestSignature",
     "ContentBlockEncSignature", "ContentBlockVerificationToken", "XAttr",
     "ChecksumVerified", "Photo"}` (`ContentBlock…` fields null for empty
     files; `Photo` per §20.18.3 or null);
   * part `ContentBlock` (`application/octet-stream`): the encrypted block,
     omitted for empty files;
   * parts `ThumbnailBlockType_1`, `ThumbnailBlockType_2`,
     `ThumbnailBlockType_3`: encrypted thumbnails, each optional, at most one
     per type.
5. **New revision:** `POST /drive/v2/volumes/{vol}/files/{link}/revisions/small`
   with `Metadata` = `{"CurrentRevisionID", "SignatureEmail",
   "ManifestSignature", "ContentBlockEncSignature",
   "ContentBlockVerificationToken", "XAttr", "ChecksumVerified"}` and the
   same binary parts.
6. The response gives `LinkID` and `RevisionID`. Conflicts are handled as in
   §20.12.2.

#### 20.12.8 Committing

When every block and thumbnail is uploaded:

1. **Integrity checks.** If the size was declared, the number of uploaded
   blocks plus thumbnails MUST equal ⌈size / 4 MiB⌉ + number of thumbnails,
   and the sum of plaintext block sizes MUST equal the size. If the size was
   not declared, at least one block or thumbnail MUST have been uploaded,
   unless the file is empty. If the caller supplied an expected SHA-1, it
   MUST match the computed one; `ChecksumVerified` is true only then.
   Failing checks abort the upload; the draft SHOULD be deleted.
2. **XAttr.** Build the file XAttr (§20.4.7) with `Common.ModificationTime`
   (if known), `Common.Size` (sum of plaintext block sizes),
   `Common.BlockSizes` (plaintext size of each block in index order) and
   `Common.Digests.SHA1`, merged with any media, location, camera or
   platform members. Encrypt per §20.6.9.
3. **Manifest.** Build and sign the manifest (§20.6.11).
4. `PUT /drive/v2/volumes/{vol}/files/{link}/revisions/{rev}` with
   `ManifestSignature`, `SignatureAddress` (signer e-mail, null when
   anonymous), `XAttr`, `ChecksumVerified` and `Photo` (null outside the
   photo volume; §20.18.3).

On success the revision becomes active, the previous active revision (if
any) becomes obsolete, and the node becomes Active.

#### 20.12.9 Ambiguous Commit Failures

If the commit request fails without a definitive answer (for example a
network error after which the retry is rejected), the client MUST check the
outcome with `POST /drive/v2/volumes/{vol}/links` for the node: the commit
succeeded if `Link.State` = 1 and `File.ActiveRevision.RevisionID` equals
the draft revision. Only if not, the original error is reported.

#### 20.12.10 Abort and Cleanup

On failure or cancellation before commit, a client SHOULD delete the draft:
for a new file, `POST /drive/v2/volumes/{vol}/delete_multiple` with the
LinkID; for a new revision, `DELETE …/files/{link}/revisions/{rev}`.
Cleanup failures are ignored; the Service expires drafts anyway.

#### 20.12.11 Finding an Available Name

To find a free variant of *n* in folder *F*:

1. Split *n* into stem and extension at the last `.`, unless the dot is the
   first or last character (then the extension is empty). Folders and albums
   have no extension.
2. Candidates are *n* itself, then `stem (i).ext` for i = 1, 2, … (`stem
   (i)` without extension; `(i).ext` with an empty stem; `(i)` if both are
   empty).
3. Hash candidates in batches of 10 under *H*_F and call
   `checkAvailableHashes` (sending the own client UID so that the own drafts
   do not block). The first candidate whose hash is returned in
   `AvailableHashes` wins. Give up after 1000 candidates.

#### 20.12.12 Media Type and Placeholder Conventions

* `MIMEType` is the detected media type of the file, or
  `application/octet-stream` if unknown.
* Clients that upload folder trees MAY create a zero-length file named
  `EMPTY_FOLDER_PLACEHOLDER_NAME` (§3.1) with media type
  `application/x-empty-directory` to preserve empty folders; other clients
  SHOULD hide such files.

### 20.13 Download

#### 20.13.1 Overview

To download the active (or any) revision of a file, the client needs the
file node key and content session key (§20.8.2), the block list with
storage URLs, the manifest signature and the signer's verification keys.

#### 20.13.2 Fetching the Block List

`GET /drive/v2/volumes/{vol}/files/{link}/revisions/{rev}?PageSize=P&FromBlockIndex=i`
returns up to *P* block descriptors starting at index *i* (the reference
client uses *P* = 20). The first page (i = 1) also provides
`ManifestSignature`, `SignatureEmail`, `Thumbnails` and `XAttr`. Continue
with i = last index + 1 until a page returns no blocks.

`NoBlockUrls=true` returns metadata without storage URLs.

#### 20.13.3 Fetching and Decrypting Blocks

For each block in index order (up to 10 in parallel per file; output MUST be
assembled in index order):

1. `GET <BareURL>` with `pm-storage-token` (§20.3.5).
2. On 404, the URL expired: refetch that block's descriptor alone with
   `PageSize=1&FromBlockIndex=<index>` and retry. Other failures are retried;
   a client SHOULD fail a download only after 3 rapid consecutive failures.
3. **Integrity:** B64(SHA-256(encrypted octets)) MUST equal the descriptor
   `Hash`; otherwise the block is corrupt (integrity error).
4. Decrypt with the content session key. Block signatures are not verified.

#### 20.13.4 Manifest Verification

After the last block:

1. Build the manifest from the B64-decoded `Hash` of each thumbnail of the
   revision (ascending type) followed by each block `Hash` (ascending index).
2. Verify `ManifestSignature` over it with the verification keys of the
   revision's `SignatureEmail` (§20.6.12), or with the file node key if
   `SignatureEmail` is null (anonymous upload).
3. A missing manifest signature, unavailable keys, or an invalid signature is
   a **signature verification error**: the content is intact (hashes match)
   but its author is unverified. A client MUST report it and SHOULD let the
   user decide whether to keep the file.

A client that streams content (for example media playback that downloads
only part of a file) cannot verify the manifest and MUST NOT mark such
content as verified.

#### 20.13.5 Optional Checks

* If the decrypted XAttr carries `Common.Digests.SHA1`, the client MAY
  compute SHA-1 over the plaintext and compare. A mismatch indicates a
  faulty uploader.
* `Common.Size` and `Common.BlockSizes` let a client compute byte offsets
  for random access: block *i* starts at the sum of the sizes of blocks
  1 … *i*−1. Without them, offsets assume 4 MiB blocks.

#### 20.13.6 Thumbnails

1. Thumbnail IDs come from the active revision's `Thumbnails`.
2. `POST /drive/volumes/{vol}/thumbnails` with up to 30 `ThumbnailIDs` per
   request (grouped by volume). Per-ID failures appear in `Errors`.
3. Download from `BareURL` with `Token` (§20.3.5) and decrypt with the
   file's content session key. Signature verification is OPTIONAL. Retry a
   failed thumbnail download at most once.

#### 20.13.7 Malware Check (OPTIONAL)

Before saving a file received through sharing, a client MAY submit the
lower-case hex SHA-1 digest (from XAttr, or computed) to
`POST /drive/v2/shares/{share}/security` (direct shares) or
`POST /drive/urls/{token}/security` (public links). `Results[].Safe` = false
marks the file as known malware; `Errors[]` carries a displayable reason when
the check could not be made. The client SHOULD warn and let the user decide.

### 20.14 Revisions

* **List:** `GET /drive/v2/volumes/{vol}/files/{link}/revisions`. Clients
  SHOULD present only Active and Obsolete revisions. Each revision's XAttr
  and author are decrypted and verified as for the active revision
  (§20.8.2 step 4), using the revision's own `SignatureEmail`.
* **Download** an obsolete revision with §20.13 using its RevisionID.
* **Restore:** `POST …/revisions/{rev}/restore` makes the revision active.
  Code 1002 means the restore was queued; the change arrives through events.
* **Delete:** `DELETE …/revisions/{rev}` deletes an obsolete revision (volume
  owner) or a draft. Active revisions cannot be deleted (2511).
* Document nodes have no revisions (200700, 200701).
* The number of days and of revisions retained follows the user setting
  (§20.21.1) bounded by `MaxRevisionDays` and `MaxRevisionCount`
  (§20.21.2).

### 20.15 Sharing with Users

#### 20.15.1 Creating a Standard Share

A node *N* (not a volume root) is shared by creating a standard share on it.
Let *A* with key *K*ₐ be the context address of *N* (§20.6.3), *K*_N the node
key, *k*ₚ the passphrase session key of *N* and *k*ₙ the name session key of
*N* (decrypted from `Name` with the parent key).

1. Generate the share key (§20.6.4) with encryption keys **[*K*_N, *K*ₐ]**
   (node key first) and signer *K*ₐ: `ShareKey`, `SharePassphrase`,
   `SharePassphraseSignature`. Using the node key lets any admin of an
   ancestor manage the share.
2. `PassphraseKeyPacket` = B64 of *k*ₚ wrapped to the new share key.
3. `NameKeyPacket` = B64 of *k*ₙ wrapped to the new share key.
4. `POST /drive/volumes/{vol}/shares` with `AddressID` = *A*, `RootLinkID` =
   *N*, and the values above.
5. On 2500 a share already exists (`Details.ConflictShareID`): refresh the
   node and use the existing share.

The node's details then carry `Sharing.ShareID`. The **share passphrase
session key** *k*ₛ (the session key of `SharePassphrase`) is what
invitations and public links distribute.

To use an existing standard share, decrypt its passphrase as in §20.7.3 and
keep *k*ₛ.

#### 20.15.2 Determining Whether an Invitee Has an Account

For each e-mail to invite, look up its public keys (§6.4). An internal
recipient with at least one active key receives an **invitation**
(§20.15.3). Any other address receives an **external invitation**
(§20.15.6). If the e-mail is already a member or already invited, update the
existing entry's permissions instead of inviting again.

#### 20.15.3 Inviting a User

1. Take the invitee's first active public key *K*ᵢ.
2. `KeyPacket` = B64 of *k*ₛ wrapped to *K*ᵢ.
3. `KeyPacketSignature` = B64 of a binary detached signature by the
   inviter's context key *K*ₐ over the `KeyPacket` octets, with signature
   context `drive.share-member.inviter` (critical).
4. `POST /drive/v2/shares/{share}/invitations` with `Invitation` =
   `{"InviterEmail": A, "InviteeEmail", "Permissions": 4|6|22, "KeyPacket",
   "KeyPacketSignature"}` and optional `EmailDetails` = `{"Message"
   (≤ 500 characters, clear text), "ItemName" (clear text)}`. Both
   `EmailDetails` fields are sent to the Service in clear for the
   notification e-mail; a client MUST make that clear to the user or omit
   them.

#### 20.15.4 Accepting or Rejecting an Invitation (Invitee)

1. List pending invitations with `GET /drive/v2/shares/invitations`
   (`ShareTargetTypes` filters by target type; file-storage clients
   typically request 1, 2 and 5, photo clients 3 and 4).
2. `GET /drive/v2/shares/invitations/{inv}` returns the invitation, the
   share key and passphrase, and the encrypted node name.
3. **Preview:** decrypt `Share.Passphrase` with the invitee address's keys
   (unsigned), unlock `Share.ShareKey`, and decrypt `Link.Name` with the
   share key (signature not checked). Verify `KeyPacketSignature` with the
   keys of `InviterEmail` and context `drive.share-member.inviter`.
4. **Accept:** decrypt *k*ₛ from `KeyPacket` with the keys of the address
   whose e-mail equals `InviteeEmail`. `SessionKeySignature` = B64 of a
   binary detached signature over the raw octets of *k*ₛ by that address's
   **primary** key with context `drive.share-member.member` (critical).
   `POST /drive/v2/shares/invitations/{inv}/accept`.
5. **Reject:** `POST /drive/v2/shares/invitations/{inv}/reject`.

Code 200201 means the user is already a member of a share in that volume
through another address. After acceptance the share appears in
`GET /drive/v2/sharedwithme`.

#### 20.15.5 Members

* `GET /drive/v2/shares/{share}/members` (Admin). For each member, verify
  `KeyPacketSignature` with the keys of `InviterEmail` (context
  `drive.share-member.inviter`). A failure is reported as an unverified
  inviter but does not remove the member.
* `PUT …/members/{member}` changes permissions (never above the caller's).
* `DELETE …/members/{member}` removes a member; a non-admin member may
  remove only itself, which is how a user leaves a share.

#### 20.15.6 External Invitations

1. `ExternalInvitationSignature` = B64 of a binary detached signature by the
   inviter's context key over the UTF-8 octets of

```
<InviteeEmail> "|" B64(k_s)
```

   with context `drive.share-member.external-invitation` (critical).
2. `POST /drive/v2/shares/{share}/external-invitations` with
   `ExternalInvitation` = `{"InviterAddressID", "InviteeEmail",
   "Permissions", "ExternalInvitationSignature"}` and optional
   `EmailDetails`.
3. The invitee receives an e-mail and can create an account. The external
   invitation then moves to state 2 (user registered).

#### 20.15.7 Converting External Invitations

When an external invitation reaches state 2, an admin of the share
converts it into a normal invitation, because only an admin holds *k*ₛ:

1. Volume events (§20.20.2) list affected nodes in
   `ConvertibleExternalInvitations`. A client that is an admin of those
   shares SHOULD process them automatically.
2. For each state-2 external invitation of the share: check that
   `InviterEmail` is still an admin of the share (a member with permissions
   22, or the share creator) **and** that `ExternalInvitationSignature`
   verifies (§20.15.6 payload, keys of `InviterEmail`). If either check
   fails, delete the external invitation.
3. Otherwise build a normal invitation for `InviteeEmail` (§20.15.3),
   refreshing the invitee's public keys (the account is new), with the same
   `Permissions`, and send it with `ExternalInvitationID` set to the
   external invitation's ID. The Service links and retires the external
   invitation.

`GET /drive/v2/shares/external-invitations` lists, for an invitee, the
registered external invitations still awaiting conversion.

#### 20.15.8 Removing Access and Unsharing

* Delete individual invitations, external invitations or members with the
  DELETE endpoints of §20.5.6, and the public link with §20.16.3.
* When nothing remains, delete the share: `DELETE /drive/shares/{share}`.
* To unshare completely in one step: `DELETE /drive/shares/{share}?Force=1`.
* The Service deletes a standard share with no members, invitations or URLs
  on its own after a while; clients SHOULD delete it explicitly.

#### 20.15.9 Listings

* **Shared by me:** `GET /drive/v2/volumes/{vol}/shares` (pages by
  `AnchorID`) lists share roots in the user's volume that still have
  members, invitations or a URL.
* **Shared with me:** `GET /drive/v2/sharedwithme` lists share roots in
  other users' volumes; `GET /drive/photos/albums/shared-with-me` lists
  shared albums.
* Shared-with-me roots have no accessible parent: they are decrypted with
  the share key (§20.8.3) after decrypting the share passphrase with the
  membership address keys.
* The core change log signals changes to shared-with-me (§20.20.4).

### 20.16 Public Links

#### 20.16.1 Password and URL

A public link password has two parts:

* the **generated password**: exactly 12 characters drawn uniformly from
  `A–Z a–z 0–9` (62 symbols) using a cryptographic random source;
* an optional **custom password** chosen by the creator.

The **full password** is the concatenation `generated ‖ custom`. The link
URL is `PublicUrl` (from the API) followed by `#` and the generated password
only; the custom password is transmitted out of band. If the API does not
supply `PublicUrl`, it is `<FILE_PUBLIC_LINK_BASE_URL>/urls/<Token>`.

Legacy links (Flags 0 or 1) have a random password of another length, or a
custom password only. They can be opened and deleted, but MUST NOT be
updated; a client MUST create a new link instead.

#### 20.16.2 Creating a Public Link

Only nodes in the user's own volume can be shared by link. The link belongs
to a standard share (§20.15.1). Let *A* (primary key *K*ₐ) be the creator's
context address, *P* the full password and *k*ₛ the share passphrase
session key.

1. `SharePasswordSalt` = B64 of 16 random octets.
2. Derive the share-password key *P*′ = salted key passphrase of *P* with
   salt `SharePasswordSalt` (exactly as §6.2 steps 2–3).
3. `SharePassphraseKeyPacket` = B64 of a symmetric-key encrypted session-key
   packet that wraps *k*ₛ with the passphrase *P*′.
4. `Password` = *P* encrypted to *K*ₐ (armored message), so the creator and
   other admins can later show the URL again.
5. Generate an SRP verifier for *P* as for an account password (§16.4.3 step
   4: fetch a modulus, verify it, random 10-octet salt, version 4):
   `SRPModulusID`, `UrlPasswordSalt` (the SRP salt) and `SRPVerifier`.
6. `POST /drive/shares/{share}/urls` with `CreatorEmail` = e-mail of *A*,
   `Permissions` (4 viewer, 6 editor; 6 requires the `PublicCollaboration`
   entitlement), `Flags` (2, or 3 with a custom password),
   `ExpirationTime` (Unix seconds, at most 90 days ahead; null for none) or
   `ExpirationDuration`, `MaxAccesses` = 0, and the values above.

The Service combines `SharePassphraseKeyPacket` with the data packet of the
share passphrase to serve visitors a passphrase that decrypts with *P*′.

#### 20.16.3 Reading, Updating and Deleting a Public Link

* `GET /drive/shares/{share}/urls` returns zero or one link. Decrypt
  `Password` with the keys of `CreatorEmail`'s address. For Flags 2 and 3,
  the first 12 characters are the generated password and the rest is the
  custom password; for Flags 0 and 1 the whole value is the password.
* **Update** (role, expiration, custom password): recompute steps 1–5 of
  §20.16.2 with the **same generated password** and the new custom password,
  and `PUT /drive/shares/{share}/urls/{url}` with `Permissions`, `Flags`,
  `ExpirationTime` (null to remove), `SharePasswordSalt`,
  `SharePassphraseKeyPacket`, `Password`, `UrlPasswordSalt`, `SRPVerifier`,
  `SRPModulusID` and `MaxAccesses`. The password-related fields MUST be
  updated together.
* **Delete:** `DELETE /drive/shares/{share}/urls/{url}`.
* An expiration in the past MUST be rejected before any request is made.

#### 20.16.4 Opening a Public Link

Input: URL `…/urls/<token>#<generated>` and, if needed, a custom password.

1. Parse the token (last path segment) and the generated password (fragment).
   Both MUST be non-empty.
2. `GET /drive/urls/{token}/info` → `Modulus`, `ServerEphemeral`,
   `UrlPasswordSalt`, `SRPSession`, `Version`, `Flags`, `VendorType`,
   `DirectAccess`.
   * `Flags & 1` set → a custom password is required.
   * `VendorType` 1 (document) or 2 (spreadsheet) → the link targets a
     document node (§20.19).
   * `DirectAccess` set → the signed-in user already has direct access with
     `DirectPermissions`; the client MAY open the node through the normal
     authenticated path instead.
3. Compute the password *P*: generated ‖ custom for Flags 3; the
   generated password alone for Flags 2 and 0; the custom password alone for
   Flags 1.
4. Run SRP (§5.1.2–§5.1.5) with password *P*, salt `UrlPasswordSalt`,
   version `Version`, `Modulus` and `ServerEphemeral`.
5. `POST /drive/urls/{token}/auth` with `ClientEphemeral`, `ClientProof`,
   `SRPSession`. If the visitor is signed in, the request carries the
   visitor's own `x-pm-uid` so that the Service attributes access to the
   account.
6. The client MUST compare `ServerProof` with the expected value and abort
   on mismatch.
7. Code **2026** means invalid SRP parameters: the password is wrong (or a
   custom password is needed). During step 2, 2026 or 2501 also means the
   link does not exist, has expired or reached its download limit.

The response carries `UID` and, for a new session, `AccessToken`
(`TokenType` "Bearer", `ExpiresIn` seconds). Subsequent requests of an
anonymous visitor carry `x-pm-uid: <UID>` and `Authorization: Bearer
<AccessToken>`; a signed-in visitor keeps using its own session. On HTTP
401 the client repeats steps 2–6 and retries once.

#### 20.16.5 Decrypting the Shared Tree

1. From the auth response `Share`: derive *P*′ from *P* and
   `SharePasswordSalt` (§6.2 steps 2–3), decrypt `SharePassphrase` with the
   password *P*′, and unlock `ShareKey`.
2. The shared root node is (`Share.VolumeID`, `Share.LinkID`). Load it with
   the details endpoint (unauthenticated form, §20.3.7). Its parent key is
   the share key, even if the response reveals a `ParentLinkID`.
3. Load and decrypt descendants as in §20.8. Signatures are verified with
   public-key lookup only (the visitor has no own addresses for
   comparison).
4. The visitor's role is `PublicPermissions` (4 viewer, 6 editor).

#### 20.16.6 Writing Through an Editor Link

With `PublicPermissions` = 6 a visitor may create folders, upload, rename
and remove own nodes, using the unauthenticated endpoints.

* A **signed-in** visitor signs with the primary key of its own primary
  address (§20.6.3) and sends its e-mail as the signer.
* An **anonymous** visitor signs per the anonymous rules of §20.6.3 and
  sends `null` in every signer field and as `AddressID` in block requests.
* Visitors cannot trash; they may permanently remove their own recent nodes
  with `remove-mine` (§20.11.4) and rename only their own nodes.
* Deprecated endpoints returned an `AuthorizationToken` for anonymous
  creations, to be sent back on later rename or deletion of the same node;
  the current endpoints rely on the link session instead.

#### 20.16.7 Owner Handling of Anonymous Nodes

Nodes created anonymously have null signer fields and are signed with node
keys (§20.6.3). The owner verifies them with the parent node key (name,
passphrase) or own node key (content). When an authenticated user moves or
copies such a node, it adds `NodePassphraseSignature` and `SignatureEmail`
(and `NameSignatureEmail`) to adopt it (§20.10.2 step 5).

#### 20.16.8 Bookmarks

A signed-in user may save a public link:

1. `EncryptedUrlPassword` = the full password *P* encrypted to, and signed
   by, the primary key of the user's main-share address.
2. `POST /drive/v2/urls/{token}/bookmark` with `BookmarkShareURL` =
   `{"EncryptedUrlPassword", "AddressID", "AddressKeyID"}`.
3. `GET /drive/v2/shared-bookmarks` returns each bookmark with a
   `Token` object (§20.16.9). To open it: decrypt `EncryptedUrlPassword`
   with the main-share address keys, split it (first 12 characters generated,
   remainder custom), derive *P*′ with `Token.SharePasswordSalt`, decrypt
   `Token.SharePassphrase`, unlock `Token.ShareKey` and decrypt `Token.Name`
   with it. The URL is reconstructed from `Token.Token` and the generated
   password.
4. `DELETE /drive/v2/urls/{token}/bookmark` removes it.

#### 20.16.9 Token Information Object

`{ "Token", "LinkType", "VolumeID", "LinkID", "SharePasswordSalt",
"SharePassphrase", "ShareKey", "NodePassphrase", "NodeKey", "Name",
"ContentKeyPacket" (files only), "MIMEType", "Permissions", "Size" (files
only), "ThumbnailURLInfo": {"BareURL", "Token"} or null, "NodeHashKey"
(folders), "SignatureEmail" and "NodePassphraseSignature" (only for editor
links) }`. It is the decryption material of a link's root node and appears
in bookmarks and in the deprecated `GET /drive/urls/{token}`.

### 20.17 Devices

#### 20.17.1 Model

A device is a synchronised computer. It has a root share (type 3) and a root
folder on the user's **main** volume, separate from the main root. Its name
is the encrypted name of its root folder.

#### 20.17.2 Creating a Device

With the main-share address *A* (primary key *K*ₐ):

1. Generate the share key with encryption key *K*ₐ and signer *K*ₐ.
2. Generate the root node key with parent key = share key and signer *K*ₐ.
3. `Link.Name` = the device name encrypted to the share key, signed by *K*ₐ.
4. `Link.NodeHashKey` = a new hash key for the root node key.
5. `POST /drive/devices` with `Device` = `{"Type": 1|2|3, "SyncState": 0|1}`,
   `Share` = `{"AddressID", "AddressKeyID", "Key", "Passphrase",
   "PassphraseSignature"}` and `Link` = `{"Name", "NodeKey",
   "NodePassphrase", "NodePassphraseSignature", "NodeHashKey"}`.

#### 20.17.3 Listing, Renaming and Deleting

* `GET /drive/devices` lists devices; decrypt each root folder (§20.8) to
  obtain the name. The root folder's parent key is the device share key.
* **Rename:** rename the root folder (§20.10.1, roots allowed; `Hash` is
  ignored). If the device still has a clear-text `Share.Name`, first clear it
  with `PUT /drive/devices/{device}` and `{"Share": {"Name": ""}}`.
* Synchronisation clients update `SyncState` and `LastSyncTime` with
  `PUT /drive/devices/{device}`.
* `DELETE /drive/devices/{device}` deletes the device and its tree.

### 20.18 Photos and Albums

#### 20.18.1 Photo Volume

Photos live in a dedicated volume of type 2 with a photo share (type 4) and
a root folder. All photos are direct children of that root (the
**timeline**); albums are also children of the root.

* Locate it with `GET /drive/v2/shares/photos` (§20.7.1).
* On 2501, create it like the main volume (§20.7.2 steps 1–4, root name
  `root`), using the main-share address, and
  `POST /drive/photos/volumes` with `Share` = `{"AddressID",
  "AddressKeyID", "Key", "Passphrase", "PassphraseSignature"}` and `Link` =
  `{"Name", "NodeKey", "NodePassphrase", "NodePassphraseSignature",
  "NodeHashKey"}`.
* Photo-volume nodes MUST be loaded with
  `POST /drive/photos/volumes/{vol}/links`.

Historical accounts kept photos in a photo share on the regular volume;
those were migrated. Remaining legacy photos can be moved into the photo
volume with `recover-multiple` (§20.18.6 payload).

#### 20.18.2 Photo Details

`POST /drive/photos/volumes/{vol}/links` returns details whose `Photo`
member is:

| Field | Meaning |
|---|---|
| `ActiveRevision` | As ActiveRevisionDto, without photo metadata. |
| `CaptureTime` | Clear-text capture time (Unix seconds; negative before 1970). Null on drafts. |
| `MainPhotoLinkID` | For a related photo, its main photo. |
| `ContentHash` | Content hash under the timeline root hash key. Null on drafts. |
| `RelatedPhotosLinkIDs` | For a main photo, its related photos. |
| `Albums` | `[{"AlbumLinkID", "Hash", "ContentHash", "AddedTime"}]`: name and content hashes in each album's context. |
| `Tags` | Tag numbers (§20.18.5). Empty for non-owners. |
| `TotalEncryptedSize`, `ContentKeyPacket`, `ContentKeyPacketSignature`, `MediaType` | As FileDto. |

Album nodes return `Album`, the root returns `Folder`.

#### 20.18.3 Uploading a Photo

A photo upload is a normal upload (§20.12) into the photo root, with these
additions at commit time:

* `ContentHash` = content hash of the plaintext under the **photo root**
  hash key (§20.6.7).
* `CaptureTime`: Unix seconds of capture. Sources in order: EXIF
  `DateTimeOriginal`, `DateTimeDigitized`, `DateTime` (each with its
  matching offset tag if it is of the form `±HH:MM`, otherwise interpreted in
  the uploader's local time zone); for video, the container creation time;
  otherwise the file modification time; otherwise now.
* `MainPhotoLinkID`: for a related photo (for example the motion part of a
  live photo), the LinkID of its main photo, which MUST be in the same
  volume and committed first; null otherwise.
* `Tags`: detected tags (§20.18.5).
* Commit body `Photo` = `{"CaptureTime", "ContentHash", "MainPhotoLinkID",
  "Tags", "Exif": null}`. (`Exif` is deprecated; camera metadata belongs in
  XAttr.)
* XAttr carries `Media`, `Location` and `Camera` (§20.4.7) where known.

A photo commit fails with 200303 if it is a related photo whose main photo
is already in an album. The small-upload path (§20.12.7) carries the same
`Photo` object in its metadata; it fails with 2511 if a photo is missing
photo metadata.

#### 20.18.4 De-duplication

Before uploading a photo named *n*:

1. `NameHash` = Hash(*n*) under the photo root hash key.
2. `POST /drive/volumes/{vol}/photos/duplicates` with `{"NameHashes":
   [NameHash]}`.
3. Ignore entries whose `LinkState` is not 1 (active) or whose `LinkID` or
   `ContentHash` is null.
4. Only if any entry remains, compute the content hash of the file and keep
   entries whose `Hash` and `ContentHash` both match. Those nodes are
   duplicates and the upload SHOULD be skipped.

Content hashes derived from XAttr SHA-1 values are claims; a malicious
uploader can only cause de-duplication to miss or misfire, never expose
content.

#### 20.18.5 Tags and Favourites

**Tags:** 0 Favourites, 1 Screenshots, 2 Videos, 3 Live photos, 4 Motion
photos, 5 Selfies, 6 Portraits, 7 Bursts, 8 Panoramas, 9 RAW.

* Uploaders SHOULD detect: RAW (RAW media type or extension), Videos (video
  media type), Screenshots (XMP user comment "Screenshot" or "screenshot" in
  the name), Panoramas (XMP projection "equirectangular"), Motion photos
  (XMP motion-photo flag), Portraits and Selfies (vendor maker notes or
  vendor XMP special-type markers).
* Add or remove tags with `POST`/`DELETE
  /drive/photos/volumes/{vol}/links/{link}/tags` and `{"Tags": [...]}`.
* **Favourite:** `POST /drive/photos/volumes/{vol}/links/{link}/favorite`.
  For a photo already in the user's timeline the body is `{}` (or
  `PhotoData` null). For a photo the user reaches only through a shared
  album, the photo is copied into the user's timeline: `PhotoData` =
  `{"Hash", "Name", "NameSignatureEmail", "NodePassphrase", "ContentHash",
  "NodePassphraseSignature"?, "SignatureEmail"?, "RelatedPhotos": [...]}`,
  prepared against the user's photo root exactly as an album addition
  (§20.18.6).
* **Tag migration.** Older photos may lack server-side tags. A client MAY
  run a cooperative migration: read `GET …/tags-migration`; if not
  finished and no other client holds it (`LastClientUID` null or own),
  process photos older than the anchor, set their tags, and report progress
  with `POST …/tags-migration`. A claim expires when its client has not
  reported for one hour.
* `PhotoTags` in user settings (§20.21.1) is the order and visibility of
  tags in presentations; it does not change stored tags.

#### 20.18.6 Albums

**AlbumDto:** `{"Hidden", "Locked", "CoverLinkID", "LastActivityTime",
"PhotoCount", "NodeHashKey", "XAttr"}`.

* **Create:** generate a node key with parent key = photo root key, name
  and hash under the root, and a hash key (§20.9 steps 2–4, Address
  signer only; anonymous album creation is not supported).
  `POST /drive/photos/volumes/{vol}/albums` with `Locked` = false and
  `Link` = `{"Name", "Hash", "NodeKey", "NodePassphrase",
  "NodePassphraseSignature", "SignatureEmail", "NodeHashKey", "XAttr":
  null}`.
* **Rename / cover:** re-encrypt the name with its session key (§20.10.1)
  and `PUT /drive/photos/volumes/{vol}/albums/{link}` with `Link` =
  `{"Name", "Hash", "OriginalHash", "NameSignatureEmail"}` and/or
  `CoverLinkID`.
* **List:** `GET /drive/photos/volumes/{vol}/albums`; children with
  `GET …/albums/{link}/children?Sort=Captured&Desc=1`.
* **Delete:** `DELETE …/albums/{link}?DeleteAlbumPhotos=0`. On 200302 the
  album contains photos that are not in the owner's timeline (added by
  other members); the client SHOULD offer to save them first and then repeat
  with `DeleteAlbumPhotos=1`.
* **Sharing:** an album is shared like a folder (§20.15) with target type 3.

**Adding photos (same volume).** For each photo *p* (and each of its related
photos) with name session key *k*ₙ, passphrase *P* and passphrase session key
*k*ₚ, against album *L* (node key *K*_L, hash key *H*_L):

1. `Name` = name of *p* encrypted with *k*ₙ to *K*_L, signed by the
   Address key.
2. `Hash` = Hash(name) under *H*_L; `ContentHash` = HMAC under *H*_L of the
   photo's SHA-1 hex (from XAttr).
3. `NodePassphrase` = *P* encrypted with *k*ₚ to *K*_L, signed (detached).
4. `NameSignatureEmail` = signer; for anonymous photos also
   `NodePassphraseSignature` and `SignatureEmail`.
5. `POST /drive/photos/volumes/{vol}/albums/{link}/add-multiple` with
   `AlbumData` holding the main photos **and all their related photos**, in
   batches of 10 main photos. Per-item failures with `Details.Missing` list
   related photos that were not sent.

The Service records the album-context copy of the name and passphrase on
the photo (`Photo.Albums`), which lets album members unlock it (§20.8.3).

**Adding photos from another volume** (for example from a shared album into
one's own album): use copy (§20.10.3) with `TargetVolumeID` /
`TargetParentLinkID` = the album, payload prepared as above, and `Photos` =
`{"ContentHash", "RelatedPhotos": [...]}`.

**Removing:** `POST …/albums/{link}/remove-multiple` with LinkIDs, in
batches of 10.

**Transferring** photos between the timeline root and albums, or out of a
deleted album: `PUT /drive/photos/volumes/{vol}/links/transfer-multiple`
with `ParentLinkID`, `NameSignatureEmail` and `Links` prepared as a move
(§20.10.2) plus `OriginalHash` and `ContentHash` under the target; main
photos MUST be accompanied by their related photos (2000 otherwise).

### 20.19 Document Nodes

Collaborative documents and spreadsheets are file nodes with media type
`DOC_MEDIA_TYPE` or `SHEET_MEDIA_TYPE` (§3.1). They have keys and a content
key like files, but no blocks and no revisions; their content lives in the
document-collaboration service.

**Creating a document node** under folder *F*:

1. Generate the node key (§20.6.4), `Name` and `Hash` as for a file.
2. Generate the content key (§20.6.8).
3. `ManifestSignature` = signature over the empty manifest (§20.6.11).
4. `POST /drive/v2/volumes/{vol}/documents` with `{"ParentLinkID", "Name",
   "Hash", "NodeKey", "NodePassphrase", "NodePassphraseSignature",
   "SignatureAddress", "ContentKeyPacket", "ContentKeyPacketSignature",
   "ManifestSignature", "DocumentType": 1 (document) | 2 (spreadsheet)}` →
   `{"Document": {"VolumeID", "LinkID", "RevisionID"}}`.
5. Code 2032 means the feature is disabled; clients SHOULD refresh feature
   availability.

The content session key of the node is the root secret of the document's
content encryption. Node details report the document size in
`DocumentProperties.Size` (legacy representation).

**Document-collaboration endpoints (informative).** Relative to the same
base, with `{base}` = `/docs/volumes/{vol}/documents/{link}` (or
`/docs/urls/{token}/documents/{link}` in a public-link session):
`GET {base}/meta` → `{"Document": {"VolumeID", "LinkID", "CommitIDs",
"CreateTime", "ModifyTime"}}`; `GET {base}/commits/{commit}` (binary);
`POST {base}/seed-initial-commit` (binary body) → `{"CommitID"}`;
`POST {base}/lock` (`{"FetchCommitID"}`), `POST {base}/unlock`
(`{"LockID"}`); `PUT {base}/commits/{commit}/squash` (binary body);
`POST {base}/tokens` (`{"LastCommitID"}`) → `{"ValetToken": {"Token",
"RtsApiUrl", "Preferences"}}`; comment threads under `{base}/threads…`;
`GET /docs/recent` → `{"RecentDocuments": [{"VolumeID", "LinkID",
"LastOpenTime", "ContextShareID", "AncestorIDs"}]}`. Content updates and
comments are sealed with AES-256-GCM (16-octet IV) under a key derived with
HKDF from the node's content session key (which MUST be an AES-256 key),
with a 32-octet random HKDF salt prepended to each ciphertext and both the
HKDF info and the GCM associated data set to the context string
`docs.<context>.<associated data>`; the plaintext carries an optional
detached signature made with the same context string as signature context. Their framing and the real-time protocol are outside this
specification.

### 20.20 Change Events

#### 20.20.1 Event Sources

| Source | Scope | Endpoints | Poll interval (reference) |
|---|---|---|---|
| Own volume | Every node change in the user's regular volume (and, separately, photo volume) | `/drive/volumes/{vol}/events/latest`, `/drive/v2/volumes/{vol}/events/{event}` | 30 s |
| Other volume | Changes in another user's volume reachable through a share | same, with that volume | 60 s |
| Core | Account-level changes, including "shared with me changed" | `/core/v4/events/latest`, `/core/v5/events/{event}` (§17.27) | 30 s |

Clients SHOULD subscribe only to volumes whose nodes they currently present,
SHOULD lower the frequency when in the background (reference: 10 min), and
on failure SHOULD multiply the interval by the next Fibonacci factor (1, 1,
2, 3, 5, 8, 13, capped at 13), resetting after a success.

#### 20.20.2 Volume Events

1. On first subscription, `GET /drive/volumes/{vol}/events/latest` gives the
   starting `EventID`. A 2501 response means the volume is not accessible;
   do not subscribe.
2. Poll `GET /drive/v2/volumes/{vol}/events/{lastEventID}`:
   * `Events[]`: `EventType` 0 delete, 1 create, 2 update (content), 3
     update (metadata); `Link` = `{"LinkID", "ParentLinkID", "IsShared",
     "IsTrashed"}`. Events carry no encrypted metadata: the client re-loads
     created and updated nodes with the details endpoint and drops deleted
     ones.
   * `ConvertibleExternalInvitations[]`: nodes with external invitations
     ready to convert (§20.15.7).
   * `Refresh` = true: the event ID is too old. Discard all cached state of
     the volume, reload what is presented, and continue from the returned
     `EventID`.
   * `More` = true: poll again immediately with the returned `EventID`.
   * No events but a different `EventID`: fast-forward to it.
   * `DisableSdkQuotaChecks` = true: skip client-side quota pre-checks (for
     example during a free-upload window).
3. Persist the last processed `EventID` only after the events up to it have
   been applied. Process events in order; a failure in applying one stops the
   batch so that it is retried from the same position.
4. HTTP 422/2501 while polling means access to the volume was lost (for
   example the user was removed from the only share in it): remove the
   volume's nodes from the cache and stop polling it.

The previous event format (`GET /drive/volumes/{vol}/events/{event}`)
embeds full ExtendedLink objects, `ContextShareID`, `FromContextShareID`,
`CreateTime`, `More`/`Refresh` as 0/1 and `Data` with `UrlID`,
`FromParentLinkID`, `FLAG_RESTORE_COMPLETE`, `FLAG_RESTORE_FAILED`,
`FLAG_RESTORE_REVISION_COMPLETE` and the deprecated `DeletedURLID`.

#### 20.20.3 Applying Events to a Local Replica

* **Create / update:** mark the node stale and re-load it when needed. If
  the parent changed, update parent indexes. If `IsTrashed` became true,
  move it to the trash view; if false, back.
* **Delete:** remove the node and its descendants from the cache.
* **Update of a share root:** re-load the share (keys may have rotated on
  member removal) before decrypting descendants.

#### 20.20.4 Core Events

The core change log (§17.27) carries `DriveShareRefresh: {"Action"}`. On
`Action` = 2, or on a core `Refresh`, the client MUST re-list shared-with-me
items (§20.15.9) and pending invitations.

### 20.21 Settings and Ancillary Endpoints

#### 20.21.1 User Settings

`GET /drive/me/settings` → `{"UserSettings": {...}, "Defaults": {...}}`.

| Setting | Values | Meaning |
|---|---|---|
| `Layout` | 0 list, 1 grid | Presentation preference. |
| `Sort` | 1 name ↑, 2 size ↑, 4 modified ↑, −1 name ↓, −2 size ↓, −4 modified ↓ | Presentation preference. |
| `RevisionRetentionDays` | 0, 7, 30, 180, 365, 3650 | Days to keep obsolete revisions. Null means the default. Only paid plans may change it; free plans always use the default. |
| `PhotoTags` | list of tag numbers | Order and visibility of photo tags; null = default, `[]` = show none. |
| `DocsCommentsNotificationsEnabled`, `DocsCommentsNotificationsIncludeDocumentName` | bool or null | E-mail notifications for document comments. |
| `DocsFontPreference` | string or null | Preferred document font. |
| `B2BPhotosEnabled` | — | Deprecated (always null; default always true). |

`Defaults` gives the defaults for `RevisionRetentionDays`, `PhotoTags` and
the document notification settings. `PUT /drive/me/settings` requires at
least one setting and returns the new state.

#### 20.21.2 Entitlements

`GET /drive/entitlements` → `{"Entitlements": {"MaxRevisionCount",
"MaxRevisionDays", "PublicCollaboration"}}`: the revision retention limits
of the plan and whether editor public links (permissions 6) may be created.
The Service's schema descriptions of the two revision fields are swapped; a
client MUST rely on the field names.

#### 20.21.3 Activity Ping

`GET /drive/me/active` marks the user as active. A client SHOULD send it at
most once every 6 hours, and only while it is in active use.

#### 20.21.4 Onboarding and Free-Upload Window

* `GET /drive/v2/onboarding` → `{"HasPendingInvitations", "IsFreshAccount"}`.
* `GET /drive/v2/onboarding/fresh-account` → `{"EndTime", "Quota"}`: if a
  free-upload window is running, when it ends and how many bytes may be
  uploaded during it (the Service allows 10 % over for zero-rating). Null
  values mean not eligible. `POST` starts the window and returns the same
  object.
* `GET /drive/v2/checklist/get-started` and
  `POST …/seen-completed-list` manage the onboarding checklist and its
  storage reward.

#### 20.21.5 Recently Accessed Items

`POST /drive/recently-accessed-items` (photos:
`/drive/photos/recently-accessed-items`) with `{"RecentlyAccessedItems":
[{"VolumeID", "LinkID", "AccessTime"}]}`, at most 50 per request, reports
opened items for cross-device "recent" views.

### 20.22 Abuse Reporting

`POST /drive/report/share` (unauthenticated form in link sessions):

| Field | Meaning |
|---|---|
| `ShareID` | The reported share. |
| `SharePassphrase` | B64 of the UTF-8 octets of the decrypted share passphrase, so that the operator can inspect the content. |
| `MemberSessionKey` | B64 of the member's decrypted key-packet session key (§20.4.11); required for direct shares and invitations, absent for owners. |
| `ShareURL`, `ShareURLPassword` | For public links: the full URL including fragment, and the full password including the custom part. |
| `LinkID`, `RevisionID` | Optional: restrict the report to one node or revision. |
| `AbuseCategory` | `spam`, `copyright`, `child-abuse`, `stolen-data`, `malware`, `non-consensual-intimate`, `other`. |
| `ReporterMessage` | Required for `copyright` and `stolen-data`. |
| `ReporterEmail` | Required in anonymous contexts for `copyright` and `stolen-data`. |
| `BonaFide` | MUST be `true`, and MUST come from an explicit user confirmation. |

A report discloses the decryption secret of the share to the operator. A
client MUST obtain explicit user consent before sending it. To report a
pending invitation, decrypt the invitation's share passphrase (§20.15.4
step 3) and its key-packet session key.

### 20.23 Maintenance Procedures

#### 20.23.1 Share Key-Packet Migration

Historical standard shares had their passphrase encrypted only to the
creator's Address key. To let admins manage them, the owner adds a key
packet to the node key:

1. `GET /drive/migrations/shareaccesswithnode/unmigrated` → `ShareIDs`
   (404 or 422/2000 means nothing to do).
2. For each share (batches of at most 50): decrypt the share passphrase
   session key with the Address keys; unlock the root node key;
   `PassphraseNodeKeyPacket` = B64 of the session key wrapped to the root
   node key. Shares that cannot be decrypted go to `UnreadableShareIDs`
   (the Service locks them).
3. `POST /drive/migrations/shareaccesswithnode`. The response lists migrated
   shares and per-share errors.

#### 20.23.2 Missing Hash Keys (Deprecated)

`GET /drive/sanitization/mhk` lists folders without a hash key. For each,
generate a hash key with the folder's node key (§20.6.7) and send them back
with `POST /drive/sanitization/mhk`.

#### 20.23.3 Content Hash Check

`GET /drive/health/hash-check?ClientUID=…` → `{"Check": bool}` tells a
synchronisation client whether it should re-verify local copies against the
Service (after a known historical client defect). A client that performs
the check reports twice with `POST /drive/health/hash-check`: once at the
start with zero counts and `State` 1 (ongoing), and once at the end with
`State` 2 (finished) or 3 (failed) and the counts of inspected, refreshed and
failed items.

### 20.24 Organisation Volumes (OPTIONAL)

Organisations may own volumes (type 3) with an organisation root share
(type 5).

* `GET /drive/organization/volumes` → `{"Volumes": [{"ShareID", "VolumeID",
  "Name", "CreateTime"}]}` lists those the user belongs to.
* `GET /drive/organization/volumes/admin` lists all organisation volumes
  for an administrator.
* `POST /drive/organization/volumes` (administrators): the body of
  §20.7.2 plus `OrganizationID`, `VolumeName` (clear text, displayed in
  menus) and `MaxSpace` (bytes).

Trash access in organisation volumes follows write permission
(§20.5.4). Clients that do not implement organisation shares MUST ignore
share type 5.

### 20.25 Error Summary

| Code | Meaning | Client behaviour |
|---|---|---|
| 1001 | Multi-status | Inspect each item (§20.4.12). |
| 1002 | Accepted, processing asynchronously | Treat as success; observe the result through events. |
| 2000 | Invalid requirements | On rename: node out of sync, refresh (§20.10.1). On moves/transfers: related photos missing. On copy: cannot copy a root. |
| 2001 | Invalid value | Malformed PGP data or ID; do not retry unchanged. |
| 2005 | Share not empty | Delete members, invitations and URLs first, or use `Force=1`. |
| 2011 | Not enough permissions | Refresh the node's role; do not retry. |
| 2026 | Invalid SRP parameters; not enough permissions to grant permissions | Public link: wrong or missing custom password, or link expired (§20.16.4). Sharing: the requested permissions exceed the caller's. |
| 2028 | Feature disabled or abuse protection | Malware check unavailable. |
| 2032 | Feature temporarily disabled | Refresh feature availability; sharing may be temporarily disabled for non-owners. |
| 2500 | Already exists | Name or share conflict; read `Details` (§20.4.12). |
| 2501 | Does not exist | Treat the object as deleted; for event polling, stop the volume. |
| 2511 | Incompatible state | Operation not allowed in the current state (active revision, photo link, legacy share). |
| 200001 | Insufficient quota (for example the bookmark limit) | |
| 200002 | Storage quota exceeded | Stop uploading. |
| 200003 | File too large (free plan or small-upload limit) | Use the regular upload path, or inform the user. |
| 200004 | Editor public links not allowed for the plan | |
| 200100 | Volume quota exceeded | |
| 200101 | Device quota exceeded | |
| 200201 | Already a member through another address | |
| 200300 | Folder or album full (too many children) | |
| 200301 | Folder nesting too deep | |
| 200302 | Album contains photos outside the owner's timeline | §20.18.6. |
| 200303 | Related photo's main photo already in an album | |
| 200501 | Operation failed, client outdated | Upgrade. |
| 200600 | Invitation quota exceeded | |
| 200601 | Share quota exceeded | |
| 200602 | Joined-shares quota exceeded | |
| 200700, 200701 | Document nodes have no revisions | |
| 200800 | Bookmark quota exceeded | |
| 9001 | Human verification required | §5.3. |

---

## 21. Security Considerations

1. **Loopback only.** Both listeners MUST bind to 127.0.0.1. They speak
   plaintext by default. Exposing them on other interfaces would leak
   decrypted mail and the Gateway password.
2. **Gateway password.** It is a high-entropy random secret (128 bits) that
   is independent of the Service password, so the Service password never
   reaches a mail client. It MUST be compared in constant time.
3. **Secrets at rest.** The salted key passphrase, the refresh token and the
   Gateway password MUST be stored encrypted. The key SHOULD come from an OS
   credential store. The plaintext Service password and mailbox password
   MUST NOT be stored.
4. **SRP.** The modulus MUST be verified against the pinned signing key, and
   the server proof MUST be verified. Otherwise a malicious endpoint could
   learn a password-equivalent verifier or impersonate the Service.
5. **Key trust.** Service-provided recipient keys are trusted by default.
   Pinned contact keys take precedence when their fingerprints match. Where
   they do not match, an implementation SHOULD offer a trust-confirmation
   step.
6. **Signature verification.** Incoming message signatures are **not**
   verified when literals are built. Clients that need signature validation
   must verify the `multipart/signed` output themselves, when it is present.
7. **Debug logging.** Any IMAP/SMTP protocol trace exposes decrypted message
   content. It MUST be opt-in and SHOULD carry a prominent warning.
8. **Memory hygiene.** Unlocked private keys SHOULD be wiped after each
   operation.
9. **Denial of service.** The admission controls of §11.12, the IMAP login
   throttle and the SMTP failure throttle bound the load that runaway
   clients can impose on the Service.
10. **Push-notification confidentiality.** Notifications are encrypted end to
    end to the device key. The Push Provider sees only the session UID, the
    ciphertext size and the delivery timing. Implementations MUST NOT ask for
    unencrypted delivery, and MUST NOT add plaintext fields to the push
    envelope.
11. **Device-key protection.** The device private key is stored unlocked. Its
    protection depends entirely on the platform's secure credential store.
    It MUST be excluded from backups and device-transfer mechanisms. If it is
    compromised, past and future notifications for every Account on the
    device are exposed, but message bodies and mailbox keys are not.
12. **Unauthenticated notification content.** Notifications are not signed.
    Their content is advisory. All state changes come from authenticated API
    calls (§14.6, §14.7). Notification fields MUST NOT be interpreted as
    markup. `open_url` targets SHOULD be restricted to `https`.
13. **Personal data in logs.** Sender names, addresses, subjects and
    decrypted payloads MUST NOT be logged in clear. This includes decrypted
    vCards, contact and event notes, and decrypted iCalendar parts (§15).
14. **Calendar-key passphrase authenticity.** The calendar-key passphrase
    MUST be decrypted and its detached signature verified with the member's
    Address key ring before the key is imported (§15.5.3). Accepting an
    unsigned passphrase would let a party that can write to the bootstrap
    substitute a calendar key it controls.
15. **Unverified event parts.** The reference profile does not verify the
    signatures of calendar event parts (§15.5.4). Integrity rests on the
    session key being wrapped only to keys the user holds. Authorship claims
    (`Author`) are therefore advisory and MUST NOT be used for access
    decisions. Implementations MAY verify signatures to strengthen this.
16. **Address-key packets.** Events wrapped to an Address key become
    unreadable after that key is retired. Upgrading to the calendar key at
    the first answer (§15.5.5) limits this window. Implementations SHOULD
    NOT keep Address-key-wrapped events longer than needed.
17. **Contact-card signatures.** Sending preferences and pinned keys MUST be
    read only from a signed card whose signature verifies with the User key
    ring (§15.4.7). Otherwise the Service could downgrade encryption by
    editing the card.
18. **Invitation spoofing.** Invitation data carried in mail (organizer,
    summary, attendees) is unauthenticated.
    Before acting, the Mobile Client MUST base every state change on the
    Service event fetched over an authenticated session, and MUST refuse to
    answer stale or offline-only invitations (§15.6.10).
19. **Local mail replica.** The Mobile Client stores decrypted metadata,
    bodies, attachments and any local search index on the device. All of it
    MUST be encrypted at rest with a key held in the platform's secure
    credential store, MUST be excluded from backups, and MUST be deleted on
    sign-out (§16.4.9).
20. **QR-code sign-in.** The transfer key travels only inside the transfer
    string, and the user code is short-lived. The salted key passphrase is
    released to the target device only encrypted under that key (§16.4.5).
    The origin device MUST fork only to the `ChildClientID` named in the
    string. A string without a transfer key yields a session that cannot
    unlock keys.
21. **Anti-abuse payloads.** Device fingerprints and typing behaviour
    (§16.4.2) are personal data. They MUST be sent only with anonymous-session,
    login and sign-up requests and MUST NOT be logged.
22. **Remote content and direct requests.** Loading remote images directly,
    and the direct HTTP request of a newsletter unsubscribe (§16.8.9), reveal
    the device's network address and the time of reading to third parties.
    The image proxy (§16.9.7) avoids this for remote resources; the
    unsubscribe request has no proxied alternative.
23. **Phishing reports.** A phishing report sends the decrypted message body
    to the Service (§16.6.5), which removes end-to-end protection for that
    message.
24. **Key trust when sending.** When contact-pinned keys and Service keys
    disagree, the Mobile Client MUST NOT silently fall back to the Service
    key (§16.10.5). Unlike the Gateway (item 5), it does not send until one of
    the served keys has been explicitly trusted.
25. **Scope of signature verification.** Received signatures are verified
    only against pinned or self-owned keys (§16.9.4). An `end-to-end`
    content-encryption header (§16.9.6) therefore attests encryption, not
    authorship.
26. **Password-protected mail.** The message password never leaves the device
    in clear: the Service receives only an SRP verifier, a random token and
    the token encrypted with the password (§16.10.6). The password hint is
    sent in clear and MUST NOT contain the password. The strength of the
    protection is the strength of the password.
27. **Alternative routing.** Relay hosts are discovered through public
    DNS-over-HTTPS resolvers and are not under the user's control. Their
    authenticity rests entirely on the separate pin set `API_TLS_PINS_ALT`
    (§16.3.8); a client MUST NOT fall back to unpinned TLS for indirect hosts.
    The resolver learns that the device looks up an alternative-routing name.
28. **Device secrets.** The device secret of a device-bound session
    (§16.4.12) is equivalent to the key password for that account. It MUST be
    stored in the secure credential store, excluded from backups, and deleted
    when the device is rejected or the account signs out.
29. **SSO redirect parsing.** The SSO response is HTML (§16.4.13). The client
    MUST only extract the redirect URL, MUST require `https`, and MUST NOT
    render the HTML.
30. **Purchases and growth data.** Store receipts and purchase tokens are
    credentials for the purchase and MUST NOT be logged. Growth measurements
    carry an installation identifier and MUST respect the user's opt-out.

31. **Scope handling.** Re-authentication proofs embedded in a retried
    request (§17.3.2) MUST be verified through `ServerProof` like any login.
    A client SHOULD drop elevated scopes as soon as a sensitive operation is
    finished, and MUST NOT keep the plaintext password longer than needed to
    compute the proof.
32. **Recovery material.** The recovery phrase, the recovery secret and the
    recovery file each unlock the user keys. They MUST NOT be sent to the
    Service in clear, logged or stored outside the user's control. The
    Service only receives an SRP verifier for the phrase secret and keys
    protected under it (§17.5.3), and a signed recovery secret that it cannot
    use without the file (§17.5.6).
33. **Password reset.** A reset by ownership code (§17.5.2) gives the holder
    of the recovery channel control of the account but **not** of its past
    data. Clients MUST NOT present the reset as preserving data, unless key
    material for reactivation is available.
34. **Signed key lists.** Every key change MUST carry a list that exactly
    reflects the resulting active keys (§17.6.3). Publishing a list that omits
    a key, or that marks a compromised key as trusted, defeats both
    Key Transparency and recipient key selection.
35. **Key Transparency limits.** Outbound verification proves that the
    served keys are those committed in the log; it does not prove that they
    belong to the intended person. Lists whose revisions are not yet included
    are accepted provisionally and re-checked later (§17.7.6). A client MUST
    keep the pending records until they are resolved, including across
    restarts.
36. **Self-audit repairs.** The only automatic repair a client makes to its
    own log entries is re-signing a revision-1 list whose signature time lies
    in the future (§17.7.9 step 9). Any other inconsistency MUST be reported,
    not silently fixed.
37. **Forwarding.** External forwarding requires disabling end-to-end
    encryption for the address (§17.12.3). The user MUST be told this. In
    encrypted forwarding, the Service holds proxy parameters that let it
    redirect future messages for the forwarder's current key to the
    forwardee. Deleting the forwarding, or rotating the forwarder key,
    revokes this ability.
38. **Password-protected messages.** The EO token (§17.16) is a bearer
    credential for the message. It MUST NOT be logged or persisted beyond the
    reading session. Replies are encrypted to the sender's key served by the
    Service, without Key Transparency verification.
39. **SMTP tokens.** Mail submitted with an SMTP token (§17.15) is visible to
    the Service in clear. Token codes are passwords and MUST be handled as
    such.
40. **Change-notification channel.** The connection token is short-lived
    and passed in the URL (§17.3.4). It MUST NOT be logged. Notifications
    carry no content and MUST NOT trigger anything other than a poll.

41. **Password-manager keys.** Share keys are trusted only when their
    OpenPGP signature verifies with the holder's own user keys (or, for group
    shares, with the group's public keys) (§18.4.3). An unsigned or
    wrongly-signed share key would let the Service substitute a key it
    controls and read everything written afterwards.
42. **Associated data.** Every symmetric ciphertext is bound to its purpose
    by its associated-data tag (§18.4.1). Implementations MUST use the exact
    tags. Reusing a tag across purposes allows ciphertext substitution between
    object types.
43. **Invitations.** Invitation keys MUST be verified against the inviter's
    keys with the required signature context before they are accepted
    (§18.9.4). The inviter's public keys come from the Service and are subject
    to the Key Transparency checks of §17.7.
44. **Secure links.** The link key is carried only in the URL fragment
    (§18.12), so whoever holds the full URL can read the item until expiry or
    the read limit. Users SHOULD share links over a confidential channel. Link
    URLs MUST NOT be logged.
45. **Access tokens.** The credential `<Token>::<key>` grants read access to
    every vault granted to it, without a second factor. It MUST be stored as a
    secret. The token key never reaches the Service in clear (§18.15).
46. **PIN lock.** A 6-digit PIN is protected only by the Service's attempt
    limit (§18.3.4). It does not protect data against an attacker who already
    holds the decrypted local state. The PIN MUST NOT be stored.
47. **Leaked-password checks.** Only a 6-character SHA-1 prefix is
    disclosed, and responses are padded (§18.14.2). The corpus host still
    learns the client's network address and the times it checks.
48. **Sensitive-content hiding.** The hidden-sensitive-content share flag
    (§18.6.1) is a client-enforced restriction. The member holds the item keys
    and can technically decrypt every field.
49. **Delegated access.** An emergency contact holds a copy of every user key
    (§17.21), protected only by its own address keys. A user SHOULD choose
    contacts with care and SHOULD keep a non-zero waiting period. Every
    token MUST be verified with the required signature context against
    Key-Transparency-verified keys; a recovery that proceeds on an
    unverified key MUST have the user's explicit consent.
50. **Organisation key.** Whoever unlocks the organisation key can read
    every non-private member's keys and every group key (§D.2.4, §D.9.2).
    Members MUST verify the organisation identity signature (§D.8.5) and
    the unprivatization invitation (§D.3.3) before handing over keys.
51. **Device secrets.** A device secret (§17.20.1) unlocks the account's
    keys together with the Service-held encrypted secret. It MUST be kept in
    the platform's secure credential store. Activations MUST compare the
    confirmation code, which protects against an attacker who registers a
    rogue device.
52. **Persisted sessions.** A stored session blob (§17.19.6) is useless
    without the Service-held client key, and the client key is useless
    without the blob. A client MUST NOT store the two together.
53. **Fork payload keys.** The key that decrypts a fork payload (§17.19.7)
    travels outside the API (QR code or URL fragment). It MUST NOT be
    logged or sent to the Service.
54. **Payment data.** Card data is tokenised by the payment processor; the
    API client handles only payment tokens (§17.24.5). A client MUST NOT
    send raw card numbers to the Service API.
55. **Calendar metadata in clear.** Event times, time zones, recurrence
    rules, exclusion dates, `UID`s, attendee tokens and answers, the
    signed parts (§19.7.1) and alarm schedules are visible to the Service
    (§19.3.8). Only the encrypted parts (title, description, location,
    attendee identities, comments) are confidential. Clients MUST NOT place
    confidential data in signed parts.
56. **Attendee tokens.** A token (§19.7.5) is an unsalted SHA-1 of the `UID`
    and an email. Anyone who knows the `UID` can test whether a given email
    is an attendee. Tokens MUST NOT be treated as secret.
57. **Shared session keys in invitations.** REQUEST objects carry the
    event's shared session key (`X-PM-SESSION-KEY`, §19.13.2). The key is
    protected only by the transport protection of the invitation mail: it is
    end-to-end encrypted for Service users and for recipients with
    encryption keys, but readable by the mail providers of other recipients.
    Those recipients can then decrypt the shared parts of the organizer's
    event. This is inherent to sending the event to them.
58. **Calendar sharing.** The passphrase session key is signed with a
    critical context (`calendar.sharing.invite`) so that a signature made for
    sharing cannot be reused elsewhere (§19.15.1). Invitees MUST verify it
    against **pinned** keys when available; without pinned keys the inviter
    is not authenticated. Removing a member does not rotate keys; a key
    reset is needed to cut access (§19.15.4).
59. **Public links.** A link URL is a bearer credential. A full-access link
    contains the passphrase key; with the stored encrypted passphrase it
    yields the calendar passphrase, and the Service uses it to decrypt the
    calendar when the feed is fetched (§19.16.3). Users SHOULD be told that
    full-access links disclose event content to whoever holds the URL and,
    while the feed is served, to the Service. Link URLs MUST NOT be logged.
60. **Booking secrets.** The booking-link secret (§19.22.1) is in the URL
    fragment. It MUST NOT be sent to the Service or logged. Booking
    confirmations from anonymous visitors are not end-to-end encrypted.
61. **Signature contexts.** RSVP comments, share invitations and booking
    data use critical signature contexts (Appendix C.56). Verifiers MUST
    require the expected context when they have verification keys, so that
    signatures cannot be transplanted between features or events.
62. **Legacy text-mode signatures.** The text-mode retry of §19.8.3 is
    performed only after a binary failure on inputs that a text-mode signer
    could have altered, to limit the attack surface of signature
    malleability.
63. **Invitation processing.** Received iCalendar data is untrusted
    (§21, item 18). A client MUST NOT apply a received REPLY to an event when
    the sender is not an attendee (party crasher) without the organizer's
    explicit action, and MUST ignore internal replies, which the Service
    applies itself (§19.13.7).
64. **Key reset.** Resetting calendar keys (§19.6.5) makes all existing
    events of the calendar permanently unreadable. Clients MUST obtain
    explicit user confirmation.
65. **File-storage key tree.** Possession of a node key gives access to the
    node's subtree; possession of a share key gives access to the shared
    subtree. Unlocked node keys, passphrases, hash keys and content session
    keys MUST be held only in memory or in encrypted local storage (§20.8.2).
66. **Session-key reuse on move.** Moving or renaming a node re-uses the name
    and passphrase session keys (§20.10). Former members of a share that
    covered the node keep the ability to decrypt the name and passphrase they
    once held; removing a member does not re-key the subtree. Content that
    must be protected from a removed member has to be re-uploaded as a new
    node.
67. **Lookup hashes.** Name hashes are keyed with the parent's hash key and
    reveal only equality of names within one folder. Content hashes of photos
    reveal equality of content within one folder or album to the Service.
68. **Manifest and integrity.** Block hashes protect against storage
    corruption; only the manifest signature authenticates the uploader
    (§20.13.4). Content of a partially downloaded file (streaming) is not
    authenticated. Clients MUST NOT present such content as verified.
69. **Extended attributes are claims.** Sizes, digests, modification and
    capture times in extended attributes are asserted by the uploader. They
    are signed but not checked by the Service; a reader that relies on them
    for security decisions MUST verify them against the content.
70. **Verification tokens.** The block verifier (§20.12.4) prevents uploading
    content encrypted under a key other than the file's, which would make the
    file permanently unreadable for other clients. It does not protect
    confidentiality and MUST NOT be skipped.
71. **Public-link passwords.** The generated password is a bearer credential
    carried in the URL fragment; it MUST NOT be sent to the Service other
    than through SRP, and MUST NOT be logged. The full password is stored on
    the Service only encrypted to the creator (§20.16.2). Twelve characters
    from 62 symbols give about 71 bits; a custom password adds to that and is
    never part of the URL. The server proof MUST be verified (§20.16.4).
72. **Anonymous content.** Nodes created anonymously through an editor link
    are authenticated only by node keys that any link holder can obtain.
    Clients MUST present their authorship as unverified and SHOULD treat the
    content as untrusted.
73. **Notification e-mail text.** The optional message and item name of an
    invitation (§20.15.3) are sent to the Service in clear text.
74. **Abuse reports disclose keys.** A report sends the share passphrase (and
    for links, the full password) to the operator (§20.22). Clients MUST
    obtain explicit consent.
75. **External-invitation conversion.** Before converting an external
    invitation, an admin client MUST verify that the inviter is still an
    admin and that the invitation signature is valid; otherwise an attacker
    with Service access could grant themselves access by injecting an
    invitation (§20.15.7).
76. **Client identification.** Third-party file-storage clients MUST
    identify themselves honestly (§20.3.2) and follow the operational rules
    of §20.3.3; misidentification or excessive traversal can lead to the
    client or the account being rate-limited or blocked.

---

## 22. Appendix A — Message Fingerprint Algorithm

This fingerprint identifies "the same message" across SMTP submission and a
subsequent IMAP APPEND, even though header ordering, boundaries and
transfer encodings may differ.

```
h = SHA-256 context

for F in [Subject]:
    h.update( value of top-level header F, as is )
for F in [From, To, Cc, Reply-To, In-Reply-To]:
    h.update( concat of the bare addr-spec of each address parsed from F
              — or the raw value if it does not parse )

for each LEAF part, in depth-first document order:
    (type, params) = parse(Content-Type)
    if parse succeeds:
        h.update(type)
        for each param key k in ascending byte order, k ≠ "boundary" (case-insensitive):
            h.update(k); h.update(params[k])
    h.update( raw Content-Disposition value )
    body = raw part body
    if type ∈ {text/plain, text/html}:
        decode body per Content-Transfer-Encoding (quoted-printable | base64 | identity)
    remove every CR (0x0D); trim leading/trailing whitespace
    h.update(body)

fingerprint = B64( h.digest() )
```

---

## 23. Appendix B — Default Values and Limits

| Parameter | Value |
|---|---|
| IMAP port | First free port ≥ 1143 |
| SMTP port | First free port ≥ 1025, excluding the IMAP port |
| Listener security | Plain + STARTTLS |
| Show All Mail | On |
| Address mode | Combined |
| Event poll period | 20 s + U[0, 20 s) |
| Event chain cap | 50 per poll |
| Application back-off | 20, 40, 80, 160, 300, 600 s + U[0, 10 s) |
| Transport retries | 3; Retry-After default 10 s + U[0, 10 s); wait cap 60 s |
| Sync retry cool-down | 20 s |
| Sync metadata page | 128 |
| Sync batch | ≤ 64 messages, or the memory budget |
| Sync max parallel downloads | 64 |
| Sync memory | 2 GiB default; clamped to [800 MiB, RAM/2] |
| List page size cap | 150 |
| Bulk action chunk | 150 IDs |
| ID enumeration page | 1000 |
| Import batch | ≤ 10 messages and ≤ 70 MiB |
| Import message size cap | 70 MiB (encrypted) |
| Send dedup entry lifetime | 30 min |
| Send dedup wait | 90 s |
| SMTP failure throttle | 3 failures within 1 s of each other → 20 s lockout |
| SMTP max line | 65 536 octets |
| IMAP login throttle | 3 consecutive failures; jail default 0 s |
| IMAP session error cap | 20 consecutive bad commands |
| IMAP IDLE batching | 500 ms |
| IMAP new-connection cap | 400 per rolling 60 s |
| Apple Mail session cap | 60 (fallback 25) |
| UIDVALIDITY epoch | 2023-02-01T00:00:00Z |
| New label color | `#f66` |
| TLS certificate | RSA-2048, 20-year, CN/SAN 127.0.0.1; renew when < 31 days remain |
| TLS minimum version | 1.2; no client certificate request |
| Gateway password | 16 random octets, B64URL-NP |
| SRP size | 2048 bits, generator 2 |
| bcrypt | `$2y$`, cost 10 |
| Device key algorithm | ECC (Ed25519 primary, Curve25519 ECDH subkey), no passphrase |
| Device key ECDH KDF | SHA-512, AES-256 |
| Device key self-signature hash | SHA-512, with a 32-octet salt notation |
| Device key user ID | `not_for_email_use@domain.tld <not_for_email_use@domain.tld>` |
| Device keys per installation | 1 (shared by all Accounts) |
| Device registration retry delay | Wait for connectivity, then 500 ms |
| Quick-action deadline | min(remaining OS time − 1 s, 30 s); no transport retries |
| Quick-action queue priority | Highest |
| Domain event chain cap (mobile) | 50 per source per poll, extended while `More` is true |
| Event subscriber attempts | 3 (retryable errors only) |
| Contact sync page size | 1000 (protocol default 200) |
| Contact-group by-ID chunk | 50 IDs |
| Calendar events by UID | `Page=0`, `PageSize=100`, `CalendarType=0` |
| VTIMEZONE lookup | 1–10 zones per request |
| Calendar-key passphrase | 32 random octets, B64 (44 characters) |
| Calendar-key user ID | `Calendar key <Calendar key>` |
| Event session key | AES-256, one per event |
| RSVP reply attachment | `invite.ics`, `text/calendar; method=reply` |
| RSVP reply subject prefix | `Re: ` |
| Listing page size cap (mobile) | 200 (`PageSize`); `Limit` ≤ 150 |
| IDs per listing request (mobile) | 50 |
| Mail event fetch chunks | 50 labels / conversations / messages per request |
| Message bulk action chunk | 150 IDs |
| Conversation bulk action | 1 ID per request, concurrent (reference profile) |
| Rollback re-fetch batch | 50 |
| Mail refresh re-validation page | 50 |
| History back-fill page | 200, All Mail, newest first |
| Incoming-defaults page size | 100 |
| Attachments per message | ≤ 100 |
| Attachment total size | 25 MiB |
| Attachment upload attempts | 4 |
| Newsletter unsubscribe attempts | 3 |
| Large-transfer request budget | ≥ 2 min |
| Undo window default (`DelaySendSeconds`) | 10 s |
| Scheduled messages per account | ≤ 100 |
| Minimum expiration | 15 min |
| Message password minimum length | 8 characters |
| Tracker re-check interval | 3 days |
| QR code format | `0:<user code>:<B64(32-octet key)>:<client id>` |
| Fork selector / user code length | 20 / 8 characters |
| New key salt | 16 random octets |
| New SRP salt | 10 random octets; hash version 4 |
| Address-key token | 32 random octets, hex-encoded |
| Inline attachment Content-ID | random UUID |
| Public-key attachment name | `publickey - <email> - 0x<8 hex digits>.asc`, `application/pgp-keys` |
| Default request timeout (mobile) | 60 s |
| TCP connect / TLS handshake timeout | 5 s / 5 s |
| HTTP/2 keep-alive ping | 5 s |
| DNS-over-HTTPS query timeout | 10 s |
| Alternative-routing name | `d<BASE32-NOPAD(host)>.<ALT_ROUTING_DOMAIN>` |
| Server selection | Race direct and indirect hosts; first TLS handshake wins; pooled |
| Device-bound session states | 0 inactive … 5 no session (§16.4.12) |
| Paged collection default (management) | 50 per page, 10 pages per chunk, 100 ms between chunks |
| Change-notification reconnect delay | 2 s × 1, 1, 2, 3, 5, 8, 13 + U[0, 1 s); give up after 7 attempts |
| Change-notification token lifetime | ≈ 2 min; one per connection attempt |
| Extended polling cap while notified | 60 × normal interval |
| TOTP parameters | SHA-1, 6 digits, 30 s |
| Recovery-phrase entropy | 16 octets → 12 BIP-39 English words |
| Recovery-phrase secret | B64 of the entropy (24 characters) |
| Recovery secret | 32 random octets, B64 |
| Forwarding passphrase | 32 random octets, hex |
| KT expected / maximum epoch interval | 4 h / 72 h |
| KT certificate threshold | 90 days |
| KT tree depth / neighbours | 256 |
| KT self-audit interval | 4 h; on failure min(2ⁿ min, 4 h), 6 tries |
| Canonical-address batch | 100 emails |
| Contact export page | 50 |
| Newsletter subscription page | 100 |
| EO replies per message / attachments per reply | 5 / 10 |
| Filter version for new filters | 2 |
| Password-manager symmetric cipher | AES-256-GCM, 12-octet random IV, 16-octet tag, IV ‖ ciphertext ‖ tag |
| Share, folder, item, file and link keys | 32 random octets |
| Item content limit | 53 248 B64 characters (≈ 40 KiB) |
| Item identifier | 8 random lower-case hex characters |
| Content format versions | vault 1, folder 1, item 8 |
| Password-manager list page | 100 (`Since` / `LastToken` cursors) |
| Item batch (trash, delete, import, alias sync) | ≤ 100 |
| Change-fetch and move batch (reference) | 10 |
| Invitation check | ≤ 10 addresses |
| Bulk alias details | ≤ 100 item IDs |
| Alias suffix validity | 10 min |
| File chunk size | 4 MiB; encryption version 2 |
| File link per request | ≤ 10 added, ≤ 100 removed; restore ≤ 50 |
| Secure-link expiry | 1 h … 30 days (duration in seconds) |
| PIN | 6 digits; 3 failed attempts revoke the session |
| Personal-access-token key | 32 random octets; credential `<Token>::<B64URL-NP(key)>` |
| Access-token audit page | 100 |
| Leaked-password prefix | 6 hex characters of SHA-1 |
| Default vault | name `Personal`, description `Personal vault` |
| Calendar key algorithm | Curve25519 (EdDSA + ECDH), user ID name `Calendar key` (§19.6.1) |
| Calendar UID | B64URL-NP(21 random octets) `@CALENDAR_UID_DOMAIN` (28 + 1 + domain characters) |
| Default event duration | 30 min |
| Default notifications | Timed: device and email `-PT15M`; all-day: device and email `-PT15H` |
| Calendar list query | `OrderBy=0`, `ReturnFlags=1` |
| Event window query | `PageSize=100`, four types, until `More=0` |
| Event ID enumeration | `Limit=100`, `AfterID` cursor |
| Alarm query | `PageSize=100`; cursor = last `Occurrence`; ≤ 100 iterations; look-ahead 2 days |
| Import batch | 10 events per request; ≥ 300 ms between requests; ×1.5 after HTTP 429 |
| Synchronisation endpoint rate | ≈ 40 requests / 10 s |
| Attendee / personal-part endpoint budget | ≈ 25 000 requests / 900 s per session |
| Public link cache key / salt / passphrase key | 16 / 8 / 32 random octets |
| Booking secret / key salt | 32 / 32 random octets |
| Subscribed calendar staleness | 12 h |
| Share invitation default permissions | 96 (full view) |
| File-storage plaintext block size | 4 MiB (4 194 304 octets) |
| File-storage encrypted block maximum | 5 300 000 octets |
| File-storage thumbnails | Type 1: ≤ 512 px, ≤ 69 632 octets encrypted; type 2: ≤ 1920 px, ≤ 1 052 672 octets; type 3: ≤ 69 632 octets |
| File-storage extended attributes maximum | 65 535 octets |
| Draft revision lifetime | 4 h |
| Storage token lifetime | Upload 3 h; download 30 min |
| Small-upload threshold | Expected size < 128 KiB (Service limit 128 KiB encrypted) |
| Intended upload size precision | Rounded down to 100 000 octets; null if ≤ 100 000 |
| Node name length | 1 … 255 characters |
| Node and share passphrase, hash key | B64 of 32 random octets |
| Node key | Ed25519 (legacy EdDSA) + Curve25519, user ID name `Drive key`; AEAD-enabled for file keys |
| Public-link generated password | 12 characters from `A–Z a–z 0–9`; share-password salt 16 octets; expiration ≤ 90 days |
| File-storage revision page | 20 blocks (reference client) |
| Node details batch | ≤ 100 IDs; thumbnails ≤ 30 IDs per request |
| File-storage transfer concurrency | 5 files up, 5 files down; 5 blocks up, 10 blocks down per file; 15 buffered blocks |
| File-storage metadata concurrency | 15 requests |
| File-storage 429 / 5xx circuit breaker | 50 consecutive 429 or 10 consecutive 5xx → pause 60 s |
| File-storage timeouts | Metadata 30 s; storage 600 s |
| Volume event polling | Own volume 30 s, other volumes 60 s, core 30 s; background 10 min; Fibonacci back-off ×1,1,2,3,5,8,13 |
| Activity ping | At most every 6 h |
| Available-name search | 10 candidates per request, ≤ 1000 candidates |
| Recently-accessed report | ≤ 50 items per request |

---

## 24. Appendix C — Status and Error Code Tables

### C.1 SMTP Replies Used

| Code | Enhanced | Meaning |
|---|---|---|
| 220 | — | Greeting; STARTTLS ready |
| 221 | 2.0.0 | Bye |
| 235 | 2.0.0 | Authentication succeeded |
| 250 | 2.0.0 | OK / queued / continue |
| 252 | 2.5.0 | VRFY not supported |
| 334 | — | AUTH challenge |
| 354 | 2.0.0 | Start mail input |
| 421 | 4.0.0 / 4.4.5 | Internal error / too busy |
| 451 | 4.0.0 | Session or backend error during HELO/MAIL/RCPT |
| 454 | 4.7.0 | Authentication failed / invalid B64 |
| 500 | 5.5.x | Syntax error / too many errors |
| 501 | 5.5.2 / 5.5.4 / 5.0.0 | Argument error / negotiation cancelled |
| 502 | 5.5.1 | Command not implemented or out of sequence |
| 503 | 5.5.1 | Already authenticated |
| 504 | 5.5.4 / 5.7.4 | Parameter or mechanism not implemented |
| 523 | 5.7.10 | TLS required (not used on loopback) |
| 550 | 5.0.0 | TLS handshake error |
| 552 | 5.3.4 | Message size exceeded (only if a limit is configured) |
| 554 | 5.0.0 | Submission failed (§13.15) |

### C.2 IMAP Response Codes Used

`CAPABILITY`, `APPENDUID`, `COPYUID`, `TRYCREATE`, `UIDVALIDITY`, `UIDNEXT`,
`PERMANENTFLAGS`, `UNSEEN`, `READ-ONLY`, `READ-WRITE`.

### C.3 Event Action Codes

0 = delete, 1 = create, 2 = update, 3 = update flags.

### C.4 Create-Draft Action Codes

0 = reply, 1 = reply-all, 2 = forward, 3 = auto-response, 4 = read receipt.

### C.5 Push Device Environment Codes

4 = Android cloud messaging, 6 = Apple production, 7 = Apple beta,
14 = Apple production (alternate target), 15 = Apple development (alternate
target), 16 = Apple development.

### C.6 Push-Notification API Error Codes

| HTTP | Code | Context | Meaning |
|---|---|---|---|
| 403 | 9100 | Device registration | Session scopes are missing (second factor pending). Defer. |
| 422 | 20052 | Conversation fetch | The conversation does not exist. |

### C.7 Push Payload Discriminators

`type`: `email`, `open_url`. `action` (Android only): `message_created`,
`message_touched`; any other value is preserved and ignored.

### C.8 Protection Types (Contact Cards and Calendar Event Parts)

0 = clear text, 1 = encrypted, 2 = signed, 3 = encrypted and signed.

### C.9 Calendar Attendee Status Codes

| Code | Meaning | iCalendar `PARTSTAT` | Notifies |
|---|---|---|---|
| 0 | Unanswered | `NEEDS-ACTION` | no |
| 1 | Maybe | `TENTATIVE` | yes |
| 2 | No | `DECLINED` | no |
| 3 | Yes | `ACCEPTED` | yes |

### C.10 Calendar Key Flags

0 = inactive, 1 = active, 3 = active and primary.

### C.11 Calendar Notification Types

0 = email, 1 = push.

### C.12 Unified Change-Log Refresh Codes

0 = none, 1 = mail, 2 = contacts, 255 = everything.

### C.13 Contact Sending-Preference Defaults

0 = custom, 1 = default.

### C.14 Week-Start Codes

0 = default (Monday), 1 = Monday, 6 = Saturday, 7 = Sunday.

### C.15 Calendar Mail Headers

| Header | Value |
|---|---|
| `X-Pm-Calendar-Calendarid` | Calendar ID |
| `X-Pm-Calendar-Eventid` | Event ID |
| `X-Pm-Calendar-Intent` | `reminder` (other values are not reminders) |

### C.16 Selected General API Codes

| Code | Meaning | Context |
|---|---|---|
| 2501 | Object does not exist | Fetches triggered by change references (§15.3.7, §15.3.8). Treat as deleted. |

Mail-domain codes for the Mobile Client are listed in §16.12.

### C.17 System Label IDs (Complete)

| ID | Name | ID | Name |
|---|---|---|---|
| 0 | Inbox | 13 | Broken |
| 1 | All Drafts | 14 | Blocked |
| 2 | All Sent | 15 | Almost All Mail |
| 3 | Trash | 16 | Snoozed |
| 4 | Spam | 17 | Pinned |
| 5 | All Mail | 20 | Category: Social |
| 6 | Archive | 21 | Category: Promotions |
| 7 | Sent | 22 | Category: Updates |
| 8 | Drafts | 23 | Category: Forums (deprecated) |
| 9 | Outbox | 24 | Category: Primary |
| 10 | Starred | 25 | Category: Newsletters |
| 12 | All Scheduled | 26 | Category: Transactions |

### C.18 Incoming-Default Locations

0 = Inbox (allow), 4 = Spam, 14 = Blocked.

### C.19 Draft Flags

Bit 16 = request read receipt, bit 17 = attach public key, bit 18 = sign.

### C.20 Listing Sort Modes

`Time` (default), `SnoozeTime`, `Size`, `ID`.

### C.21 Send Sub-Package Signature Values (Mobile)

0 = no attachment signatures, 1 = attachment signatures provided
(§16.6.8). For the same wire field, the Gateway uses the values of §13.12
(0 none, 1 detached, 2 attached).

### C.22 User Delinquency States

0 = paid, 1 = available, 2 = overdue, 3 = delinquent, 4 = not received.

### C.23 Payment Error Codes

| Code | Meaning |
|---|---|
| 22101 | Subscription amount mismatch (store receipt does not match the plan price). |
| 22110 | Subscription does not exist. |
| 22117 | Plan does not provide enough storage for the current usage. |
| 22718 | Card payment requires 3-D Secure authentication. |
| 22802 | PayPal connection failure. |
| 22915 | Store currency invalid. |

### C.24 Organisation and Device Enumerations

| Enumeration | Values |
|---|---|
| Member state | 0 disabled, 1 enabled, 2 invited |
| Organisation-key access | 0 no key, 1 active, 2 missing, 3 pending |
| Unprivatization state | 0 declined, 1 pending, 2 ready |
| Domain verify state | 0 default, 1 exists, 2 good |
| SSO type | 1 default, 2 academic federation |
| Device state | 0 inactive, 1 active, 2 pending activation, 3 pending admin activation, 4 rejected, 5 no session |
| Password-policy state | 0 disabled, 1 enabled, 2 optional |

### C.25 Key Flags (§17.6.1)

| Bit | Meaning when set |
|---|---|
| 1 | Not compromised (signatures trusted) |
| 2 | Not obsolete (may be encrypted to) |
| 4 | Not for mail encryption |
| 8 | Signatures not expected |

### C.26 Address Flags (§17.6.1)

| Bit | Meaning |
|---|---|
| 16 | End-to-end encryption disabled |
| 32 | Signatures not expected |
| 64 | External mailbox connected |

### C.27 Recovery-Phrase Status (§17.5.3)

0 disabled, 1 enabled but not set, 2 outdated, 3 set, 4 prompt.

### C.28 Session-Recovery States (§17.5.7)

`State`: 0 none, 1 grace period, 2 cancelled, 3 insecure (may proceed).
`Reason`: 0 none, 1 cancelled by the user, 2 cancelled by an authentication.

### C.29 Key Transparency Proof Types (§17.7.2)

0 absence, 1 existence, 2 obsolescence.

### C.30 Forwarding Types and States (§17.12.1)

`Type`: 0 internal unencrypted, 1 internal encrypted, 2 external unencrypted,
3 external encrypted (reserved).
`State`: 0 pending, 1 active, 2 outdated, 3 paused, 4 rejected.

### C.31 Filter Comparators and Sieve Match Types (§17.11)

| Comparator | Negation | Sieve match | Value transformation |
|---|---|---|---|
| `contains` | `!contains` | `Contains` | none |
| `is` | `!is` | `Is` | none |
| `matches` | `!matches` | `Matches` | none |
| `starts` | `!starts` | `Matches` | escape, then append `*` |
| `ends` | `!ends` | `Matches` | escape, then prepend `*` |

### C.32 Auto-Responder Repeat Codes (§17.10)

0 fixed, 1 daily, 2 weekly, 3 monthly, 4 permanent.

### C.33 Authentication-Log Event Codes (§17.4.7)

| Code | Event | Code | Event |
|---|---|---|---|
| 0 | Login failed (password) | 30 | Mailbox password enabled |
| 1 | Login succeeded | 31 | Mailbox password disabled |
| 2 | Logout | 32 | TOTP enabled |
| 3 | Login failed (second factor) | 33 | TOTP disabled |
| 4 | Login succeeded, awaiting second factor | 34 | Security key added |
| 5 | Login succeeded, access forbidden | 35 | Security key removed |
| 6 | Login with recovery phrase succeeded | 36 | Recovery phrase disabled |
| 7 | Login with recovery phrase failed | 37 | Recovery secret reset |
| 8 | Administrator login succeeded | 40 | User key created |
| 9 | Login blocked | 41 | User key deleted |
| 10 | Re-authentication failed (password) | 42 | User key reactivated |
| 11 | Re-authentication failed (second factor) | 50 | Address key created |
| 12 | Re-authentication succeeded | 51 | Address key deleted |
| 20 | Account password changed | 52 | Address key reactivated |
| 21 | Mailbox password changed | 60 | Email recovery enabled |
| 22 | Account reset | 61 | Phone recovery enabled |
| 23 | Recovery phrase changed | 62 | Email recovery disabled |
| 24 | Account reset with recovery phrase | 63 | Phone recovery disabled |
| 25 | Recovery email changed | 70 | All sessions revoked |
| 26 | Recovery phone changed | 71 | One session revoked |
| 27 | Enhanced protection enabled | 80 | Login succeeded, awaiting verification |
| 28 | Enhanced protection disabled | 81 | Login attempt |

### C.34 Change-Notification Loop Types (§17.3.4)

`core`, `mail`, `contacts`, `calendar`, `lumo`, `meet`, `legacy`; other
product-specific values exist and MUST be ignored by clients that do not use
them.

### C.35 Additional Address Types and States (§17.8)

`Type` 6 group, 7 handle. `ConfirmationState`: 0 not confirmed, 1 confirmed,
2 invalid. `Permissions` bits: 1 receive all, 2 send all, 4 auto-responder,
8 receive from the organisation, 16 send to the organisation.

### C.36 Password-Manager Share Roles and Target Types (§18.6)

`ShareRoleID`: `"1"` manager, `"2"` write, `"3"` read. `TargetType`: 1 vault,
2 item, 3 folder (invitations only).

### C.37 Share Flags (§18.6.1)

| Bit | Meaning |
|---|---|
| 1 | Hidden |
| 2 | Sensitive content hidden from read-only members |

### C.38 Item Flags (§18.8.1)

| Bit | Meaning |
|---|---|
| 1 | Excluded from all health checks |
| 2 | Login email found in a breach |
| 4 | Alias disabled |
| 8 | Item has files |
| 16 | Item has had files |
| 32 | Excluded from the weak-password check |
| 64 | Excluded from the compromised-password check |
| 128 | Excluded from the reused-password check |
| 256 | Excluded from the second-factor check |

### C.39 Item States and Content Cases (§18.5.3, §18.8.1)

`State`: 1 active, 2 trashed. Content cases: 2 note, 3 login, 4 alias,
5 credit card, 6 identity, 7 SSH key, 8 Wi-Fi, 9 custom.

### C.40 Login URL Modes (§18.5.3)

0 default, 1 exact, 2 never, 3 starts-with, 4 pattern, 5 regular expression,
6 exact path.

### C.41 Invitation States (§18.9)

New-user invitation `State`: 1 waiting for registration, 2 ready for
promotion. In-app notification `State`: 0 unread, 1 read, 2 dismissed.
Breach `ResolvedState`: 1 unread, 2 read, 3 resolved.

### C.42 Organisation Policy Values (§18.16)

| Setting | 0 | 1 | 2 |
|---|---|---|---|
| `ShareMode`, `ShareAcceptMode` | unrestricted | inside organisation only | — |
| `ItemShareMode`, `PublicLinkMode` | disabled | allowed | — |
| `ExportMode` | unrestricted | administrators only | — |
| `VaultCreateMode` | allowed | administrators only | administrators, plus the personal vault |
| `AliasCreateMode` | all members | nobody | — |
| `CanStoreTotp`, `CanStorePasskey` | allowed | disabled | — |

### C.43 Password-Manager Activity Codes (§18.15)

Codes that a token holder may record: 2 vault update, 20 item create,
21 item update, 22 item trash, 23 item untrash, 24 item delete, 31 item read.

Codes that may appear when records are read:

| Range | Codes |
|---|---|
| Vault | 1 create, 2 update, 3 delete, 4 ownership transfer, 5 restore |
| Item | 20 create, 21 update, 22 trash, 23 untrash, 24 delete, 25 last-use update, 26 pin, 27 unpin, 28 flags update, 29 old revisions removed, 30 key rotation, 31 read, 122 restore |
| Invitations | 40 created, 41 accepted, 42 rejected, 43 deleted, 44 new-user created, 45 new-user address created, 46 new-user deleted; group 80 created, 81 accepted, 82 rejected, 83 deleted |
| User | 50 activated, 51 onboarded, 120 refresh |
| Links and files | 60 link created, 61 link deleted; 71 pending file created, 72 chunk uploaded, 73 pending file removed, 74 file added, 75 file removed, 76 file deleted, 77 metadata updated, 78 file restored |
| Shares and folders | 100 share created, 101 updated, 102 deleted, 103 group share deleted; 130 folder created, 131 moved, 132 updated, 133 item moved to folder, 134 folder deleted |
| Other | 0 unknown, 121 alias note changed, 150 pending alias created, 151 breach address change, 152 breach custom-email change, 153 organisation data updated, 160 token access granted, 9999 full sync |

### C.44 Breach Severity (§18.14.1)

Low: 0.00 ≤ severity < 0.33; medium: 0.33 ≤ severity < 0.67; high:
0.67 ≤ severity ≤ 1.00.

### C.45 Calendar Types (§19.3.1)

0 = personal, 1 = subscribed, 2 = holidays. Others are unknown.

### C.46 Calendar Member Status Flags (§19.3.3)

| Value | Meaning |
|---|---|
| 1 | Active |
| 2 | Update passphrase (reactivable inactive keys) |
| 4 | Reset needed |
| 8 | Incomplete set-up |
| 16 | Lost access |
| 32 | Self-disabled |
| 64 | Super-owner-disabled |

### C.47 Calendar Permission Bits (§19.3.4)

1 super-owner, 2 owner, 4 admin, 8 read member list, 16 write, 32 read,
64 availability. Presets: 127 owns, 112 edit, 96 full view, 64 limited.

### C.48 View Preference (§19.3.6)

0 = day, 1 = week, 2 = month, 3 = year, 4 = planning.

### C.49 Window Query Types (§19.9.1, §19.19)

| Code | Selects |
|---|---|
| 0 | Timed events whose start is inside the window |
| 1 | Timed events whose start is before the window |
| 2 | All-day events whose start date is inside the window |
| 3 | All-day events whose start date is before the window |

### C.50 Event Permission Bits (§19.3.8)

1 = see, 2 = invite, 4 = edit, 8 = delete. Clients MUST write 1.

### C.51 Event Deletion Reasons (§19.10.5)

0 = normal, 1 = moved to another calendar.

### C.52 Subscription Status Codes (§19.17)

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Generic error |
| 2 | Invalid iCalendar |
| 3 | Calendar soft-deleted |
| 4 | Calendar not found |
| 5 | User does not exist |
| 6 | iCalendar size exceeds the limit |
| 7 | Synchronising |
| 8 | Calendar has no primary key |
| 20 | HTTP request failed (generic) |
| 21 | HTTP 400 |
| 22 | HTTP 401 |
| 23 | HTTP 403 |
| 24 | HTTP 404 |
| 25 | HTTP 500 |
| 26 | HTTP timeout |
| 27 | Internal calendar URL not found |
| 28 | Internal calendar undecryptable |
| 30 | Invalid URL |

Codes 21–24 and 27 mean the URL is not reachable from outside its provider;
20, 25 and 26 are temporary. Validation modes: 0 = download only,
1 = download and parse.

### C.53 Share Invitation Status (§19.15.2)

0 = pending, 1 = accepted, 2 = rejected.

### C.54 Public Link Access Levels (§19.16)

0 = limited (busy time only), 1 = full.

### C.55 Booking Minimum Notice Modes (§19.22.2)

0 = off, 1 = two hours, 2 = 48 hours, 3 = not on the same day.

### C.56 Calendar Signature Contexts

All are critical when signing and required when verifying with known keys.

| Context value | Signed data | § |
|---|---|---|
| `calendar.sharing.invite` | Passphrase session key octets | 19.15.1, 19.18 |
| `calendar.rsvp.comment.<UID>` | RSVP comment text | 19.8.6 |
| `bookings.secret.<calendarID>` | Booking secret | 19.22.2 |
| `bookings.content.<BookingUID>` | Booking content JSON | 19.22.2 |
| `bookings.slot.<BookingUID>` | Slot JSON | 19.22.2 |
| `bookings.calendarKey.<BookingUID>` | Calendar key fingerprints | 19.22.2 |

### C.57 Video Conference Providers (§19.23)

0 = none (auto-add setting only), 1 = third-party provider, 2 = operator
conference service.

### C.58 Calendar Change-Log Actions (§19.24)

0 = delete, 1 = create, 2 = update.

### C.59 Attendee Comment Types (§19.8.6)

0 = clear text, 1 = encrypted and signed.

### C.60 File-Storage Volume, Share and Node Enumerations (§20.4)

| Enumeration | Values |
|---|---|
| Volume type | 1 regular, 2 photo, 3 organisation |
| Volume state | 1 active, 3 locked |
| Volume restore status | 0 done, 1 in progress, −1 failed |
| Share type | 1 main, 2 standard, 3 device, 4 photo, 5 organisation |
| Share state | 1 active, 2 deleted, 3 restored, 6 locked |
| Membership state | 1 active, 2 deleted, 3 locked |
| Node (link) type | 1 folder, 2 file, 3 album |
| Node (link) state | 0 draft, 1 active, 2 trashed |
| Revision state | 0 draft, 1 active, 2 obsolete |
| Thumbnail type | 1 preview, 2 HD preview, 3 machine learning |
| Device type | 1 Windows, 2 macOS, 3 Linux |
| Device sync state | 0 disabled, 1 enabled |
| Document type | 1 document, 2 spreadsheet |
| Share target type | 0 root, 1 folder, 2 file, 3 album, 4 photo, 5 document/spreadsheet |
| Public-link vendor type | 0 files, 1 document, 2 spreadsheet |
| Health-check state | 1 ongoing, 2 finished, 3 failed |
| Bookmark state | 1 active, 3 deleted |

### C.61 File-Storage Permissions (§20.4.8)

| Bits | Role | Allowed on public links |
|---|---|---|
| 4 | Viewer | Yes |
| 6 | Editor | Yes (plan permitting) |
| 22 | Admin | No |

### C.62 File-Storage Event Types (§20.20)

0 delete, 1 create, 2 update (content), 3 update (metadata).

### C.63 Public-Link Flags (§20.4.10)

| Value | Meaning | Manageable |
|---|---|---|
| 0 | Legacy random password | Read and delete only |
| 1 | Legacy custom password | Read and delete only |
| 2 | Generated password | Yes |
| 3 | Generated plus custom password | Yes |

### C.64 Invitation States (§20.4.11)

| Kind | Values |
|---|---|
| Invitation | 1 pending, 2 rejected, 3 deleted |
| External invitation | 1 pending, 2 user registered, 4 deleted |

### C.65 Photo Tags (§20.18.5)

0 favourites, 1 screenshots, 2 videos, 3 live photos, 4 motion photos,
5 selfies, 6 portraits, 7 bursts, 8 panoramas, 9 RAW.

### C.66 File-Storage Settings Codes (§20.21.1)

| Setting | Values |
|---|---|
| Layout | 0 list, 1 grid |
| Sort | 1 name ascending, 2 size ascending, 4 modified ascending, −1 name descending, −2 size descending, −4 modified descending |
| Revision retention days | 0, 7, 30, 180, 365, 3650 |

### C.67 File-Storage Signature Contexts

All are critical when signing and required when verifying with known keys.

| Context value | Signed data | § |
|---|---|---|
| `drive.share-member.inviter` | Member key-packet octets | 20.15.3 |
| `drive.share-member.member` | Share passphrase session-key octets | 20.15.4 |
| `drive.share-member.external-invitation` | `<InviteeEmail>\|B64(session key)` | 20.15.6 |
| `drive.search.index` | Local search-index key (local use only) | — |

### C.68 Abuse Categories (§20.22)

`spam`, `copyright`, `child-abuse`, `stolen-data`, `malware`,
`non-consensual-intimate`, `other`.

---

## 25. Appendix D — Organisation and Business-Account Endpoints (Optional)

These endpoints serve accounts that belong to an organisation, and the
administrators of such organisations. A mail client needs them only for
business features (for example device approval, custom domains or
administrator key access); an administration client needs all of them. All
are authenticated. Types are as in §7. Write endpoints marked **(P)** require
the `password` scope (§17.3.2).

Some resources are exposed both with and without the `/core/v4` prefix
(§17.19.1). Where the reference client uses the unprefixed form, it is shown
in brackets.

**Organisation roles.** `User.Role` (and `Member.Role`) is 0 (no
organisation), 1 (member) or 2 (administrator). Finer-grained administrative
rights are granted through organisation roles (§D.10).

### D.1 Organisation

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/organizations` | — | `{"Organization": Organization}` |
| `GET /core/v4/organizations/settings` | — | `OrganizationSettings` (top level) |
| `PUT /core/v4/organizations/settings` | any subset of the writable settings below | `OrganizationSettings` |
| `PUT /core/v4/organizations/name` | `{"Name"}` | |
| `GET /core/v4/organizations/logo/{LogoID}` | — | Image bytes. |
| `POST /core/v4/organizations/settings/logo` | `{"Image": "<B64 image>"}` | Sets the logo; `LogoID` changes. |
| `DELETE /core/v4/organizations/settings/logo` | — | |
| `PUT /core/v4/organizations/settings/logauth` | `{"LogAuth": 0\|1\|2}` | Authentication logging for every member (§17.4.7). |
| `POST` / `DELETE /core/v4/organizations/settings/highsecurity` | — | Enables / disables enhanced protection for every member. |
| `PUT /core/v4/organizations/require2fa` | `{"Require": 1\|2}` | Second factor required for administrators (1) or everyone (2). |
| `DELETE /core/v4/organizations/require2fa` | — | Removes the requirement. |
| `POST /core/v4/organizations/2fa/remind` | — | Mails a reminder to members without a second factor. |
| `GET /core/v4/organizations/members/without-recovery/count` | — | `{"Count": I}`: number of members without any recovery method. |
| `POST /core/v4/organizations/members/without-recovery/remind` | — | Mails those members a reminder. |
| `GET /core/v4/organizations/keys/signature` | — | `{"PublicKey", "FingerprintSignature", "FingerprintSignatureAddress"}` (the **organisation identity**, §D.8.5) |
| `PUT /core/v4/organizations/keys/signature` | `{"Signature", "AddressID"}` | |

**Organization** (all fields optional): `ID`, `Name`, `DisplayName`
(deprecated), `Email`, `PlanName`, `VPNPlanName`, `PlanFlags` (bitmask of
products included: 1 mail, 2 file storage, 4 VPN, 8 password manager, 16
wallet, 64 assistant), `State` (0 disabled, 1 active, 2 delinquent),
`IsBusiness`, `IsSubsidiary` (§D.12), `TwoFactorRequired` (0 none, 1
administrators, 2 everyone), `TwoFactorGracePeriod` (seconds or null),
`Theme`, `ToMigrate` (0, 1, 2: the organisation key must be migrated to the
passwordless form, §D.8), `BrokenSKL`, `RequiresKey` (> 0: an organisation
key must be set up), `RequiresDomain` (> 0: a custom domain is required),
`HasKeys`, `IsScimEnabled`, `Features` (bit 1: catch-all addresses), `Flags`
(bitmask: 1 loyalty, 2 special programme, 8 no scheduled cycle, 64 dissident, 128
operator-owned, 256 phone support, 512 organisation key must be migrated,
2048 deletion allowed), `Permissions`, `CreateTime`, `LoyaltyCounter`,
`LoyaltyIncrementTime`, `InvitationsRemaining`, and the quota triples
`Max…`, `Used…` and `Bonus…` for `Domains`, `Addresses`, `Calendars`,
`Space`, `Members`, `VPN`, `AI`, `Lumo` (assistant seats) and `Meet`
(conferencing seats), plus `AssignedSpace`, `MaxWallets`, `MaxSubWallets`
and `MaxDedicatedIPs`.

**OrganizationSettings:** `ShowName`, `LogoID`, `ShowScribeWritingAssistant`,
`VideoConferencingEnabled`, `MailCategoryViewEnabled`,
`SSOBackupPasswordDisabled`, `PersonalAccessTokenCreationDisabled`,
`PasswordReminderEnforced`, `LumoApiEnabled`,
`ImpersonationDisabledForPasswordChange`, `AdminOptionalForPasswordChange`
(booleans); `AllowedProducts` (product names, or `All`); `InvoiceEmail`
(S|null) and `InvoiceEmailState` (0 disabled, 1 enabled, 2 bounced);
`PasswordPolicies` (`[{"PolicyName", "State": 1 enabled|2 optional, "Parameters": {"MinimumCharacters"}|null}]`,
§17.23.1); `LogAuth`; `HighSecurity` (0|1); and `OrganizationPolicy`
(`{"Enforced": 0|1}`). All except `LogoID`, `LogAuth`, `HighSecurity` and
`OrganizationPolicy` are writable through `PUT /core/v4/organizations/settings`.

`AccessToOrgKey` (on the organisation key and on members): 0 no access
(and none expected), 1 active, 2 missing (the member lacks the current
copy), 3 pending (the member must activate an invitation, §D.8.3).

### D.2 Members

#### D.2.1 Member Object and Queries

**Member**: `ID`, `Role`, `State` (0 disabled, 1 enabled, 2 invited),
`Private` (0 the organisation can read the member's keys, 1 it cannot),
`Type` (0 own account that joined, 1 managed account created by the
organisation), `Name`, `Self` (IntBool: the member is the requesting user),
`Subscriber`, `SSO` (IntBool), `MaxSpace`, `UsedSpace`, `MaxVPN`, `NumAI`,
`NumLumo`, `ToMigrate` (0|1|2), `BrokenSKL`, `TwoFactorRequiredTime`
(nullable), `2faStatus` (bitmask: 1 TOTP, 2 FIDO2), `Keys` (user keys,
§D.2.4), `PublicKey` (nullable), `Permissions`, `AccessToOrgKey`,
`Unprivatization` (nullable, §D.3), `Flags` (bit 8: temporarily privatized
during an organisation-key reset, §D.8.6) and `Addresses`
(`[{"ID", "Email", "Status", "Type", "Permissions"}]`).

| Method & path | Query / body | Response |
|---|---|---|
| `GET /core/v4/members` | `Page`, `PageSize`, `IncludeAddresses=1` | `{"Members": [Member], "Total"}`. Paged (§17.3.1). Large organisations need a generous timeout (the reference client allows 2 minutes per page). |
| `GET /core/v4/members/{memberID}` | — | `{"Member"}`. `me` denotes the requesting user. |
| `GET /core/v4/members/search` | `q` | `{"Members", "Total", "More"}` matching the keywords. When `More` is false, `Total` may be inaccurate for large results and the length of `Members` is authoritative. |
| `GET /core/v4/members/search/summary` | `q`, `limit`?, `excludeGroupId`? | `{"MemberSummaries": [{"Name", "Email", "ID"}]}`: short member summaries, for example to add to a group. |
| `GET /core/v4/members/{memberID}/addresses` | `Page`, `PageSize`, `Handles` (presence-only flag) | `{"Addresses": [Address], "Total"}`. Paged. |
| `POST /core/v4/members/addresses/available` | `{"Local", "Domain"}` | Code 1000 if free. HTTP 409: taken. HTTP 422: not a valid address. |

#### D.2.2 Creating Members

`POST /core/v4/members` creates a member. Three modes exist:

| Mode | Body | Notes |
|---|---|---|
| Password | `{"Name", "Private": 0\|1, "MaxSpace", "MaxVPN", "MaxAI", "MaxLumo", "TemporaryPassword": false}` plus an SRP verifier `Auth` for the initial password | The verifier is merged into the body as for any SRP-verified request. |
| Joining link | the same with `"TemporaryPassword": true` and no `Auth` | The member activates the account through a joining link (§17.22.3). |
| Invitation | `{"Name", "MaxSpace", "MaxVPN", "MaxAI", "MaxLumo", "Invitation": {"Email", "Data", "Signature", "PrivateIntent"}}` | The person at `Email` sets up the account. `Data` and `Signature` are the unprivatization invitation (§D.3.2). |

Response: `{"Member"}`. Then, for each address:
`POST /core/v4/members/{memberID}/addresses` with
`{"Local", "Domain", "DisableE2EE"?}` → `{"Address"}`.

For a non-private member created with a password or joining link, the
administrator then generates the member's keys (§D.2.4). Private members
generate their own keys at first login (§16.4.3). An invited member's keys
are generated by the member when accepting (§D.3).

The reference client first checks every requested address with
`…/addresses/available`.

#### D.2.3 Member Management

| Method & path | Body | Notes |
|---|---|---|
| `PUT /core/v4/members/{id}/name` | `{"Name"}` | |
| `PUT /core/v4/members/{id}/quota` | `{"MaxSpace"}` | Bytes. |
| `PUT /core/v4/members/{id}/vpn` | `{"MaxVPN"}` | |
| `PUT /core/v4/members/{id}/ai`, `…/lumo` | `{"MaxAI"}`, `{"MaxLumo"}` | Assistant seats (0 or 1). |
| `GET /core/v4/members/lumo-api` | query `Page`, `PageSize` (≤ 150) | `{"Total": I, "Members": [{"MemberID": S, "LumoApiEnabled": bool}]}`. |
| `PUT /core/v4/members/{id}/lumo-api`, `PUT /core/v4/members/lumo-api` | `{"LumoApiEnabled": bool}` / `{"LumoApiEnabled": bool, "AllMembers": true}` | Per-member or organisation-wide AI API access toggle. |
| `PUT /core/v4/members/{id}/role` | `{"Role"}` plus, in passwordless organisations, `OrganizationKeyActivation` or `OrganizationKeyInvitation` (§D.8.3) when promoting | Promotion to administrator (2) or demotion to member (1). |
| `POST /core/v4/members/org-key-demotions` | `{"MemberIDs": [...]}` | Removes the organisation-key copy of up to 1 000 members that no longer need it, except the requesting administrator. Runs asynchronously. |
| `PUT /core/v4/members/{id}/disable`, `…/enable` | — | |
| `DELETE /core/v4/members/{id}` | — | Deletes the member account (or cancels an invitation). |
| `PUT /core/v4/members/{id}/privatize` | `{"OrgKeyResetPrivatization"?: bool}` | Removes the organisation's copy of the member's keys; the member becomes private. Irreversible without the member's consent (§D.3). |
| `POST` / `DELETE /core/v4/members/{id}/saml` | — | Switches the member to / from SSO login. |
| `DELETE /core/v4/members/{id}/sessions` [`/members/{id}/sessions`] | — | Revokes every session of the member. |
| `POST /core/v4/members/invitations` | `{"Email", "MaxSpace", "MaxAI"?, "MaxLumo"?, "MaxVPN"?}` | Invites an existing account to join (it receives a user invitation, §17.22.1). |
| `PUT /core/v4/members/invitations/{memberID}` | `{"MaxSpace", "MaxVPN"?}` | Edits a pending invitation. |

#### D.2.4 Member Keys (Non-Private Members)

The organisation holds a copy of every key of a non-private member, through
**member tokens**:

* A **member token** is 128 random octets, B64-encoded. Its encrypted form is
  an armored OpenPGP message of the token text (trailing spaces stripped),
  encrypted to **and** signed with the organisation key. When decrypting, a
  valid signature by the organisation key is REQUIRED.
* The member's user key exists twice: `PrivateKey` (protected with the
  member's salted key passphrase, as for any user) and an organisation copy
  protected with a member token, whose encrypted form is the user key's
  `Token`.
* Address keys use the token scheme of §6.3. Their `Token` is encrypted to
  **both** the member's primary user key and the organisation key, and
  carries two detached signatures over the token: `Signature` (by the
  member's primary user key) and `OrgSignature` (by the organisation key),
  both created at the same time as the encryption.

**Unlocking as an administrator.** Decrypt each user key's `Token` with the
organisation key (signature REQUIRED), and unlock the organisation copy with
the result. For address keys, decrypt `Token` with the member's user keys
and verify `Signature`, as in §6.3. Legacy address keys without `Signature`
store a member token in `Token`, decrypted with the organisation key.

**Setting up a member's keys.** Administrators only, with the organisation
key unlocked, for a member with `Private` = 0, no keys, and not `SSO`:

1. Draw a key salt and derive the member's salted key passphrase from the
   initial password (§6.2). Generate the user key protected with it.
2. Draw a member token *m*; export the user key protected with *m*
   (`OrgPrivateKey`) and encrypt *m* (`OrgToken`).
3. For every member address: draw a 32-octet hex token, encrypt it to the
   new user key and the organisation key, sign it with both, generate the
   address key protected with it, and build a signed key list (§17.6.3)
   with that key as primary.
4. `POST /core/v4/members/{memberID}/keys/setup` [`/members/{memberID}/keys/setup`]:

```json
{ "KeySalt": "<B64>",
  "UserKey": { "PrivateKey": "<armored>", "OrgPrivateKey": "<armored>", "OrgToken": "<armored>" },
  "AddressKeys": [ { "AddressID", "PrivateKey", "Token", "Signature", "OrgSignature", "SignedKeyList" } ] }
```

   with an SRP verifier for the initial password merged in. For a
   joining-link member (§D.2.2), the verifier is omitted. Response:
   `{"Member"}`.

An older body form (`PrimaryKey: {"UserKey", "MemberKey", "Token"}` and
address entries `{"AddressID", "UserKey", "MemberKey", "Token", "SignedKeyList"}`)
exists for legacy organisations and SHOULD NOT be produced.

**Adding an address key to a member.**
`POST /core/v4/members/{memberID}/keys` [`/members/{memberID}/keys`] with
`{"AddressID", "PrivateKey", "Token", "Signature", "OrgSignature", "Primary", "SignedKeyList"}`
→ `{"MemberKey": {"ID", ...}}`. The legacy form sends `Activation` (a member
token encrypted to the member's user key), `UserKey`, `MemberKey` and
`Token` instead. While `Activation` is set on an address key, the member's
own client unlocks it with the activation token (§17.6.1).

**Migrating a member's legacy address keys.**
`POST /core/v4/members/{memberID}/keys/migrate` [`/members/{memberID}/keys/migrate`]
with `{"AddressKeys": [{"ID", "PrivateKey", "Token", "Signature", "OrgSignature"}], "SignedKeyLists": {"<addressID>": SKL}}`
(the administrator counterpart of §17.6.8).

#### D.2.5 Acting as a Member

`POST /core/v4/members/{memberID}/auth` with `{"Unlock"?: bool}` →
`{"UID", "LocalID"}` creates a session on the member's account for the
administrator (non-private members only). `Unlock` = true also grants the
scopes needed for the member's sensitive changes. In that session the User
object carries `OrganizationPrivateKey`: the organisation key, protected
with the organisation-key passphrase (§D.8.2). The administrator unlocks it,
then the member's keys as in §D.2.4. Such a session lacks the `self` scope
and MUST NOT perform key-format upgrades (§17.6.9), delegated-access grants
or recovery-phrase changes.

**Changing a member's password.** In a member session obtained with
`Unlock` = true:

1. Unlock the member's user and address keys through the organisation key
   (§D.2.4).
2. Draw a new key salt, derive the new salted key passphrase and build the
   key payload of §17.28.9:
   * token-based address keys: only the user keys are re-protected
     (`UserKeys`); the address keys are untouched, because their tokens are
     encrypted to the user keys;
   * legacy address keys: `Keys` contains the user keys and every address
     key that could be unlocked, re-protected. Legacy keys whose `Token` is
     a member token are unlocked through the organisation key and are
     included. Address keys with neither `Token` nor `Signature` cannot be
     reached by an administrator; they are omitted and stay protected by the
     member's previous password;
   * `OrganizationKey` is never sent here in passwordless organisations.
3. If the member has a second factor, the reference client first removes
   it with `PUT /core/v4/settings/2fa` and `{"PersistPasswordScope": true}`,
   so that the member can sign in with the new password alone.
4. Send `PUT /core/v4/keys/private` (§16.4.7) with an SRP verifier for the
   new password merged in.

### D.3 Administrator Key Access ("Unprivatization")

An organisation can hold copies of a member's keys, so that administrators
can recover the member's data. Turning a private member into a managed one
is called **unprivatization**; it requires the member's consent.

#### D.3.1 Endpoints

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/members/me/unprivatize` | — | `{"State", "InvitationData", "InvitationSignature", "InvitationEmail", "AdminEmail", "OrgKeyFingerprintSignature", "OrgPublicKey", "PrivateIntent"}` |
| `POST /core/v4/members/me/unprivatize` | `{"OrgUserKeys": [armored], "OrgActivationToken"}` | Member accepts. |
| `DELETE /core/v4/members/me/unprivatize` | — | Member declines. |
| `POST /core/v4/members/{memberID}/unprivatize` | `{"InvitationData", "InvitationSignature"}` | Administrator asks. |
| `DELETE /core/v4/members/{memberID}/unprivatize` | — | Administrator withdraws the request. |
| `POST /core/v4/members/{memberID}/unprivatize/resend` | — | Resends the request email. |
| `POST /core/v4/members/{memberID}/keys/unprivatize` | see §D.3.4 | Administrator stores the organisation copies. |

**State** values: 1 = pending (waiting for the member), 2 = ready (the
member accepted; the administrator must finish). The `Member.Unprivatization`
object carries `State`, `PrivateKeys` (armored array, null until accepted;
older servers/clients MAY carry singular `PrivateKey`), `ActivationToken`,
`PrivateIntent`, `InvitationData`, `InvitationSignature` and `InvitationEmail`.

When `PrivateIntent` is true the member asked to stay private; the response
then carries null `InvitationData`, `InvitationSignature`,
`OrgKeyFingerprintSignature` and `OrgPublicKey`, and the member's client
MUST NOT upload keys.

#### D.3.2 Invitation Data

`InvitationData` is the compact JSON text `{"Address": S, "Revision": I, "Admin"?: true}`:
the member address the invitation is for, the signed-key-list revision that
address is expected to have, and whether the member will be an
administrator. `Revision` is the latest revision of the address's signed key
lists (§17.7.2) plus 1 when keys are about to be created (new member), or 1
if no list exists yet.

`InvitationSignature` is an armored detached signature over the
`InvitationData` text, made with the **organisation key**, with the critical
signature context `account.unprivatization-invitation-data`.

#### D.3.3 Member Side

1. `GET /core/v4/members/me/unprivatize`. If `PrivateIntent`: stop.
2. Import `OrgPublicKey`. Fetch the administrator's verified public keys
   by `AdminEmail` (§17.7.7). `OrgKeyFingerprintSignature` MUST verify with
   them as an organisation identity signature (§D.8.5).
3. If `InvitationData` is null (organisations with single sign-on), the
   invitation address is the user's first address and steps 4–5 are skipped.
4. `InvitationSignature` MUST verify over `InvitationData` with
   `OrgPublicKey` (context `account.unprivatization-invitation-data`).
5. The invitation address MUST be one of the user's addresses. Where the
   revision is checked, the address's current `SignedKeyList.Revision` (plus
   1 for a member creating keys now) MUST equal `Revision`.
6. Draw an activation token *a*: 32 random octets, lower-case hex.
   `OrgActivationToken` = *a* encrypted to `OrgPublicKey` and signed with the
   primary key of the invitation address, critical signature context
   `account.key-token.user-unprivatization`. `OrgUserKeys` = every unlocked
   user key protected with *a*.
7. Accept: `POST /core/v4/members/me/unprivatize`.

**During first key setup** (invited member, §D.2.2), the member instead
generates its keys (§16.4.3) and sends the setup request with three extra
properties: `OrgActivationToken`, `OrgPrimaryUserKey` (the new primary user
key protected with *a*) and, for device-bound sessions, `EncryptedSecret`.

#### D.3.4 Administrator Side

When `Member.Unprivatization.State` = 2:

1. If `InvitationData` is present, verify `InvitationSignature` with the
   organisation key, parse it, and fetch the verified public keys of
   `Address` (§17.7.7). The activation token MUST be signed by those keys.
   With null `InvitationData` (single sign-on), signature verification of
   the activation token is skipped.
2. Decrypt `ActivationToken` with the organisation key (signature
   requirement as in step 1, context `account.key-token.user-unprivatization`)
   → *a*. Unlock each of `PrivateKeys` with *a*.
3. Draw a member token *m* (§D.2.4). Re-protect each user key with *m*.
4. For each address key of the member: decrypt the `Token` key packet with
   the member's user keys, re-encrypt the same session key to the
   organisation key (`OrgTokenKeyPacket`, B64 binary PKESK), and sign the
   token plaintext with the organisation key (`OrgSignature`).
5. If the member is to be an administrator in a passwordless organisation,
   add `OrganizationKeyActivation` (§D.8.3) made for the member's primary
   user key.
6. `POST /core/v4/members/{memberID}/keys/unprivatize`:

```json
{
  "UserKeys": [ { "OrgPrivateKey": "<armored, protected with m>", "OrgToken": "<m encrypted to and signed by the org key>" } ],
  "AddressKeys": [ { "AddressKeyID": "...", "OrgTokenKeyPacket": "<B64>", "OrgSignature": "<armored>" } ],
  "OrganizationKeyActivation": { "TokenKeyPacket": "<B64>", "Signature": "<armored>" }
}
```

A member in state 2 without `InvitationData` (manual approval) SHOULD be
completed before the administrator acts on the member (signing in as the
member, password change, device approval).

### D.4 Member Devices

Administrator counterparts of §16.4.12 and §17.20:

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/members/devices/pending` | — | `{"MemberAuthDevices": [AuthDevice + MemberID]}` |
| `GET /core/v4/members/devices/{deviceID}` | — | `{"MemberAuthDevice"}` |
| `GET /core/v4/members/{memberID}/devices` | — | `{"AuthDevices": [AuthDevice]}` |
| `POST /core/v4/members/{memberID}/devices/reset` | `{"AuthDeviceID", "EncryptedSecret", "UserKeys": [{"ID", "PrivateKey"}]}` | — |
| `POST /core/v4/members/{memberID}/recovery/devices/reset` | same | — (recovery devices, `IsRecovery` = true) |
| `PUT /core/v4/members/{memberID}/devices/{deviceID}/reject` | — | — |
| `DELETE /core/v4/members/{memberID}/devices/{deviceID}` | — | — |
| `DELETE /core/v4/members/{memberID}/devices` | — | — (all devices of the member) |

**Activating a member device** (organisation key unlocked):

1. Complete a pending manual unprivatization of the member first (§D.3.4).
2. Unlock the member's user and address keys (§D.2.4).
3. Decrypt the device's `ActivationToken` with the keys of address
   `ActivationAddressID` → device secret *D* (§17.20.1).
4. The administrator MUST obtain the device's confirmation code from the
   member and compare it with the code computed from *D*. A mismatch MUST
   abort.
5. Draw a random 16-character password, derive a salted key passphrase *p*
   from it with a fresh salt (§6.2; neither the password nor the salt is
   sent), and re-protect every member user key with *p*.
6. `EncryptedSecret` = *p* encrypted with *D* (§17.20.1). Send the reset
   request (the `recovery/…` form for recovery devices).

### D.5 Custom Domains

**Domain** object: `ID`, `DomainName`, `Type` (I), `State` (0 default, 1 verified, 2
warning: DNS changed after verification), `CheckTime`, `LastActiveTime`,
`WarnTime`, `VerifyCode` (the TXT record value proving ownership),
`VerifyState` (0 none, 1 record present but wrong, 2 good), `MxState` (0
none, 1 set without the Service, 2 includes the Service with wrong priority,
3 good, 4 backup MX highest), `SpfState` (0 none, 1 record without the
Service, 2 several records, 3 good), `DmarcState` (0 none, 1 wrong format,
2 several records, 3 good, 4 good with relaxed alignment), `DKIM`
(`{"State": 0 default|3 error|4 good|5 delegated|6 warning, "Config": [{"Hostname", "CNAME", "Key": {"ID", "Selector", "PublicKey", "Algorithm", "State": I, "DNSState", "CreateTime"}|null}]}`)
and `Flags` (`{"mail-intent", "sso-intent", "dark-web-monitoring": bool}`).

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/domains` [`/domains`] | `Page`, `PageSize` | `{"Domains": [Domain], "Total"}` |
| `GET /core/v4/domains/{id}[?Refresh=0\|1]` | — | `{"Domain"}` (`Refresh=1` re-checks DNS now) |
| `POST /core/v4/domains` | `{"Name", "AllowedForMail"?, "AllowedForSSO"?}` | `{"Domain"}` |
| `PUT /core/v4/domains/{id}` | `{"AllowedForMail"?, "AllowedForSSO"?}` | `{"Domain"}` |
| `PUT /core/v4/domains/{id}/flags` | `{"AllowedForMail"?, "AllowedForSSO"?}` | `{"Domain"}` |
| `DELETE /core/v4/domains/{id}` | — | |
| `GET /core/v4/domains/{id}/addresses` | `Page`, `PageSize` | `{"Addresses", "Total"}` |
| `PUT /core/v4/domains/{id}/catchall` | `{"AddressID": S\|null}` | Sets or clears the catch-all address. |
| `GET /core/v4/domains/{id}/registrar` | — | `{"RegistrarID": I\|null}`: the registrar, if known, so DNS set-up help can be targeted. |
| `GET /core/v4/domains/available[?Type=]` | — | `{"Domains": [S]}`: Service-hosted domains available for new addresses. |
| `GET /core/v4/domains/premium` | — | `{"Domains": [S]}`: premium short domains. |

### D.6 Single Sign-On (SAML) and Directory Provisioning

**SSO** configuration: `ID`, `DomainID`, `Type` (1 default, 2 academic
federation), `SSOURL`, `SSOEntityID`, `IssuerID`, `Certificate`,
`CallbackURL`, `AllowedDomain`, `SendSubject`, `Enabled`,
`SCIMOauthClientID` (S|null) and `EdugainAffiliations` (subset of
`student`, `faculty`, `staff`, `alum`, `affiliate`, `employee`,
`library-walk-in`).

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/saml/configs` | — | `{"Configs": [SSO]}` |
| `GET /core/v4/saml/sp/info` | — | `{"EntityID", "CallbackURL"}`: the Service-provider values to enter at the identity provider. |
| `GET /core/v4/saml/edugain/info` | — | Organisations of the academic federation (`[{"EntityId", "Name"}]`). |
| `POST /core/v4/saml/setup/url` | `{"DomainID", "MetadataURL"}` | `{"SSO"}`: configuration from the IdP metadata URL. |
| `POST /core/v4/saml/setup/xml` | `{"DomainID", "XML"}` | `{"SSO"}`: from IdP metadata XML. |
| `POST /core/v4/saml/setup/fields` | `{"DomainID", "SSOURL", "SSOEntityID", "Certificate", "Type": 1}` or `{"DomainID", "SSOEntityID", "EdugainAffiliations", "Type": 2}` | `{"SSO"}` |
| `PUT /core/v4/saml/configs/{id}/fields` | `{"DomainID", "SSOURL", "SSOEntityID", "Certificate"}` | |
| `PUT /core/v4/saml/configs/{id}/delete` | — | Removes the configuration. |
| `POST` / `DELETE /core/v4/members/{memberID}/saml` | — | Member to / from SSO (§D.2.3). |

A configuration can be tested by running the SSO flow (§16.4.13,
§17.19.3) and sending the resulting token to `POST /auth/v4`; the
response proves the configuration works.

**Directory provisioning (SCIM 2.0).**
`GET /core/v4/organizations/scim` → `{"SCIMBaseURL", "State": 0|1}`;
`POST /core/v4/organizations/scim` with `{"Password"}` sets it up;
`PUT /core/v4/organizations/scim` with `{"State": 1, "Password"}` or
`{"State": 0}` rotates the credential or disables it. Groups and members
created by provisioning carry the SCIM flag (§D.9).

### D.7 Address Settings

`PUT /core/v4/addresses/{id}` with `{"DisplayName"?, "Signature"?}` updates
an address's display name and HTML signature. The response carries only
`Code`; a client that needs the updated address reads it with
`GET /core/v4/addresses/{id}`. (This endpoint is not specific to
organisations.) Administrators create member addresses with
`POST /core/v4/members/{memberID}/addresses` (§D.2.2) and set their
encryption flags with `PUT /core/v4/addresses/{id}/encryption` (§17.6.5).

### D.8 Organisation Keys

The **organisation key** is an OpenPGP key pair whose user ID is the fixed
value `not_for_email_use@domain.tld` (name and email). It decrypts member
tokens (§D.2.4) and group-address tokens (§D.9.2).

#### D.8.1 Key Object

`GET /core/v4/organizations/keys` →
`{"PrivateKey"?, "LegacyPrivateKey"?, "PublicKey"?, "Token"?, "Signature"?, "SignatureAddress"?, "EncryptionAddressID"?, "FingerprintSignature"?, "FingerprintSignatureAddress"?, "AccessToOrgKey", "Passwordless", "ParentOrgToken"?, "ParentOrgTokenSignature"?}`.

Two protection forms exist:

* **Legacy (password-based):** `PrivateKey` is protected with the salted key
  passphrase of the administrator who set it up; every administrator shares
  that passphrase. A **backup** copy protected with a separate backup
  password exists: `GET /core/v4/organizations/keys/backup` →
  `{"PrivateKey", "KeySalt"}`.
* **Passwordless:** `Passwordless` is true, or `Token`, `Signature` and
  `PrivateKey` are all present. `PrivateKey` is protected with an
  **organisation token** (32 random octets, lower-case hex). `Token` is that
  token encrypted to the administrator's primary user key; `Signature` is a
  detached signature over it with the critical context
  `account.key-token.organization`.

`LegacyPrivateKey`, when present, is the legacy copy and is unlocked with
the administrator's key password.

#### D.8.2 Unlocking

* Legacy: unlock `LegacyPrivateKey` (if present) or `PrivateKey` with the
  administrator's salted key passphrase.
* Passwordless: decrypt `Token` with the user keys, verify `Signature` with
  them (context `account.key-token.organization`, REQUIRED), and unlock
  `PrivateKey` with the token.

The resulting passphrase (salted key passphrase or organisation token) is
the **organisation-key passphrase**. It also unlocks
`User.OrganizationPrivateKey` in member sessions (§D.2.5).

#### D.8.3 Sharing the Key With Administrators (Passwordless)

The organisation token is shared by re-encrypting its session key, without
changing the token's data packet:

* **Activation** (`OrganizationKeyActivation`), for a member whose keys the
  organisation can read: `{"TokenKeyPacket": "<B64 PKESK to the member's primary user key>", "Signature": "<detached signature over the token by that same key>"}`.
* **Invitation** (`OrganizationKeyInvitation`), for a private member:
  `{"TokenKeyPacket": "<B64 PKESK to the public key of one of the member's addresses>", "Signature": "<signature by an address key of the inviting administrator>", "SignatureAddressID", "EncryptionAddressID"}`.

Both signatures carry the critical context `account.key-token.organization`.

**Accepting an invitation** (`AccessToOrgKey` = 3). The invited
administrator:

1. Reads `Token`, `Signature`, `SignatureAddress` (email of the inviting
   administrator) and `EncryptionAddressID` from the key object.
2. Fetches the verified public keys of `SignatureAddress` (§17.7.7). If
   there are none, it cannot proceed yet.
3. Decrypts the session key of `Token` with the keys of
   `EncryptionAddressID`, decrypts the token, and verifies `Signature` with
   the inviter's keys (context REQUIRED).
4. Re-encrypts the session key to its own primary user key and signs the
   token with it, then sends `PUT /core/v4/organizations/keys/activate`
   with `{"TokenKeyPacket", "Signature"}`.

For legacy organisations, `PUT /core/v4/organizations/keys/activate` with
`{"PrivateKey"}` stores the key re-protected with the administrator's own
key passphrase.

#### D.8.4 Creating and Replacing the Key

**Legacy:** generate the key, protect it with the administrator's key
passphrase, protect a copy with a backup password (fresh key salt, §6.2),
and send `POST /core/v4/organizations/keys` with
`{"PrivateKey", "BackupPrivateKey", "BackupKeySalt", "Members", "GroupAddressKeyTokens"}`
(or the older `Tokens: [{"ID", "Token"}]` instead of `Members`).
`POST /core/v4/organizations/keys/backup` with `{"PrivateKey", "KeySalt"}`
replaces only the backup copy.

**Passwordless:** generate an organisation token, encrypt it to the primary
user key and sign it (context `account.key-token.organization`), generate
the key protected with the token, and send `POST /core/v4/organizations/keys`
(creation or reset) or `PUT /core/v4/organizations/keys` (rotation):

```json
{ "PrivateKey": "<armored>", "Token": "<armored>", "Signature": "<armored>",
  "Members": [ { "ID": "<memberID>",
                 "UserKeyTokens": [ { "ID": "<user key id>", "Token": "<member token re-encrypted>" } ],
                 "AddressKeyTokens": [ { "ID", "Token", "Signature", "OrgSignature" } ] } ],
  "AdminInvitations": [ { "MemberID", "TokenKeyPacket", "Signature", "SignatureAddressID", "EncryptionAddressID" } ],
  "AdminActivations": [ { "MemberID", "TokenKeyPacket", "Signature" } ],
  "GroupAddressKeyTokens": [ { "ID", "Token", "OrgSignature" } ],
  "IsKeyReset": false }
```

* `Members` re-wraps every non-private member's keys to the new key: each
  user key's member token is decrypted with the old organisation key and
  re-encrypted with the new one; each address-key token is re-encrypted to
  the member's primary user key and the new organisation key and signed by
  both (§D.2.4).
* `AdminActivations` and `AdminInvitations` share the new token with every
  other administrator (§D.8.3).
* `GroupAddressKeyTokens` re-wraps the group-address tokens (§D.9.2) on
  rotation: each group's primary key token is decrypted with the old
  organisation key and re-encrypted to and signed by the new one. On reset
  it is empty (§D.8.6).

**Migration** from legacy to passwordless:
`POST /core/v4/organizations/keys/migrate` with
`{"PrivateKey", "Token", "Signature", "AdminActivations", "AdminInvitations"}`,
where the existing key is re-protected with a new organisation token (the
key material is kept; it is reformatted with the fixed user ID). Every
administrator invitation in this request has the activation shape.

#### D.8.5 Organisation Identity

The organisation identity binds the organisation key to an administrator
address. `FingerprintSignature` is a detached signature over the text of the
organisation key's first SHA-256 fingerprint (lower-case hex), made with an
address key of the administrator named by `FingerprintSignatureAddress`,
with the critical context `account.organization-fingerprint`. Members and
invitees MUST verify it against the Key-Transparency-verified keys of that
address before trusting the organisation key. An administrator (re)creates
it with `PUT /core/v4/organizations/keys/signature`.

#### D.8.6 Key Reset

If no administrator can unlock the organisation key, an administrator can
reset it. Every non-private member is first privatized with
`OrgKeyResetPrivatization` = true (§D.2.3), a new key is created with
`IsKeyReset` = true, and those members are then unprivatized again
(§D.3), which clears the flag.

Group keys cannot be carried over, since the old organisation key cannot be
unlocked:

* system groups (flag 1) are excluded from the reset request; the Service
  recreates them after the reset, and the first administrator client that
  sees a system group without keys creates its key (§D.9.2);
* any other group blocks the reset: the client MUST refuse to reset while
  such groups exist, and they must be deleted first.

The reset request therefore carries an empty `GroupAddressKeyTokens`. After
it, the client re-fetches the groups instead of updating them locally.

### D.9 Groups

A **group** is an organisation address shared by several members. Mail to
the group address is delivered to every member through proxy
re-encryption, in the same way as encrypted forwarding (§17.12.4).

#### D.9.1 Model and Endpoints

**Group:** `ID`, `Name`, `Description`, `Address` (a full Address object of
type 6), `CreateTime`, `Permissions` (who may send to the group: 0 nobody, 1
group members, 3 everyone), `Flags` (bitmask: 1 system group, 4 provisioned
by SCIM) and `MemberCount`.

**GroupMember:** `ID`, `GroupID`, `Type` (0 internal, 1 external, 2
internal account of the "external" kind, i.e. an account without a hosted
address), `AddressID`, `Email`, `State` (0 pending, 1 active, 3 paused, 4
rejected, 5 pending keys), `Permissions` (bitmask: 1 may send as the group,
2 may leave, 4 owner) and `GroupMemberAddressPendingKey`
(`{"PrivateKey", "ActivationToken"}`, while pending).

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/groups` | — | `{"Groups": [Group]}` |
| `GET /core/v4/groups/{id}` | — | `{"Group"}` |
| `POST /core/v4/groups` | `{"Name", "Email", "Description", "Permissions", "Flags", "ParentGroup"?}` | `{"Group"}`; then create the group key (§D.9.2). |
| `PUT /core/v4/groups/{id}` | any subset of the creation body | `{"Group"}` |
| `DELETE /core/v4/groups/{id}` | — | |
| `GET /core/v4/groups/{id}/members` | — | `{"Members": [GroupMember]}` |
| `GET /core/v4/groups/members/{groupMemberID}` | — | `{"GroupMember"}` |
| `POST /core/v4/groups/members` | §D.9.3 | |
| `POST /core/v4/groups/members/{groupMemberID}/keys` | §D.9.3 | Supplies keys for a member in state 5. |
| `PUT /core/v4/groups/members/{groupMemberID}` | `{"GroupID", "Permissions"}` | |
| `DELETE /core/v4/groups/members/{groupMemberID}` | — | Removes a member (or the member leaves). |
| `PUT /core/v4/groups/members/{groupMemberID}/resume` | — | Resumes a paused member. |
| `PUT /core/v4/groups/{groupMemberID}/reinvite` | — | Resends an invitation. |
| `GET /core/v4/groups/members/internal` | — | Member's own view: `{"Memberships": [{"ID", "GroupID", "Group": {"Name", "Address"}, "AddressID", "State", "Permissions", "ForwardingKeys": {"PrivateKey", "ActivationToken"}}]}` |
| `GET /core/v4/groups/members/external/{jwt}` | — | *Anonymous.* External member's view of its invitations. |
| `PUT` / `DELETE /core/v4/groups/external/{jwt}[?GroupID=]` | — | *Anonymous.* External member accepts / declines. |
| `GET /core/v4/groups/owners/invites` | — | `{"Invites": [{"GroupOwnerInviteID", "EncryptionAddressID", "SignatureAddress", "Token", "TokenSignaturePacket"}]}` |
| `POST /core/v4/groups/owners/invites` | `{"GroupMemberID", "EncryptionAddress", "TokenKeyPacket", "TokenSignaturePacket"}` | |
| `POST /core/v4/groups/owners/accept/{inviteID}` | `{"TokenKeyPacket", "TokenSignaturePacket"}` | |
| `POST /core/v4/groups/owners/add/{groupMemberID}` | `{"MemberID", "TokenKeyPacket", "TokenSignaturePacket"}` | |

#### D.9.2 Group-Address Key

Groups support only v4 keys. The group address key is protected with a
**group token** (32 random octets, lower-case hex):

1. Encrypt the token to the organisation key (`OrgToken`) and sign it with
   the organisation key (`OrgSignature`), both created at the same instant.
2. Generate the address key for the group address, protected with the
   token, with default flags (§17.6.1) and as primary. Build its signed key
   list (§17.6.3).
3. `POST /core/v4/keys/group` with
   `{"AddressID", "PrivateKey", "OrgToken", "OrgSignature", "SignedKeyList"}`
   → `{"Key"}`.

Administrators unlock the group key by decrypting the primary key's `Token`
with the organisation key and verifying `Signature` with it. **Group
owners** who are not administrators hold the token re-encrypted to their
primary user key, signed with the critical context
`account.key-token.address`; they verify with that context REQUIRED. System
groups (flag 1) without keys SHOULD be given keys by the first
administrator client that sees them.

#### D.9.3 Adding Members

1. Unlock the group key (§D.9.2).
2. Look up the candidate's public keys (and, separately, its internal keys
   with `InternalOnly=1`, §16.6.12). A catch-all result cannot be a member.
   The candidate is **external** if it is external for mail and has no
   internal key; otherwise **internal**.
3. If any candidate is external for mail and the group address still has
   end-to-end encryption enabled, disable it first
   (`PUT /core/v4/addresses/{id}/encryption`, §17.6.5), because the Service
   must read the mail to deliver it to external members.
4. `AddressSignaturePacket` = a detached signature over the candidate's
   **canonical** email (§15.4.10; always canonicalised) by the group key,
   critical context `account.key-token.address`.
5. External member: `POST /core/v4/groups/members` with
   `{"Type": 1, "GroupID", "Email", "AddressSignaturePacket"}`.
6. Internal member: derive forwarding material from the group key exactly as
   in §17.12.4, with the forwardee user ID equal to the email of the
   candidate's primary public key (or the entered email). The proxy
   instances are renamed:
   `{"PgpVersion", "GroupAddressKeyFingerprint", "GroupMemberAddressKeyFingerprint", "ProxyParam"}`.
   * If the candidate is a **non-private member** of the organisation and
     the organisation key is unlocked: protect the forwardee key with the
     **same token as the candidate's primary address key** (decrypted
     through the organisation key, §D.2.4), and send
     `{"Type": 0, "GroupID", "Email", "AddressSignaturePacket", "GroupMemberAddressPrivateKey", "ProxyInstances", "Token", "Signature"}`,
     where `Token` and `Signature` are copied from that primary address key.
     The member becomes active immediately.
   * Otherwise: protect the forwardee key with a random passphrase *p*
     (32 octets, hex), encrypt *p* to the candidate's public key and sign it
     with the group key (`ActivationToken`), and send
     `{"Type": 0, "GroupID", "Email", "AddressSignaturePacket", "GroupMemberAddressPrivateKey", "ProxyInstances", "ActivationToken"}`.
     The member must accept (§D.9.4).

`POST /core/v4/groups/members/{id}/keys` takes the same bodies without
`Type` and `GroupID`, for members in state 5.

If the group holds organisation roles that require the organisation key
(§D.10), each internal member added SHOULD also receive organisation-key
access (§D.8.3).

#### D.9.4 Accepting a Membership

The member's own client, for a membership whose state is pending:

1. Decrypt the token of its primary address key (§6.3).
2. Fetch the group address's internal keys, verified by Key Transparency.
3. Decrypt `ForwardingKeys.ActivationToken` with its address keys,
   requiring a valid signature by the group's keys; unlock
   `ForwardingKeys.PrivateKey` with the result.
4. If the key's user ID differs from the member address (exact comparison),
   replace it with `<address> <address>`.
5. Re-protect the key with the primary address key's token and store it
   with `POST /core/v4/keys/address` using the primary key's `Token` and
   `Signature`, `"Primary": 0`, `"GroupMemberID": <membership ID>` and an
   (unchanged) signed key list.

Declining: `DELETE /core/v4/groups/members/{id}`.

#### D.9.5 Group Owners

A group owner can manage the group without being an administrator. To make
a member an owner, an administrator decrypts the group token's session key
with the organisation key and then:

* if the organisation can read the member's keys: re-encrypts the session
  key to the member's primary user key (`TokenKeyPacket`, B64 binary PKESK),
  signs the token with that user key (`TokenSignaturePacket`, critical
  context `account.key-token.address`), and sends
  `POST /core/v4/groups/owners/add/{groupMemberID}` with `MemberID`;
* otherwise: re-encrypts the session key to the public key of the member's
  address (`EncryptionAddress`), signs the token with the **group key**
  (critical context `account.key-token.group-owner-invite`), and sends
  `POST /core/v4/groups/owners/invites`.

The invited owner fetches its invites, decrypts the session key with the
keys of `EncryptionAddressID`, decrypts `Token`, verifies
`TokenSignaturePacket` with the Key-Transparency-verified keys of
`SignatureAddress` (context `account.key-token.group-owner-invite`
REQUIRED), then re-encrypts the session key to its own primary user key,
signs the token with it (context `account.key-token.address`) and sends
`POST /core/v4/groups/owners/accept/{inviteID}`.

### D.10 Organisation Roles and Permissions

| Method & path | Body | Response |
|---|---|---|
| `GET /permissions/v1/me` | — | `{"Roles": [Role], "Permissions": [S], "ShowAdminRolesUI": bool}` |
| `GET /permissions/v1/roles` | — | `{"Roles": [Role]}` |
| `GET /permissions/v1/members/{memberID}/roles` | — | `{"RoleAssignments": [Assignment], "RequiresOrgKeyPromotion": bool}` |
| `POST /permissions/v1/members/roles` | `{"MemberIDs": [...]}` | `{"Members": [{"MemberID", "RoleAssignments", "RequiresOrgKeyPromotion", "RequiresOrgKeyDemotion", "HasScheduledOrgKeyDemotion"}]}` |
| `PUT /permissions/v1/members/{memberID}/roles` | `{"Add": [roleID], "Remove": [roleID]}` | |
| `GET /permissions/v1/groups/{groupID}/roles` | — | `{"RoleAssignments"}` |
| `PUT /permissions/v1/groups/{groupID}/roles` | `{"Add", "Remove"}` | Every group member holds the group's roles. |

**Role:** `OrganizationRoleID`, `OrganizationID`, `Name`, `Description`,
`Flags`, `CreateTime`, `UpdateTime`. Predefined roles include an owner role,
a user-administration role and a security-administration role.

**Assignment:** `OrganizationID`, `AssignmentTime`, `Role`, `Source`
(`user` or `group`), `SourceID`, `SourceGroupName`.

**Permissions** are strings `<product>.<resource>.<action>`. The account
permissions are `account.<r>.<a>` for the resources `user`, `group`,
`security_policy`, `data_retention`, `sso_config`, `domain`, `gateway`,
`service_account` (actions `create`, `read`, `update`, `delete`),
`activity_log` (`read`, `export`) and `shared_server` (`read`, `update`).
A client MUST treat every permission not listed as absent.

**Organisation-key promotion.** Roles that administer users require the
organisation key. When `RequiresOrgKeyPromotion` is true, the client
assigning the role MUST also share the organisation key with the member
(§D.8.3). When `RequiresOrgKeyDemotion` is true, the member's copy is no
longer needed and SHOULD be removed with `…/org-key-demotions` (§D.2.3).

### D.11 Service Accounts

A **service account** is a managed member without login credentials, used
by automated tools. Human **managers** reach it through delegated access
(§17.21) of type 4.

| Method & path | Body | Response |
|---|---|---|
| `GET /account/v1/service-accounts` | — | `{"ServiceAccounts": [ServiceAccount]}` |
| `POST /account/v1/service-accounts` | `{"Name", "Email", "Local", "Domain"}` | `{"ServiceAccount"}` |
| `DELETE /account/v1/service-accounts/{memberID}` | — | |
| `POST /account/v1/service-accounts/{memberID}/access` | `{"TargetEmail", "SourceAddressID", "UserKeyToken", "UserKeys": [{"UserKeyID", "PrivateKey"}]}` | Adds a manager. |
| `DELETE /account/v1/service-accounts/{memberID}/access/{delegatedAccessID}` | — | Removes a manager. |

**ServiceAccount:** `MemberID`, `UserID`, `AddressID`, `Name`, `Email`,
`State` (0 disabled, 1 active, 2 no tokens, 3 no manager), `CreateTime` and
`Managers` (`[{"MemberID", "DelegatedAccessID"}]`).

**Procedure** (permission `account.service_account.*` and the organisation
key unlocked):

1. Choose an address on a verified custom domain; check it with
   `…/members/addresses/available` (§D.2.1), appending 2, 3, … to the local
   part while it is taken (HTTP 409), at most 20 attempts.
2. Create the account. It starts with state 3.
3. Set up its keys as a non-private member (§D.2.4) with a random
   32-octet hex password and **no** SRP verifier. If the user key exists but
   the address key is missing, add only the address key.
4. For each manager: unlock the service account's user keys through the
   organisation key — every active user key MUST unlock, otherwise abort —
   and its primary address key. Build the grant of §17.21.3 with that
   address as source and the manager's email as target, and send it to
   `…/{memberID}/access`.
5. Add new managers before removing old ones, so that the account always
   keeps at least one manager. Renaming uses `PUT /core/v4/members/{id}/name`.

### D.12 Managed Subsidiaries

A managed-service provider (MSP) organisation can create and manage
**subsidiary** organisations.

| Method & path | Body / query | Response |
|---|---|---|
| `GET /core/v4/organizations/subsidiaries` | `Page`, `PageSize` | `{"Organizations": [Subsidiary], "Total"}` |
| `POST /core/v4/organizations/subsidiaries` | below | `{"Organization"}` |
| `PUT /core/v4/organizations/subsidiaries/{id}` | `{"Name", "MaxMembers"}` | |
| `POST /core/v4/organizations/subsidiaries/{id}/enable`, `…/disable` | — | |
| `GET /organizations/subsidiaries/{id}/members` | — | `{"DelegatedManagers": [{"ID", "Name", "PublicKey"}]}` |
| `POST /organizations/subsidiaries/{id}/delegated-managers/{memberID}` | `{"OrganizationKeyActivation": {"TokenKeyPacket", "Signature"}}` | Gives an MSP member access to the subsidiary's key. |
| `DELETE /organizations/subsidiaries/{id}/members/{memberID}` | — | Removes it. |
| `GET /core/v4/organizations/{mspID}/subsidiaries/billing-summary/cost` | — | `{"BillingPeriod", "ManagedCompanies", "TotalBilledLicenses", "TotalCost", "TotalCostCurrency", "CostPerLicense", "CostPerLicenseCurrency"}` |
| `GET /core/v4/organizations/{mspID}/subsidiaries/billing-periods` | `Page`, `PageSize` | `{"BillingPeriods": [{"BillingPeriod", "Period": "YYYY-MM", "ManagedCompanies", "BillableLicenses", "TotalCost", "Currency"}], "Total"}` |
| `GET /core/v4/organizations/{mspID}/subsidiaries/daily-usage` | — | `{"BillingPeriod", "PeriodStart", "DataThroughDate", "DaysInPeriod", "Days": [{"UsageDate", "Total", "Licenses": [{"LicenseType", "Amount"}]}]}` |
| `GET /core/v4/organizations/{mspID}/subsidiaries/{billing-summary\|daily-usage}/csv` | `Month`, `Year` | CSV document (`Accept: text/csv`). |

**Subsidiary:** `ID`, `Name`, `Status` (0 disabled, 1 active), `MaxMembers`,
`ActiveMembers`, `ParentOrgToken` and `DelegatedManagers`.

**Creating a subsidiary.** Body:
`{"Name", "MaxMembers", "PrivateKey", "ParentOrgToken", "ParentOrgSignature", "OrganizationIdentitySignature", "OrganizationIdentityAddressID"}`.

1. Draw a token *t* (32 random octets, lower-case hex). `ParentOrgToken` =
   *t* encrypted to the MSP's organisation key; `ParentOrgSignature` = a
   detached signature over *t* by the MSP's organisation key, critical
   context `account.key-token.organization`.
2. Generate the subsidiary's organisation key (fixed user ID, §D.8),
   protected with *t* (`PrivateKey`).
3. `OrganizationIdentitySignature` = an organisation identity signature
   (§D.8.5) over the new key, made with the MSP's identity address key;
   `OrganizationIdentityAddressID` names that address.

The subsidiary key object then carries `ParentOrgToken` and
`ParentOrgTokenSignature`, through which MSP administrators unlock it.

### D.13 Organisation Activity Logs and B2B Telemetry

| Method & path | Query / Body | Response |
|---|---|---|
| `GET /account/organization/events/auth?<query>` | Query: `Emails[]`, `IP`, `Page`, `PageSize`, `StartTime`, `EndTime` | `{"Items": [{"Data": <AuthLog plus "User"?: {"Name", "Email"}>}], "Total": I}` (§17.4.7). |
| `DELETE /logs/organization/auth` | — | Clears organisation sign-in events. |
| `GET /account/organization/events/organization` | Query: `Page` (0-based), `Event`, `EventTypes[]`, `Email`, `Ip`, `StartTime`, `EndTime`, `Sort` (`asc`\|`desc`) | `{"Items": [{"Time", "User": {"Name", "Email"}, "EventType", "EventTypeName", "Ip", "EventData"?}], "Total": I}` |
| `GET /account/organization/events/organization/event-types` | — | `{"Items": [{"EventType", "EventTypeName"}]}` |
| `GET /account/organization/events/{pass\|vpn}` and `…/{pass\|vpn}/event-types` | same | Same item/catalogue shape (for `pass`, `EventData` carries optional `VaultID`, `ItemID`, `InviteID`, `InvitedEmail`, `ShareEmail`, `Email`; `EventTypeName` is localised via `x-pm-locale`). |
| `GET /account/organization/events/export/{organization\|pass\|vpn}` | same | CSV export (`Accept: text/csv`). Response header `x-pm-code ≠ "1000"` signals the 10 000-record export limit was reached. |
| `GET /vpn/v1/business/settings` | — | `{"GatewayMonitoring": bool, "GatewayMonitoringLastUpdate"?: I\|null}` |
| `PUT /vpn/v1/business/settings` | `{"GatewayMonitoring": bool}` | `{"Code": 1000}` |
| `POST /vpn/v1/business/members/usage` | `{"MemberIDs": [S]}` | `{"Code": 1000, "ColumnDisplay": {"Activity", "Connection": "data"\|"upsell"\|"enable"}, "UsageByMemberID": {"<memberID>": {"LastActivity": I\|null, "LastConnection": {"LastConnectionTime": I, "Gateway": S}\|null}}}` |

Reading activity logs requires the permission `account.activity_log.read`;
exporting requires `account.activity_log.export` (§D.10).

### D.14 Retention Rules, Organisation Sender Rules and Migration

See §17.18.2 (retention rules), §17.18.3 (organisation sender rules) and
§17.18.5 (organisation migration and joining-link storage).

---

## 26. Appendix E — Test Vectors

All values in this appendix were computed independently from the algorithms
in this document. Unless marked *illustrative*, they are exact. B64 values
are standard Base64 with padding; long values are wrapped for readability and
MUST be joined without whitespace.

### E.1 SRP (§5.1)

The SRP salt suffix is a deployment constant (`SRP_SALT_SUFFIX`, §3.1). For
these vectors **only**, it is set to the six ASCII octets `TEST01`, so that
an implementation can be checked with a configurable suffix. The SRP
algorithm itself was cross-checked against independent reference vectors
that use the production suffix.

**Inputs**

| Item | Value |
|---|---|
| Password-hash version | 4 |
| Password | `correct horse battery staple` (UTF-8) |
| Salt *s* (10 octets) | hex `00112233445566778899`, B64 `ABEiM0RVZneImQ==` |
| bcrypt salt string R64(*s* ‖ `TEST01`)[0..22] | `./CgKyPTXlcGkTPDSzOuKO` |
| Generator *g* | 2 |
| Modulus N̂ (B64, little-endian, 256 octets) | see below |
| Client secret *a* (B64, little-endian, 256 octets) | see below |
| Server ephemeral B̂ (B64) | see below |

N̂:

```
W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7Pk
Nvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJ
Z/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA
2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2
+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
```

(N is 2048 bits, N ≡ 3 mod 8, and g^((N−1)/2) ≡ −1 mod N, so it passes
§5.1.4.)

*a*:

```
dOI6YxRSMayCr+9iZ9y7zGBFcZHL054dgormcoORT0AYJYFWuFp59e1EUgeW8HD+ynuaBZJrHXow
mMtL4+CHHnTiOmMUUjGsgq/vYmfcu8xgRXGRy9OeHYKK5nKDkU9AGCWBVrhaefXtRFIHlvBw/sp7
mgWSax16MJjLS+Pghx504jpjFFIxrIKv72Jn3LvMYEVxkcvTnh2CiuZyg5FPQBglgVa4Wnn17URS
B5bwcP7Ke5oFkmsdejCYy0vj4IcedOI6YxRSMayCr+9iZ9y7zGBFcZHL054dgormcoORT0AYJYFW
uFp59e1EUgeW8HD+ynuaBZJrHXowmMtL4+CHHg==
```

B̂:

```
rmO2EYL4UGrhkSeuSKVWg/i4wuP9y6B2VtIzOzBl6FfGlojPFpwyxsQqlGogbGDB3fvpI6nfBGn8
da+Jpjlh8F7D6zRG1Stto6gkGmcJCqu2IXMJmD3sPbY51HImBmGr82X+CMc8C2OVPd+c9JhR46Ha
1oRYDYSIlcXTIlzInHcuuzU069rMyQpFLgwzss+7GcvEib8RCJKcIJhRqCB9HKnBFRh15CZRCYKF
+/xgYaIf77CG9ahiFl1sY/pD7odhD1zt0G32I0lZDgmpHAizJv59V3krpttntPDqXzUm5dZBvKam
euKX7rR/0RgKfo7ltomkcgK9AihiAp8+sdAiUA==
```

**Expected outputs**

Client ephemeral Â:

```
9Bl907LcAUTaQiiqDyLAJKI3kuFHnfV+KbCCJjjjInEV5w4xJSqkAxXkWlXwOGlBAEc6Gcq2GFQo
WPgFt6Ctv/QsISsrUq8ewZwHEDEgMxe19MTqXr65kCaIffPOPYw8q0VmSRjSilS+RjEac+SwfKUx
gyadym2YCaAuuNW7K4FkqgvXOhz94aqJzMSTzuDwsg9sa+h3M2EJwkEO4AqDGrTlnPJf+wL8SchG
vcfQD0KLbifYEJrOZXpzcA1qHe1nCzpRVS/WKIJmluNjg5CzE3FwmBhCu8zdWeCCdeIjEG1PrH/8
R6XrSppXRwL71gxJ9+VWjAXd7fJYx3zaD7BROA==
```

Client proof M1:

```
VmfGJGm03PkK2Hgl4ras8az2ftk2VRliuL1/vfEUx+E6nVMVjc80U1V+M3q120v7hdjayRRIv1EB
M/Xu/F++H4WJgDpjC18NPLeyVqxPpvAYRPAjPa5I+Id4xk9ccTjqYCz3hje8rxLF3HEQeKaQz0lk
1e5YkgnBJsk+DLmv4kla8s/EUUq+bWfH5UOMQQDqLcCNY5ZH8QZlc7HcBcO44wzdbHHvUtmfla76
p0D+oC7xbnctKeCNZV9CNzw9V9cwpdhGl3acxtd+CzuEpZk98dVXXZrWbnwhgutwXB/JN8W1vM54
xntf3Vsuzni/6WGwczKkXd7JYbc/epena7lMnw==
```

Expected server proof M2:

```
DAEJKZIXv6F78WW71EBUl4ZGVBC4sDed8gpNASGofhANmlbMYENIjt37CBM23ugXfSVxtYJ0mszd
y8FqNyQsSt0WaIzm73rUgfVB0U1bma0DPV8EcIFLqIPijgbDmPcEc8RVGia4EwPC2gXctHJokoQv
A63NpfAbWd/iiUqZYQBqwfyBpqu2oU6V3DaR+/2aRLpGCu/W99QM8btBg3uAPLno9WywcU+XuZEV
gBQ5ZRA1aKX8zT256HZUwWbFHx3xjvvJZFHjeMAg6gWU7thrBUdGRuvHf2MLU2ac8+e0XzuCSsEz
3Cbf60qytK0ygsXbrxJs1cNoNFdggkj88QNaew==
```

**Verifier** (§16.4.3 step 4) for the same password, salt and modulus,
*v* = g^x mod N, B64 little-endian:

```
nQEe+b0skj/xM0Y9ZShuACB5ZzbWomG68ea+EKwDr8y+iKTAfF4za9lyUptM+UDPAzAJBXcIBlb0
ABhvKWUNfW05v+EMIwO0V7HkGC1DgrF4073sa3TaYnIONj26rZXIw/wVWG9MuamyN3W3MWRrYq/X
bC/PjtG5cP82uoiXXz0dfMbejd0yWGJWKn3ZRVGLhW67wZ2TFjZzX/8c4TTw9YwzPNsS7IZBf2SU
SYSIYgOibPXk73XV+eyOo904LeZSnoDaKxoKKwBg+kv88afMjvEfvYAt8y2MouaGthXs7BLomQGm
fGbBlWGKGKmxXgNSmC71nEioCKH9KikqluARGg==
```

The `Auth` object for this verifier is
`{"Version": 4, "ModulusID": "<id>", "Salt": "ABEiM0RVZneImQ==", "Verifier": "<v above>"}`.

### E.2 Salted Key Passphrase (§6.2)

| Item | Value |
|---|---|
| Key password | `mailbox password` |
| KeySalt (16 octets) | hex `000102030405060708090a0b0c0d0e0f`, B64 `AAECAwQFBgcICQoLDA0ODw==` |
| bcrypt output | `$2y$10$..CA.uOD/eaGAOmJB.yMBu57Y7ahKl1TJiudXurAfFKs9CpiPVlpK` |
| Salted key passphrase (last 31 characters) | `57Y7ahKl1TJiudXurAfFKs9CpiPVlpK` |

### E.3 Alternative-Routing Name (§16.3.8)

| Direct host | Indirect name |
|---|---|
| `mail-api.example.org` | `dNVQWS3BNMFYGSLTFPBQW24DMMUXG64TH.<ALT_ROUTING_DOMAIN>` |

Requests sent to the indirect host carry `x-pm-doh-host: mail-api.example.org`.

### E.4 QR-Code Sign-In String (§16.4.5)

With user code `ABCD1234`, transfer key *K* = octets 0x00, 0x01, …, 0x1f and
client identifier `android-mail`:

```
0:ABCD1234:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=:android-mail
```

Without a transfer key: `0:ABCD1234::android-mail`.

Rejected examples: `1:ABCD1234::android-mail` (version), `0::…:android-mail`
(empty user code), `0:ABCD1234:AAEC:android-mail` (key not 32 octets),
`0:ABCD1234:` + 32-octet key + `:` (empty client identifier).

### E.5 Outgoing MIME Body (§16.10.6.1, illustrative)

HTML draft `<div>Hello</div>` with one inline image (Content-ID `img1`) and
one PDF attachment. Boundaries and Base64 payloads are abbreviated.

```
Content-Type: multipart/mixed;boundary=B1

--B1
Content-Type: multipart/alternative;boundary=B2

--B2
Content-Type: text/plain;charset=utf-8
Content-Transfer-Encoding: quoted-printable

Hello
--B2
Content-Type: multipart/related;boundary=B3

--B3
Content-Type: text/html;charset=utf-8
Content-Transfer-Encoding: base64

PGRpdj5IZWxsbzwvZGl2Pg==
--B3--
--B2--
--B1
Content-Type: image/png; filename="logo.png"; name="logo.png"
Content-Transfer-Encoding: base64
Content-Disposition: inline; filename="logo.png"; name="logo.png"
Content-ID: <img1>

iVBORw0KGgo...
--B1
Content-Type: application/pdf; filename="report.pdf"; name="report.pdf"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="report.pdf"; name="report.pdf"

JVBERi0x...
--B1--
```

### E.6 Recipient-Encryption Header (§16.9.6)

`X-Pm-Recipient-Encryption: alice%40example.com=pgp-pm;` LF
` bob%40example.org=pgp-mime-pinned` parses to the list
[`pgp-pm`, `pgp-mime-pinned`].

### E.7 Send Request (§16.6.8, illustrative)

One internal recipient (scheme 1) and one clear recipient (scheme 4), HTML
body, one attachment with ID `att1`:

```json
{
  "Packages": [ {
    "MIMEType": "text/html",
    "Type": 5,
    "Body": "<B64 data packet>",
    "BodyKey": { "Key": "<B64 session key>", "Algorithm": "aes256" },
    "AttachmentKeys": { "att1": { "Key": "<B64>", "Algorithm": "aes256" } },
    "Addresses": {
      "carol@internal.example": { "Type": 1, "BodyKeyPacket": "<B64 PKESK>",
        "AttachmentKeyPackets": { "att1": "<B64 PKESK>" },
        "AttachmentEncSignatures": { "att1": "<B64>" }, "Signature": 1 },
      "dave@external.example": { "Type": 4, "Signature": 0 }
    }
  } ],
  "AutoSaveContacts": 1,
  "DelaySeconds": 10
}
```

`Type` = 1 | 4 = 5. The clear recipient causes `BodyKey` and
`AttachmentKeys` to be present.

### E.8 Recovery Phrase (§17.5.3)

The phrases are the BIP-39 reference vectors for the given entropy. The
passphrases use the salt of E.2 (hex `000102…0f`).

| Entropy *E* (hex) | Phrase | Phrase secret *P* = B64(*E*) | Phrase key passphrase §6.2(*P*, salt) |
|---|---|---|---|
| `00000000000000000000000000000000` | `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about` | `AAAAAAAAAAAAAAAAAAAAAA==` | `s4IdhXHJZTxl6Rw8L/.v76Uek8YgMQW` |
| `7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f` | `legal winner thank year wave sausage worth useful legal winner thank yellow` | `f39/f39/f39/f39/f39/fw==` | `8/60ncR/lvFqLv3GvfSM4NUvkQ5LqmS` |

The full bcrypt outputs are
`$2y$10$..CA.uOD/eaGAOmJB.yMBus4IdhXHJZTxl6Rw8L/.v76Uek8YgMQW` and
`$2y$10$..CA.uOD/eaGAOmJB.yMBu8/60ncR/lvFqLv3GvfSM4NUvkQ5LqmS`.

### E.9 Key Transparency Hashing (§17.7.5, §17.7.3)

*Inputs.* The VRF output β is given directly (it is *illustrative*, not
derived from a real proof). Every other value is exact.

| Item | Value |
|---|---|
| SKL `Data` | `[{"Primary":1,"Flags":3,"Fingerprint":"aa","SHA256Fingerprints":["bb","cc"]}]` |
| `MinEpochID` | 1234 |
| β (64 octets) | `745c69b5afddbb9a88513402fe299bfda9b03c56ffd1cfa3920e1cacff5f0294aad0f40b95d27786bd9849fe2e2e53bbe90ec493d95090746d24b7956cb41dbc` |
| `Neighbors[0]` | `820d5d8baf762ec66dcd56fed15c78bf2798d4f9bd492f4553e99b4684865498` (= SHA-256(`n0`)) |
| `Neighbors[255]` | `3a94d0bbce618aee1d8e56bc313da835bb180e4382b6d28b9f655342e0419cd0` (= SHA-256(`n255`)) |
| `Neighbors[1..254]` | null |

*Outputs.*

| Item | Value |
|---|---|
| Leaf *L* | `6d5d70fb75ae58a06afa85091eb7564eda125d1a2a5f7025ba4aa9cc46bada7e` |
| Key path *K*, revision 3 | `745c69b5afddbb9a88513402fe299bfda9b03c56ffd1cfa3920e1cac00000003` |
| Root, existence of revision 3 | `df5536c2fb1f51ba6e86e0cd8ba8513cf5a69f75ca113cda4e94ca4e30f07cb7` |
| Key path *K*, revision 4 | `745c69b5afddbb9a88513402fe299bfda9b03c56ffd1cfa3920e1cac00000004` |
| Root, absence of revision 4 (same neighbours) | `c262a6f74813b40b3373c7d1c4e77198bebc1695f53b2c1c8b723fdf84093cae` |
| `ChainHash` for `PrevChainHash` = 32 zero octets and `TreeHash` = existence root | `f2ea4783493000a22c500fac7d607f6ecb41ea8db1282f0eff98ffbd8fcd1041` |
| Expected certificate name for `CertificateTime` 1767225600, `EpochID` 42 | `f2ea4783493000a22c500fac7d607f6e.cb41ea8db1282f0eff98ffbd8fcd1041.1767225600.42.1.<KT_BASE_DOMAIN>` |

Bit 0 of *K* is 0 and bit 255 is 1. At the leaf level, the hash is therefore
SHA-256(`Neighbors[255]` ‖ *L*).

### E.10 Pending-Commitment Pseudonym (§17.7.6)

For user ID `user-1` and email `alice@example.com`:
B64URL-NP(SHA-256(`user-1alice@example.com`)) =
`CDrC508EI58fg9AYKh3JdTWsUEF22XoaGS1gLtVnCwg`.

### E.11 Filter Value Escaping (§17.11.3)

| Input value | Comparator | Key placed in the test |
|---|---|---|
| `50%*off?` | `starts` | `50%\\*off\\?*` (each `*` and `?` first gets a `\`, then every `\` is doubled, then `*` is appended) |
| `report` | `ends` | `*report` |
| `invoice ${id}` | `contains` | `{"Value": "invoice ${dollar}{id}", "Type": "VariableString"}`, and the `dollar` `Set` node is added |

### E.12 Filter Tree (§17.11.3)

Simple filter: operator `all`; one condition `sender` / `contains` /
`news@example.com`; actions `FileInto` = [`archive`], `Read` = true,
`Starred` = false, no vacation, no redirects; `Version` 2. The tree is shown
compactly; `<SIEVE_SPAM_ENV>` stands for the deployment constant.

```json
[
  {"List": ["include","environment","variables","relational","comparator-i;ascii-numeric","spamtest"], "Type": "Require"},
  {"List": ["fileinto","imap4flags"], "Type": "Require"},
  {"Text": "# Generated: Do not run this script on spam messages", "Type": "Comment"},
  {"If": {"Tests": [
      {"Name": "<SIEVE_SPAM_ENV>", "Keys": ["*"], "Format": null, "Match": {"Type": "Matches"}, "Type": "Environment"},
      {"Value": {"Value": "${1}", "Type": "VariableString"}, "Flags": [], "Format": {"Type": "ASCIINumeric"},
       "Match": {"Comparator": "ge", "Type": "GreaterEqualsValue"}, "Type": "SpamTest"}],
    "Type": "AllOf"},
   "Then": [{"Type": "Return"}], "Type": "If"},
  {"Text": "/**\r\n * @type and\r\n * @comparator contains\r\n */", "Type": "Comment"},
  {"If": {"Tests": [
      {"Headers": ["From"], "Keys": ["news@example.com"], "Match": {"Type": "Contains"},
       "Format": {"Type": "UnicodeCaseMap"}, "Type": "Address", "AddressPart": {"Type": "All"}}],
    "Type": "AllOf"},
   "Then": [{"Name": "archive", "Type": "FileInto"}, {"Flags": ["\\Seen"], "Type": "AddFlag"}, {"Type": "Keep"}],
   "Type": "If"}
]
```

### E.13 Auto-Responder Times (§17.10)

| `Repeat` | Setting | `StartTime` value |
|---|---|---|
| 1 daily | 09:30 | 34200 |
| 2 weekly | Tuesday (2) 09:30 | 207000 |
| 3 monthly | day 15, 17:00 | 1357200 |
| 4 permanent | — | 0 |

### E.14 TOTP Enrolment URI (§17.4.3)

For identifier `alice@example.com` and secret `JBSWY3DPEHPK3PXP`:

```
otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=<TOTP_ISSUER>&algorithm=SHA1&digits=6&period=30
```

### E.15 Item Content Encoding (§18.5.3)

A note item with name `Shopping`, note `milk, eggs` and item identifier
`1a2b3c4d`, with no platform data and no custom fields, encodes to these 38
octets:

```
0a200a0853686f7070696e67120a6d696c6b2c20656767731a08316132623363346412021200
```

B64: `CiAKCFNob3BwaW5nEgptaWxrLCBlZ2dzGggxYTJiM2M0ZBICEgA=`. The trailing
`12 02 12 00` is field 2 (Content) holding the empty note case (field 2). An
empty one-of case is still serialised, so that the item type is present.

### E.16 Item Encryption (§18.4.1, §18.4.5)

The IVs are fixed here so that the outputs can be reproduced. Real
implementations MUST draw random IVs.

| Item | Value |
|---|---|
| Item key *I* | octets 0x00 … 0x1f |
| Vault key *K* (rotation 0) | octets 0x20 … 0x3f |
| IV for the content | octets 0x00 … 0x0b |
| IV for the key wrap | octets 0x0c … 0x17 |
| `Content` = AES-GCM(*I*, E.15 plaintext, AAD `itemcontent`) | `AAECAwQFBgcICQoLTSLcE5aNrWv9KPnso+MVBO+9qxSVHDgPIm/U5C8LM9E1dLz+vcEgjGS6p0fFkdD2ckPMEH/g` |
| `ItemKey` = AES-GCM(*K*, *I*, AAD `itemkey`) | `DA0ODxAREhMUFRYX4jtMNjA4BrjWXO7//tjtyL6HOaTfuY9Tv8GlBzcTllhsGy5LLMl+AqrTkePQP+fS` |

Each value is IV ‖ ciphertext ‖ tag, in B64. Decrypting `Content` with the
associated data `itemkey` instead of `itemcontent` MUST fail.

### E.17 New-User Invitation Signature Body (§18.9.3)

For invitee `bob@example.org` and a latest share key of octets 0x00 … 0x1f,
the signed octets are the UTF-8 string:

```
bob@example.org|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
```

### E.18 Secure Link and Access-Token Credential (§18.12, §18.15)

* Link key *S* = octets 0x40 … 0x5f, link URL `https://links.example/x/TOKEN`:
  `https://links.example/x/TOKEN#QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8`.
  The token used with `/pass/v1/public_link/content/` is `TOKEN`.
* Token `pat_example`, token key *A* = octets 0x60 … 0x7f:
  `pat_example::YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8`.

### E.19 Leaked-Password Lookup (§18.14.2)

For the password `password`: SHA-1 = `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`;
request path `/split/sha1/5B/AA/61/5BAA61.gz`; the password is compromised if
the bucket lists the suffix `E4C9B93F3F0682250B6CF8331B7EE68FD8`.

### E.20 Attendee Token (§19.7.5)

`UID` = `event-1@example.org`, canonical email = `alice@example.org`:

```
SHA-1("event-1@example.orgalice@example.org")
  = 249a1b2ab6c06597959181c81388edd2b4cb053a
```

### E.21 Hash UIDs (§19.7.6)

For the component octets `BEGIN:VEVENT<CRLF>END:VEVENT` (24 octets),
SHA-1 = `57f6adcb20dd536d2ac332a2950cae28ece0765f`:

* without an original UID: `sha1-uid-57f6adcb20dd536d2ac332a2950cae28ece0765f`;
* with original UID `orig@example.org`:
  `original-uid-orig@example.org-sha1-uid-57f6adcb20dd536d2ac332a2950cae28ece0765f`;
* legacy form of the latter:
  `sha1-uid-57f6adcb20dd536d2ac332a2950cae28ece0765f-original-uid-orig@example.org`.

### E.22 "This and Future" UID (§19.7.6)

| Original `UID` | Occurrence local start | New `UID` |
|---|---|---|
| `abc@example.org` | 2024-03-05 09:30:00 (timed) | `abc_R20240205T093000@example.org` |
| `abc_R20240205T093000@example.org` | 2024-06-10 (all-day) | `abc_R20240510@example.org` |
| `no-at-sign` | 2024-01-31 08:00:00 (timed) | `no-at-sign_R20240031T080000` |

The month field is zero-based (§19.7.6).

### E.23 Public Link (§19.16.1, §19.16.2)

| Item | Value |
|---|---|
| Cache key salt *s* (octets 0x00 … 0x07) | `AAECAwQFBgc=` |
| Cache key *c* (octets 0x00 … 0x0f, URL-safe, padded) | `AAECAwQFBgcICQoLDA0ODw==` |
| `CacheKeyHash` = B64(SHA-256(*s* ‖ *c*)) | `EafhfKyZFXrezOoQFcg9ZW3Arlew7WxPn26GVEwdENA=` |
| Passphrase *P* (B64 of octets 0x00 … 0x1f) | `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=` |
| Passphrase key *K* (octets 0x80 … 0x9f) | URL-safe: `gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=` |
| `EncryptedPassphrase` = B64(*K* ⊕ B64decode(*P*)) | `gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIA=` |

With `CalendarUrlID` `ID1`, the full-access URL is
`<CALENDAR_PUBLIC_LINK_BASE_URL>/calendar/v1/url/ID1/calendar.ics?CacheKey=AAECAwQFBgcICQoLDA0ODw%3D%3D&PassphraseKey=gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8%3D`.

### E.24 All-Day Notification Triggers (§19.12.1)

| Intent | Trigger |
|---|---|
| On the day at 09:00 | `PT9H` |
| 1 day before at 09:00 | `-PT15H` |
| 1 day before at 00:00 | `-P1D` |
| 2 days before at 17:30 | `-P1DT6H30M` |
| 1 week before at 09:00 | `-P6DT15H` |


### E.25 File-Storage Lookup Hash (§20.6.7)

Hash key *H* (the B64 string of octets 0x00 … 0x1f; its ASCII octets are the
HMAC key): `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=`

| Name (UTF-8) | `Hash` |
|---|---|
| `Documents` | `067558cbecb0fb7a275321185dc0deef7cb0e7fb835d43977ccb8c43b57b43b0` |
| `photo.jpg` | `ec136a3a2cad8ce690bedc335cebf16756ea6910fd3f7d34a778cc79681728bd` |
| `photo (1).jpg` | `cdf563fa753ae04a865603c5e5baf558ee54a249b1ad9bd45f876c99a3d4a6b3` |
| `Résumé.pdf` (NFC) | `e539c67377c819b25c71b2c33c975b5e962614a0b67e34e8e20ee9ad470c2023` |

### E.26 Photo Content Hash (§20.6.7)

With the hash key of E.25 and plaintext `hello world` followed by one LF
(12 octets): SHA-1 = `22596363b3de40b06f981fb85d82312e8c0ed511`;
`ContentHash` = `38d9eb38e7d756866c7d2857b196a3b798ad7f83eb1b7d081549b80dc6e88868`.

### E.27 Block Verifier Token (§20.12.4)

| Item | Value |
|---|---|
| `VerificationCode` (octets 0x80 … 0x9f) | `gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=` |
| Encrypted block (20 octets, hex) | `c15e0609101112131415161718191a1b1c1d1e1f` |
| `Verifier.Token` (block zero-padded to 32 octets) | `Qd+EipSUlJScnJyclJSUlIyMjIyUlZaXmJmam5ydnp8=` |

### E.28 Manifest Composition (§20.6.11)

With one type-1 thumbnail whose encrypted octets are the ASCII string
`thumb-1` and two blocks `block-1`, `block-2` (illustrative contents):

| Item | SHA-256 (B64) |
|---|---|
| Thumbnail type 1 | `vph0eIcUQuVMHMhf2jqxX1npn3weuM9XyTFivksZ/78=` |
| Block 1 | `iaGpjnCfpnI3S0Y7vY1ZRv9PUwxeZb4HvxfvhHPsluk=` |
| Block 2 | `JFNpVRSsK6TwbkCiDiDLx2t6bG2aQ4xKMOKs6jvjn1c=` |

Manifest (96 octets, hex):
`be987478871442e54c1cc85fda3ab15f59e99f7c1eb8cf57c93162be4b19ffbf`
`89a1a98e709fa672374b463bbd8d5946ff4f530c5e65be07bf17ef8473ec96e9`
`2453695514ac2ba4f06e40a20e20cbc76b7a6c6d9a438c4a30e2acea3be39f57`

### E.29 External-Invitation Signature Payload (§20.15.6)

Invitee `invitee@example.org`, share passphrase session key octets 0x00 …
0x1f. The signed UTF-8 string is:

`invitee@example.org|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=`

### E.30 Block Sizes and Intended Upload Size (§20.4.7, §20.12.2)

| Plaintext size | `Common.BlockSizes` | `IntendedUploadSize` |
|---|---|---|
| 10 485 765 | `[4194304, 4194304, 2097157]` | 10 400 000 |
| 0 | `[]` | null |
| 99 999 | `[99999]` | null |
| 100 000 | `[100000]` | null |
| 100 001 | `[100001]` | 100 000 |
| 1 234 567 | `[1234567]` | 1 200 000 |

---

*End of document.*
