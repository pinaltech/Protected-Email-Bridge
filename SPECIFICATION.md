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
* optional organisation and business-account endpoints (Appendix D),
* test vectors for SRP, key passphrases, alternative routing, QR sign-in,
  MIME bodies, encryption headers and send packages (Appendix E).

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
17. Security Considerations
18. Appendix A — Message Fingerprint Algorithm
19. Appendix B — Default Values and Limits
20. Appendix C — Status and Error Code Tables
21. Appendix D — Organisation and Business-Account Endpoints (Optional)
22. Appendix E — Test Vectors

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
| `ICAL_PRODID` | The iCalendar `PRODID` value that identifies the implementation in the iCalendar objects it produces (§15.6.15). |
| `PROP_HOSTED_FLAG` | The JSON property name of the IntBool that says an address is hosted by the Service. It appears on ContactEmail (§15.4.1), on message Sender and Recipient objects (§16.5.3) and in public-key responses (§16.6.12). |
| `PROP_HOSTED_MX_FLAG` | The JSON property name of the boolean that says a domain's MX records point to the Service (§16.5.9, §16.6.12). |
| `PROP_ALIAS_SERVICE_FLAG` | The JSON property name of the IntBool on a message Sender that says the sender is a forwarding alias of the operator's alias service (§16.5.3). |
| `PROP_BRAND_FOOTER`, `PROP_BRAND_FOOTER_REFERRAL` | The JSON property names of the mail settings that enable the operator footer and its referral link on outgoing mail (§16.5.7). |
| `FLAG_NO_HOSTED_ADDRESS` | The name of the user flag that says the account has no address hosted by the Service (§16.4.1, §16.5.10). |
| `QUOTE_CLASS` | The HTML class the Service's clients put on quoted previous messages (§16.9.7, §16.10.2). |
| `SIGNATURE_BLOCK_CLASS` | The HTML class of the block that holds the user signature in a draft (§16.10.1). |
| `API_DOMAIN` | The DNS domain under which the API hosts live (§16.3.8). |
| `ALT_ROUTING_DOMAIN` | The DNS domain of alternative-routing names (§16.3.8). |
| `API_TLS_PINS_ALT` | SubjectPublicKeyInfo SHA-256 pins for alternative-routing hosts (§16.3.8). |
| `INTENT_HOSTED` | The value of `Intent` in the info request that asks for the Service's own password login (§16.4.13). |
| `MOBILE_FOOTER_SIGNATURE` | The operator footer appended to drafts written on the mobile platform when the branded-footer setting is enabled (§16.10.1). |
| `PROP_INTERNAL_INVITE_FLAG` | The JSON property name of the IntBool on a calendar event that says the event is an invitation between two Service users (§15.5.1). |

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

1. Every request MUST use HTTPS to `API_BASE_URL` + *path*.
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
failure to the Service and SHOULD refuse the connection.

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

(The `FIDO2` object MAY be sent empty, as above. `TwoFactorCode` is omitted.)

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
  "2FA": { "Enabled": <0|1|2|3>, "FIDO2": { "AuthenticationOptions": {...}, "RegisteredKeys": [...] } },
  "PasswordMode": <1|2>
}
```

The Gateway MUST compare B64-decoded `ServerProof` with M2. On a mismatch it
MUST abort and treat the server as unauthenticated.

* `2FA.Enabled` is a bitmask: 1 = TOTP, 2 = FIDO2, 3 = both.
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

### 5.3 Human Verification

If a login-phase request (`/auth/v4`, `/core/v4/users`) fails with code
**9001**, `Details` contains:

```json
{ "HumanVerificationMethods": ["captcha", ...], "HumanVerificationToken": "<token>" }
```

The Gateway MUST surface the challenge to the user. Once it is solved, the
Gateway repeats the full login (from §5.1.1). On the auth request and the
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

The response has the same shape as §5.1.6.

At start-up, a stored Account MUST be resumed with a refresh. If that fails
with code 10013, the stored UID and RefreshToken MUST be cleared.

#### 5.5.2 Logout / Revocation

`DELETE /auth/v4` (authenticated) revokes the current session. The Gateway
MUST call it on explicit logout, and on login failures after step 2 of §5.4.

#### 5.5.3 Other Session Endpoints (OPTIONAL)

* `GET /auth/v4/sessions` → `{"Sessions":[{"UID","CreateTime","ClientID","MemberID","Revocable","LocalizedClientName"}]}`
* `DELETE /auth/v4/sessions/{uid}` revokes one session.
* `DELETE /auth/v4/sessions` revokes all sessions.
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

1. Find the salt entry with matching `ID`. If there is none, fail.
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
| POST | `/auth/v4/sessions` | Create an anonymous session | 16.3.2 |
| GET | `/auth/v4/sessions/forks` | Obtain a fork selector and user code (QR sign-in) | 16.4.5 |
| POST | `/auth/v4/sessions/forks` | Fork the current session to a child or target device | 16.4.5, 16.4.6 |
| GET | `/auth/v4/sessions/forks/{selector}` | Collect a forked session | 16.4.5, 16.4.6 |
| GET | `/auth/v4/sessions/uuid` | Stable session identifier | 16.4.6 |
| GET | `/auth/v4/password-policies` | Password rules | 16.4.8 |
| POST | `/core/v4/keys/setup` | First-login key setup | 16.4.3 |
| POST | `/core/v4/keys/address` | Create an address key | 16.4.3 |
| PUT | `/core/v4/users/password` | SRP re-authentication before a password change | 16.4.7 |
| PUT | `/core/v4/keys/private` | Re-encrypt user keys under a new password | 16.4.7 |
| PUT | `/core/v4/settings/password` | Replace the SRP verifier | 16.4.7 |
| GET | `/core/v4/users/available`, `/core/v4/users/availableExternal` | Username availability | 16.4.8 |
| GET | `/core/v4/domains/available` | Sign-up domains | 16.4.8 |
| POST | `/core/v4/users`, `/core/v4/users/external` | Create a user | 16.4.8 |
| POST | `/core/v4/users/code` | Send a verification code | 16.4.8 |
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
| various | `/core/v4/organizations…`, `/core/v4/members…`, `/core/v4/domains…`, `/core/v4/saml/setup/fields` | Organisation endpoints | Appendix D |

### 8.2 Users and Addresses

* `GET /core/v4/users` → `{"User": User}`
* `GET /core/v4/addresses` → `{"Addresses": [Address]}`
* `GET /core/v4/addresses/{id}` → `{"Address": Address}`

### 8.3 Keys

See §6.1 and §6.4.

### 8.4 Labels

Create: `POST /core/v4/labels`

```json
{ "Name": "x", "Color": "#f66", "Type": 3, "ParentID": "<id, omitted if none>" }
```

Response: `{"Label": Label}`.

Update: `PUT /core/v4/labels/{id}`

```json
{ "Name": "y", "Color": "<unchanged color>", "ParentID": "<omitted if none>" }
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

**Counts.** `GET /mail/v4/messages/count` →
`{"Counts": [{"LabelID": S, "Total": I, "Unread": I}]}`. The total for label
`"5"` (All Mail) is the Account's message count.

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
with the token object as body. It then reports failure. Response to undo:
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

`POST /mail/v4/messages/{draftID}`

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
  * `GET /feature/v2/frontend?<stickyKey>=<uuid>` → `{"Code", "toggles":[{"name","enabled"}]}` (remote feature switches);
  * `POST /data/v1/metrics` with `{"Metrics":[{"Name","Version","Timestamp","Data"}]}`;
  * `POST /core/v4/reports/bug` (multipart);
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
| `MAIL FROM:<a>` | Records the reverse path. Accepted parameters: `SIZE=`, `BODY=7BIT|8BITMIME`, `AUTH=<…>`. `SMTPUTF8`, `REQUIRETLS`, `BODY=BINARYMIME` → `504 5.5.4` (not implemented). Reply: `250 2.0.0 Roger, accepting mail from <a>`. |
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
| mail | `Labels`, `Conversations`, `Messages`, `MailSettings`, `IncomingDefaults` |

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

`POST /auth/v4/sessions`. The body is OPTIONAL. When present, it is the
anti-abuse challenge payload of §16.4.2.

Response: the token object of §5.1.6 (`UID`, `AccessToken`, `RefreshToken`,
`Scopes`), without `UserID`. The anonymous session is used with the headers of
§4.2 and is refreshed like any other session (§5.5.1). A successful login
(§16.4.1) upgrades the session in place: the `UID` and tokens returned by
`POST /auth/v4` replace the anonymous ones.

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
5. `POST /core/v4/keys/setup?AsyncUserInitialization=1`:

```json
{
  "Auth": { "Version": 4, "ModulusID": "<id>", "Salt": "<B64(s)>", "Verifier": "<B64(v)>" },
  "PrimaryKey": "<armored user private key>",
  "KeySalt": "<B64(key salt)>",
  "AddressKeys": [
    {
      "AddressID": "<id>", "PrivateKey": "<armored>", "Primary": 1,
      "Token": "<armored>", "Signature": "<armored>",
      "SignedKeyList": { "Data": "<json>", "Signature": "<armored>" }
    }
  ]
}
```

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
   §16.4.12), and, instead of a prior elevation, inline SRP proof fields
   `ClientEphemeral`, `ClientProof`, `SRPSession`, `TwoFactorCode` and
   `FIDO2`; in that case the response carries `ServerProof`, which MUST be
   checked as in step 1.
3. **Two-password mode, login password change.** Only the SRP verifier
   changes: `PUT /core/v4/settings/password` with `{"Auth": {...}}`.
4. **Two-password mode, mailbox password change.** As step 2, without
   `Auth`.

Error 8002 means the current password is wrong.

#### 16.4.8 Sign-Up (Informative)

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
  `{"Type": 1, "Username", "Domain", "Auth": {...verifier...}, "Email", "Phone", "Referrer", "Payload": {challenge, §16.4.2}}`.
  `POST /core/v4/users/external` creates a user identified by an external
  email: `{"UserType": 1, "Email", "Auth", "Referrer"}`.
* After the first login, `POST /core/v4/addresses/setup`
  `{"Domain", "DisplayName", "AddressList": [...]}` creates the address, and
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
| `DELETE /auth/v4/devices` | — | — (all devices) |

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
2. The client opens `<URL>` in a browser context so the user authenticates
   with the identity provider. The provider and the Service's web pages
   complete the flow and redirect to `FinalRedirectBaseUrl`. The hand-back of
   the resulting session is not part of the inspected client code and is not
   specified here.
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

`GET /core/v4/labels` MAY return `Labels` either as an array or as an object
keyed by label ID. A receiver MUST accept both.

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
primary reply address) and `ReplyTos` ([]Sender). `ParsedHeaders` values are
strings or arrays of strings. `MIMEType` MAY also be `multipart/related`,
`message/rfc822`, `application/json` or `application/pdf`; values other than
`text/plain`, `text/html` and `multipart/mixed` are treated as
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
| `SpamAction` | I | | 0 = nothing, 1 = request one-click unsubscribe when moving to Spam (`SpamAction` of §16.6.5). Nullable. |
| `AutoDeleteSpamAndTrashDays` | I | | Service-side retention. Nullable. |
| `MobileSettings` | object | | Opaque client preferences, see below. Nullable. |
| Branded footer flags | | | The properties named by `PROP_BRAND_FOOTER` (I) and `PROP_BRAND_FOOTER_REFERRAL` (B). Client preferences. |
| Other fields | | | `ConfirmLink`, `ViewLayout`, `ShowMoved`, `SwipeLeft`, `SwipeRight`, `MessageButtons`, `BlockSenderConfirmation`, `PromptPin`, `NumMessagePerPage`, `ComposerMode`, `RightToLeft`, `FontFace`, `Shortcuts`, `StickyLabels`, `EnableFolderColor`, `InheritParentFolderColor`, `SubmissionAccess`, `Theme`: client preferences with no protocol effect. They MUST be preserved. |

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
`Telemetry`, `CrashReports`, `DeviceRecovery`, `Email` and `Phone`
(`{"Value", "Status", "Notify", "Reset"}`), `HighSecurity`
(`{"Eligible", "Value"}`) and `Referral`.

### 16.6 Mail Endpoint Reference

All endpoints are authenticated (§4.2). Responses carry `"Code": 1000` on
success unless stated otherwise.

#### 16.6.1 Listing Conversations and Messages

`GET /mail/v4/conversations?<filter>` and `GET /mail/v4/messages?<filter>`,
encoded per §16.3.3.

| Parameter | Type | Conv. | Msg. | Meaning |
|---|---|---|---|---|
| `LabelID` | []S | ✓ | ✓ | Items carrying any of these labels. |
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

* `GET /mail/v4/conversations/{id}` →
  `{"Conversation": Conversation, "Messages": [MessageMetadata]}`. HTTP 422
  with code 20052: the conversation does not exist.
* `GET /mail/v4/messages/{id}` → `{"Message": Message}`. HTTP 422 with code
  2501: the message does not exist.
* `GET /mail/v4/attachments/{id}/metadata` → `{"Attachment": Attachment}`
  (§16.5.4).
* `GET /mail/v4/attachments/{id}` → raw binary data packet (§8.10).

#### 16.6.3 Counts

* `GET /mail/v4/messages/count?OnlyInInboxForCategories=1` and
  `GET /mail/v4/conversations/count?OnlyInInboxForCategories=1` →
  `{"Counts": [Count]}` for every label. With
  `OnlyInInboxForCategories=1` the category counters only count items that
  are also in the Inbox. A Mobile Client MUST send this parameter.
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
| `DELETE /mail/v4/messages/empty?LabelID=<id>` | — | — | Empties a label (Trash, Spam, Drafts or a user folder/label) asynchronously (§16.8.7). |
| `POST /core/v4/reports/phishing` | `{"MessageID", "MIMEType", "Body"}` | — | Reports phishing. `Body` is the **decrypted** message body (§17, item 23). |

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

**Delete attachment:** `DELETE /mail/v4/attachments/{id}`.

**Change disposition:** `PUT /mail/v4/attachments/{id}/disposition` with
`{"Disposition": "inline"|"attachment", "ContentID": "<cid without <>; null for attachment>"}`.

#### 16.6.8 Send

**Send a draft:** `POST /mail/v4/messages/{draftID}`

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
`{"Message": {"Subject", "Sender", "ToList", "Body", "Attachments": [{"Filename", "MIMEType", "Contents": B64}]}, "ParentID"?, "Action"?, "Packages", "AutoSaveContacts"}`.
Each attachment's `Contents` is the encrypted data packet followed by its key
packets and, if present, its binary detached signature. Response:
`{"Sent": Message}`.

**Cancel send:** `POST /mail/v4/messages/{id}/cancel_send` →
`{"Message": MessageMetadata}`. The message returns to Drafts.

#### 16.6.9 Mail-Settings Updates

| Method & path | Body | Response |
|---|---|---|
| `PUT /mail/v4/settings/mobilesettings` | `{"ListToolbar": [actions], "MessageToolbar": [actions], "ConversationToolbar": [actions]}` | `{"Code"}` |
| `PUT /mail/v4/settings/next-message-on-move` | `{"NextMessageOnMove": 0\|1}` | `{"Code", "MailSettings"}` |
| `PUT /mail/v4/settings/mail-category-view` | `{"MailCategoryView": true\|false}` | `{"Code", "MailSettings"}` |

#### 16.6.10 Incoming Defaults

| Method & path | Body | Response |
|---|---|---|
| `GET /mail/v4/incomingdefaults` | `{"Page": n, "PageSize": 100}` (sent as a JSON body) | `{"IncomingDefaults": [IncomingDefault], "Total", "GlobalTotal"}` |
| `POST /mail/v4/incomingdefaults` | `{"Email", "Location"}` | `{"IncomingDefault": IncomingDefault}` |
| `PUT /mail/v4/incomingdefaults/{id}` | `{"Email", "Location"}` | `{"IncomingDefault": IncomingDefault}` |
| `PUT /mail/v4/incomingdefaults/delete` | `{"IDs": [id]}` | — |

Paging continues until `GlobalTotal` entries have been read. Code 35023 on
update means the entry no longer exists; the list SHOULD be re-synchronised.

#### 16.6.11 Images

* **Proxy:** `GET /core/v4/images?Url=<absolute URL>&DryRun=<0|1>`. With
  `DryRun=0` the response body is the image and `Content-Type` its type; an
  empty body means the image could not be loaded. With `DryRun=1` the image
  is not returned. In both cases the response header `X-Pm-Tracker-Provider`,
  if present, names the tracking provider the URL belongs to.
* **Sender logo:** `GET /core/v4/images/logo?Address=<email>|Domain=<domain>&BimiSelector=&Size=&MaxScaleUpFactor=&Mode=light|dark&Format=`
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

* **Feature flags:** `GET /feature/v2/frontend?appName=&userId=&sessionId=&currentTime=&<property>=<value>…`
  → `{"toggles": [{"name", "enabled", "impressionData", "variant": {"name", "enabled", "feature_enabled", "payload": {"type": "json"|"csv"|"string"|"number", "value"}}}]}`.
  Unknown toggles default to disabled.
* **Legacy features:** `GET /core/v4/features` (paged) →
  `{"Total", "Features": [{"Code", "Type", "Value", "DefaultValue", "Minimum"?, "Maximum"?, "Global", "Writable", "ExpirationTime", "UpdateTime"}]}`.
* **Reachability:** §16.3.7.
* **Bug report:** `POST /core/v4/reports/bug` (multipart).
* **Metrics:** `POST /data/v1/metrics` (§8.12). Metric payloads MUST NOT
  contain personal data.
* **Feature-flag override:** `PUT /core/v4/features/{Code}/value` with
  `{"Value": true|false}` → `{"Code": 1000, "Feature": {...}}` (same shape as
  a legacy feature). Only features with `Writable` = true accept overrides.
  The legacy listing takes `Page`, `PageSize`, `Type` and `Code` (a
  comma-separated list of feature codes).
* **Telemetry statistics:** `POST /data/v1/stats/multiple` with
  `{"EventInfo": [{"MeasurementGroup": S, "Event": S, "Values": {name: number}, "Dimensions": {name: S}}]}`
  and header `Priority: u=6`. Events are queued locally and sent in batches in
  the background. They MUST only be sent if the user setting `Telemetry` = 1
  and MUST NOT contain personal data.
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
`GET /core/v5/events/{id}?ConversationCounts=1&MessageCounts=1` instead of the
domain-split feeds. Events then carry full objects:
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
  decrypted body (§17, item 23).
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

Step 4 reveals the device's network address to the list operator (§17,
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
  is explicitly trusted (§17, item 24).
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

## 17. Security Considerations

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

---

## 18. Appendix A — Message Fingerprint Algorithm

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

## 19. Appendix B — Default Values and Limits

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

---

## 20. Appendix C — Status and Error Code Tables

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

---

## 21. Appendix D — Organisation and Business-Account Endpoints (Optional)

These endpoints serve accounts that belong to an organisation, and the
administrators of such organisations. They are defined in the shared client
API description; a mail client needs them only for business features (for
example device approval, custom domains or administrator key access). All
are authenticated. Types are as in §7. The wire formats below are normative;
statements about the cryptographic meaning of individual fields are
informative and derived from their names and from the related flows of
§6.3 and §16.4.12.

### D.1 Organisation

| Method & path | Response |
|---|---|
| `GET /core/v4/organizations` | `{"Organization": {"Name", "DisplayName", "PlanName", "PlanFlags", "TwoFactorGracePeriod", "Theme", "Email", "MaxDomains", "MaxAddresses", "MaxCalendars", "MaxSpace", "MaxMembers", "MaxVPN", "Features", "Flags", "UsedDomains", "UsedAddresses", "UsedSpace", "AssignedSpace", "UsedMembers", "UsedVPN", "HasKeys"}}` (all fields optional) |
| `GET /core/v4/organizations/settings` | `{"ShowName"?, "LogoID"?, "ShowScribeWritingAssistant"?}` |
| `GET /core/v4/organizations/logo/{LogoID}` | Image bytes. |
| `GET /core/v4/organizations/keys` | `{"PrivateKey"?, "LegacyPrivateKey"?, "PublicKey"?, "Token"?, "Signature"?, "SignatureAddress"?, "EncryptionAddressID"?, "FingerprintSignature"?, "FingerprintSignatureAddress"?, "AccessToOrgKey", "Passwordless", "ParentOrgToken"?, "ParentOrgTokenSignature"?}` |
| `GET /core/v4/organizations/keys/signature` | `{"PublicKey", "FingerprintSignature", "FingerprintSignatureAddress"}` |
| `PUT /core/v4/organizations/keys/signature` | Body `{"Signature", "AddressID"}`; empty response. |

`AccessToOrgKey`: 0 = no key, 1 = active, 2 = missing, 3 = pending.

The organisation key is protected like an address key (§6.3): `Token` is
encrypted to and signed by a key the member holds. `FingerprintSignature` is a
signature by an administrator address over the organisation key fingerprint;
members SHOULD verify it before trusting the organisation public key.

### D.2 Members

`GET /core/v4/members` → `{"Members": [Member], "Total"?}`.

**Member**: `ID`, `Role`, `State` (0 disabled, 1 enabled, 2 invited),
`Private` (I), `Type`, `MaxSpace`, `MaxVPN`, `Name`, `UsedSpace`, `Self`
(I), `ToMigrate`, `BrokenSKL`, `Subscriber`, `SSO`, `TwoFactorRequiredTime`
(nullable), `2faStatus`, `Keys` (user keys, §7.1), `PublicKey` (nullable),
`Permissions`, `AccessToOrgKey`, `NumAI`, `NumLumo` (nullable),
`Unprivatization` (nullable, see D.3), `Addresses`
(`[{"ID", "Email", "Status", "Type", "Permissions"}]`).

`GET /core/v4/members/{memberID}/addresses[?Handles]` →
`{"Addresses": [Address], "Total"?}`. `Handles` is a presence-only flag
(sent without a value).

### D.3 Administrator Key Access ("Unprivatization")

An organisation can hold copies of a member's keys, so that administrators
can recover the member's data. Turning a private member into a managed one
is called **unprivatization**; it requires the member's consent.

**State** values: 0 = declined, 1 = pending, 2 = ready.

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/members/me/unprivatize` | — | `{"State", "InvitationData"?, "InvitationSignature"?, "InvitationEmail"?, "AdminEmail", "OrgKeyFingerprintSignature"?, "OrgPublicKey"?, "PrivateIntent"}` |
| `POST /core/v4/members/{memberID}/unprivatize` | `{"InvitationData", "InvitationSignature"}` | `{}` |
| `POST /core/v4/members/{memberID}/keys/unprivatize` | see below | — |

Key upload body:

```json
{
  "UserKeys": [ { "OrgPrivateKey": "<armored>", "OrgToken": "<armored>" } ],
  "AddressKeys": [ { "AddressKeyID": "...", "OrgTokenKeyPacket": "<B64>", "OrgSignature": "<armored>" } ],
  "OrganizationKeyActivation": { "TokenKeyPacket": "<B64>", "Signature": "<armored>" }
}
```

* `OrgPrivateKey` is the member's user key re-protected with a token, and
  `OrgToken` is that token encrypted to the organisation key.
* For address keys, `OrgTokenKeyPacket` re-encrypts the existing token's
  session key to the organisation key; `OrgSignature` signs the token.
* `OrganizationKeyActivation` is optional.

A member MUST verify `InvitationSignature` over `InvitationData` and
`OrgKeyFingerprintSignature` over the organisation key fingerprint before
accepting. `PrivateIntent` = true indicates that the member asked to remain
private; a client SHOULD require explicit confirmation before uploading keys
in that case.

### D.4 Member Devices

Administrator counterparts of §16.4.12:

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/members/devices/pending` | — | `{"MemberAuthDevices": [AuthDevice]}` |
| `GET /core/v4/members/{memberID}/devices` | — | `{"AuthDevices": [AuthDevice]}` |
| `POST /core/v4/members/{memberID}/devices/reset` | `{"AuthDeviceID", "EncryptedSecret", "UserKeys": [{"ID", "PrivateKey"}]}` | — |
| `PUT /core/v4/members/{memberID}/devices/{deviceID}/reject` | — | — |
| `DELETE /core/v4/members/{memberID}/devices/{deviceID}` | — | — |
| `DELETE /core/v4/members/{memberID}/devices` | — | — (all devices of the member) |

The reset operation activates a member device: the administrator, holding the
member's keys through the organisation, re-protects the member's user keys
and provides the device's `EncryptedSecret`.

### D.5 Custom Domains

**Domain** object: `ID`, `DomainName`, `Type`, `State`, `LastActiveTime`,
`CheckTime`, `WarnTime`, `VerifyCode`, `VerifyState` (0 default, 1 exists,
2 good), `MxState`, `SpfState`, `DmarcState`, `DKIM`
(`{"State", "Config": [{"Hostname", "CNAME"?, "Key"?: {"ID", "Selector", "PublicKey", "Algorithm", "State", "DNSState", "CreateTime"}}]}`)
and `Flags` (`{"mail-intent": bool, "sso-intent": bool, "dark-web-monitoring": bool}`).

| Method & path | Body | Response |
|---|---|---|
| `GET /core/v4/domains` | — | `{"Domains": [Domain], "Total"}` |
| `GET /core/v4/domains/{id}[?Refresh=0\|1]` | — | `{"Domain": Domain}` (`Refresh=1` re-checks DNS) |
| `POST /core/v4/domains` | `{"Name", "AllowedForMail"?, "AllowedForSSO"?}` | `{"Domain": Domain}` |
| `PUT /core/v4/domains/{id}` | `{"AllowedForMail"?, "AllowedForSSO"?}` | `{"Domain": Domain}` |
| `PUT /core/v4/domains/{id}/flags` | `{"AllowedForMail"?, "AllowedForSSO"?}` | `{"Domain": Domain}` |

### D.6 SAML

* `POST /core/v4/saml/setup/fields` with
  `{"DomainID", "SSOURL", "SSOEntityID", "Certificate", "Type": 1|2}`
  (1 = default, 2 = academic federation) →
  `{"SSO": {"ID", "SSOURL", "SSOEntityID", "IssuerID", "Certificate", "DomainID", "SCIMOauthClientID"?, "CallbackURL", "AllowedDomain", "SendSubject", "Enabled", "Type", "EdugainAffiliations": [...]}}`.
* `POST /core/v4/members/{memberID}/saml` with an empty object switches the
  member to SSO login; response `{}`.

### D.7 Address Settings

`PUT /core/v4/addresses/{id}` with `{"DisplayName"?, "Signature"?}` updates
an address's display name and HTML signature. (This endpoint is not specific
to organisations.)

---

## 22. Appendix E — Test Vectors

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

---

*End of document.*
