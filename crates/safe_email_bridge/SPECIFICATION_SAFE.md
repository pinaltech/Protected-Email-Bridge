# End-to-End Encrypted Mail, Calendar, Contacts and Storage Service — Client/Server Protocol Specification

```
Document Status:   Functional specification (clean-room, implementation-independent)
Category:          Standards Track (informal)
Audience:          Client and server implementers
Version:           1.0
```

## Abstract

This document specifies the externally observable behaviour, wire formats, cryptographic constructions and data model of an end-to-end encrypted personal-information service comprising mail, calendar, contacts, file storage ("drive"), templates and push notifications. The service follows a *zero-access* design: all user content is encrypted on the client with keys the server never learns, and the server stores and routes opaque ciphertexts plus a small set of plaintext metadata needed for routing and billing.

The document is written so that an independent party can implement an interoperable client or server without reference to any existing source code. It describes **what** must be sent and computed, never **how** an existing implementation is structured internally.

## Status of This Memo

This is a functional specification derived from observation of the protocol's behaviour. Normative statements use the key words defined in §1.3. Sections labelled *(informative)* describe recommended client behaviour that does not affect interoperability.

## Table of Contents

1. Introduction
2. System Overview
3. Transport Layer (HTTPS REST)
4. Entity Model and Wire Encoding
5. Persistence Resource Operations
6. Service Operations and Schema Distribution
7. Cryptography
8. Authentication, Sessions and Account Recovery
9. Real-Time Event Channel (WebSocket)
10. Blob Storage Protocol
11. Mail
12. Internet-Mail Interoperability: SMTP, IMAP, MIME, PGP, SRP
13. Calendar
14. Contacts
15. Drive (File Storage)
16. Templates, Knowledge Base, Notes and Tasks
17. Push Notifications and Alarms
18. Counters, Telemetry and Miscellaneous Services
19. Client-Local Storage *(informative)*
20. Security Considerations
21. IANA-Style Registries and Constants

Appendix A. Enumerations
Appendix B. Service Endpoint Catalogue
Appendix C. Data Model Catalogue

---

## 1. Introduction

### 1.1 Purpose

The protocol lets a client:

* authenticate a user with a password-derived verifier without revealing the password or the key derived from it;
* obtain a hierarchy of symmetric and asymmetric keys, decrypt them locally, and use them to read and write encrypted objects;
* send mail end-to-end encrypted to other users of the same service (asymmetric, post-quantum hybrid), to external recipients via a password-protected web mailbox (symmetric), or unencrypted to arbitrary Internet addresses (handled by the server's mail transfer agent);
* manage calendars, contacts, files, folders, labels, templates and settings, all encrypted;
* receive live change notifications and keep an offline cache consistent;
* receive push notifications and locally scheduled reminders.

### 1.2 Scope

In scope: every client↔server interaction, all encryption and key-derivation procedures needed to interoperate, binary and JSON payload formats, and import/export formats (iCalendar, vCard, RFC 5322 messages) produced or consumed by clients.

Out of scope: server-internal storage, server-side SMTP relaying internals, billing logic, and user-interface behaviour.

### 1.3 Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" are to be interpreted as described in RFC 2119 and RFC 8174.

### 1.4 Terminology

| Term | Meaning |
|---|---|
| **Namespace** | A versioned schema partition ("application"). Each namespace has its own schema version number and its own set of numeric type identifiers. |
| **Type** | A schema-defined record kind identified by `(namespace, type-id)`. |
| **Attribute** | A field of a type, identified by a numeric *attribute identifier* that is unique within the namespace. Attribute identifiers are the JSON keys used on the wire. |
| **Value attribute** | A scalar field (string, number, bytes, date, boolean, identifier, compressed string). |
| **Association** | A field that either embeds aggregates or references other persistent instances by identifier. |
| **Element** | A persistent instance addressed by a single identifier. |
| **List element** | A persistent instance addressed by a tuple *(list ID, element ID)*. |
| **Blob element** | A persistent instance stored inside a blob archive, addressed by *(archive ID, element ID)*. |
| **Aggregate** | A record embedded inside another record; it has a short random identifier unique within its parent attribute. |
| **Data-transfer object (DTO)** | A non-persistent record used as a service request or response body. |
| **Transfer aggregate** | An aggregate inside a DTO whose attributes are destined to become attributes of a persistent type on the server. It declares a *target type* and per-attribute *maps-to* identifiers. |
| **Group** | A key-holding principal (user, mailbox, calendar, contact list, file system, template collection, customer, admin…). Every persistent instance has an *owner group*. |
| **Group key** | A versioned symmetric AES key belonging to a group. |
| **Membership** | A user's record of belonging to a group; it carries the group key encrypted with the user's own group key. |
| **Session key** | A random per-instance AES-256 key that encrypts attributes of one instance (and possibly related instances). |
| **Instance key** | A per-instance AES-256 key derived from a group key and a per-instance random nonce. |
| **Bucket key** | A random AES-256 key that encrypts the session keys of a set of instances delivered together (e.g. a mail, its details and its attachments) to a recipient. |
| **Passphrase key** | The AES key derived from a user password by a password-hashing function. |
| **Auth verifier** | SHA-256 of the passphrase key; sent to the server to prove password knowledge. |
| **Event batch** | A server-side, per-group, ordered log entry containing one or more entity updates. |
| **Leader client** | Among a user's simultaneously connected clients, the one designated by the server to perform background maintenance writes. |
| **`{M}`** | Placeholder for the literal identifier of the *mail namespace* (see §3.2). |

### 1.5 Notation

* `‖` denotes byte concatenation.
* `uint16be(x)` is the 2-byte big-endian encoding of `x`; `uint32be`, `int32be` analogously.
* `UTF8(s)` is the UTF-8 encoding of string `s`.
* `B64(x)` is standard Base64 with padding (RFC 4648 §4); `B64URL(x)` is URL-safe Base64 without padding (RFC 4648 §5); `B64EXT(x)` is the sortable alphabet of §4.2.
* `SHA256`, `SHA512`, `HMAC-SHA256`, `BLAKE3`, `HKDF-SHA256` are the standard primitives.
* Byte layouts are given as `| field (n bytes) | …`.

---

## 2. System Overview

### 2.1 Components

```
 ┌────────────┐   HTTPS REST (JSON / binary)   ┌──────────────────┐
 │            │ ─────────────────────────────▶ │  API servers     │
 │  Client    │ ◀───────────────────────────── │  (/rest/...)     │
 │ (web, app, │                                └──────────────────┘
 │  desktop)  │   WebSocket  /event             ┌──────────────────┐
 │            │ ◀─────────────────────────────▶│  Event servers   │
 │            │                                └──────────────────┘
 │            │   HTTPS (simple requests)       ┌──────────────────┐
 │            │ ─────────────────────────────▶ │  Blob servers    │
 │            │                                └──────────────────┘
 │            │   SSE /sse  (desktop),          ┌──────────────────┐
 │            │   platform push (mobile)        │  Notification    │
 └────────────┘ ◀───────────────────────────── │  servers         │
                                                └──────────────────┘
```

* **API servers** expose *persistence resources* (CRUD on typed entities) and *services* (RPC-style operations on DTOs).
* **Event servers** deliver per-group change logs over a WebSocket.
* **Blob servers** store encrypted binary content (attachments, mail bodies, drive files) addressed by archive and blob identifiers; access is authorised with short-lived tokens issued by the API.
* **Notification servers** deliver wake-up signals (SSE for desktop, platform push for mobile) and hold *missed notification* records.

All servers MAY share one origin. Blob servers are discovered per request (§10).

### 2.2 Trust Model

The server is trusted for availability and for enforcing access control, but not for confidentiality of content. The server MUST NOT be able to derive any group key, session key, passphrase key, or private key. Integrity of encrypted attributes is protected by authenticated encryption (§7.3). Authenticity of senders is provided by the hybrid asymmetric protocol (§7.8.5) and by identity-key signatures and key-verification (§7.9).

### 2.3 Groups and Ownership

Every persistent instance carries:

* an **owner group** identifier — the group whose key protects the instance;
* a **permissions list** identifier — a list of permission records granting access to other groups;
* optionally an **owner-encrypted session key** and the **owner key version** — the instance's session key encrypted with the owner group's key of that version;
* optionally a **KDF nonce** — a 32-byte random value from which the instance key is derived (§7.5.3).

Group types are enumerated in Appendix A.1. A user account consists at least of a *user group* (holding the user's key pair and acting as the root for that user's memberships), a *mail group*, a *contact group*, a *file group* and memberships in the *customer group* and, for administrators, the *admin group*. Additional calendar, contact-list, template and shared-mailbox groups are created on demand.

---

## 3. Transport Layer (HTTPS REST)

### 3.1 Base URL and Paths

All REST requests are made to `<api-origin>/rest/<namespace>/<resource-or-service>[/<list-id>][/<element-id>]`.

* For **persistence resources**, `<resource>` is the lower-cased type name given in Appendix C ("Resource:" line).
* For **services**, `<service>` is the lower-cased service name given in Appendix B.

### 3.2 Namespaces

| Namespace | Purpose | Current schema version |
|---|---|---|
| `sys` | Accounts, users, groups, sessions, keys, permissions, billing, push, events | 160 |
| `{M}` | Mail, contacts, calendars, templates, mail-account properties, import/migration | 119 |
| `storage` | Blob archives, blob tokens, blob references | 17 |
| `drive` | File system (folders, files, sharing) | 6 |
| `monitor` | Counters, error reports | 44 (same types and attributes as 43) |
| `usage` | Opt-in usage tests | 5 |
| `accounting` | Customer account postings | 9 |
| `base` | Schema distribution and generic post-return | 2 |

`{M}` is a fixed, deployment-wide ASCII identifier (lower-case letters only) that names the mail namespace. Client and server MUST agree on it; it appears verbatim in REST paths, in the WebSocket `modelVersions` parameter (§9.1), in event `application` fields, in root-instance identifiers (§5.7) and in the AEAD key-derivation context (§7.6.2). This specification uses the placeholder `{M}` throughout.

### 3.3 Request Headers

| Header | Requirement | Value |
|---|---|---|
| `accessToken` | REQUIRED for authenticated requests | Session access token (§8.3), Base64URL |
| `v` | REQUIRED | Schema version of the namespace of the addressed type (persistence) or of the response type, or—if there is no response type—of the request type (services) |
| `dv` | Conditional | If the addressed type has an association into *another* namespace, the schema version of that namespace |
| `cv` | REQUIRED | Client software version string (dotted decimal) |
| `cp` | REQUIRED | Client platform code (Appendix A.20) |
| `Content-Type` | When a body is present | `application/json` for JSON bodies, `application/octet-stream` for binary |
| `Accept` | RECOMMENDED | `application/json` (default) or `application/octet-stream` for binary responses |
| `Client-Name` | OPTIONAL | Free-form client identifier |
| `Network-Debugging` | OPTIONAL | `enable-network-debugging` — server additionally emits attribute names in JSON keys (§4.4) |

Service- or resource-specific extra headers (e.g. `recoverCodeVerifier`, `driveFileShareAccessToken`, `verifier`, `userIds`, `lastProcessedNotificationId`) are specified where used.

### 3.4 Requests Without Custom Headers ("simple requests")

Requests to blob servers and a few cross-origin endpoints MUST avoid custom headers so that browsers do not issue CORS pre-flight requests. In that mode:

* `accessToken`, `v`, `cv` and other parameters are sent as **URL query parameters** instead of headers;
* `Content-Type` is not set explicitly;
* `network-debugging=enable-network-debugging` MAY be sent as a query parameter.

### 3.5 GET Requests With a Body

HTTP GET requests do not carry a body. When a service is defined with a GET method and a request DTO, the client MUST serialise the DTO to JSON and pass it in the query parameter **`_body`** (URL-encoded).

### 3.6 Response Status Codes

| Status | Meaning | Client behaviour |
|---|---|---|
| 200 | Success | Parse body if expected |
| 201 | Created (POST) | Parse body |
| 0 (no response) | Connection error | Retry later; treat as offline |
| 400 | Bad request | Fatal for the request |
| 401 | Not authenticated | Session invalid; re-authenticate |
| 403 | Not authorised | Access denied; for blob servers, re-request token once (§10.6) |
| 404 | Not found | |
| 405 | Method not allowed | |
| 408 | Request timeout | Retry |
| 410 | Access gone | |
| 412 | Precondition failed | Response header `Precondition` carries a machine-readable reason |
| 413 | Payload too large | Split request where applicable (§5.5) |
| 423 | Locked | Resource temporarily locked; retry |
| 429 | Too many requests | See §3.7 |
| 440 | Session expired | Re-authenticate |
| 470 | Access deactivated | Account disabled |
| 471 | Access expired | E.g. outdated external-mailbox link |
| 472 | Access blocked | Account blocked |
| 473 | Invalid data | Server-side validation failed |
| 474 | Invalid software version | Client too old; MUST prompt update |
| 475 | Limit reached | Plan/quota limit |
| 500 | Internal server error | |
| 502 | Bad gateway | |
| 503 | Service unavailable | See §3.7 |
| 504 | Gateway timeout | |
| 507 | Insufficient storage | Quota exceeded |

Error responses MAY carry `Error-Id` (opaque correlation identifier) and `Precondition` headers.

### 3.7 Server-Requested Suspension (Rate Limiting)

If a response has status **429** or **503** and carries a `Retry-After` header (or, equivalently, `Suspension-Time`) whose integer value in seconds is **> 0**, the client MUST:

1. suspend *all* further requests to the same origin for that many seconds;
2. queue the failed request and any requests issued during suspension;
3. replay them in order after the suspension ends.

A caller MAY opt to receive an error instead of being suspended (e.g. for interactive operations).

### 3.8 Server Time

Every response carries an HTTP `Date` header (RFC 7231 IMF-fixdate). Clients SHOULD compute `server-offset = Date − local-now` from the most recent response and use `local-now + server-offset` wherever "server time" is required (event-batch initialisation §9.4, scheduling, token expiry).

### 3.9 Request Size Limits

Clients SHOULD reject locally (and servers MUST reject with 413) request bodies larger than:

| Path | Limit |
|---|---|
| `/rest/storage/blobservice` | 10 MiB + 100 bytes |
| `/rest/{M}/filedataservice` | 25 MiB |
| `/rest/{M}/draftservice` | 5 MiB |
| `/rest/{M}/importmailservice` | 8 MiB |
| any other | 1 MiB |

### 3.10 Timeouts

Requests with binary bodies SHOULD use a timeout of at least 301 seconds. Other requests use an implementation-defined timeout (typically 20–60 s) measured as inactivity on the connection.

### 3.11 Response Header: Schema Hash

Every successful API response carries `app-types-hash: <hash>`, an opaque string identifying the currently deployed set of server-side schemas. When the value differs from the value under which the client's cached server schema was obtained, the client MUST re-fetch the schema (§6.3) before decoding further instances.

---

## 4. Entity Model and Wire Encoding

### 4.1 Type Kinds

| Kind | Identifier form | Persisted | Addressed via |
|---|---|---|---|
| Element | single ID | yes | `/rest/ns/type/{id}` |
| List element | *(list-id, element-id)* | yes | `/rest/ns/type/{list-id}/{element-id}` |
| Blob element | *(archive-id, element-id)* | yes, in blob archive | blob servers (§10.7) |
| Aggregate | short custom ID | embedded | — |
| Data-transfer | none | no | service bodies |

### 4.2 Identifier Formats

#### 4.2.1 Generated IDs

A *generated ID* is 9 bytes, rendered as 12 characters in the **sortable Base64 ("B64EXT") alphabet**:

```
-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz
```

B64EXT encoding is obtained by Base64-encoding (standard alphabet, no padding) and then mapping each character at index *i* of the standard alphabet `A–Z a–z 0–9 + /` to the character at index *i* of the B64EXT alphabet. Lexicographic order of B64EXT strings equals numeric order of the underlying bytes.

Layout of the 9 bytes (big-endian bit string):

```
| 42 bits: creation time in ms since Unix epoch | 2 bits: 0 | 20 bits: counter | 8 bits: server ID |
```

Equivalently: `hex = hex(timestamp × 4) ‖ "00000" ‖ hex2(server-id)` left-padded with zeros to 18 hex digits. A client MAY construct a *synthetic* generated ID from a timestamp with counter and server bytes zero, e.g. to express "events since time T".

* Minimum generated ID: `------------`
* Maximum generated ID: `zzzzzzzzzzzz`

#### 4.2.2 Custom IDs

A *custom ID* is an arbitrary byte string of at most 255 bytes, transmitted as **B64URL without padding**. Where a custom ID is derived from text, it is `B64URL(UTF8(text))`. Minimum custom ID is the empty string; a client MAY use a string of 340 `_` characters as an "above every custom ID" sentinel.

Clients that store custom IDs locally and need sortable order SHOULD convert them to B64EXT; on the wire they are always B64URL.

#### 4.2.3 Aggregate IDs

When a client creates a new aggregate, it MUST assign `B64URL(4 random bytes)` as its ID. Aggregate IDs MUST be unique within the containing attribute and MUST be preserved on update (they anchor patch paths §5.4 and AEAD associated data §7.6).

#### 4.2.4 Mail-Set Entry IDs

Mail-set entries (§11.2) use a 13-byte custom ID:

```
| 4 bytes: uint32be( floor(received-date-ms / 1024) mod 2^32 ) | 9 bytes: element ID bytes of the mail |
```

encoded with B64URL. The server constructs these; clients parse them to obtain the approximate received date (1024 ms resolution) and the mail element ID.

#### 4.2.5 Calendar Event IDs

See §13.3.

#### 4.2.6 Key-Version IDs

Former-key list elements (§7.2.4) use custom ID `B64URL(UTF8(decimal(version)))`.

### 4.3 Value Types and JSON Representation

All scalar values on the wire are **JSON strings or `null`**.

| Type | Plaintext wire form | Default when absent/undecryptable |
|---|---|---|
| String | UTF-8 string | `""` |
| Number | decimal integer string, e.g. `"42"` | `"0"` |
| Bytes | `B64(bytes)` | empty |
| Date | decimal milliseconds since epoch, e.g. `"1700000000000"` | `"0"` |
| Boolean | `"1"` (true) or `"0"` (false); any value other than `"0"` is true | `"0"` |
| GeneratedId | B64EXT, 12 characters | — |
| CustomId | B64URL | — |
| CompressedString | (only used encrypted) see §4.6 | `""` |

**Encrypted values** (Appendix C, "Enc" column) are transmitted as `B64(ciphertext)` regardless of their logical type. The plaintext that is encrypted is:

* `UTF8(string form)` for String, Number, Date, Boolean, GeneratedId, CustomId;
* the raw bytes for Bytes;
* the LZ4-compressed UTF-8 bytes for CompressedString.

An encrypted attribute with cardinality *0..1* whose wire value is `""` MUST be treated as `null`. An encrypted attribute with cardinality *1* whose wire value is `""` MUST be treated as the type default.

### 4.4 Instance JSON

An instance is a JSON object whose keys are **decimal attribute identifiers as strings**. When network debugging is enabled, keys MAY take the form `"<id>:<label>"`; receivers MUST split on `:` and use only the numeric part.

* Value attributes map to strings or `null` as in §4.3.
* The identifier attribute of a list or blob element is a 2-element JSON array `[list-id, element-id]`; of an element or aggregate, a string.
* **Embedded aggregates**: a JSON array of instance objects (even when cardinality is 1 or 0..1).
* **References to elements or lists**: a JSON array of ID strings (`[]` for none).
* **References to list or blob elements**: a JSON array of 2-element arrays (`[]` for none).

Example (illustrative only):

```json
{
  "99": ["Lk3mF7------", "Lk3mF8-----0"],
  "100": "Lk3mF9------",
  "101": "0",
  "105": "AQ…base64…",
  "109": "1",
  "111": [ { "93": "a1b2c3", "94": "AQ…", "95": "alice@example.org", "96": [] } ],
  "115": [ ["Lk3m00------", "Lk3m01-----0"] ]
}
```

Receivers MUST reject JSON objects that use the key `__proto__`. A single-instance response MUST be a JSON object; a multi-instance response MUST be a JSON array of objects.

### 4.5 System Attributes

Most types carry some of the following system attributes (see Appendix C):

| Label | Semantics |
|---|---|
| ID | identifier (§4.2) |
| permissions | ID of the permissions list for this instance |
| format | always `"0"` in this protocol version |
| owner group | ID of the owning group |
| owner encrypted session key | session key wrapped with the owner group key (§7.4) |
| owner key version | version of the owner group key used for the above or for instance-key derivation |
| KDF nonce | 32 random bytes used for instance-key derivation (§7.5.3) |
| list encrypted session key | (legacy) session key wrapped with a list key |
| owner public encrypted session key / public crypto protocol version | for some server-generated DTO responses: the session key encrypted to the owner group's **public** key (§7.7.6) |
| former instance keys | reference to a list of former instance keys (§7.7.5) |
| errors (client-only) | never transmitted |

### 4.6 Compression

`CompressedString` plaintexts are compressed with the **LZ4 raw block format** (no frame header, no checksums). An empty byte sequence decompresses to `""`. The maximum uncompressed size of a mail body is **1 MiB** (1 048 576 bytes, measured in UTF-8).

### 4.7 Schema Evolution

Clients send the schema versions they were built against (`v`/`dv`). The server is authoritative: it can deliver instances encoded with a *newer* server schema. Clients MUST decode responses using the **server schema** obtained via §6.3 and MUST ignore attributes that the client does not know. Entity updates referring to unknown `(namespace, type-id)` pairs MUST be ignored.

---

## 5. Persistence Resource Operations

All operations require `accessToken` unless stated otherwise. `{path}` = `/rest/<ns>/<resource>`.

### 5.1 Read

| Operation | Request | Response |
|---|---|---|
| Load element | `GET {path}/{element-id}` | instance object |
| Load list element | `GET {path}/{list-id}/{element-id}` | instance object |
| Load range | `GET {path}/{list-id}?start={id}&count={n}&reverse={true\|false}` | array |
| Load multiple | `GET {path}[/{list-id}]?ids={id1},{id2},…` | array (order unspecified) |

* **Range**: returns up to `count` (≤ 1000) list elements with IDs strictly greater than `start` (or strictly less, if `reverse=true`), ordered ascending (descending if reversed). To start from the beginning use the minimum ID; from the end with `reverse=true` use the maximum ID (§4.2).
* **Multiple**: at most **100** IDs per request; clients MUST split larger sets. Missing instances are silently omitted.

### 5.2 Create

`POST {path}` (element types) or `POST {path}/{list-id}` (list element types), body = instance JSON with all attributes present (use `null` / `[]` for absent). Response body: a *post-return* object (base namespace type 0) whose attribute "generated ID" contains the server-assigned element ID, or `null` when the type uses custom IDs (in which case the client supplied the ID).

Before creating an encrypted instance the client MUST establish its encryption key material (§7.5 / §7.7.1):

* **AES-CBC scheme**: generate a random AES-256 session key; set owner group, owner-encrypted session key (wrapped with the *current* owner group key) and owner key version.
* **AEAD scheme**: generate a 32-byte KDF nonce, set it on the instance, set owner group and owner key version = current owner group key version; derive keys per §7.5.3.

The scheme to use is selected per account by the server (§7.5.1).

### 5.3 Create Multiple

`POST {path}/{list-id}?count={n}` with a JSON **array** of up to **100** instances. Response: array of post-return objects in the same order.

If the server answers **413**, the client SHOULD split the batch in halves recursively; batches of **20 or fewer** that still fail SHOULD be retried as individual creates (each with a fresh session key).

### 5.4 Update (PATCH)

`PATCH {path}[/{list-id}]/{element-id}` with body = a *patch list* (sys type 2614), containing an array of *patches* (sys type 2567). A client computes patches by comparing the last-known server state with the modified state:

| Patch field | Attr | Meaning |
|---|---|---|
| operation | 2569 | `0` add items, `1` remove items, `2` replace |
| attribute path | 2570 | slash-separated path (below) |
| value | 2571 | string or `null` (below) |

**Attribute path** grammar:

```
path       = attr-id / aggregate-path
aggregate-path = attr-id "/" aggregate-id "/" path
```

i.e. to address a field inside an existing embedded aggregate, prefix with the association ID and the aggregate's ID.

**Rules:**

1. Identity/system attributes and attributes marked *Final* MUST NOT be patched.
2. **Value attributes**: if changed, emit `replace` with the new wire value (ciphertext for encrypted attributes, freshly encrypted).
3. **Reference associations** (single IDs or ID tuples):
   * cardinality *0..n*: emit `add` with a JSON array (as a string) of added references and/or `remove` with removed references;
   * cardinality *1* / *0..1*: emit `replace` with the complete new JSON array.
4. **Embedded aggregates**:
   * If the association has cardinality 1 / 0..1 and changes between empty and non-empty, or if there is no aggregate ID in common between old and new, emit `replace` with a JSON array of all new aggregate objects (as a string).
   * Otherwise, for each aggregate present in both (same ID), recurse and prefix paths with `assoc-id/aggregate-id/`.
   * Removed aggregates: `remove` with a JSON array of removed aggregate IDs.
   * Added aggregates: `add` with a JSON array of new aggregate objects.
   * If only the *order* changed, emit `replace` with all aggregates.
5. If no patch results, the client SHOULD NOT send a request.

**Encryption of patched values:**

* **AES-CBC scheme**: re-encrypt with the instance's session key, cipher version 1.
* **AEAD scheme**: re-encrypt with the **instance key, cipher version 2**. This applies to every type, including instances whose other attributes were written with the session key (v1/v3), such as received mails. The instance key is derived from the **current** owner group key and the instance's KDF nonce. The group key version written into the ciphertext header (§7.3) identifies which key was used, so the instance's (final) owner key version attribute is not changed. A client that writes on behalf of a group whose current key it cannot load MAY instead use the key of the instance's owner key version. If the instance has no KDF nonce yet, the client MUST first obtain one via `POST /rest/sys/updatekdfnonceservice` (§7.5.3.2). The patch MUST NOT add or change the KDF nonce attribute itself; it is final and set by that service.

As a result, one instance can hold ciphertexts of different versions. Receivers select the key per value from the ciphertext header (§7.5.5), and MUST NOT assume that all attributes of an instance share one cipher version.

The server applies patches atomically and emits an UPDATE event carrying the patch (§9.3).

### 5.5 Delete

* Single: `DELETE {path}[/{list-id}]/{element-id}`
* Multiple: `DELETE {path}/{list-id}?ids={id1},…` (≤ 100)

Some types refuse direct deletion and must be removed via services (e.g. mails §11.7).

### 5.6 Blob Element Types

Blob element instances (currently only *mail details blob*, `{M}`#1298) are not served by API servers. They are read from blob servers (§10.7). They are created implicitly by services (draft and import services) and generate **no** event-bus updates of their own.

### 5.7 Root Instances

Some per-group singleton instances are located through *root instance* records (sys type 231). These are the mail-account properties (`{M}`#216), the group root (sys#110) and the contact list (`{M}`#153), all three for the **user** group:

```
root-id     = B64URL( uint8(len(ns)) ‖ ASCII(ns) ‖ 0x00 ‖ int-be(type-id) )
              ; int-be: shortest big-endian two's complement (84 → 0x54, 231 → 0x00 0xE7, 693 → 0x02 0xB5)
GET /rest/sys/rootinstance/{group-id}/{root-id}   → root instance; its "reference" attribute is the element ID
GET /rest/<ns>/<resource>/{reference}           → the singleton
```

The leading `0x00` is always present, so type 231 has two zero octets before `0xE7`. This form reproduces the root ID that the schema (§6.3) lists for every type; a fixed 16-bit type ID does not. Examples: `sys` 84 → `A3N5cwBU`, `sys` 231 → `A3N5cwAA5w`, `{M}` 693 → `CHR1dGFub3RhAAK1`.

**Typed group roots are not located this way.** Their element ID **is** the group ID, and they are loaded directly: `GET /rest/<ns>/<resource>/{group-id}`. This applies to the mailbox, calendar, contact-list, template, drive, user, user-settings and customer group roots, in this order (`{M}`#693, `{M}`#947, `{M}`#1333, `{M}`#1181, drive#45, sys#1618, `{M}`#972, sys#3018).

---

## 6. Service Operations and Schema Distribution

### 6.1 Service Invocation

A service is invoked with `METHOD /rest/<ns>/<service>` (see Appendix B) and the headers of §3.3. The request DTO (if any) is the JSON body (or `_body` for GET). The response DTO (if any) is the JSON body. The `v` header is the schema version of the namespace containing the response type, or the request type if there is no response type.

### 6.2 Encrypted DTOs

DTOs flagged *Encrypted* in Appendix C contain encrypted attributes. Two encryption modes exist for requests:

1. **Session-key mode**: the DTO (or a transfer aggregate inside it) carries an *owner encrypted session key* and *owner key version* (and often an *owner group*). Values are encrypted with a random session key wrapped by the owner group's key (AES-CBC scheme: plain CBC-HMAC with that key; AEAD scheme: §7.5.4).
2. **Instance-key mode** (AEAD scheme only): each transfer aggregate carries a KDF nonce and owner key version; values are encrypted with the instance key derived from the *current* owner group key (§7.5.3).

Transfer aggregates are encrypted *as if* they were instances of their target type (§7.6.3), so the server can move the ciphertext into the persisted instance unchanged.

Encrypted **responses** are decrypted using one of: a session key the client supplied for this call; or the response's *owner public encrypted session key* (decrypted with the owner group's current private key, §7.7.6).

### 6.3 Schema Distribution

`GET /rest/base/applicationtypesservice` (header `v` = base schema version) returns a **binary body consisting of an LZ4-compressed UTF-8 JSON document**:

```json
{ "applicationTypesHash": "<opaque>", "applicationTypesJson": "<JSON string>" }
```

`applicationTypesJson` is itself a JSON string. Its structure and spelling are normative (§6.4).

The hash is computed as `B64( SHA256( UTF8(applicationTypesJson) )[0..5) )`, which lets a client verify a locally persisted copy against the hash announced by the server.

Clients SHOULD cache this document keyed by the hash and refresh it whenever `app-types-hash` (§3.11) or the application-types hash carried in WebSocket messages (§9.2) changes. Concurrent refresh requests SHOULD be coalesced (≥ 1 s apart).

### 6.4 Schema Document Format (normative)

The decoded `applicationTypesJson` is a JSON object keyed by namespace name. Every namespace the client knows MUST be present; unknown namespaces are ignored.

```json
{
  "sys": {
    "name": "sys",
    "version": "160",
    "types": {
      "84": {
        "id": "84", "name": "User", "type": "ELEMENT_TYPE", "since": "1",
        "versioned": "false", "encrypted": "false", "isPublic": "true",
        "rootId": "A3N5cwBU", "targetTypeId": null,
        "values": {
          "91": { "id": "91", "name": "verifier", "type": "Bytes", "cardinality": "One",
                  "encrypted": "false", "final": "true", "transferredAttributeId": null }
        },
        "associations": {
          "95": { "id": "95", "name": "userGroup", "type": "AGGREGATION", "cardinality": "One",
                  "refTypeId": "25", "dependency": null, "final": "true", "transferredAttributeId": null }
        }
      }
    }
  }
}
```

(Values in the example are illustrative.)

**Field encoding.** Receivers MUST accept:

* numbers (`version`, `id`, `since`, `refTypeId`, `targetTypeId`, `transferredAttributeId`) as either JSON numbers or decimal strings; `targetTypeId`, `transferredAttributeId` and `dependency` MAY be `null`;
* booleans (`versioned`, `encrypted`, `isPublic`, `final`) as JSON booleans or the strings `"true"` / `"false"` (any other string is false);
* `name` and `rootId` as strings. `rootId` is the root-instance ID of §5.7.

**Enumerated strings.** These are case-sensitive. A receiver MUST reject the whole document if it contains any other value:

| Field | Allowed values |
|---|---|
| type `type` (kind) | `ELEMENT_TYPE`, `LIST_ELEMENT_TYPE`, `DATA_TRANSFER_TYPE`, `AGGREGATED_TYPE`, `BLOB_ELEMENT_TYPE` |
| value `type` | `String`, `Number`, `Bytes`, `Date`, `Boolean`, `GeneratedId`, `CustomId`, `CompressedString` |
| `cardinality` (values and associations) | `ZeroOrOne`, `One`, `Any` |
| association `type` | `ELEMENT_ASSOCIATION`, `LIST_ASSOCIATION`, `LIST_ELEMENT_ASSOCIATION_GENERATED`, `LIST_ELEMENT_ASSOCIATION_CUSTOM`, `BLOB_ELEMENT_ASSOCIATION`, `AGGREGATION` |
| association `dependency` | a namespace name (§3.2), or `null` for the same namespace |

Appendix C uses descriptive renderings of these: "Element", "1", "0..1", "0..n", "embedded", "ref → …". Each maps one-to-one to the strings above.

**Compatibility checks.** For attributes known to both client and server, the client SHOULD treat the server model as incompatible ("client too old") when:

* a value the client considers encrypted is unencrypted on the server;
* a value type changed in any way other than client Boolean → server Number, or client Number → server String;
* an association with cardinality `One` in the client model is missing on the server.

---

## 7. Cryptography

### 7.1 Primitives

| Primitive | Parameters | Used for |
|---|---|---|
| AES | 128- and 256-bit keys, block 16 bytes | All symmetric encryption |
| AES-CBC | PKCS#7 padding for data; **no padding** for key wrapping | Cipher versions 0 and 1 |
| AES-CTR | 256-bit key, 128-bit counter initialised to the IV and incremented as a big-endian 128-bit integer per block | Cipher versions 2 and 3 |
| HMAC-SHA256 | 32-byte tag | Cipher version 1; key MACs |
| BLAKE3 | keyed-hash mode (32-byte key, 32-byte output) and derive-key mode (context string) | AEAD tag; AEAD sub-key and instance-key derivation; drive share keys |
| SHA-256 / SHA-512 | — | Verifiers, sub-key split, hashing |
| SHA-1 | HMAC-SHA1 | TOTP only |
| HKDF-SHA256 | RFC 5869 | Hybrid KEM key-encryption key; authentication keys |
| bcrypt | cost 8, raw output | Legacy passphrase KDF |
| Argon2id | t = 4, m = 32 768 KiB, p = 1, output 32 bytes, 16-byte salt | Current passphrase KDF; drive share passwords |
| RSA | 2048-bit modulus, e = 65537, OAEP with SHA-256 and MGF1-SHA-256, empty label | Legacy asymmetric key encapsulation |
| X25519 | RFC 7748 | Hybrid KEM, sender authentication |
| ML-KEM-1024 | FIPS 203 (public key 1568 B, secret key 3168 B, ciphertext 1568 B, shared secret 32 B) | Hybrid KEM |
| Ed25519 | RFC 8032 | Identity keys, public-key signatures |
| MurmurHash3 x86 32-bit | seed 0 | Phishing-marker fingerprints (non-security) |

All random values MUST come from a cryptographically secure RNG. Clients MAY mix additional entropy (user input timing, etc.) and MAY persist an encrypted entropy pool on the server (`PUT /rest/{M}/entropyservice`, field "user encrypted entropy" of the mail-account properties); this is OPTIONAL and has no interoperability impact.

### 7.2 Key Hierarchy

```
password ──KDF(salt)──▶ passphrase key (PK)
                          │  wraps
                          ▼
                    user group key (UGK, versioned)
           ┌──────────────┼───────────────────────────────┐
           │ wraps        │ wraps                         │ wraps
           ▼              ▼                               ▼
   other group keys   user key pair (private keys)   recovery code
   (via memberships)                                  (and vice-versa)
           │
           ├──▶ group key pairs (private keys)
           ├──▶ session keys of owned instances  ──▶ attribute values
           ├──▶ instance keys (derived, §7.5.3)   ──▶ attribute values
           └──▶ former group keys (chain)
```

#### 7.2.1 User Group Key

The user record (sys#84) contains a *user group membership* aggregate (sys#25) whose "symmetric encrypted group key" [27] is the **current user group key wrapped with the passphrase key** (§7.4), and whose "group key version" [2246] is the UGK version.

#### 7.2.2 Memberships

Each additional membership aggregate in the user record carries:

* group [29] — the group ID;
* symmetric encrypted group key [27] — the group key wrapped with the UGK;
* symmetric key version [2247] — the version of the UGK used for wrapping;
* group key version [2246] — the version of the wrapped group key;
* group type [1030], admin flag [28], capability [1626] (Appendix A.6).

To obtain the current key of group *G*: find the membership for *G*; obtain UGK version `symmetric key version` (§7.2.4 if older than current); unwrap.

#### 7.2.3 Admin-Encrypted Group Keys

A group record (sys#5) MAY carry "admin group encrypted group key" [11] with "admin group key version" [2270]: the group's current key wrapped with its admin group's key. Administrators use this to access groups they are not members of. A group MAY instead carry a *public-key encrypted* admin key [2475] (§7.10).

#### 7.2.4 Key Versions and Former Keys

* A key version is a non-negative integer. A new group starts at version 0. Rotation (§7.10) increments it by one.
* RSA key pairs MUST only exist at version 0; a client MUST reject an RSA key pair claimed at any other version.
* The group record's "former group keys" [2273] references a list of *group key* records (sys#2255). The record for version *v* has custom ID `B64URL(UTF8(decimal v))` and:
  * "owner encrypted group key" [2261] = key *v* wrapped with key *v+1*;
  * "owner key version" [2262] = *v+1*;
  * optionally the key pair that was current at version *v* [2266] (private keys wrapped with key *v*);
  * optionally admin-encrypted copies [2263]/[2265] or [2476].

**Former-key resolution.** Given current key *Kc* (version *c*) and target version *t < c*:

1. `GET /rest/sys/groupkey/{former-keys-list-id}?start=B64URL("c")&count=c−t&reverse=true`.
2. Iterate the returned records in descending version order; for each record of version *v* with *v+1* equal to the last decrypted version, unwrap its owner-encrypted group key with the last key.
3. Stop when version *t* is reached. If records are missing (stale cache), re-fetch without cache.

The same chaining scheme is used for *former instance keys* (§7.7.5).

### 7.3 Symmetric Ciphertext Formats

A ciphertext is self-describing:

* If its length is **even**, it is a **version 0** (legacy, unauthenticated) ciphertext.
* If its length is **odd**, the first byte is the **cipher version**.

| Version | Name | Layout |
|---|---|---|
| 0 | Legacy AES-CBC, unauthenticated | `IV(16) ‖ CBC-ciphertext` — or, for 128-bit key wrapping with fixed IV, just `CBC-ciphertext` |
| 1 | AES-CBC then HMAC-SHA256 | `0x01 ‖ IV(16) ‖ CBC-ciphertext ‖ TAG(32)` |
| 2 | AEAD with instance key | `0x02 ‖ 0x00 ‖ gkv(1) ‖ IV(16) ‖ CTR-ciphertext ‖ TAG(32)` |
| 3 | AEAD with session key | `0x03 ‖ IV(16) ‖ CTR-ciphertext ‖ TAG(32)` |

(Block size and tag sizes are even, so a version byte makes the total odd.)

#### 7.3.1 Version 0 (legacy)

Decryption only. Accepted only (a) when the key is AES-128, or (b) in explicitly relaxed contexts (legacy search-index data, legacy device key-chain data, legacy recovery codes). Producing version 0 ciphertexts is limited to key wrapping with AES-128 keys (§7.4) and legacy local data.

The **fixed IV** is the 16 bytes `0x88` repeated.

#### 7.3.2 Version 1 (AES-CBC-HMAC)

Sub-keys from key *K*:

* AES-128 *K*: `H = SHA256(K)`; `Kenc = H[0..16)`, `Kmac = H[16..32)`.
* AES-256 *K*: `H = SHA512(K)`; `Kenc = H[0..32)`, `Kmac = H[32..64)`.

Encryption: `IV ← random(16)`; `C ← AES-CBC(Kenc, IV, PKCS7(P))` (no padding for key wrapping); `TAG ← HMAC-SHA256(Kmac, IV ‖ C)`; output `0x01 ‖ IV ‖ C ‖ TAG`. The version byte is **not** covered by the tag.

Decryption MUST verify the tag in constant time before decrypting. A version-1 ciphertext MUST NOT be accepted with an unauthenticated version claim, and a version-0 ciphertext MUST NOT be accepted for an AES-256 key outside the relaxed contexts above.

#### 7.3.3 Versions 2 and 3 (AEAD: AES-CTR then BLAKE3)

Given AEAD sub-keys `(Kenc, Kauth)` (each 32 bytes, §7.5) and associated data `AD` (§7.6):

1. Pad: append `0x80`, then `0x00` bytes until the length is a multiple of **4**. (At least one byte is always appended; at most 3 zero bytes follow `0x80`.)
2. `IV ← random(16)`; `C ← AES-256-CTR(Kenc, IV, padded)`.
3. `X ← IV ‖ C`; `TAG ← BLAKE3-keyed(Kauth, int32be(len(X)) ‖ X ‖ AD)`.
4. Prefix: version 2 → `0x02 ‖ 0x00 ‖ gkv` where `gkv` is the owner group key version (one byte; the `0x00` is a length-extension byte that MUST be zero in this version); version 3 → `0x03`.
5. Output `prefix ‖ X ‖ TAG`.

Decryption: parse prefix; verify TAG (constant time) over `int32be(len(IV‖C)) ‖ IV ‖ C ‖ AD`; decrypt; unpad by stripping up to 3 trailing `0x00` bytes and requiring the next byte to be `0x80` — otherwise fail.

Group key versions > 255 are not representable in this version; senders MUST NOT produce version-2 ciphertexts for such keys.

### 7.4 Key Wrapping

"Wrap key *X* with key *K*" (denoted `K(X)`) means:

* If *K* is AES-128: AES-CBC with the **fixed IV**, **no padding**, no MAC; output is the bare ciphertext (16 or 32 bytes). (Version 0, fixed-IV variant.)
* If *K* is AES-256: cipher version 1 with random IV and **no padding**: `0x01 ‖ IV ‖ C ‖ TAG`.

Unwrapping a key determines its length from the plaintext length (16 → AES-128, 32 → AES-256) unless the context requires a specific length.

Private keys and other non-AES secrets are encrypted ("encrypt bytes") with cipher version 1 **with** PKCS#7 padding under the wrapping key.

Wherever a wrapped key is stored, the protocol also stores the **version of the wrapping key** in an adjacent "… key version" attribute.

### 7.5 Attribute Encryption Schemes and Sub-Key Derivation

#### 7.5.1 Scheme Selection

Two schemes exist for encrypting attributes of persistent instances:

* **AES-CBC scheme** (legacy default): attribute values are encrypted with cipher version 1 using the instance's session key.
* **AEAD scheme**: attribute values are encrypted with cipher version 2 (instance key) or 3 (session key).

A client MUST use the AEAD scheme for new writes once the server lists rollout type `5` (Appendix A.17) in `GET /rest/sys/rolloutservice`; otherwise it MUST use the AES-CBC scheme. Clients MUST be able to decrypt all versions 0–3 regardless.

#### 7.5.2 Key-Derivation Context

For AEAD, sub-keys are bound to the instance type:

```
KDC = <namespace> "/" decimal(canonical-type-id)
```

with the canonicalisation: in namespace `{M}`, type **1290** (*mail details draft*) is replaced by **1298** (*mail details blob*). For transfer aggregates the *target type ID* is used (§7.6.3).

#### 7.5.3 Instance Keys (cipher version 2)

```
IK          = BLAKE3-derive-key( context = "GK and nonce instanceKey" ‖ 0x1F,
                                 material = GK_v ‖ nonce, out = 32 )
(Kenc‖Kauth) = BLAKE3-derive-key( context = "IK instanceInstanceKey" ‖ 0x1F ‖ KDC,
                                 material = IK, out = 64 )
```

where `GK_v` is the raw owner-group key of version *v* (16 or 32 bytes), `nonce` is the instance's 32-byte KDF nonce, and `0x1F` is the ASCII unit-separator character embedded in the context string. The instance key inherits version *v*; the ciphertext header carries *v*.

The instance key itself (rather than the group key) MAY be shared with non-members via permissions (§7.7.5).

##### 7.5.3.1 Nonce Assignment on Create

When creating an instance under the AEAD scheme, the client generates a fresh 32-byte nonce, sets the instance's KDF nonce attribute and uses the *current* owner group key.

##### 7.5.3.2 Nonce Assignment for Existing Instances

To update an instance that has no nonce, the client calls `POST /rest/sys/updatekdfnonceservice` with an *instance KDF nonce* aggregate (sys#2746): proposed nonce [2751], type info (namespace and type ID), list ID [2749], and either generated element ID [2750] or custom element ID [2832]. The response [2757] contains the nonce the server has stored (which MAY differ if another client won the race); the client MUST use the returned nonce.

#### 7.5.4 Session-Key AEAD (cipher version 3)

```
(Kenc‖Kauth) = BLAKE3-derive-key( context = "SK instanceSessionKey" ‖ 0x1F ‖ KDC,
                                 material = SK, out = 64 )
```

#### 7.5.5 Which Key Encrypts What

| Situation | Key |
|---|---|
| Instance created by owner, AES-CBC scheme | random session key, wrapped by owner group key (v1 values) |
| Instance created by owner, AEAD scheme | instance key from owner group key + nonce (v2 values) |
| Instance whose session key must be shared with other parties (mails, files, drafts, imports, alarms, shared data), when the values are written **through a service** (draft, import, alarm, drive services) | session key (v1 or v3 values) |
| **Any** persistent instance updated by PATCH (§5.4), including mails | AES-CBC scheme: session key (v1); AEAD scheme: instance key (v2) |
| Service DTO in session-key mode | session key wrapped by owner group key (v1 or v3) |
| Service DTO in instance-key mode | instance key (v2) |

**Mail-related writes under the AEAD scheme:**

| Write | Path | Cipher version |
|---|---|---|
| Create/update draft content (subject, body, recipients, attachments) | `draftservice` POST/PUT (§11.7) | 3 (session key) |
| Change a received or sent mail's mutable encrypted fields: reply type [466] (set after replying/forwarding), list-unsubscribe [866] (cleared after a client-side unsubscribe) | PATCH `/rest/{M}/mail/{listId}/{id}` | 2 (instance key) |
| Read/unread, move, labels, delete | services (§11.6) | no encrypted values |
| Imported mails | `importmailservice` (§12.5) | 2 (instance-key mode) |
| Encryption auth status, key verification state | `updatesessionkeysservice` (§7.7.2) | 1 (`v1(mailSK, …)`) |

Decryption selects the key purely from the ciphertext version: v0/v1/v3 require the session key; v2 requires either the instance key (if provided by a permission) or the owner group key of the indicated version plus the instance's KDF nonce.

### 7.6 Associated Data for AEAD

#### 7.6.1 Value Path

Every encrypted value is bound to its location:

```
AD = UTF8( domain ‖ path )
domain = "attributeEncIK" ‖ 0x1F     (cipher version 2)
       | "attributeEncSK" ‖ 0x1F     (cipher version 3)
path   = *( assoc-id "/" aggregate-id "/" ) attr-id
```

Examples: a top-level attribute 105 → path `"105"`; attribute 1275 of aggregate `aBcD12` inside association 1288 inside aggregate `xYz9` inside association 1305 → `"1305/xYz9/1288/aBcD12/1275"`.

Canonicalisation in namespace `{M}`: a path that begins with `"1297/"` (details of *mail details draft*) is rewritten to begin with `"1305/"` (details of *mail details blob*).

#### 7.6.2 Instance-Level Context

The KDC (§7.5.2) is part of the sub-key derivation, not of AD. Together, KDC and AD bind each ciphertext to (namespace, type, attribute path).

#### 7.6.3 Transfer Aggregates

A transfer aggregate (Appendix C, "Transfer aggregate for …") inside a DTO is encrypted as an *instance of its target type*:

* Its own owner-encrypted session key, owner key version and KDF nonce attributes determine the keys.
* The KDC uses the **target type ID**.
* Paths are computed from the transfer aggregate as root (the DTO's outer path is **cut off**), and every attribute or association ID in the path is replaced by its **maps-to** identifier (Appendix C "Maps to") — i.e. the identifier the value will have in the persisted target instance.

This allows the server to persist the ciphertext unchanged.

### 7.7 Session-Key Resolution (Reading)

To decrypt an instance, a client obtains its session key (for v1/v3 values) or instance key / group key (for v2 values) as follows, in order:

#### 7.7.1 Owner-Encrypted Session Key

If the instance has an owner-encrypted session key and the user is a member of the owner group: unwrap with the owner group key of the instance's owner key version (default 0).

#### 7.7.2 Bucket Key

If the instance carries a *bucket key* aggregate (sys#2043) — typically freshly received mails — the bucket key is decrypted first, then the session key of every instance listed in it:

1. **Public-key encrypted** (bucket key has key group [2047] and public encrypted bucket key [2045]): load the key group's key pair of *recipient key version* [2252] (§7.2.4) and decrypt with the protocol named by *protocol version* [2158] (§7.8). For hybrid PQ (protocol 2) this also yields the sender's identity public key for authentication (§7.8.6).
2. **Group-key encrypted** (group encrypted bucket key [2046]): unwrap with the group key of *recipient key version* of the key group (if present) or of the instance's owner group. If the user is not a member of the key group (internal user reading a reply from an external user), walk the admin chain: internal user group key → (admin-encrypted) external user group key → (admin-encrypted) external mail group key → bucket key, resolving versions at each step. Authentication status is "AES, no authentication".
3. For each *instance session key* aggregate (sys#2037) in the bucket key: unwrap "symmetric encrypted session key" [2042] with the bucket key. The entry whose instance ID equals the instance being read yields its session key.
4. The client re-wraps every recovered session key with the *current* owner group key and sends them via `POST /rest/sys/updatesessionkeysservice` (sys#2049: list of instance session keys with the new wrapped key and key version, plus for the main mail instance the encrypted *encryption auth status* [2159] and optionally *key verification state* [2639], both encrypted as `v1(SK, UTF8(value))`). After the server processes this, the bucket key is removed and instances carry normal owner-encrypted session keys. A **423 Locked** response SHOULD be retried once; other clients will retry later.

#### 7.7.3 Symmetric Permissions

Load the instance's permission list (`GET /rest/sys/permission/{permissions-list-id}?…`). If a permission of type *symmetric* (1) or *public-symmetric* (2) is owned by a group the user belongs to, unwrap its owner-encrypted session key [1003] with that group's key of owner key version [2242].

#### 7.7.4 Public and External Permissions

Otherwise find a permission of type *public* (0) or *external* (5) and the corresponding *bucket permission* (sys#118) of type *public* (2) or *external* (3) with the same owner group:

* **External**: unwrap bucket key from bucket permission's "owner encrypted bucket key" [1001] with its owner group key of version [2248]; legacy: from "symmetric encrypted bucket key" [124] with the user group key of version [2249]. Then unwrap the permission's "bucket encrypted session key" [139].
* **Public**: decrypt bucket permission's "public encrypted bucket key" [125] with the private key of group [128] at version [126] using protocol [2157]; then unwrap [139]. A leader client SHOULD then persist a symmetric shortcut: either set the instance's owner-encrypted session key (via PATCH) or call `POST /rest/sys/updatepermissionkeyservice` with the session key wrapped by the permission owner's current group key.

#### 7.7.5 Instance Keys via Permissions

If the user is **not** a member of the owner group and the type has a "former instance keys" association, a symmetric permission MAY carry "symmetric encrypted instance key" [2879] (wrapped with the permission owner group key of version [2251]) and "instance key version" [2880]. The client unwraps it and, if the ciphertext header requests an older version, walks the former-instance-key list (sys "instance key" records, same chaining as §7.2.4). The instance key is then used directly in §7.5.3 (skipping the group-key step).

Only permissions of type *symmetric* (1) or *public-symmetric* (2) (Appendix A.3) whose owner group the user is a member of are considered; the first such permission is used. An instance key is never read from a *public* (0) permission. If the permission used does not carry both the wrapped instance key and version [2251], no instance key is available this way. If the permission's instance key version is lower than the one requested, decryption fails.

#### 7.7.6 Encrypted Service Responses

If a DTO response carries "owner public encrypted session key" and "public crypto protocol version", decrypt the session key with the *current* key pair of the response's owner group (no sender authentication).

#### 7.7.7 Failure Handling

If a value cannot be decrypted, the client MUST substitute the type default (§4.3) and mark the instance as having decryption errors; such instances MUST NOT be cached as valid.

Legacy fix-up: for "end value" of calendar repeat rules ({M}#926 attr 930) and alarm repeat rules (sys#1557 attr 1561), a decrypted value that is not a number MUST be treated as `null`.

### 7.8 Asymmetric Cryptography

#### 7.8.1 Key Pair Storage

A key pair aggregate (sys#0) contains any of:

| Attr | Content |
|---|---|
| 2 | RSA public key (encoding §7.8.2) |
| 3 | RSA private key, encrypted bytes (v1) under the group key |
| 2144 | X25519 public key (32 bytes) |
| 2145 | X25519 private key (32 bytes, clamped), encrypted bytes under the group key |
| 2146 | ML-KEM-1024 public key (encoding §7.8.3) |
| 2147 | ML-KEM-1024 private key (encoding §7.8.3), encrypted bytes under the group key |
| 2589 | public-key signature (§7.9.2) |

Valid combinations:

* **RSA**: 2 + 3.
* **RSA + X25519**: 2 + 3 + 2144 + 2145 (X25519 used only for sender authentication when sending with the hybrid protocol to a PQ recipient).
* **PQ (hybrid)**: 2144 + 2145 + 2146 + 2147. PQ key pairs MUST be decrypted with an AES-256 group key.

New groups MUST be created with PQ key pairs.

#### 7.8.2 RSA

* Modulus 2048 bits, public exponent 65537.
* **Key encoding** is a concatenation of length-prefixed big integers in **hex text**, then hex-decoded to bytes:
  for each integer *n*: `len4 ‖ hex(n)` where `hex(n)` is lower-case hex with an even number of digits (left-pad one `0` if needed) and `len4` is the **number of hex characters** of `hex(n)` as 4 lower-case hex digits. Public key = `[modulus]`; private key = `[modulus, privateExponent, p, q, dP, dQ, qInv]`. Big integers are two's-complement minimal encodings (so a leading `00` byte may appear for positive values with the top bit set).
* Validation: exactly 1 or 7 integers; modulus bit length 2047 or 2048.
* **Encryption** (OAEP, RFC 8017 with SHA-256/MGF1-SHA-256, empty label) with the following exact block construction (k = 256 bytes): build the data block of length `k − 1`, i.e. *without* the leading zero byte:
  `DB' = 0x00^32 ‖ lHash(32) ‖ 0x00^(k−2·32−2−mLen) ‖ 0x01 ‖ M` where the first 32 bytes are the seed area; mask `DB'[32..]` with `MGF1(seed, len−32)`; set `DB'[0..32) = seed ⊕ MGF1(DB'[32..], 32)`. RSA-encrypt the integer represented by this 255-byte block and left-pad the result to 256 bytes. (This is byte-for-byte compatible with standard RSAES-OAEP-SHA256.)
* Maximum message length 190 bytes; used only to encrypt AES keys.

#### 7.8.3 ML-KEM-1024 Encodings

Wire encodings are lists of length-prefixed byte arrays (each element `uint16be(len) ‖ bytes`, max 65 535 bytes):

* **Public key** = `[ t (1536 bytes), ρ (32 bytes) ]` — the standard encapsulation key `t ‖ ρ` split.
* **Private key** = `[ s (1536), H(ek) (32), z (32), t (1536), ρ (32) ]` — a re-ordering of the standard decapsulation key `s ‖ t ‖ ρ ‖ H(ek) ‖ z`.

#### 7.8.4 X25519

Private keys MUST be generated as 32 random bytes and **clamped before storage** (clear bits 0–2 of byte 0; clear bit 7 and set bit 6 of byte 31). A shared secret of all zero bytes MUST be rejected.

#### 7.8.5 Hybrid Post-Quantum Key Encapsulation (protocol version 2)

Encrypt a symmetric key `B` (typically a 32-byte bucket key) from sender *S* to recipient *R*:

Inputs: sender identity X25519 key pair `(s, S_pub)` (from the sender group's current key pair; RSA+X25519 groups use their X25519 part), recipient PQ public keys `(R_x, R_kem)`.

1. Generate ephemeral X25519 key pair `(e, E_pub)`.
2. `ss_eph = X25519(e, R_x)`; `ss_auth = X25519(s, R_x)`.
3. `(ct_kem, ss_kem) = ML-KEM-1024.Encaps(R_kem)`.
4. `ctx = S_pub ‖ E_pub ‖ R_x ‖ enc(R_kem) ‖ ct_kem ‖ uint8(2)` where `enc(R_kem)` is the public-key encoding of §7.8.3.
5. `KEK = HKDF-SHA256(salt = ctx, IKM = ss_eph ‖ ss_auth ‖ ss_kem, info = "kek", L = 32)`.
6. `W = v1-encrypt-bytes(KEK, B)` (cipher version 1, PKCS#7, random IV).
7. Message = `[ S_pub, E_pub, ct_kem, W ]` encoded as length-prefixed byte arrays (§7.8.3 framing).

Decryption: parse the 4 arrays; compute `ss_eph = X25519(r, E_pub)`, `ss_auth = X25519(r, S_pub)`, `ss_kem = Decaps(r_kem, ct_kem)`; re-derive KEK using the recipient's own public keys in `ctx`; decrypt `W`. The recipient learns `S_pub` for authentication (§7.8.6).

The *sender key version* (version of the sender's key pair) MUST be transmitted alongside (e.g. "sender key version" fields).

#### 7.8.6 Sender Authentication and Encryption-Auth Status

For mails received with a bucket key, the recipient computes an *encryption authentication status* (Appendix A.13) and stores it encrypted with the mail session key in the mail's "encryption auth status" [1346] via the update-session-keys service (§7.7.2):

* Protocol 2 (hybrid): fetch the sender's public key for the sender address and the transmitted sender key version (`GET /rest/sys/publickeyservice`, identifier type *mail address*); for **confidential** mails the identifier is the sender address, otherwise the *system sender address* (deployment constant). If the X25519 public key in that record equals `S_pub` → **1 succeeded**; else → **2 failed**. A 404 also yields **2 failed**. Temporary (network) errors MUST NOT be persisted; retry later.
  The client additionally stores a *presentable key-verification state* (Appendix A.14) if the key had been manually verified (§7.9.3).
* Protocol 0 (RSA): **0 RSA, no authentication**. Exception: if the recipient group's **current** key pair (§7.8.1) is a PQ key pair → **5 RSA despite PQ keys available**, *unless this client itself rotated that group's key during the current login session*. A mail encrypted to the old RSA key just before such a rotation is legitimate. This status is computed entirely by the receiving client; the server is not involved. A client that does not track its own rotations MAY omit the exception, at the cost of a rare false warning right after a rotation.
* Group-key encrypted bucket key: **3 AES, no authentication**.
* For mails the user sent with protocol 2 to only internal PQ recipients, the sender writes **4 sender** (encrypted with the mail session key) in the send request (§11.9).

#### 7.8.7 Public Key Retrieval

`GET /rest/sys/publickeyservice` with *public key get in* (sys#409): identifier [411], identifier type [2468] (Appendix A.15), optional version [2244]. Response (sys#412): RSA [414], X25519 [2148], ML-KEM [2149] public keys, version [415] and optional signature [2611]. Without a version, the current key is returned. A 404 means "no such internal recipient". A 429 during recipient resolution means "cannot resolve now".

### 7.9 Identity Keys, Signatures and Key Verification

#### 7.9.1 Identity Key Pairs

User groups and shared mailbox groups have an Ed25519 *identity key pair* (sys#2575): identity key version [2577], public key [2579], private key [2580] encrypted bytes (v1) under the key of the *encrypting group* at version [2578] — for user groups the user group itself; for shared mailboxes the mailbox's admin group — and a *public key MAC* [2581] (§7.9.4) authenticating the public key.

Creation is triggered by rollouts `0` (user) and `1` (shared mailbox). Upload: `POST /rest/sys/identitykeyservice` (sys IdentityKeyPostIn). Lookup: `GET /rest/sys/identitykeyservice` with identifier, identifier type and optional version → public identity key and version.

#### 7.9.2 Public-Key Signatures

A public-key signature aggregate (sys#2582): signature bytes [2584], signing (identity) key version [2585], signature type [2586] (Appendix A.16), signed public key version [2587]. The signed message is:

```
M = [ uint8(signature-type), uint8(key-pair-version), first, second ]   (length-prefixed byte arrays, §7.8.3)
  type 1 (PQ):            first = X25519 public key,  second = enc(ML-KEM public key)
  type 0 (RSA+X25519):    first = X25519 public key,  second = enc(RSA public key)
  type 2 (former RSA):    first = empty,              second = enc(RSA public key)
signature = Ed25519.Sign(identity-private-key, M)
```

Key pair versions and signature types MUST fit in one byte.

#### 7.9.3 Key Verification

Clients maintain a **local trust database** that maps a mail address to (identity public key, identity key version, source of trust). The source of trust is *manual* (the user verified a fingerprint) or *trust-on-first-use* (TOFU). The database never leaves the device. Clients that cannot keep one report "not supported" (Appendix A.14) and skip the checks below.

**Looking up an identity key** for a mail address:

1. The system sender address has no identity key; treat it as "none" without a request.
2. If the trust database has an entry for the address, use it.
3. Otherwise `GET /rest/sys/identitykeyservice` with `_body` = (sys#2590): identifier type `0` (mail address), the address, and version null. 404 means none. On success, store the key with source TOFU and use it.

**Verifying a recipient's public encryption key** (sys#412, possibly carrying a signature [2611]):

| Situation | Result |
|---|---|
| Identifier is not a mail address | not supported, accept the key |
| No identity key known, key **unsigned** | "no entry", accept |
| No identity key known, key **signed** | **mismatch** |
| Identity key known, key **unsigned** | **mismatch** |
| Identity key known, signature (§7.9.2) valid | "verified manual" or "verified TOFU", per the entry's source |
| Identity key known, signature invalid | **mismatch** |

A mismatch MUST block sending to that recipient (the send fails, listing the affected addresses; §11.8) and MUST block sharing invitations to them.

**Fingerprint.**

```
fingerprint = lower-case-hex( SHA256( uint8(identityKeyVersion) ‖ uint8(keyType) ‖ publicKey(32 bytes) ) )
```

`keyType` is `0` (Ed25519). The result is 64 hexadecimal characters. Clients display it in groups of 4 characters, 8 groups per line, together with the key version.

**A user's own fingerprint** is computed from the identity key pair on their own group record (§7.9.1). Before use, the client verifies that key's MAC [2581] with purpose *public identity key* (§7.9.4), using the group key of the MAC's tagging key version.

**QR code.** The QR code encodes the UTF-8 JSON text

```json
{"mailAddress":"<own address>","fingerprint":"<64 lower-case hex chars>"}
```

The scanning client:

1. Parses the JSON. If either field is missing, or the address is not a valid address after trimming and lower-casing, the result is *malformed* (Appendix A.14, QR result 1).
2. Looks up the identity key for that address as above. If there is none, the result is *address not found* (QR result 2).
3. Compares the scanned fingerprint with the computed one as an exact string. If they are equal, the result is *OK* (QR result 0) and the entry is stored with source **manual**. Otherwise the result is *fingerprint mismatch* (QR result 3).

**Manual text comparison.** The user compares the displayed fingerprint out of band and confirms; the client then stores the entry with source manual. Users MAY remove an entry ("untrust"). If a mismatch was reported for an address, the user MAY accept the new key, which replaces the entry.

#### 7.9.4 Key MACs

Several protocol fields carry a *key MAC* aggregate (sys#2477): tagged key version [2480], tag [2481], tagging group [2479], tagging key version [2527]. The tag is `HMAC-SHA256(Kauth, data)` with

```
Kauth = HKDF-SHA256( salt = SHA256(UTF8(salt-string)), IKM = trusted-key, info = UTF8(domain), L = 32 )
```

| Purpose | Trusted key | Domain | Salt string (placeholders in angle brackets) | Data |
|---|---|---|---|---|
| New user group key (rotation by non-admin user) | current user group key | `newUserGroupKeyAuthKeyForRotationAsNonAdminUser` | `adminGroup: <admin-group-id>, userGroup: <user-group-id>, currentUserGroupKeyVersion: <c>, newAdminGroupKeyVersion: <a>, newUserGroupKeyVersion: <n>` | raw new user group key |
| New admin public key (to users) | receiving user's user group key | `newAdminPubKeyAuthKeyForUserGroupKeyRotation` | `adminGroup: <a>, userGroup: <u>, currentUserGroupKeyVersion: <c>, newAdminGroupKeyVersion: <n>` | `X25519 pub ‖ raw ML-KEM pub (t‖ρ)` |
| Admin distribution public key (multi-admin) | current admin group key | `adminGroupDistKeyPairAuthKeyForMultiAdminRotation` | `adminGroup: <a>, userGroup: <u>, currentUserGroupKeyVersion: <c>, currentAdminGroupKeyVersion: <ca>` | `X25519 pub ‖ raw ML-KEM pub` |
| New admin symmetric key (multi-admin) | receiving user's user group key | `newAdminSymKeyAuthKeyForMultiAdminRotationAsUser` | `adminGroup: <a>, userGroup: <u>, currentUserGroupKeyVersion: <c>, newAdminGroupKeyVersion: <n>` | raw new admin group key |
| Public identity key | user group key or mail group key | `publicIdentityKey` | `groupId: <g>, groupKeyVersion: <v>, publicIdentityKeyVersion: <i>` | identity public key bytes |

**User distribution key.** Used to hand a newly rotated user group key to the user's other clients/sessions, which only know the password:

```
Kdist = HKDF-SHA256( salt = SHA256(UTF8("userGroup: <user-group-id>, newUserGroupKeyVersion: <c+1>")),
                     IKM = passphrase key, info = "versionedUserGroupKeyDistributionKey", L = 32 )
```

(The unversioned predecessor used domain `userGroupKeyDistributionKey`.) Other registered HKDF domains: `adminGroupDistributionKeyPairEncryptionKey`, `driveFileShareKey`, `driveFileSharePassword`.

### 7.10 Key Rotation

Key rotation replaces a group's symmetric key (and its key pair, if it has one) with a fresh AES-256 key of version *c+1*. The server decides *when* a rotation happens and records it. The client performs it, because only clients hold the keys. This section specifies every payload. Field numbers refer to Appendix C (`sys` namespace unless stated otherwise).

Notation: `GK_c` is a group's current key (version *c*), `GK'` the new key (version *c+1*), `UGK` the user group key, `AGK` the admin group key, `PK` the passphrase key. `K(X)` is key wrapping (§7.4). `v1(K, b)` is cipher-version-1 encryption of bytes with PKCS#7 padding. "Versioned wrap" means the wrapped key is sent together with the wrapping key's version.

#### 7.10.1 Pending Rotations and Triggers

* Pending rotations are *key rotation* records (sys#2283) in the list referenced by the user group root's "key rotations" [2294] (`GET /rest/sys/usergrouproot/{user-group-id}`, then range-read `/rest/sys/keyrotation/{list-id}`).
* A record's **element ID is the ID of the group to rotate**. Its fields: target key version [2289], rotation type [2290] (Appendix A.18), and depending on the type, an admin public-key MAC [2482], a distribution-encrypted admin key [2528] with its MAC [2529], and an admin distribution key pair [2530].
* Rotations are processed when `GET /rest/sys/rolloutservice` lists rollout `2` (admin or user group) or `3` (all other groups), after the event channel has synchronised.

Preconditions. If any of these fail, skip the rotation and leave the record pending:

| Condition | Applies to |
|---|---|
| Not a temporary session, not an external user, not an administration-only console | all |
| Password-derived key is available, i.e. the rollout runs during a login with a password, and its KDF is Argon2id (256-bit key) | admin and user group rotations (types 0, 1, 5, 6) |
| Current `UGK` is AES-256 | user-area groups (type 3) |
| User is a member of the admin group, and `UGK` and `AGK` are both AES-256 | team and customer groups (types 2, 4) |

The group types, member lists and the records named here are all the server's. A client MUST leave every rotation pending where its memberships list no mail group (every account has one), list one group or one group key under two types, or list a group under another type than the client knew it by. The client MUST keep, with the account, the type each group was first listed as and its first admin and mail groups, never changing them on the server's word; while it lists an admin group other than the kept one, or no longer lists the kept mail group as a mail group, every rotation stays pending. The first listing is taken as it is. It MUST take an admin rotation (types 1, 5, 6) only for the admin group it is a member of.

**Processing order:**

1. If there is a rotation of type 1, 5, 6 or 0, take the first such record and perform §7.10.4, §7.10.5 or §7.10.3 respectively. Each sends its own request.
2. Prepare every type 2 and type 4 rotation (§7.10.6) and every type 3 rotation (§7.10.7). Send them together as **one** `POST /rest/sys/groupkeyrotationservice` request (sys#2338) whose list [2340] contains one *group key rotation data* element per group.
3. Afterwards:
   * reload the user record, unless the user group itself was rotated in step 1;
   * if the customer group was rotated, run instance-key sharing with type 7;
   * if the user's internal mail group was rotated, run instance-key sharing with type 8 (§7.10.9);
   * re-send any prepared group invitations (§7.10.7).
4. A `423 Locked` or `401` response aborts the attempt silently. The rotation is retried at a later login.

#### 7.10.2 Common Building Blocks

**New key material for a group G** (current version *c*):

* `GK' ← random AES-256`, version *c+1*.
* If G currently has a key pair (group attr [13] is set), generate a new **PQ key pair** (§7.8.1) and encrypt its private keys with `GK'`. RSA key pairs are never regenerated.
* If G has an identity key pair (§7.9.1), sign the new public key (§7.9.2) with signed version *c+1* and attach the signature to the key pair [2589].

**Group key rotation data** (sys#2328), used for every group other than the user group:

| Field | Value |
|---|---|
| group [2336] | ID of G |
| group key version [2332] | *c+1* |
| group encrypted previous group key [2333] | `GK'(GK_c)` (§7.4). The server stores it as the former-key record for version *c* (§7.2.4). |
| admin group encrypted group key [2334], admin group key version [2335] | `AGK(GK')` and the AGK version, if G is administered by key (G has attr [11] or [2475]); otherwise null |
| key pair [2337] | the new encrypted PQ key pair, or null |
| group membership update data [2432] | list of (user [2429], user-encrypted group key [2430] = `UGK_user(GK')`, user key version [2431]) |
| group key updates for members [2397] | asymmetric updates (§7.10.7), otherwise empty |

**User group key rotation data** (sys#2352), for the user group (new version *n = c+1*):

| Field | Value |
|---|---|
| group [2361] | user group ID |
| user group key version [2356] | *n* |
| user group encrypted previous group key [2357] | `UGK'(UGK_c)` |
| passphrase encrypted user group key [2354] | `PK(UGK')` |
| distribution key encrypted user group key [2355] | `Kdist(UGK')`, where `Kdist` is the user distribution key for version *n* (§7.9.4) |
| auth verifier [2362] | `SHA256(PK)`, unchanged. It proves knowledge of the password. |
| key pair [2358] | new PQ key pair encrypted with `UGK'`, signed if the user has an identity key |
| recovery code data [2363] | if the user has a recovery code: §7.10.8; otherwise null |
| admin group encrypted user group key [2359], user group encrypted admin group key [2550], public-admin encrypted user group key [2470], admin group key version [2360] | depend on the rotation type (below) |

#### 7.10.3 User Group Key Rotation (type 0)

Performed by the user for their own user group. The admin group *A* is the user group's admin [224]. Build the user group key rotation data and choose one of the two variants below, then send `POST /rest/sys/usergroupkeyrotationservice` (sys#2471) containing it [2473]. On success, `UGK'` becomes the current user group key.

**Variant "as user"** (the record has **no** distribution-encrypted admin key):

1. Read the record's admin public-key MAC [2482] (sys#2477). Its *tagging key version* MUST equal the current UGK version. Otherwise fail.
2. `GET /rest/sys/publickeyservice` with identifier = *A*, identifier type `1` (group ID). The returned version MUST equal the MAC's *tagged key version*, and the key MUST be PQ.
3. Verify the MAC with purpose *new admin public key* (§7.9.4): trusted key = current UGK; binding = (A, user group, current UGK version, admin public key version); data = `X25519 pub ‖ raw ML-KEM pub`. On mismatch, abort.
4. Encrypt `UGK'` to A's public key with the hybrid protocol (§7.8.5), using as **sender** the X25519 key pair of the *new* user key pair (sender key version *n*).
5. Compute a MAC with purpose *new user group key*: trusted key = current UGK; binding = (A, user group, current UGK version *c*, A's public key version, *n*); data = raw `UGK'`.
6. Set public-admin encrypted user group key [2470] to a *public encrypted key data* (sys#2384):
   * recipient identifier = A, recipient identifier type `1`, recipient key version = A's key version;
   * public encrypted symmetric key = the hybrid ciphertext; protocol version `2`;
   * sender identifier = user group ID, sender identifier type `1`, sender key version *n*;
   * symmetric key MAC = (tagging group = user group, tag, tagged key version *n*, tagging key version *c*).
7. Admin group key version [2360] = A's public key version. Fields [2359] and [2550] are null.

**Variant "as admin"** (the record has a distribution-encrypted admin key [2528] and an admin distribution key pair [2530]). This is the second half of a multi-admin rotation (§7.10.5):

1. Derive the distribution-key-pair key with `HKDF-SHA256(salt = SHA256(UTF8(s)), IKM = PK, info = "adminGroupDistributionKeyPairEncryptionKey", L = 32)`, where `s = "adminGroup: <A>, userGroup: <U>, currentUserGroupKeyVersion: <c>, currentAdminGroupKeyVersion: <a>"`. Here *a* is the AGK version from the user's membership, which has not yet been rotated.
2. Decrypt the distribution key pair with that key.
3. Decrypt the new AGK from the public encrypted key data [2528] with the distribution key pair, then authenticate the sender. Look up the sender's public key by the sender identifier and type given in the data, at the sender key version; its X25519 key MUST equal the sender identity key from the message (§7.8.6). Otherwise abort.
4. Verify the MAC [2528]→symmetric key MAC with purpose *new admin symmetric key*: trusted key = own current UGK; binding = (A, own user group, own current UGK version, new AGK version = the MAC's tagged key version); data = raw new AGK.
5. Set [2359] = `AGK'(UGK')`, [2550] = `UGK'(AGK')`, [2360] = new AGK version. Field [2470] is null.

#### 7.10.4 Admin Group Rotation, Single Admin (types 1 and 5)

Rotates both the admin group *A* and the rotating admin's user group *U* in one request: `POST /rest/sys/admingroupkeyrotationservice` with *admin group key rotation post in* (sys#2364).

1. Generate new material for A (`AGK'`, version *a+1*, new PQ key pair) and for U (`UGK'`, version *n*, new PQ key pair).
2. **Admin group key data** [2366]: group key rotation data for A where:
   * the admin-encrypted group key is `AGK'(AGK')` with admin group key version *a+1*, because the admin group administers itself;
   * the previous key field is `AGK'(AGK_a)`;
   * there is exactly one membership update for the rotating user: `UGK'(AGK')` with user key version *n*;
   * member key updates are empty.
3. **User group key data** [2367]: user group key rotation data for U with [2359] = `AGK'(UGK')`, [2360] = *a+1*, and [2470] = [2550] = null.
4. **Admin public-key MAC list** [2483]. For every *other* user of the customer, enumerated via the customer's user group-info list:
   * obtain that user's current UGK through the admin-encrypted key (§7.2.3);
   * compute a MAC with purpose *new admin public key*: trusted key = that user's UGK; binding = (A, that user's group, that user's UGK version, *a+1*); data = `X25519 pub ‖ raw ML-KEM pub` of A's new key pair;
   * emit a key MAC with tagging group = that user's group, tagged key version *a+1*, tagging key version = that user's UGK version.

   The server attaches each MAC to a type-0 rotation record for that user, who then performs §7.10.3 "as user".
5. Distribution [2535]: empty.

On success, `UGK'` becomes the current user group key.

#### 7.10.5 Admin Group Rotation, Multiple Admins (type 6)

When the admin group has several members, the new AGK is distributed through per-admin **distribution key pairs**. Each admin calls `GET /rest/sys/admingroupkeyrotationservice` → (sys#2546): user groups still missing distribution keys [2548], and the distribution keys already published [2549] (each sys#2540: user group, X25519 public key, ML-KEM public key in the encoding of §7.8.3, and a key MAC). The admin then acts as follows:

| Situation | Action |
|---|---|
| No admin is missing a key, or only this admin is | **Perform** the rotation |
| Others are missing keys, and this admin has published one | **Wait** |
| This admin has not published a key, and at least one other admin is also missing one | **Create** a distribution key pair |

**Create:**

1. Derive the distribution-key-pair key as in §7.10.3 step 1, using the current AGK and UGK versions.
2. Generate a PQ key pair and encrypt its private keys with that key.
3. Compute a MAC with purpose *admin distribution public key*: trusted key = current AGK; binding = (A, own user group, current UGK version, current AGK version); data = `X25519 pub ‖ raw ML-KEM pub`.
4. `PUT /rest/sys/admingroupkeyrotationservice` (sys#2536) with key pair [2539] and key MAC [2538]: tagging group A, tagged key version `"0"` (distribution keys are unversioned), tagging key version = current AGK version.

**Perform:**

1. Build the request exactly as in §7.10.4.
2. For every published distribution key belonging to *another* admin:
   1. Obtain that admin's current UGK through the admin-encrypted key.
   2. Verify their distribution key MAC (purpose *admin distribution public key*): trusted key = current AGK; binding = (A, their user group, their UGK version, current AGK version). Abort on mismatch.
   3. Encrypt `AGK'` with the hybrid protocol to their distribution public key (treated as version 0). As sender, use the X25519 key pair of **the rotating admin's new user key pair** (version *n*).
   4. Compute a MAC with purpose *new admin symmetric key*: trusted key = **their** current UGK; binding = (A, their user group, *receiving-user key version*, *a+1*); data = raw `AGK'`.
   5. Append an *admin group key distribution element* (sys#2531) to [2535]: their user group [2533] and a public encrypted key data [2534] with:
      * recipient identifier type `1`, recipient identifier = a placeholder (the reference client sends the literal string `dummy`), recipient key version `"0"`;
      * protocol `2`;
      * sender identifier = own user group, sender identifier type `1`, sender key version *n*;
      * symmetric key MAC = (tagging group A, tagged key version *a+1*, tagging key version = current AGK version, tag).
3. `POST /rest/sys/admingroupkeyrotationservice`. The server then gives every other admin a type-0 rotation carrying their distribution element and distribution key pair, which they process with §7.10.3 "as admin".

> **Interoperability note (the "receiving-user key version" in step 2.4).** The two sides of the reference client disagree. As **receiver** it verifies with *its own* current UGK version (§7.10.3 "as admin", step 4). As **sender** it puts the **rotating** admin's current UGK version into the binding, although the MAC key itself is the receiving admin's UGK. They agree only when both admins' user group keys have the same version. A new sender MUST use the **receiving** admin's UGK version: reference receivers always accept that. A new receiver will see reference senders fail whenever the versions differ. It MAY then verify once more with the rotating admin's version, which is the sender key version *n* minus 1. The MAC key is unchanged, so this does not weaken the check.

#### 7.10.6 Team and Customer Groups (types 2 and 4)

Performed by an administrator, who need not be a member of the group. The new key MUST only go under keys that open with the administrator's own admin group key: a group whose record names another admin group, or a member whose user group the administrator is a member of or which another group administers, leaves the rotation pending.

1. Current key: from the admin's own membership if present; otherwise via the group's admin-encrypted key at the group's current version.
2. Build the group key rotation data (§7.10.2) with:
   * admin-encrypted group key = `AGK_current(GK')`, if the group is administered by key;
   * one membership update for the admin, if they are a member: `UGK(GK')` with the admin's UGK version;
   * one membership update for **every other member** (members via the group's member list [229], sys#216). Obtain each member's UGK through the admin-encrypted key, at the version recorded in that member's user record (user-group membership, group key version [2246]), and send `UGK_member(GK')` with that version;
   * member key updates empty.

#### 7.10.7 User-Area Groups (type 3: calendars, templates, contact lists, mail groups)

Performed by a member of the group. No admin copy is produced: [2334] and [2335] are null.

1. Group key rotation data with `GK'(GK_c)`, a new key pair if applicable, and one membership update for the rotating user: `UGK(GK')`.
2. **Asymmetric updates for the other members** [2397]. For each other member:
   1. Load the member's user group info. If it is marked deleted, remove the member (`DELETE /rest/sys/membershipservice`) and skip them.
   2. Generate a random bucket key `BK` and session key `SK`.
   3. Emit a *group key update data* (sys#2391):
      * session-key encrypted group key [2394] = `v1(SK, raw GK')`;
      * its version [2393] = *c+1*;
      * bucket-key encrypted session key [2395] = `BK(SK)`;
      * public encrypted bucket key data [2396] = `BK` encrypted to the member's **mail address** public key (identifier type `0`), with the rotating user's user group as sender, exactly as for mail (§11.9).
   4. The member list and the pending invitations are the server's. A client MUST NOT give the new key to an address the user never named (invited or looked up there, or a kept identity key), and MUST NOT give it to anyone for a group that is not a calendar, template or contact list group: it leaves the rotation pending.
5. If a member's key cannot be resolved (not found or key-verification mismatch), remove that member and rebuild the list without them.
3. **Pending invitations.** For each sent invitation of the group ([228], sys#195), grouped by capability, prepare a new group invitation (§14.5) using `GK'`. Invitees that cannot be resolved are dropped. These invitations are sent *after* the rotation request has succeeded.

**Receiving an asymmetric update.** The server creates a *group key update* record (sys#2369) in the member's user group root list [2383]. Its element ID is the group ID, it carries a bucket key [2379], an encrypted group key [2377] and a version [2378]. The member:

1. Decrypts the record through its bucket key (§7.7.2); the decrypted value of [2377] is the raw `GK'`. Anyone can write such a record, so the member MUST take `GK'` only if its former keys (§7.2.4) lead down to the group key the member holds.
2. Sends `PUT /rest/sys/membershipservice` (sys#2404) with a list of *group membership key data* (sys#2398): group [2400], `UGK_current(GK')` [2403], group key version [2401], symmetric key version [2402] = current UGK version.

This is done on each CREATE event for that type, and when rollout `4` is listed (processing all pending records).

#### 7.10.8 Recovery Code Re-Encryption

If the user has a recovery code, a user group rotation re-wraps the **same** recovery code `R` under the new user key:

1. Obtain `R`: `GET /rest/sys/recovercode/{id}` with header `authVerifier: B64URL(SHA256(PK))`, then unwrap `R` from [1413] with the UGK of version [2281].
2. Send *recovery code data* (sys#2346):
   * user key version [2348] = *n*;
   * recovery-code encrypted user group key [2349] = `R(UGK')`;
   * user-encrypted recovery code [2350] = `UGK'(R)`;
   * verifier [2351] = `SHA256(R)`.

#### 7.10.9 Instance-Key Sharing

Instances of types that carry a "former instance keys" association (currently group infos) can be read by non-members through permissions holding the **instance key** (§7.7.5). After the owner group rotates, those permissions must receive the new instance key. A client MUST NOT send a permission for any other type, whatever the server lists.

**Finding the instances:**

* after a customer rotation (type 7) or internal-mail-group rotation (type 8), or when rollout `7` lists pending records of those types: `GET /rest/sys/instancekeypermissionservice` with `_body` = (sys#2871) rotation type [2873] and an empty list. The response [2877] lists *instance reference data* (sys#2857: namespace and type ID, list ID, element ID);
* before inviting someone to a shared group (§14.5): send the inviter's and the shared group's group-info references in [2874] with rotation type null. The server returns those that still need migration.

**For each instance**, load it and build *instance key instance data* (sys#2862):

1. Reference [2864] to the instance.
2. Ensure the instance has a KDF nonce (§7.5.3.2). Compute the current instance key `IK_c` per §7.5.3 from `GK_c` of the owner group and the nonce. The owner group key comes from membership or the admin-encrypted key.
3. **Former instance keys** [2865]. Let *m* be the "symmetric key version" of the newest existing former-instance-key record: range-read the instance's former-instance-key list in reverse from the maximum ID with count 1; *m* = 0 if the list is empty. For each `i` from *c−1* down to *m*, emit (sys#2852): instance key version *i*, `IK_{i+1}(IK_i)`, symmetric key version *i+1*. Each `IK_i` is derived from the owner group key of version *i*.
4. **Permissions** [2866]. Load *all* permissions of the instance with query parameter `permissionParentInstanceReference=<namespace>/<type-id>/<list-id>/<element-id>` (omit the list ID for elements). Skip permissions whose instance key version [2880] already equals *c*. The permission's owner group is its owner group attribute, or else the permission's element ID. Obtain that group's current key: via membership or the admin-encrypted key, or, for group infos of external users or mailboxes, via the external-user chain (§11.10). Then emit an *instance key permission data* (sys#2844):
   * **Symmetric**, if the key was obtained: sharing permission [2846]; symmetric encrypted instance key [2849] = `GK_owner(IK_c)` and symmetric key version [2847]; instance key version [2850] = *c*; symmetric encrypted session key [2848] = `GK_owner(SK)` (no version field; same version as [2847]).
   * **Otherwise, skip the permission.** A client MUST NOT encrypt the instance key to the permission owner group's public key instead. The server could add a permission for a group whose key pair it controls and so obtain the instance key. With the symmetric form this is prevented, because the client reaches the owner group's key only through its own chain of symmetric encryptions.

   The public encrypted key data [2851] is therefore always null in new submissions. Earlier clients filled it, with `BK` encrypted to the group's public key, [2849] = `BK(IK_c)`, [2848] = `BK(SK)` and [2847] null. Readers do not take instance keys from public permissions (§7.7.5).

Submit all instances in one `POST /rest/sys/instancekeypermissionservice` (sys#2867) with rotation type [2869] (7, 8, or null).

#### 7.10.10 Propagation to the User's Other Clients

When the user group key changes, through rotation or an admin-initiated rotation, the server maintains a *user group key distribution* element (sys#2320). Its element ID is the user group ID; it holds `Kdist(UGK')` [2326] and version [2327]. Every logged-in client keeps `Kdist` for version *current+1*, derived at login from the passphrase key (§7.9.4). On a CREATE or UPDATE event for this element, the client loads it, unwraps the new UGK and makes it current. If unwrapping fails, ignore it; the next login yields the correct key.

All other group-key changes reach clients as updates of the user record (new membership entries) and of group records. On a version mismatch, clients reload the user and group before retrying (§7.2.4).

#### 7.10.11 Admins Reading a User Key Published Asymmetrically

After a §7.10.3 "as user" rotation, the user group carries a public-admin encrypted group key [2475] instead of a symmetric admin copy. An administrator obtains the user's key as follows:

1. Load the admin group key pair at the data's recipient key version and decrypt. Authenticate the sender: identifier = user group, type `1`, at the sender key version (§7.8.6).
2. Take the key version from the data's symmetric key MAC → tagged key version.
3. Verify that MAC with purpose *new user group key*: binding = (admin group, user group, previous version = MAC's tagging key version, new version, admin key version = data's recipient key version). The trusted key is the **previous** user group key. Obtain it from the former-group-key record of that version (§7.2.4), via either its symmetric admin copy ([2263]/[2265]) or, recursively, its public-admin copy [2476].

The chain MUST end in a symmetric admin copy. Version 0 is always symmetric, so a chain that reaches tagged version 0 asymmetrically is invalid.

### 7.11 Password-Derived Keys and Verifiers

| KDF type (Appendix A.11) | Derivation | Key size |
|---|---|---|
| 0 bcrypt (legacy) | `bcrypt_raw(cost = 8, password = SHA256(UTF8(password)), salt = 16 bytes)` → 24 bytes; key = first 16 bytes | AES-128 |
| 1 Argon2id | `Argon2id(t = 4, m = 32 768 KiB, p = 1, password = UTF8(password), salt = 16 bytes, out = 32)` | AES-256 |

`bcrypt_raw` is the Blowfish-based EksBlowfish computation of the bcrypt specification producing the raw 24-byte ciphertext of "OrpheanBeholderScryDoubt" (the 16-byte salt and the 32-byte prehash are used directly as byte arrays; the cost is 2^8 rounds).

Definitions:

* **auth verifier** `AV = SHA256(raw passphrase key)` (32 bytes). Sent as B64URL where a string is required.
* The server stores `SHA256(AV)` in the user record's "verifier" [91] (clients use this to detect password changes: if `B64(user.verifier) ≠ B64(SHA256(AV))`, the session MUST be considered invalid and deleted).
* Salts are 16 random bytes generated by the client. New passwords MUST use Argon2id.
* A client that logs in with a bcrypt-derived key MUST migrate (§8.8).


---

## 8. Authentication, Sessions and Account Recovery

This protocol does **not** use SRP or any other PAKE. Authentication is based on a client-computed **auth verifier** (§7.11) transmitted over TLS. The server never receives the password or the passphrase key; it receives `AV = SHA256(passphrase-key)` and stores `SHA256(AV)`. Because the passphrase key also unwraps the user group key, the server learning `AV` does not enable decryption.

### 8.1 Salt Retrieval

`GET /rest/sys/saltservice` with `_body` = *salt data* (sys#417): mail address [419] — lower-cased and trimmed.
Response (sys#420): salt [422] (16 bytes) and KDF version [2133] (Appendix A.11).

*(Implementation recommendation for servers: return a deterministic pseudo-salt for unknown addresses to avoid account enumeration.)*

### 8.2 Session Creation

1. Derive the passphrase key with the returned KDF type and salt.
2. `POST /rest/sys/sessionservice` with *create session data* (sys#1211):

| Attr | Field | Value |
|---|---|---|
| 1213 | mail address | lower-cased, trimmed login address (internal users) |
| 1214 | auth verifier | `B64URL(AV)` |
| 1215 | client identifier | free text describing the device/browser |
| 1216 | access key | for **persistent** sessions: a fresh random AES-256 key (raw bytes); else `null` |
| 1217 | auth token | external users only (§8.10) |
| 1417 | recovery code verifier | recovery flows only (§8.9) |
| 1218 | user | external users only: user ID |

3. Response (sys#1219): access token [1221] (B64URL), user ID [1223], and *challenges* [1222].

### 8.3 Access Token and Session Identifier

The access token is opaque to the client except for the derivation of the *session ID*:

```
T          = B64URL-decode(accessToken)
list-id     = B64EXT( T[0..9) )
element-id  = B64URL( SHA256( T[9..] ) )
session-id  = (list-id, element-id)          → resource /rest/sys/session/{list-id}/{element-id}
```

The access token MUST be sent in the `accessToken` header (or query parameter in simple requests, §3.4) on all authenticated requests.

### 8.4 Second-Factor Authentication

If the challenge list is non-empty, the session is *pending*. Each challenge (sys#1187) has a type (Appendix A.9). U2F and WebAuthn challenges carry a *U2F challenge* aggregate (sys#1183): challenge bytes [1185] and the allowed keys [1186] (key handle, application/relying-party ID, second-factor reference). TOTP challenges carry an *OTP challenge* listing eligible second-factor records. The client:

1. Presents the challenges and concurrently **polls** `GET /rest/sys/secondfactorauthservice` with `_body` = (sys#1233) access token [1235]. The server MAY hold the request open until the state changes; the response (sys#1236) "second factor pending" [1238] is `"1"` while still pending, in which case the client repeats the call. On `"0"` the session is active. On connection errors, retry up to 10 times.
2. Completes a factor with `POST /rest/sys/secondfactorauthservice` (sys#541): type [1230], session ID [1232] (as an ID tuple), and one of:
   * TOTP code [1243] (decimal);
   * WebAuthn response [1905]: key handle (credential ID), client data JSON, authenticator data, signature — standard WebAuthn assertion fields, raw bytes;
   * U2F response [1231] (legacy).
   This MAY be sent to a different host if the WebAuthn relying party requires it.
   Alternatively, an already logged-in client of the same user can approve the pending session with the same service (session ID, no factor data).
3. Cancellation: `DELETE /rest/sys/secondfactorauthservice` with (sys#1755) session [1757]. 404/423 SHOULD be ignored.

**TOTP**: RFC 6238 with HMAC-SHA1, 30-second step, 6 digits; secrets are 16 random bytes rendered as lower-case Base32 for enrolment URIs (`otpauth://totp/...?secret=…&period=30&digits=6&algorithm=SHA1`). Verifiers SHOULD accept the previous, current and next step.

### 8.5 Post-Login Initialisation

1. `GET /rest/sys/user/{user-id}` (bypassing any cache). Verify `SHA256(AV) == user.verifier`; otherwise delete the session (§8.7) and fail with "not authenticated".
2. Unwrap the user group key with the passphrase key (§7.2.1).
3. Load the user's group info (`GET /rest/sys/groupinfo/{list-id}/{id}` from the user group membership).
4. Optionally restore the entropy pool from the mail-account properties root instance.
5. `GET /rest/sys/rolloutservice` → list of rollout types to execute (Appendix A.17), and act on them after the event channel is synchronised.
6. Connect the event channel (§9).

### 8.6 Persistent Sessions ("stay logged in")

When an access key was sent at creation, the server stores it in the session record (sys#1191 attr 1202). The client stores locally (encrypted with a device-bound key):

* the access token,
* the password encrypted as `v1(access-key, UTF8(password))`, and/or the passphrase key wrapped with the access key,
* the user ID and login.

**Resume**: `GET /rest/sys/session/{list-id}/{element-id}` with headers `accessToken` and `v` → read access key [1202] (plaintext bytes) and user [1205]; decrypt the stored password/passphrase key; continue with §8.5. Errors 401/440 mean the session is gone and credentials MUST be discarded.

A client with a complete offline cache MAY present cached data before the network login completes ("asynchronous login") and MUST finish §8.5 before writing.

### 8.7 Logout / Session Deletion

`DELETE /rest/sys/session/{list-id}/{element-id}` with headers `accessToken` (the token being deleted) and `v`. Optional query parameter `pushIdentifier=<device push identifier>` asks the server to delete that device's push registration. 401/404 mean the session is already gone.

Administrators MAY close other sessions via `POST /rest/sys/closesessionservice` (access token + session ID).

### 8.8 Password Change and KDF Migration

**Change password** — `POST /rest/sys/changepasswordservice` (sys#534):

| Field | Value |
|---|---|
| verifier [536] | new `AV` (raw 32 bytes) |
| salt [537] | new 16-byte salt |
| password encrypted user group key [538] | `new-PK(current UGK)` |
| old verifier [1240] | current `AV` |
| KDF version [2134] | new KDF type (MUST be Argon2id) |
| user group key version [2408] | current UGK version |
| code [539], recovery code verifier [1418] | `null` (used only for recovery) |

The server closes all other sessions. A persistent session MUST re-encrypt its locally stored password/passphrase key with the session's access key.

**KDF migration** — after a bcrypt login, `POST /rest/sys/changekdfservice` (sys#2198) with the same fields (new salt, new verifier, re-wrapped UGK, old verifier, KDF version 1, UGK version), then reload the user record.

**Admin password reset** for another user: `POST /rest/sys/resetpasswordservice` (sys#584) with new verifier, salt, the user's group key wrapped with the new passphrase key (the admin obtains the user group key via the admin-encrypted key), KDF version, user group key version and the user ID.

**Verifier token**: `POST /rest/sys/verifiertokenservice` with `AV` (raw) returns a short-lived token string that proves recent password entry to other services.

### 8.9 Recovery Code

* A recovery code is a random AES-256 key *R*, shown to the user as 64 hex digits.
* Stored in a *recovery code* element (sys#1407): `UGK(R)` [1413], `R(UGK)` [1414], verifier `SHA256(R)` [1415], user key version [2281]. Created with `POST /rest/sys/recovercode` and header `authVerifier: B64URL(AV)`.
* Reading it back (to display) requires header `authVerifier` on `GET /rest/sys/recovercode/{id}`.

**Password reset with recovery code:**

1. `POST /rest/sys/sessionservice` with mail address and recovery code verifier `B64URL(SHA256(R))` (no auth verifier). Handle second-factor challenges as in §8.4.
2. Load the user (uncached), then `GET /rest/sys/recovercode/{id}` with headers `accessToken` and `recoverCodeVerifier: B64URL(SHA256(R))`.
3. Unwrap the UGK with *R* (a 16-byte value indicates the legacy fixed-IV unauthenticated format §7.3.1).
4. `POST /rest/sys/changepasswordservice` with new salt/verifier/`new-PK(UGK)`, Argon2id, user group key version from the recovery record, recovery code verifier = `SHA256(R)` raw, old verifier `null`.
5. Delete the temporary session.

**Reset second factors**: `DELETE /rest/sys/resetfactorsservice` with mail address, `B64URL(AV)`, `B64URL(SHA256(R))`.

**Take over a deleted address**: `POST /rest/sys/takeoverdeletedaddressservice` with the deleted account's address, its `B64URL(AV)`, optional recovery verifier and the target account address.

**Delete account**: `DELETE /rest/sys/customerservice` (sys#641) with `AV` (raw), reason, optional take-over address and survey data.

### 8.10 External (Password-Protected) Mailboxes

Recipients outside the service can receive encrypted mail through a temporary web mailbox (§11.10). The notification mail contains a link whose fragment is:

```
#mail/<user-id (12 chars, B64EXT)><salt (22 chars, B64URL of 16 bytes)>[<kdf-type (1 char)>]
```

If the KDF character is absent, bcrypt (0) MUST be assumed.

External login:

1. Derive PK from the shared password, the salt and the KDF type.
2. `POST /rest/sys/sessionservice` with user [1218] = user ID, auth verifier `B64URL(AV)`, auth token [1217] = `B64URL(SHA256(salt))`, optional access key.
3. Continue with §8.5. On session resumption, verify that the user's *external auth info* "latest salt hash" equals `SHA256(salt)` from the link; otherwise the link is outdated → error 471.

### 8.11 Account Registration

#### 8.11.1 Anti-Abuse Steps

1. **Signup token.** Each device creates `B64(6 random bytes)` once, persists it, and sends it in every registration request.
2. **Time-lock puzzle.** `GET /rest/sys/timelockcaptchaservice` with `_body` = (sys#2629):
   * the signup token;
   * device info (sys#2641: whether the browser appears to be automated);
   * optionally, the time in milliseconds the device needed to solve a calibration puzzle.

   The response (sys#2632) contains three decimal strings: base *b*, difficulty *d* and modulus *n*. The solution is

   ```
   x = b; repeat d times: x = x² mod n;   solution = decimal(x)
   ```

   (Informative: the reference client calibrates with *d* = 50 000 on a fixed 1024-bit modulus, and runs the puzzle in the background while the user fills in the form.)
3. **Address availability.** `GET /rest/sys/multiplemailaddressavailabilityservice` with (sys#2030): the addresses as string wrappers, and the signup token. The response (sys#2033) has one (address, available) pair per address.
4. **Registration captcha.** `GET /rest/sys/registrationcaptchaservice` with (sys#1479):

   | Field | Value |
   |---|---|
   | mail address | the address being registered |
   | signup token | from step 1 |
   | paid subscription selected | boolean |
   | business use selected | boolean |
   | time-lock challenge solution | from step 2 |
   | language | BCP 47 tag |
   | is automated browser | boolean |
   | campaign token | optional |
   | ad attribution | optional (attribution ID and type; on iOS, the App Store attribution token with type `0`) |

   The response (sys#678) contains a **token** and, if a human check is required, a visual and an audio challenge (sys#2619: challenge bytes and a description).
   * Without challenges, the token is the **auth token**.
   * With challenges, the user reads a clock from an image, or hears a time. The answer is normalised to `HH:MM`, with the hour taken modulo 12 and both parts zero-padded. The client sends `POST /rest/sys/registrationcaptchaservice` with (sys#674): the token and the answer in the field for the visual **or** the audio challenge. A 200 response makes the token the auth token.
   * Errors: **473** wrong answer (get a new captcha); **471** the time-lock solution or token expired (redo step 2); **470** registration refused.
5. The older `/rest/sys/registrationservice` (state, source → auth token) is not used by current clients.

#### 8.11.2 Key Generation

All of the following keys are fresh and at **version 0**:

* AES-256 group keys for the **user** (`UGK`), **admin** (`AGK`), **customer** (`CGK`), **mail** (`MGK`), **contact** (`CoGK`) and **file** (`FGK`) groups.
* One **PQ key pair** each for the user, admin and customer groups (§7.8.1). The mail, contact and file groups get none; the user group's key pair also serves the personal mailbox.
* Random AES-256 session keys for:
  * the user, admin and customer group infos;
  * the mail, contact and file group infos;
  * the accounting info and the customer server properties;
  * the mail-account properties, the mailbox, the contact list and the file system.
* A recovery code `R` (§8.9).
* A 16-byte salt and `PK = Argon2id(password, salt)`.

#### 8.11.3 Customer Account Creation

`POST /rest/{M}/customeraccountservice` with (`{M}`#648):

| Field | Value |
|---|---|
| auth token [650] | from §8.11.1 |
| date [651] | null (test systems only) |
| lang [652] | UI language code |
| code [873] | registration or partner code, or `""` |
| app [1511] | Appendix A.66 |
| user-encrypted admin group key [654] | `UGK(AGK)` |
| user-encrypted account group key [655], account group key version [1421] | empty bytes and `"0"` (reserved) |
| admin-encrypted accounting-info session key [659] | `AGK(accounting-info SK)` |
| system-admin-public-encrypted accounting-info session key [660], system admin public key version [1422], protocol version [1355] | the accounting-info SK, RSA-OAEP-encrypted (§7.8.2) to the system administrator's RSA public key from `GET /rest/sys/systemkeysservice` (sys#301), with protocol `0`. If the system has no RSA key, registration is not possible with this protocol version. |
| admin-encrypted customer-server-properties session key [661] | `AGK(server-properties SK)` |
| user data [653] | *user account user data*, below |
| user group data [656], admin group data [657], customer group data [658] | *internal group data*, below, built from the respective group key, group-info SK and key pair |

**Internal group data** (`{M}`#642) for group *G* with key `GK`:

| Field | Value |
|---|---|
| public ECC key [1342], public ML-KEM key [1344] | G's PQ public keys (encoding §7.8.3) |
| group-encrypted private ECC key [1343], group-encrypted private ML-KEM key [1345] | the private keys, encrypted (v1) with `GK` |
| RSA fields [644], [645] | null |
| admin-encrypted group key [646], admin key version [1415] | `AGK(GK)`. For the admin group itself this is `AGK(AGK)`. |
| owner-encrypted group-info session key [647], owner key version [1416] | `CGK(groupInfoSK)` |
| admin group [874] | null at registration (the server assigns the new admin group) |

**User account user data** (`{M}`#622):

| Field | Value |
|---|---|
| mail address [624] | the address being registered |
| encrypted name [625] | `v1(userGroupInfoSK, UTF8(name))`; the name is `""` at signup |
| salt [626], KDF version [1322] | the salt and `1` (Argon2id) |
| verifier [627] | `AV = SHA256(PK)`, raw |
| password-encrypted user group key [629] | `PK(UGK)` |
| user-encrypted customer / mail / contact / file group keys [630]–[633] | `UGK(CGK)`, `UGK(MGK)`, `UGK(CoGK)`, `UGK(FGK)` |
| user-encrypted entropy [634] | `v1(UGK, 32 random bytes)` |
| user-encrypted mail-account properties session key [635] | wrapped with `UGK` |
| mail-encrypted mailbox session key [636] | `MGK(mailboxSK)` |
| contact-encrypted contact-list session key [637] | `CoGK(contactListSK)` |
| file-encrypted file-system session key [638] | `FGK(fileSystemSK)` |
| customer-encrypted mail / contact / file group-info session keys [639]–[641], customer key version [1426] | each wrapped with `CGK` |
| recovery code [892]–[894] | `UGK(R)`, `R(UGK)` and `SHA256(R)` |

The response has no body.

#### 8.11.4 After Creation

1. Log in (§8.2) with a **temporary** session (no access key).
2. Create the user's **identity key pair** (§8.11.5) for the user group, signing the version-0 user key pair.
3. Show the recovery code (64 hex characters) to the user.
4. For paid plans, continue with §18.2.

#### 8.11.5 Creating an Identity Key Pair

For group *G*, run by a member of G or an administrator:

1. If G already has an identity key pair, stop.
2. Generate an Ed25519 key pair; the identity key version is 0.
3. Let `GK` be G's current key (through membership or the admin-encrypted key). The *encrypting key* is `GK`, except for shared mailboxes created by an administrator, where it is the administrator's current `AGK`.
4. `POST /rest/sys/identitykeyservice` with (sys#2599):
   * identity key pair [2601] (sys#2575): identity key version `0`; encrypting key version; private key = `v1(encrypting key, raw Ed25519 private key bytes)`; public key; public-key MAC = MAC with purpose *public identity key* (§7.9.4), trusted key `GK`, binding (G, GK version, 0), tagging group G, tagged key version `0`, tagging key version = GK version;
   * signatures [2602]: one public-key signature (§7.9.2) over G's **current** key pair, plus one over **each former** key pair (§7.2.4).

   A group with an RSA-only key pair MUST first be given an X25519 key pair, making it an RSA+X25519 pair, before signing: `PUT /rest/sys/publickeyservice` with (sys#2150) the X25519 public key [2152], the private key encrypted (v1) with the group's current key [2153] and the group [2154]. There is no response body. The key version does not change. Then reload the group and sign the reloaded key pair. An RSA-only sender does the same before it first sends with the hybrid protocol (§7.8).

Rollouts `0` and `1` (Appendix A.17) ask clients to do this for existing users and shared mailboxes. The shared-mailbox case requires an administrator.

#### 8.11.6 Additional Users and Shared Mailboxes (Administrators)

* **New user**: build key material as in §8.11.2 for the user, mail, contact and file groups only. The admin and customer keys are the existing current `AGK` and `CGK`, at their versions. Send `POST /rest/{M}/useraccountservice` with (`{M}`#663): date null, user data as above (with the real name), and internal group data for the user group, whose admin group [874] = the customer's admin group. The response (`{M}`#1664) returns the user ID and the user group ID. Then create the identity key pair (§8.11.5).
* **Shared mailbox**: generate `MGK`, a PQ key pair, a group-info SK and a mailbox SK. Send `POST /rest/{M}/mailgroupservice` with (`{M}`#707): mail address, `v1(groupInfoSK, name)`, `MGK(mailboxSK)`, and internal group data (admin group = the admin group). The response (`{M}`#1668) returns the group. Then create the identity key with encrypting key = `AGK`.
* **Deactivate or restore**: user `DELETE /rest/sys/userservice` (sys#404: user, restore flag); shared mailbox `DELETE /rest/{M}/mailgroupservice` (`{M}`#713: group, restore flag).
* **Group membership**: add `POST /rest/sys/membershipservice` (sys#505): user, group, `UGK_user(GK)` (both keys obtained through admin-encrypted keys) and both versions. Remove with `DELETE` (sys#867). Making a user an administrator means adding them to the admin group.
* **Reset another user's password**: §8.8.

## 9. Real-Time Event Channel (WebSocket)

### 9.1 Connection

```
wss://<event-origin>/event?modelVersions=<sys-version>.<mail-ns-version>
                          &clientVersion=<cv>
                          &userId=<user-id>
                          &accessToken=<accessToken>
                          [&lastPhishingMarkersId=<generated-id>]
                          [&clientName=<name>]
                          [&network-debugging=enable-network-debugging]
                          [&groupsToLastEventBatchIds=<g1>=<b1>;<g2>=<b2>;…]
```

`groupsToLastEventBatchIds` lists, for each subscribed group, the ID of the last event batch the client has processed. When present, the server first streams all **missed** batches for those groups, then live events.

**Subscribed groups**: the user group plus all membership groups except mailing-list groups. (Browser clients without a persistent cache MAY restrict to the groups they index.)

### 9.2 Message Framing

Each WebSocket text message is `<type> ";" <payload>`; split at the **first** `;`. The payload is a JSON instance of the type indicated:

| Type | Payload type | Meaning |
|---|---|---|
| `entityUpdate` | sys#1483 *websocket entity data* | One event batch: batch ID [1485], owner group [1486], entity updates [1487] |
| `unreadCounterUpdate` | sys#1492 | Mail group [1494] and counter values [1495] (counter ID = folder element ID, count) |
| `phishingMarkers` | {M}#1034 | Last marker ID [1036] and markers [1037] (§11.12) |
| `leaderStatus` | sys#1766 | Leader flag [1768] |
| `operationStatusUpdate` | sys#2692 | Progress of a long-running server operation: operation ID [2696], status [2697] (Appendix A.19), optional status code [2698] |
| `initialSyncWorkEstimate` | decimal integer | Number of missed items the server is about to send (progress estimation; 0 = none) |
| `initialSyncDone` | (empty) | All missed batches have been sent |

Messages MUST be processed strictly in arrival order. All JSON payload types also carry an *application version sum* and an *application types hash* attribute (see Appendix C for their identifiers); a changed hash triggers schema refresh (§6.3).

### 9.3 Entity Updates

Each *entity update* (sys#462):

| Attr | Field |
|---|---|
| 464 | application (namespace) |
| 2556 | type ID |
| 466 | instance list ID (empty for elements) |
| 467 | instance ID |
| 624 | operation: `0` create, `1` update, `2` delete |
| 2617 | instance (optional) — full instance JSON as a string, encrypted as stored |
| 2701 | blob instance (optional) — for mails, the mail-details-blob JSON |
| 2618 | patch (optional) — patch list (§5.4) describing the change |

Clients:

* MUST ignore updates for unknown namespaces/types.
* SHOULD use the embedded instance (create) or apply the patch to the cached instance (update) instead of re-fetching; if decryption of an embedded instance fails because its session key is not yet available, the client MUST fall back to fetching later.
* MUST process batches per group in order and record the last processed batch ID per group durably.

### 9.4 Batch Expiry and Out-of-Sync Detection

Event batches are retained for **45 days**. A client whose last synchronisation is older than **44 days** MUST treat its cache as out of sync: purge it, and require a fresh login.

If no last batch ID is known for a group (fresh cache), the client MUST initialise it to a synthetic generated ID for `server-now − 5 s` (§4.2.1) and record the sync time.

Event batches are also exposed as the list-element resource `/rest/sys/entityeventbatch/{group-id}` (sys#1079); in the current protocol the missed-batch replay is driven by the WebSocket query parameter, and clients do not need to range-read this resource.

### 9.5 Leader Election

The server marks exactly one connected client per user as **leader** via `leaderStatus`. Background maintenance writes (persisting symmetric permission shortcuts, re-encrypting session keys, processing the inbox for rules/spam classification, applying rollouts) SHOULD only be performed by the leader. On disconnect a client MUST assume it is not the leader.

### 9.6 Close Codes and Reconnection

The server closes with code `4000 + HTTP status`:

| Close code | Action |
|---|---|
| 4401, 4470, 4472 | Terminate; do not reconnect; surface error |
| 4440 | Session expired; suspend until re-login |
| 4001 (normal shutdown), 4429 | Reconnect after random 60–120 s |
| other | Reconnect after random 5–10 s (1st failure), 20–40 s (2nd), 60–120 s (further) |

If processing a batch fails with 503, the client retries after 30 s unless a reconnect occurred meanwhile. Clients SHOULD detect device sleep (timer gaps) and reconnect immediately on wake.

---

## 10. Blob Storage Protocol

### 10.1 Concepts

* **Archive**: a server-side container for blobs of one *archive data type* (Appendix A.7) owned by one group. Each group has an active archive per data type (sys#1876 records on the group).
* **Blob**: an encrypted byte sequence of at most **10 MiB** (10 485 760 bytes) of plaintext, identified by a 9-byte blob ID (B64EXT) within an archive. An instance referencing binary content lists its blobs (sys#1882: archive ID, blob ID, size).
* **Blob access token**: a short-lived bearer token for blob servers.
* **Blob reference token**: a single-use token returned after upload that binds an uploaded blob to an instance.

### 10.2 Obtaining Tokens

`POST /rest/storage/blobaccesstokenservice` with (storage#77):

* **Write**: archive data type [180], write data [80] = archive owner group [75].
* **Read by instances**: archive data type, read data [181] = archive ID [177], instance list ID [178], instance IDs [179].
* **Read whole archive** (blob element types): read data with archive ID only.

Response (storage#81) → *blob server access info* (storage#157): token [159], expiry [192], token kind [209] (Appendix A.8), and an ordered list of blob server URLs [160].

Clients SHOULD cache tokens until expiry (write tokens per (owner group, data type); read tokens per archive/instance).

### 10.3 Chunking and Encryption

The plaintext file is split into chunks of at most 10 MiB. **Each chunk is encrypted independently** with the file's session key using cipher version 1 (AES-CBC-HMAC, PKCS#7) — i.e. chunks are not related cryptographically other than sharing the key. Empty files produce one empty chunk.

### 10.4 Upload (single blob)

```
POST <blob-server>/rest/storage/blobservice?blobHash=<h>&blobAccessToken=<t>&v=<storage-version>&accessToken=<a>
Content-Type: application/octet-stream
<encrypted chunk bytes>
```

* `h = B64( SHA256(encrypted-chunk)[0..6) )`.
* Response JSON (storage#125): blob reference token [127] (single upload) or list [208].
* On connection error, 404 or 500, try the next server in the list.
* On 403 (token expired), obtain a new write token and re-upload **all** chunks of the file.

### 10.5 Upload (multiple small blobs in one request)

`POST …/rest/storage/blobservice?blobAccessToken=…&v=…&accessToken=…` with a binary body:

```
| uint32be blob-count | repeated blob-count times: | hash (6 bytes) | uint32be size | encrypted data (size) |
```

At most 200 blobs and at most 10 MiB per request. Response: storage#125 with one reference token per blob, in order.

### 10.6 Download

```
GET <blob-server>/rest/storage/blobservice?_body=<json>&blobAccessToken=<t>&v=<storage-version>&accessToken=<a>[&<extra>]
Accept: application/octet-stream
```

`_body` is a *blob get in* (storage#50): archive ID [52], and either one blob ID [110] or a list [193] (≤ 100 per request). The response is binary:

```
| int32be blob-count | repeated: | blob-id (9 bytes) | hash (6 bytes) | int32be size | encrypted data (size) |
```

Decrypt each blob with the instance's session key and concatenate blobs in the order listed by the referencing instance. Server fallback and 403 retry as in §10.4.

### 10.7 Blob Element Instances

Blob element types are read with:

```
GET <blob-server>/rest/<ns>/<resource>/<archive-id>?ids=<id1>,<id2>,…&blobAccessToken=<t>&v=<ver>&accessToken=<a>
```

(a read-archive token is required; headers are moved to the query string as in §3.4). The response is a JSON array of instances.

### 10.8 Binding Uploaded Blobs

Reference tokens are passed either inside the creating service's request (e.g. draft attachments, imports, drive uploads) or via `PUT /rest/storage/blobreferenceservice` (storage#94: instance list ID, instance ID, archive data type, reference tokens). Unreferenced uploads are garbage-collected by the server. `DELETE /rest/storage/blobreferenceservice` (storage#100) removes references.


---

## 11. Mail

### 11.1 Mailbox Structure

```
mail group ──root──▶ mailbox group root ({M}#693)
                       ├─ mailbox ({M}#125)
                       │    ├─ mail sets list           (folders and labels, {M}#429)
                       │    ├─ current mail bag         (list of mails, {M}#97)
                       │    ├─ archived mail bags       (older lists of mails)
                       │    ├─ mail details drafts list ({M}#1290)
                       │    ├─ sent / received / imported attachments lists ({M}#13)
                       │    ├─ import & migration state lists
                       │    └─ client spam-training lists
                       ├─ mailbox server properties ({M}#677)  (server-side whitelists etc.)
                       ├─ mailbox properties ({M}#1195)          (encrypted per-address sender names, spam behaviour, rule order)
                       ├─ out-of-office notification ({M}#1131) + recipient list
                       ├─ calendar event updates list            (incoming iCal mails)
                       └─ expanded inbox rules list ({M}#2003)
```

The mailbox group root is loaded directly; its element ID is the mail group ID (§5.7). The *mail-account properties* (`{M}properties`, {M}#216) are a root instance of the **user** group.

### 11.2 Mail Sets (Folders and Labels)

A mail set ({M}#429) has: encrypted name [435], kind [436] (Appendix A.21), optional encrypted color [1479], optional parent [439] (folder hierarchy; labels may also nest), and an **entries** list [1459] of *mail-set entries* ({M}#1450).

* Each mailbox has exactly one system set of each kind INBOX, SENT, TRASH, ARCHIVE, SPAM, DRAFT, SCHEDULED; kind ALL is optional; IMPORTED is created for imports; CUSTOM sets are user folders; LABEL sets are labels.
* A mail belongs to exactly one *folder* (non-label set) and any number of labels. The mail's "sets" association [1465] lists all of them.
* A mail-set entry's custom ID encodes the received date and the mail ID (§4.2.4) and references the mail [1456]. Entries are sorted by ID, so a folder view is obtained by **range-reading the entries list in reverse from the maximum custom ID**, then loading the referenced mails in batches with *load multiple* (grouped by mail list ID).

Folder management:

| Operation | Request |
|---|---|
| Create folder | `POST /rest/{M}/mailfolderservice` ({M}#450): owner group [1268], parent [452], and a mail-set transfer aggregate [2079] (name encrypted per §7.6.3). Legacy fields: folder name [453], owner-encrypted session key [454], owner key version [1414]. Returns the new folder ID. |
| Rename | PATCH the mail set's name |
| Move folder | `PUT /rest/{M}/mailfolderservice` ({M}#1311): folder, new parent (null = top level) |
| Delete folders | `DELETE /rest/{M}/mailfolderservice` ({M}#458): list of folders (contents move to trash/are deleted server-side) |
| Create label | `POST /rest/{M}/managelabelservice` ({M}#1484): owner group and a label transfer aggregate [2098] (name, color, parent label) |
| Update label | `PUT /rest/{M}/managelabelservice` ({M}#1493) |
| Delete label | `DELETE /rest/{M}/managelabelservice` ({M}#1500) |
| Apply/remove labels | `POST /rest/{M}/applylabelservice` ({M}#1504): mails, added labels, removed labels |

### 11.3 Mail Instance

A mail ({M}#97) is a list element in a *mail bag* list. Selected semantics:

| Attr | Field | Notes |
|---|---|---|
| 105 | subject | encrypted |
| 107 | received date | plaintext |
| 108 | state | Appendix A.22 |
| 109 | unread | plaintext boolean, mutable via service |
| 111 | sender | mail-address aggregate: encrypted display name, **plaintext address**, optional contact reference |
| 1306 | first recipient | first To/Cc/Bcc recipient, for list display |
| 1307 | recipient count | |
| 426 | confidential | encrypted boolean: sent end-to-end encrypted |
| 466 | reply type | encrypted; Appendix A.23 |
| 617 | different envelope sender | encrypted; SMTP envelope sender if it differs from the From address |
| 866 | list-unsubscribe | encrypted boolean: an RFC 2369/8058 unsubscribe header was present |
| 1021 | phishing status | Appendix A.24 |
| 1022 | auth status | Appendix A.25 (SPF/DKIM/DMARC outcome, plaintext copy) |
| 1120 | method | encrypted; iCalendar method (Appendix A.26) |
| 1346 | encryption auth status | encrypted; §7.8.6 |
| 1728 | processing state | Appendix A.27 |
| 1769 | process needed | server flag: client should run inbox processing (§11.11) |
| 1784 | send at | scheduled send time |
| 1814 | server classification data | opaque server spam data |
| 115 | attachments | references to files ({M}#13) |
| 117 | conversation entry | §11.13 |
| 1308 | mail details | reference to *mail details blob* (sent/received mails) |
| 1309 | mail details draft | reference to *mail details draft* (drafts) |
| 1310 | bucket key | present on newly received mails until session keys are updated (§7.7.2) |
| 1465 | sets | folders/labels |
| 1729 | client spam classifier result | decision and confidence |

### 11.4 Mail Details

*Mail details* ({M}#1282) are embedded in a *mail details blob* ({M}#1298, stored in the mail group's MailDetails archive) or a *mail details draft* ({M}#1290, a regular list element). They contain:

* sent date [1284], authentication status [1289];
* reply-to addresses [1285] (encrypted name and **encrypted address**);
* recipients [1286]: To [1279], Cc [1280], Bcc [1281] mail-address aggregates;
* headers [1287]: legacy plain headers [1271] or **LZ4-compressed RFC 5322 header block** [1272];
* body [1288]: legacy text [1275] or **LZ4-compressed body** [1276]. The body is HTML or plain text (clients detect by content).

Mail details blobs share the session key of their mail (they appear in the same bucket key on receipt). Reading: obtain a read token for the archive and fetch per §10.7, passing the mail's session key to decrypt.

### 11.5 Attachments (Files)

A file ({M}#13): encrypted name [21], plaintext size [22], encrypted MIME type [23], encrypted content ID [924] (for inline images), blobs [1225]. Content is downloaded per §10.6 with archive data type *attachments* (1), reading token scoped to the file list and file IDs. Each file has its own session key, delivered via the mail's bucket key on receipt.

### 11.6 Mail State Changes

| Operation | Request |
|---|---|
| Mark read/unread | `POST /rest/{M}/unreadmailstateservice` ({M}#1474): mails (≤ 50 per call), unread flag |
| Move to folder | `POST /rest/{M}/movemailservice` ({M}#445): target folder, mails (grouped per mail list, ≤ 50), optional "exclude mail set", optional move reason. Response lists moved mails per (source, target) folder. |
| Move to system folder by kind | `POST /rest/{M}/simplemovemailservice` ({M}#1469): destination set kind, mails, move reason |
| Delete permanently | `DELETE /rest/{M}/mailservice` ({M}#419): mails, optional folder filter |
| Report spam/phishing | `POST /rest/{M}/reportmailservice` ({M}#1066): mail, **raw mail session key**, report type (Appendix A.28). The session key disclosure allows server-side analysis of the reported mail only. |
| Unsubscribe | `POST /rest/{M}/listunsubscribeservice` ({M}#867): mail, the one-click POST link from the List-Unsubscribe header |
| Resolve conversations | `GET /rest/{M}/resolveconversationsservice` ({M}#1645): conversation list IDs → mail IDs |

Unread counts per folder are pushed via the event channel (§9.2) and can be read with `GET /rest/monitor/counterservice` (counter type *unread mails* (2), row = mail group ID, column = folder element ID). Clients MAY correct a counter with `POST /rest/monitor/counterservice`.

### 11.7 Drafts

**Create** — `POST /rest/{M}/draftservice` with *draft create data* ({M}#508):

* conversation type [511] (Appendix A.29) and previous message ID [510] (the Message-ID of the mail being replied to/forwarded);
* draft data [515] ({M}#496) containing:
  * a **mail transfer aggregate** [2069] ({M}#2058 → target {M}#97): owner-encrypted session key, owner key version, subject, sender (name, address), confidential flag, method, first recipient;
  * a **mail details blob transfer aggregate** [2070] ({M}#2052 → target {M}#1298): owner-encrypted session key (same session key), owner key version, details: body (compressed text; plain text field empty), recipients, reply-tos;
  * added attachments [506]: each either references an *existing file* [495] (with the file session key wrapped by the mail group key [493]/[1430]) or contains a *new attachment* [494] with blob reference tokens and a **file transfer aggregate** ({M}#2021 → target {M}#13: owner-encrypted file session key, name, MIME type, content ID);
  * removed attachments [507];
  * legacy flat fields (subject, body, recipients, etc.) MUST be sent as null/empty.

Encryption: generate a random AES-256 mail session key; wrap it with the *current* mail group key; encrypt transfer-aggregate values with that session key (AES-CBC scheme: v1; AEAD scheme: v3 with KDC `{M}/97` and `{M}/1298` respectively). Attachments: generate a file session key, encrypt and upload content (archive data type 1, owner = sender's mail group) and wrap the file session key with the mail group key.

The body MUST NOT exceed 1 MiB uncompressed. Response ({M}#516): draft mail ID.

**Update** — `PUT /rest/{M}/draftservice` ({M}#519): draft ID and draft data as above, reusing the draft's existing session key, owner key version and KDF nonce (the session key is unwrapped with the mail group key of the draft's owner key version). The response is only an acknowledgement; the updated draft arrives via the event channel (UPDATE for the mail).

The sender's mail group is the one (personal or shared mailbox) whose group info has the sender address as primary address or enabled alias.

### 11.8 Sending

`POST /rest/{M}/senddraftservice` with *send draft data* ({M}#547). The same parameters are sent both at top level and inside "parameters" [1810] ({M}#1788):

| Field | Value |
|---|---|
| mail [556] | draft ID |
| language [549] | UI language code (used for server-generated notification texts) |
| plaintext [675] | from mail-account properties "send plaintext only" |
| calendar method [1117] | `"1"` if the draft's method ≠ NONE |
| send at [1809] | optional scheduled time; mail goes to the SCHEDULED folder |
| allow undo [1822] | if `"1"`, the server delays delivery to allow undo |
| attachment key data [555] | for every attachment: file ID and either the raw file session key [545] (non-confidential) or the file session key wrapped with the bucket key [544] (confidential) |
| mail session key [550] | **non-confidential only**: raw mail session key |
| bucket encrypted mail session key [551] | **confidential only**: mail session key wrapped with the bucket key |
| sender name unencrypted [552] | confidential mail with at least one external secure recipient: plaintext sender name (for the notification mail) |
| internal recipient key data [553] | per internal recipient (§11.9) |
| symmetric-encrypted internal recipient key data [1353] | per internal recipient when the **sender** is an external user (§11.10) |
| secure external recipient key data [554] | per external password recipient (§11.10) |
| session encrypted encryption auth status [1444] | `v1(mail-SK, UTF8("4"))` if every recipient key data uses protocol 2 and there are no symmetric/external recipients |

Response ({M}#557): Message-ID [559], sent date [560], notification mails [561] (for external recipients, rendered by the client's server-supplied templates), sent mail [562], and send job [1823] (for undo).

**Unschedule / undo**: `DELETE /rest/{M}/senddraftservice` ({M}#1785) with mail and optional send job.

Before sending, the client MUST resolve every recipient. Unknown internal recipients (404), recipients without password (external) or the system address MUST cause the whole send to fail listing those addresses; key-verification mismatches likewise (§7.9.3). Sending to external secure recipients from a *shared* mailbox is not permitted.

### 11.9 Confidential Mail to Internal Recipients

1. Generate a random AES-256 **bucket key** *BK* per send.
2. Wrap the mail session key and all file session keys with *BK*.
3. For each internal recipient, fetch the current public key (§7.8.7, identifier type *mail address*) and encrypt *BK*:
   * Recipient has PQ keys → hybrid protocol 2 (§7.8.5) using the sender's identity X25519 key pair from the **sender's user group** (or the shared mailbox's group when sending from a shared mailbox).
   * Recipient has RSA keys → RSA-OAEP (protocol 0).
4. Emit *internal recipient key data* ({M}#527): mail address, public encrypted bucket key, recipient key version, protocol version, sender key version (protocol 2).

The server creates the recipient's mail with a bucket key (§7.7.2) listing the instance session keys (still wrapped with *BK*) of the mail, its details blob and its files.

### 11.10 External Recipients (Password-Protected Web Mailbox)

For an external recipient with a pre-shared password (stored encrypted in the sender's contact for that address):

1. Derive `PK_ext = Argon2id(password, salt)` with a fresh 16-byte salt; `AV_ext = SHA256(PK_ext)`.
2. Ensure an **external user** exists for the address:
   * Locate the **group root** (sys#110) of the sender's **own user group**. It is a root instance (§5.7) with group ID = the sender's user group ID and root ID `A3N5cwBu` (= `B64URL(0x03 "sys" 0x00 0x6E)`): `GET /rest/sys/rootinstance/{user-group-id}/A3N5cwBu`, then `GET /rest/sys/grouproot/{reference}`. Its "external user references" [117] is the list ID. Every internal user therefore has their own set of external users; two senders writing to the same external address create two separate external mailboxes.
   * Look up `GET /rest/sys/externaluserreference/{list-id}/{B64URL(UTF8(trim(lowercase(address))))}`. The reference (sys#103) gives the external user [108] and the external user group [109]. 404 means none exists.
   * If absent, create it via `POST /rest/{M}/externaluserservice` ({M}#145) with fresh AES-256 keys for an external user group and external mail group and the following material: verifier `AV_ext`; KDF version; external-user group data (address, `PK_ext(ext-user-GK)`, `internal-user-GK(ext-user-GK)` + version); `ext-user-GK(ext-mail-GK)`; `ext-user-GK(random entropy)`; session keys for the external user's group info, mailbox, mail-account properties and mail group info, wrapped respectively; copies of the group-info session keys wrapped with the sender's mail group key; instance keys and KDF nonces for the two group infos (derived from the sender's mail group key).
   * If present:
     1. Load the external **user** (`GET /rest/sys/user/{user}`). The external mail group is the group of its membership with group type 5.
     2. Load the external user group. Its admin [224] is the sender's user group. Unwrap its admin-encrypted key [11] with the sender's user group key of version [2270]; the result is the current external user group key, of version [2271].
     3. Load the external mail group. Its admin is the external user group. Unwrap its admin-encrypted key with the external user group key of version [2270] (resolving former versions per §7.2.4 if needed); the result is the current external mail group key.
   * The created external user group is administered by the sender's user group. Sending to an external recipient from a **shared mailbox** is therefore not possible (§11.8).
3. Emit *secure external recipient key data* ({M}#532): mail address, password verifier `AV_ext`, salt, `SHA256(salt)`, `PK_ext(ext-user-GK)` [540] + user group key version [1445], `ext-mail-GK(BK)` [599] + owner key version [1417], KDF version.

The server sends an unencrypted notification mail containing the mailbox link (§8.10).

**Replies from external users**: when the logged-in user is external and the recipient has PQ keys, the client emits *symmetric-encrypted internal recipient key data* ({M}#1347): recipient address, `ext-mail-GK(BK)`, key group = external mail group, key version. The internal recipient resolves it through the admin chain (§7.7.2 item 2).

### 11.11 Receiving, Inbox Rules and Spam Processing

On receipt the server stores the mail with a bucket key and sets "process needed". The **leader** client:

1. Resolves session keys via the bucket key, authenticates the sender (§7.8.6) and calls the update-session-keys service.
2. Evaluates **inbox rules** in the order given by the mailbox properties' rule order [2020]. *Expanded inbox rules* ({M}#2003) have a name, enabled flag, conditions (all must match) and actions:
   * Condition types (Appendix A.30) with value semantics: address conditions match if any relevant address (lower-cased) equals the value, or—if the value is a bare domain name—its domain equals the value, or—if the value has the form `/pattern/flags`—the ECMAScript regular expression matches. FROM also considers the different-envelope-sender. Contains conditions (subject, headers) match on substring or regular expression. Attachment conditions test presence of attachments.
   * Action types (Appendix A.31): move to folder, apply label, mark read, exclude from spam filter.
   Legacy *inbox rules* ({M}#573) on the mail-account properties use a single (type, value, target folder). Rollout `6` migrates them (§11.11.2).
3. Decides whether to run the client-side spam classifier and computes the feature vectors (§11.11.1). The vectors are always computed and uploaded, even when no prediction is made.
4. Calls `POST /rest/{M}/processinboxservice` ({M}#1764) with the mail group and up to 50 *process inbox data* per call ({M}#1756): mail ID, target folder, classifier type, the feature vectors encrypted (v1) with a fresh session key that is wrapped with the current mail group key, and the instance session keys of the mail (from step 1). Clients MAY additionally upload training data (`populateclientspamtrainingdataservice`) and classification results (`clientclassifierresultservice`).

The server then moves the mail, clears "process needed" and sets the processing state.

Server-side spam lists (whitelist/blacklist/discard rules on the customer server properties, Appendix A.32) are managed by administrators and evaluated by the server.

#### 11.11.1 Client Spam Classification

The **wire format** of the feature vectors and the **decision procedure** below are normative, because the server stores the vectors for later training. The neural model is informative: any classifier consuming the same input is acceptable.

**Decision procedure.** Evaluate in order:

1. If the mail's phishing status is *suspicious*, move it to SPAM.
2. Read the server classification data [1814]: entries `isSpam,classifierId` separated by `:`. If the **first** classifier ID is `5` (customer spam rules) or `22`, keep the server's decision.
3. If the sender address is one of the user's own addresses (primary, aliases, shared mailboxes):
   * encryption auth status = 1 **and** mail auth status = 0 → move to INBOX;
   * otherwise → move to SPAM (spoofed).
4. If the sender is a known contact and the mail auth status is 0, or the mail is an authenticated confidential mail from the operator's team or system address → move to INBOX.
5. If the mailbox's spam filter behaviour (mailbox properties [2256]) is `1` (strict) and the mail auth status ≠ 0 → move to SPAM.
6. If the first server classifier ID is in the trusted set {2, 4, 5, 6, 8, 14, 22, 23, 26, 27, 28, 34} → keep the server's decision.
7. Otherwise **predict**. Spam moves an INBOX mail to SPAM; ham moves a SPAM mail to INBOX.

A move in step 1, 3, 4, 5 or 7 sets classifier type `20` (Appendix A.67). Inbox rules (step 2 of §11.11) are then evaluated only if the target is INBOX or a prediction was made. A rule's actions apply if any of these hold:

* the rule excludes the mail from the spam filter;
* the current target is INBOX;
* the rule itself moves to SPAM.

If the rule changes the target, the classifier type becomes `21`.

**Feature extraction.**

1. Text = trim(`subject + "\n" + bodyText`), or a single space if that is empty.
2. Pre-process:
   1. strip HTML to text;
   2. replace dates with ` TDATE ` (exact patterns below);
   3. replace URLs `(https?|ftp)://host/...` with ` TURL<host> `;
   4. replace e-mail addresses with ` TEMAIL `;
   5. replace Bitcoin addresses with ` TBITCOIN ` (exact pattern below);
   6. replace 16-digit card numbers with ` TCREDITCARD `;
   7. replace other digit runs with ` TNUMBER `;
   8. replace runs of `!@#$%^&*()[]<>+\`_=\{}"':;?/,-.~` with ` TSPECIALCHAR `;
   9. collapse whitespace before newlines.

   If pre-processing fails, use `""`.

   **Exact patterns.** Digits (*d*) are ASCII `0-9`. A *boundary* is a change between an ASCII word character (letter, digit, `_`) and anything else, or an end of the text. Each pattern replaces all its matches before the next one runs.

   * *Dates*, five patterns in this order, each with a boundary at both ends. No calendar check is made:

     | # | Form | Extra condition |
     |---|---|---|
     | 1 | 1–2 *d*, `-`, 1–2 *d*, `-`, 2 or 4 *d* | no `-` directly before or after |
     | 2 | 1–2 *d*, `.`, 1–2 *d*, `.`, 2 or 4 *d* | no `.` directly before or after |
     | 3 | 1–2 *d*, `/`, 1–2 *d*, `/`, 2 or 4 *d* | — |
     | 4 | 4 *d*, `/`, 1–2 *d*, `/`, 1–2 *d* | — |
     | 5 | 4 *d*, `-`, 1–2 *d*, `-`, 1–2 *d* | no `-` directly before or after |

   * *URLs*: the scheme in lower case and `://`; then the host, one or more word characters, `.` or `-`; then optionally `/` and everything up to the next white space. A port or a query directly after the host is not part of the match. The special-character step then also applies to the inserted host.
   * *E-mail addresses*: only when surrounded by white space or the ends of the text. Optional `mailto:`; one or more word characters, `.`, `+` or `-`; `@`; one or more labels of ASCII letters, digits and `-`, each followed by `.`; at least two ASCII letters.
   * *Bitcoin addresses*: `1` or `3`, then 25–34 characters from the digits `1-9` and the ASCII letters except capital `I`, capital `O` and small `l`; a boundary at both ends. Addresses that start with `bc1` do not match.
   * *Card numbers*: four groups of 4 *d*, with at most one white-space character or `-` between groups; a boundary at both ends.
   * *Other digit runs*: one or more *d* with a boundary at both ends, so digits inside a word stay.
3. Append `"\n" + sender + "\n" + to + "\n" + cc + "\n" + bcc + "\n" + authToken`. Each address list is `"<name> <address>"` joined by spaces. The auth token is `TAUTHENTICATED`, `THARDFAIL`, `TSOFTFAIL`, `TINVALIDMAILFROM`, `TMISSINGMAILFROM` or empty, for mail auth status 0–4.
4. **Tokenise**: split on whitespace and on `. , : ; ! ? & " < > - + = ( ) [ ] { } / \ ^ _ \` ~ | @`. Strip leading and trailing apostrophes, lower-case, and drop empty tokens.
5. **Hash**: bucket = `FarmHash-Fingerprint64(UTF8(token)) mod 2048`. This is the function behind TensorFlow's "string to hash bucket fast" operation.
6. **Mail vector** (2048 entries): occurrence count per bucket, capped at **31**.
7. **Server vector** (256 entries): for each server tuple `(isSpam, c)`, set entry `2c` to isSpam and entry `2c+1` to 1. Model input = mail vector ‖ server vector (2304 values).

**Compressed vector encoding.** Each non-zero entry is one 16-bit little-endian word:

```
word = (index & 0x7FF) << 5 | (min(value, 31) & 0x1F)
```

The words appear in ascending index order.

* *Legacy vector* = the compressed mail vector.
* *Vector with server classifiers* = `uint16le(byte length of compressed mail vector) ‖ compressed mail vector ‖ compressed server vector`.

Both are encrypted with `v1(SK, …)`, where `SK` is fresh and wrapped with the current mail group key (§11.11 step 4).

**Training data.** The mailbox holds *client spam training data* records (`{M}`#1736). Each record's element ID equals the mail's element ID; it carries confidence [1744], spam decision [1745] (Appendix A.32: 1 ham, 2 spam) and the encrypted vectors. The mailbox also holds a *modified-training-data index* (`{M}`#1747), which lists the element IDs of records the server changed when the user moved mails; use it for incremental retraining.

Missing records are created with `POST /rest/{M}/populateclientspamtrainingdataservice` (`{M}`#1778): mail owner group, then per mail (`{M}`#1770) the mail ID, isSpam (the mail is in SPAM), confidence (`"1"`), the encrypted vectors and the wrapped vector SK. The reference client does this for mails of the last **90 days** in folders of kind CUSTOM, INBOX, SENT, ARCHIVE and SPAM. Confidence ≥ 4 marks explicit user moves.

*(Informative)* Reference model: dense 16 ReLU → 16 ReLU → 16 ReLU → 1 sigmoid, trained with Adam and binary cross-entropy, 16 epochs (8 for incremental updates) at batch size 32, on at most 1000 recent records per class. Decision threshold = `clamp(0.65 − 0.1·log10(10·ham/spam), 0.55, 0.75)`.

`POST /rest/{M}/clientclassifierresultservice` (mails, prediction-made flag) is defined but not used by the reference client.

#### 11.11.2 Migrating Legacy Inbox Rules (Rollout 6)

Requires the mailbox group root of the user's own mailbox to have an expanded inbox rule list [2019]; without it, legacy rules stay in use. If the mail-account properties [578] hold legacy rules:

1. Make sure that the mailbox properties exist; the server rejects rules otherwise.
2. For each legacy rule, **in list order**, create one expanded rule in list [2018], with the mail group as owner group:
   * name: `<value> -> <display name of the target folder>`. If the folder no longer exists, a localised "deleted folder" text takes the place of its name;
   * one condition with the legacy type and value (the type numbers are the same, Appendix A.30);
   * action *move* (0) with the target folder, or a null value if the folder no longer exists; and action *exclude from spam filter* (3) if the legacy rule had that flag;
   * enabled, unless the folder no longer exists.

   The server appends each new rule to the rule order [2020], so creating them one after the other keeps the order. The client does not write the order itself.
3. Update the mail-account properties with an **empty** legacy rule list.

There is no completion message. Rollouts are never acknowledged: each runs once per login for as long as the server lists it, and this one does nothing when the legacy list is empty. The legacy list is emptied only at the end, so an interrupted migration creates duplicates when it is repeated. A client SHOULD therefore first look for rules that it has already created.

### 11.12 Phishing Markers

The server distributes *reported field markers* ({M}#1023: marker string, status). A marker is `decimal(field-type) ‖ decimal(MurmurHash3_x86_32(UTF8(value with all whitespace removed), seed 0))` where field type is per Appendix A.33. Clients compute markers for the sender address/domain (authenticated or not, per the mail's auth status), the subject, and link URLs/domains, and sum a score: sender address/domain match +6, subject match +3, first link or link-domain match +6, any link whose visible text hostname differs from its target hostname +6. A score **> 7** flags the mail as suspicious. Markers arrive initially and incrementally via the `phishingMarkers` WebSocket message (`lastPhishingMarkersId` resumes the stream).

### 11.13 Conversations

Each mail references a *conversation entry* ({M}#84) in a per-conversation list: Message-ID [121], conversation type [122], previous entry [123], mail [124]. Threads are formed by entries sharing a list.

### 11.14 Mailbox Settings

* **Sender names per address**: mailbox properties' mail address properties (encrypted address and sender name).
* **Signatures**: mail-account properties (signature type for new mails and replies, Appendix A.34; custom signatures list; company signature values). Company-wide signatures: `POST/DELETE /rest/sys/companyemailsignaturemanagementservice`.
* **Out-of-office**: the mailbox group root's out-of-office notification (enabled, start, end, messages per audience type Appendix A.35) — plaintext, since the server must send them.
* **Default sender / plaintext preference / automatic contact creation**: mail-account properties.
* **Aliases**: `GET/POST/DELETE /rest/sys/mailaddressaliasservice`; primary address change: `PUT /rest/{M}/changeprimaryaddressservice`.
* **Shared mailboxes**: `POST/DELETE /rest/{M}/mailgroupservice`.

### 11.15 Signature Rendering

**Selecting the signature.** The mail-account properties hold one setting for new mails [472] and one for replies and forwards [2279]. If the reply setting is null, use the new-mail setting. Each setting is a type (Appendix A.34) plus, for type CUSTOM, a reference [2280]/[2281] to a *custom signature* (`{M}`#2257: encrypted name, encrypted HTML value) in the list [2282].

| Type | Content |
|---|---|
| 0 default | the client's own localised default text (implementation-defined) |
| 1 custom | the referenced custom signature's HTML |
| 2 none | no signature |
| 3 company | the company template, filled in (below) |

**Company signature.**

* The template is the *company e-mail signature template* (sys#2993) referenced by the customer group root (sys#3018 [3024]). Its HTML [3002] is stored **unencrypted**.
* Placeholders `{name}`, `{role}`, `{department}`, `{address}`, `{email}`, `{phoneNumber}`, `{mobileNumber}`, `{custom1}` and `{custom2}` are replaced by the trimmed values of the user's *company signature values* (mail-account properties [2283], `{M}`#2268). Missing values become `""`.
* The result is HTML-sanitised; external content is allowed.
* If there is no template, or the user has no values, there is no company signature.
* Administrators create the template with `POST /rest/sys/companyemailsignaturemanagementservice` (sys#3009: a template transfer aggregate owned by the customer group, instance-key mode), which returns its ID. They change it by PATCHing the template and delete it with `DELETE` (empty body).

**Embedding.** The signature HTML is wrapped as

```html
<div data-<V>-email-signature="<signature name>"> …signature HTML… </div>
```

`<V>` is a fixed, deployment-wide marker string, and `<Q>` (below) a fixed, deployment-wide class name for quoted blocks. Line breaks are `<br>`.

* *New draft*: body = `<br>` + wrapped signature + (`<br><br><br>` + quoted content, if any). External users get no signature.
* *Changing the signature* in an existing draft:
  1. Find the first wrapper element that is not inside a quoted block (a `blockquote` with class `<Q>`). Replace its HTML and name attribute, and remove any further wrappers.
  2. If there is none, insert `<br>` + wrapper + `<br><br>` before the quote header line (`<div data-<V>-quote-info-line="true">`).
  3. If that is absent too, append `<br>` + wrapper.

These markers matter only between clients of the same deployment; recipients see ordinary HTML.

### 11.16 Finding a Mail by Message-ID

The server provides **no** lookup by Message-ID.

* **Replying or forwarding** does not need one. Pass the original Message-ID in the draft (§11.7); the server threads the new mail.
* **Thread navigation**: mail → conversation entry [117] → the entry's list. That list holds every entry of the conversation, each with its Message-ID [121] (plaintext) and mail [124]. `GET /rest/{M}/resolveconversationsservice` turns conversation list IDs into mail IDs.
* **Arbitrary lookup** (for example an IMAP gateway resolving `In-Reply-To`): the client MUST build its own local index, Message-ID → mail ID, from:
  * the `Message-ID` header in decrypted mail headers ([1272]) of received and imported mails;
  * the Message-ID returned when sending (§11.8);
  * conversation entries;
  * for migrated mails, the imported-mail records (`{M}`#1873), which carry Message-ID and source ID.

  The index is updated from CREATE events, and can be seeded by range-reading folders.

### 11.17 Mail Export Token

Bulk export clients obtain `POST /rest/{M}/mailexporttokenservice` → token, then pass header `mailExportToken: <token>` on export-related reads (mail, details, attachments). On 403 a new token is requested. Requests in this mode SHOULD be configured to fail rather than suspend on rate limiting.

---

## 12. Internet-Mail Interoperability: SMTP, IMAP, MIME, PGP, SRP

### 12.1 Summary of Applicability

| Technology | Status in this protocol |
|---|---|
| **SMTP submission / relay** | **Not exposed to clients.** Clients never speak SMTP. Outbound Internet mail is produced and relayed by the server's MTA from the data supplied via §11.8; inbound mail is accepted by the server's MTA and stored per §11.4. |
| **IMAP / POP3 server** | **Not provided.** There is no IMAP or POP3 endpoint for client access. |
| **IMAP client** | Supported for **import/migration** from other providers (§12.4), performed either by a desktop client or delegated to the server. |
| **MIME (RFC 5322/2045)** | Produced by the server for outbound Internet mail; stored headers and bodies of inbound mail; produced by clients for export (§12.6) and parsed for import (§12.5). |
| **OpenPGP / S/MIME** | **Not supported.** No OpenPGP keys, packets or signatures are generated, stored or verified. End-to-end protection uses the native scheme of §7 (hybrid ML-KEM-1024 + X25519, AES-256 AEAD). Inbound PGP-encrypted Internet mail is stored as an opaque body/attachment like any other mail. |
| **SRP / PAKE** | **Not used.** Authentication uses the verifier scheme of §8 over TLS. |
| **DKIM / SPF / DMARC / MTA-STS** | Evaluated/applied by the server; results surface as mail authentication status (Appendix A.25). Custom domains are verified via DNS records listed in Appendix A.36 (`GET /rest/sys/customdomaincheckservice`). |

### 12.2 Server-Side SMTP Behaviour Observable by Clients

* **Non-confidential sends** disclose the raw mail session key and raw file session keys (§11.8) so that the server can decrypt subject, body, recipients and attachments and render a MIME message. The server SHOULD discard these keys after sending.
* **Plaintext-only** preference converts HTML to plain text for Internet recipients.
* **Calendar method** flag requests an iCalendar part (`text/calendar; method=…`) generated from the attached `.ics` file.
* **Confidential sends to external recipients** cause the server to send a notification mail (subject/body supplied by server templates in the requested language) with the web-mailbox link; the encrypted content itself never leaves the service.
* **Inbound mail**: the server stores the complete header block (LZ4-compressed, encrypted for the recipient), body (HTML preferred, else plain text), attachments (with content IDs for inline parts), Reply-To, envelope sender if different, List-Unsubscribe presence, and the authentication result. Since the server holds no symmetric keys of the recipient, inbound Internet mail is delivered with a bucket key encrypted to the recipient mail group's **public key**. When the hybrid protocol is used for such non-confidential mail, the sender identity is the deployment's *system sender*, which is why clients authenticate non-confidential mails against the system sender address (§7.8.6).
* **iCalendar invitations** received by mail additionally create *calendar event update* records ({M}#1104, listed via {M}#1113 on the mailbox group root) for clients to process (§13.7).

### 12.3 Message-ID and Threading

The server assigns the RFC 5322 Message-ID of sent mails (returned in §11.8). Drafts carry the previous Message-ID and conversation type so the server can emit `In-Reply-To`/`References` headers and attach the mail to the right conversation list.

### 12.4 IMAP Client Behaviour for Mailbox Migration

A client importing from an external IMAP server MUST behave as follows.

**Connection**

* Implicit TLS on port **993** (default), or plain/STARTTLS on port **143** when configured; certificate validation against the system trust store plus an optional user-supplied certificate; users MAY explicitly disable certificate validation for a configuration (stored as a flag).
* Authentication: `LOGIN`/`AUTHENTICATE PLAIN` with username/password, or **`AUTHENTICATE XOAUTH2`** with an OAuth 2.0 access token when the provider requires it. The OAuth client configuration (issuer, client ID, scopes, redirect URI) is **built into the client** (§12.4.1). The server only supplies a client *secret*, for client IDs registered by the operator: `GET /rest/{M}/mailboxmigrationoauthconfigservice` with (`{M}`#1969) client ID → (`{M}`#1972) client secret.
* Well-known provider presets map domains to host/port (e.g. port 993 with TLS).

**Mailbox discovery**

* `LIST` (tree) to enumerate mailboxes; use `SPECIAL-USE` attributes (RFC 6154: `\All`, `\Sent`, `\Drafts`, `\Junk`, `\Trash`, `\Archive`, `\Flagged`, and the provider-specific `\Important` flag) to map to local folder kinds.
* For providers exposing an "all mail" virtual mailbox with labels (Gmail-style), migrate only that mailbox and translate per-message labels (`X-GM-LABELS`) to local labels; if such a server does not expose the all-mail mailbox, report error status 7 (Appendix A.37).

**Per-mailbox synchronisation**

1. `EXAMINE`/`SELECT` read-only; record `UIDVALIDITY`, `UIDNEXT`, `EXISTS`, and `HIGHESTMODSEQ` if offered.
2. If **QRESYNC** (RFC 7162) is enabled in the configuration and the server reports `HIGHESTMODSEQ`, enable QRESYNC and fetch `1:*` with `CHANGEDSINCE`/`VANISHED` semantics; `VANISHED` responses produce delete events.
3. Otherwise compute differences manually: `FETCH <seq-range> (UID)` in batches of **2 500** sequence numbers to collect present UIDs; UIDs not previously imported → create; previously imported → update; previously imported and no longer present → delete. See *One-way import* below for what these events do.
4. Fetch messages by **UID set** (ranges coalesced: consecutive UIDs become `a:b`) in batches of **125** messages with items `UID RFC822 (full source) FLAGS INTERNALDATE RFC822.SIZE` and labels where supported.
5. Map flags and placement: absence of `\Seen` → unread; `\Answered` → reply type REPLY, `$Forwarded` → FORWARD, both → REPLY_FORWARD; mailbox special-use (or, for label-based providers, the label) `\Sent` → state SENT, `\Drafts` → state DRAFT, otherwise RECEIVED; provider labels (including special labels such as Important/Starred) → local labels (*Label-based providers* below).
6. Persist progress (last fetched sequence number, imported UID ↔ mail ID map, UIDVALIDITY). A changed UIDVALIDITY invalidates the map for that mailbox. The reference client does not import again: it sets the migration to *error* (Appendix A.37) and its folders to *cancelled*.

**One-way import.** Each source message is imported once. The reference client acts only on *create* events and ignores *update* and *delete* events for messages: later changes at the source to read state, reply type, labels or folder are not taken over, and a message deleted there stays. Local changes therefore always win. A source **mailbox** that has disappeared is different: its folder sync state is deleted (`DELETE /rest/{M}/mailboxmigrationfolderservice`).

**Label-based providers.** The user names a root import label.

* The all-mail mailbox becomes one top-level **folder** with the same name as the root label. All imported mails go there.
* Every other source mailbox or label becomes a **label** below the root label, one local label per source label. This includes the system labels Inbox, Sent, Drafts, Important and Starred. The local label has the name that the provider reports, not a name of the client's own, and a random colour. Nested labels (`Parent/Child`) are nested below the longest existing prefix.
* Each gets a folder sync state with its source ID and special use, registered with *should sync* = false, because its mails arrive through the all-mail mailbox.
* A mail gets the labels whose folder sync state matches: by label ID with the Gmail API; over IMAP by special use, then by path. Unmatched provider labels (such as the Gmail inbox tabs) are ignored.
* Spam, trash and chats are not imported with the Gmail API.

**Alternative APIs**: for providers offering REST mail APIs (Gmail API, Microsoft Graph), the same logic applies using provider message IDs instead of UIDs (batches of 25 and 20 respectively), with provider rate limits honoured. The provider's quota is shared by all migrations running against it, so a client divides its request rate by the number of concurrent connections to that provider. Provider errors map as follows:

| Provider response | Gmail API | Microsoft Graph |
|---|---|---|
| 401 | Authentication failed | Authentication failed |
| 403 with reason `rateLimitExceeded`, `userRateLimitExceeded` or `dailyLimitExceeded` | Postpone | — |
| other 403 | Authentication failed | Authentication failed |
| 400, 404 | Permanent error | Permanent error |
| 429, 503, 504 | Postpone | Postpone |
| 500, 502 | Postpone | Unknown error |
| message containing `Invalid token lifetime`, with any other status | Unknown error | Authentication failed |

The Gmail reason is `error.errors[0].reason` in the JSON body. This mapping applies after retries: throttled responses (429, and 403 with one of the two *rate* limit reasons), 500, 502, 503, 504 and connection failures are first retried, with at most 8 attempts, waiting as `Retry-After` or, for Google, a `Retry after <time>` in the error message says, else with exponential back-off from 1 s, never more than 2 min. The *daily* limit is not retried.

"Authentication failed" at the start of a run ends it and needs a new token or sign-in. In the middle of a run it usually means that the access token has expired: the client postpones by 15 min and refreshes the token when it continues. Every other failure that remains after the retries, permanent and unknown errors included, postpones the migration by 60 s.

**Server-delegated migration**: `POST /rest/{M}/imapservice` ({M}#1944) registers an IMAP account for server-side migration with an encrypted configuration ({M}#1866: host, port, username, password, TLS flag, certificate data, legacy OAuth token, all encrypted with a session key wrapped by the mail group key), the root import folder and sync label; `POST /rest/{M}/imapfolderservice` registers each source folder (encrypted path, special-use, should-sync, target mail set); `PUT /rest/{M}/imapservice` changes account/folder status (Appendix A.37/A.38) or postponement; `DELETE` removes them. Progress is visible in *mailbox migration sync state* records. User-level migrations are tracked via `POST/PUT/DELETE /rest/{M}/mailboxmigrationservice` and folder states via `mailboxmigrationfolderservice`.

#### 12.4.1 Providers and Client-Driven Migration Setup

**Provider codes** (field "provider" [2968] of a *user migration info*, sys#2959): `0` other (IMAP), `1` Microsoft (Outlook/Microsoft 365), `2` Google (Gmail).

**Domain presets** (informative):

| Provider | Typical domains | Fetch method | Authentication |
|---|---|---|---|
| Google | gmail.com, googlemail.com | Gmail REST API | OAuth 2.0. Issuer `https://accounts.google.com`; scope `https://www.googleapis.com/auth/gmail.readonly`; extra parameter `access_type=offline`; redirect `http://localhost/`; client secret required. |
| Microsoft | outlook.*, hotmail.*, live.*, msn.com, … | Microsoft Graph | OAuth 2.0. Issuer `https://login.microsoftonline.com/common/v2.0`; scope `offline_access Mail.Read Mail.Read.Shared` (legacy IMAP scope: `offline_access https://outlook.office.com/IMAP.AccessAsUser.All`); redirect `https://login.microsoftonline.com/common/oauth2/nativeclient`; `response_mode=query`. |
| Other | gmx.\*, web.de, posteo.\*, any | IMAP | Password. Host from presets (e.g. `imap.gmx.de`, `imap.web.de`, `posteo.de`) or user input; port 993. |

OAuth uses the authorisation-code flow with **PKCE (S256)**. Independent implementations MUST register their own OAuth clients; the operator's client IDs and secrets are only for the operator's clients.

**Mailbox special-use strings** stored in folder sync states: `\Inbox`, `\Sent`, `\Drafts`, `\Draft`, `\Trash`, `\Archive`, `\Junk`, `\All`, `\FLAGGED` (sic, upper case) and `\Important`.

**Setting up a client-driven migration.** Encrypted transfer aggregates are sent in instance-key mode unless stated otherwise (§6.2).

1. Optionally create a root import mail set: a **label** for Google, otherwise a **folder** (§11.2). Optionally create a sync label.
2. `POST /rest/sys/usermigrationservice` with (sys#2979) a user migration info transfer aggregate:
   * owner-encrypted session key (wrapped with the current UGK), owner key version and KDF nonce;
   * provider code;
   * credential: username, password, and/or OAuth token (access token, refresh token, expires-in, token type).

   The response (sys#2982) returns the record ID.
3. `POST /rest/{M}/mailboxmigrationservice` with (`{M}`#2237): that ID, plus a sync-state transfer aggregate (`{M}`#2137):
   * owner group = mail group; session key wrapped with the current mail group key; nonce;
   * postponed-until = now in ms;
   * legacy provider = null;
   * IMAP configuration, for provider 0: host, port, shared username/password, TLS flag, certificate-ignore flag, custom certificate;
   * root import set and sync label.

   The response returns the sync state ID.
4. For each source folder, `POST /rest/{M}/mailboxmigrationfolderservice` with (`{M}`#2225): the sync state, should-sync, and a folder transfer aggregate (`{M}`#2111: owner group, wrapped session key, nonce, source ID = folder path or provider label ID, special-use string, target mail set or null).
5. During synchronisation:
   * PATCH each folder sync state's UIDNEXT, UIDVALIDITY and status;
   * import messages with §12.5;
   * change the overall status with `PUT /rest/{M}/mailboxmigrationservice` (`{M}`#2247): new account status and folder status (Appendix A.37/A.38), and optionally a new postponed-until in a transfer aggregate that re-uses the state's session key and nonce;
   * remove with `DELETE`.

### 12.5 Importing Messages

Messages from IMAP, provider APIs or local files (`.eml`, mbox) are parsed client-side (RFC 5322 + MIME, including encoded words, nested multiparts, inline parts with Content-ID, `text/calendar` method detection) into: subject, sender, To/Cc/Bcc, Reply-To, sent date, received date (INTERNALDATE or Date), Message-ID, In-Reply-To, References, the complete header block, body (HTML preferred), attachments, envelope-sender difference, state (received/sent/draft by folder), unread flag, reply type.

`POST /rest/{M}/importmailservice` ({M}#1570) carries up to the size limit (8 MiB) a list of **string-wrapped, individually serialised** *import mail data* records ({M}#2206) in "encrypted imports 2" [2216], plus the import state reference (file import [1577] or migration folder state [1964]). Each record contains:

* an *imported mail* transfer aggregate ({M}#2178 → target {M}#97) with session key wrapped by the current mail group key, KDF nonce, owner key version, subject, received date, state, unread, confidential (false), reply type, envelope sender, phishing status (UNKNOWN), method, sender, first recipient;
* an *imported mail details blob* transfer aggregate (same session key and nonce) with compressed body, compressed headers, recipients, reply-tos and sent date;
* import attachments (`{M}`#1524). Each is either
  * an **existing file** [1529], with the file's session key re-wrapped with the current mail group key [1526] and its version [1527]; or
  * a **new attachment** [1528] (`{M}`#1516): blob reference tokens (archive data type 1, uploaded with §10.5 multi-blob upload); a file transfer aggregate [2205] (session key wrapped with the mail group key, own KDF nonce, name, MIME type, content ID); and optionally a *deduplication record* [2204] (below). The legacy fields [1518]–[1522] and [1894] MUST be null;
* Message-ID, In-Reply-To, References, IMAP UID, target labels, and migration source ID / MODSEQ.

Each record is encrypted in **instance-key mode** (AEAD) with the current mail group key (§6.2) before serialisation.

When the records exceed the size limit, they are split over several requests. A request MUST contain at least one record; an empty list is never sent. The size is estimated as the sum of the serialised record lengths, and a request is closed before the record that would bring it to the limit. The limit applies to the whole request body, in which each record is a JSON string with its escapes, so clients SHOULD measure the final body. A single record that exceeds the limit by itself cannot be split and MUST NOT be sent: the server would answer 413. The client SHOULD skip it, report the message as not imported, and go on with the others. (The reference client puts it in a request of its own, which its transport layer then refuses before sending. It treats that as an unknown error, postpones the whole migration by 60 s and meets the same message again. This is not worth copying.)

Attachments without a file name get one from their media type, for example `image.png`, `calendar.ics`, `message.eml` for `message/rfc822`, or `unknown.txt`.

**Attachment deduplication** (migration imports). The mailbox keeps a list of *deduplicated imported attachments* (`{M}`#1883, list from mailbox [1963]). Each record holds an encrypted attachment hash [1892] and a reference [1893] to the stored file. Before uploading an attachment, the importer:

1. Computes the hash **exactly as follows**:

   ```
   hash = UTF-8-decode( SHA256(attachment content bytes) )
   ```

   The decode uses WHATWG `TextDecoder("utf-8")` semantics: non-fatal, so every invalid byte sequence becomes U+FFFD, and a leading byte-order mark (`EF BB BF`) is stripped. The result is a JavaScript string that is **not** reversible to the digest. Because many digests decode to the same string, this "hash" is lossy. Implementations that want to interoperate with existing records MUST reproduce it byte for byte, including the replacement behaviour. Implementations that only need their own deduplication MAY use any scheme, but then won't match records created by other clients.
2. Loads all deduplication records of the mailbox and decrypts their hashes. If one is equal, it sends an *existing file* import attachment pointing at that record's file. Otherwise it re-reads the list once, to catch concurrent imports, before uploading.
3. When uploading a new attachment, it adds a deduplication record (`{M}`#2198):
   * a fresh session key wrapped with the current mail group key, with its version;
   * a fresh KDF nonce;
   * the hash string as encrypted value [2203].

   The server creates the persistent record and links it to the new file.
4. When a referenced file is deleted (a DELETE event for the file), the importer drops that hash from its local map.

File imports (`.eml`/mbox) do not use deduplication.

**Import sessions.**

* *File import*: `GET /rest/{M}/importmailservice` with `_body` = ({M}#1582): owner group, owner key version, owner-encrypted session key, encrypted name for a new "imported" mail set, total number of mails, target folder. Despite being a GET, this **starts** an import and returns ({M}#1591) the ID of a new *import file mail state* ({M}#1559: status Appendix A.65, successful / failed / total counts, target folder, and a list of *imported file mails* ({M}#1552)). Pass that state's ID in every subsequent `POST` [1577].
* *Migration import*: pass the folder's migration sync state [1964] instead.

**Results are asynchronous.** `POST /rest/{M}/importmailservice` returns an **empty** body ({M}#1579). The server creates the mails later, and they arrive as ordinary CREATE events (mail and mail-set entry). To map an imported message to the created mail:

* *migration imports*: read the folder sync state's imported mails list ({M}#1873). Each record has the source ID (the IMAP UID or provider ID sent in the import data), MODSEQ, Message-ID, and a reference to the created **mail-set entry**, whose ID encodes the mail ID (§4.2.4);
* *file imports*: the state's imported file mails each reference a mail-set entry, but carry no source ID.

No timing guarantee is given; clients MUST be prepared for the mapping to appear seconds or minutes later, or never (failed count).

### 12.6 Exporting Messages (`.eml`)

Clients export a mail as an RFC 5322 message (`message/rfc822`) with CRLF line endings:

* If original headers are stored, reuse them except `Content-Type` and `boundary=` lines; otherwise synthesise `From`, `MIME-Version: 1.0`, `To`, `CC`, `BCC` (display names with `,` `<` `>` backslash-escaped), `Subject: =?UTF-8?B?…?=` and `Date` (`Ddd, D Mon YYYY HH:MM:SS +0000`).
* Top-level `Content-Type: multipart/related` with an implementation-chosen boundary.
* First part: `text/html` or `text/plain` (`charset=UTF-8`), `Content-Transfer-Encoding: base64`, lines of at most 78 characters.
* One part per attachment: cleaned MIME type, `name=` and `filename=` as RFC 2047 encoded words, base64 body, `Content-Disposition: attachment`, and `Content-ID: <cid>` if present.


---

## 13. Calendar

### 13.1 Calendar Groups

Each calendar is a group of type *calendar* (9). Creation: `POST /rest/{M}/calendarservice` with *user area group post data* ({M}#964 → {M}#956):

| Field | Value |
|---|---|
| group-encrypted group root session key [958] | session key of the new calendar group root wrapped with the new calendar group key |
| admin-encrypted group key [959] + admin key version [1423] | optional |
| customer-encrypted group info session key [960] + customer key version [1424] | group info session key wrapped with the customer group key |
| user-encrypted group key [961] + user key version [1425] | new calendar group key wrapped with the creator's user group key |
| group-info encrypted name [962] | calendar name encrypted (v1) with the group info session key |
| admin group [963] | optional |

Response ({M}#985): the new group ID. Deletion: `DELETE /rest/{M}/calendarservice` ({M}#982) with the calendar group root ID. The same "user area group" pattern is used for template groups (§16) and contact-list groups (§14.3).

Per-user calendar presentation settings (colour, display name override, external source URL for subscribed iCal feeds, default alarms) live in *group settings* aggregates ({M}#968) of the user-settings group root ({M}#972), together with time format, week start and birthday-calendar colour (Appendix A.39/A.40).

### 13.2 Calendar Group Root

Loaded directly, with the calendar group ID as element ID (§5.7) ({M}#947): **short events** list [954], **long events** list [955], and a *UID index* list [1103].

### 13.3 Event Identifiers

To avoid revealing exact event times to the server while keeping range queries possible:

* An event is **long** if it has a repeat rule or lasts longer than 15 days; otherwise **short**. Long events are stored in the long-events list and always loaded completely; short events are loaded by ID range.
* Element ID = `B64URL( UTF8( decimal( start-time-ms + shift ) ) )`, with `shift` a uniformly random integer in `[−15 days, +15 days)` in milliseconds.
* To load short events overlapping `[from, to)`, range-read the short-events list from ID(`from − 15 d`) to ID(`to + 15 d`) and filter by decrypted start/end time.

### 13.4 Event Instance

*Calendar event* ({M}#933), all content encrypted: summary, description, start time, end time, location, UID [988], sequence [1089], recurrence ID [1320] (for altered instances of a series), invited-confidentially flag, organizer, attendees (address + status, Appendix A.41), sender, pending-invitation flag, start/end time zone (IANA names), repeat rule ({M}#926), alarm references [946] (to the user's alarm infos).

* **All-day events** are encoded with start and end at 00:00:00 UTC on the respective dates (end exclusive).
* **Hashed UID** [1088] = `SHA256(UTF8(uid))` (plaintext), enabling lookup without revealing the UID.
* **Repeat rule**: frequency (Appendix A.42), interval, end type (A.43) and end value (count, or end date in ms — exclusive), time zone, excluded dates, advanced rules (BYxxx parts, Appendix A.44, value = the iCalendar part value).

### 13.5 UID Index

The UID index list contains *calendar event UID index* entries ({M}#1093) with custom ID `B64URL(SHA256(UTF8(uid)))`, referencing the **progenitor** (series master or single event) and the **altered instances** (overrides with recurrence ID). The server maintains it from the hashed UID. Lookup: `GET /rest/{M}/calendareventuidindex/{index-list-id}/{B64URL(SHA256(uid))}`.

### 13.6 Creating and Updating Events

* Assign a UID if missing, of the form `<calendar-group-id><creation-timestamp-ms>@<service-domain>` (any globally unique string is acceptable to receivers; imported events keep their UID), compute the hashed UID, assign the ID per §13.3, set owner group = calendar group, and encrypt per §5.2.
* Create via `POST /rest/{M}/calendarevent/{list-id}` (batched creation per §5.3 for imports).
* In-place updates use PATCH and MUST preserve ID, owner-encrypted session key, owner key version, KDF nonce, permissions, UID and hashed UID. Changes that would alter the event's element ID or list (start time moved, short↔long) MUST be performed as delete + create with the same UID. If the server refuses the new one, the old one is created again. Not where the new one may have been made: with no answer, or one that asks to try later (408, 503, 504).
* On update, the user's own alarm references are removed from the event and recreated (§17.4); alarm references of other users of a shared calendar MUST be preserved.
* After creating the event, create alarms (§17.4).

#### 13.6.1 Expanding Repeat Rules

Stored repeat rules can hold invalid values, for example from old imports. Every client that expands them MUST:

* treat an interval that is not a positive integer as `1`;
* ignore an end count that is not a positive integer, and an end date that is not a positive, representable timestamp, as if the rule had no end;
* evaluate weekday, month-day and month rules in the **time zone of the repeat rule** (for all-day events, in the zone used for all-day dates), not in UTC. Otherwise events near midnight land on the wrong weekday;
* stop when a step does not move the date forward, and after a fixed number of steps (reference: 36 525, one hundred years of days).

### 13.7 Invitations (iTIP over Mail)

Invitations, replies and cancellations are sent as mails with method ≠ NONE (Appendix A.26) and an attached `.ics` file (`text/calendar`), named `<method-lowercase>-<YYYYMD>.ics`, produced per §13.8 with the corresponding METHOD (REQUEST, REPLY, CANCEL, …) and the event's SEQUENCE.

On receipt, the server adds a *calendar event update* ({M}#1104: encrypted sender, reference to the `.ics` file) to the recipient's mailbox group root. Clients parse the file and:

* REQUEST: create or update the event in a chosen calendar (matching by UID via §13.5), mark it as pending until the user responds;
* REPLY: update the attendee status of the organiser's copy (only if the sender is the attendee);
* CANCEL: delete the matching event or occurrence;
then delete the processed update record.

### 13.8 iCalendar Export Format (RFC 5545)

```
BEGIN:VCALENDAR
PRODID:-//<implementation>//<product> <version>//EN
VERSION:2.0
CALSCALE:GREGORIAN
METHOD:<PUBLISH|REQUEST|REPLY|CANCEL|…>
BEGIN:VEVENT
DTSTART…  DTEND…  DTSTAMP:<UTC>  UID:<uid>  SEQUENCE:<n>  SUMMARY:<text>
[RECURRENCE-ID;VALUE=DATE-TIME:<UTC>]  [DESCRIPTION:…]  [RRULE:…  EXDATE;TZID=<tz>:<list>]  [LOCATION:…]
[BEGIN:VALARM / ACTION:DISPLAY / DESCRIPTION:This is an event reminder / TRIGGER:-P[T]<n><M|H|D|W> / END:VALARM]*
[ORGANIZER[;CN="<name>"];EMAIL=<addr>:mailto:<addr>]
[ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=<…>;RSVP=TRUE[;CN="<name>"];EMAIL=<addr>:mailto:<addr>]*
END:VEVENT
END:VCALENDAR
```

* Lines are joined with CRLF.
* All-day: `DTSTART;VALUE=DATE:YYYYMMDD`. Events with a time zone: `DTSTART;TZID=<tz>:YYYYMMDDTHHMMSS`. Otherwise UTC `…Z`.
* RRULE: `FREQ=<DAILY|WEEKLY|MONTHLY|YEARLY>;INTERVAL=<n>[;COUNT=<n>|;UNTIL=<v>][;BYxxx=…]`. UNTIL for all-day events = (end date − 1 day) as DATE; otherwise (end − 1 s) in UTC.
* Text values escape `\`, `;`, `,` and newlines per RFC 5545 §3.3.11. Double quotes are removed from CN values.
* PARTSTAT mapping: NEEDS-ACTION, ACCEPTED, DECLINED, TENTATIVE.

Import parses VEVENT with the properties above plus DURATION, HOURLY/MINUTELY/SECONDLY frequencies (rejected or approximated), TZID parameters, and VALARM triggers. Rules for imported values:

* **Errors** are contained as far as possible. A malformed date, DURATION, RRULE or SEQUENCE rejects **that event** only; the other events are imported and the number of failed ones is reported per file. A malformed VALARM trigger drops **all alarms of that event** but keeps the event. An attendee or organiser without a valid address is ignored. Only a file whose structure cannot be read (no `BEGIN:VCALENDAR`, a component without an end) is rejected as a whole.
* **Dates** must match `YYYYMMDD`, optionally followed by `T` or `THHMMSS[Z]`, in full. Trailing characters and impossible dates are errors.
* **DURATION / relative TRIGGER**: an optional sign, `P`, then number–unit pairs. `W`, `D`, `H` and `S` are accepted in any position, with or without `T`. `M` is accepted only directly after `T` or an `H` component, since it could otherwise mean months. `Y` is an error, as is a missing or oversized number. Seconds are ignored.
* **Alarms** are stored with a single unit, the smallest non-zero one of the duration: `-P1DT2H` → `26H`. A duration of zero → `0M`. A trigger after the start is kept as a negative value (§17.4). An absolute trigger (UTC) is converted to whole minutes, rounded.
* **RRULE**: if both UNTIL and COUNT are present, UNTIL wins. A COUNT that is not a positive integer is dropped (the event repeats forever). An INTERVAL that is not a positive integer becomes `1`.

**VTODO, VJOURNAL and VFREEBUSY components are not supported** and MUST be ignored.

### 13.9 Birthday Calendar

Clients MAY render a virtual calendar from contacts' birthdays; such events are never stored on the server and use a reserved UID prefix.

---

## 14. Contacts

### 14.1 Contact List

The user's own contacts are in a *contact list* ({M}#153), a root instance (§5.7) of the **user** group, with a contacts list [160] and an optional photos file list. Contacts are created with `POST /rest/{M}/contact/{contacts-list-id}` (bulk import per §5.3).

### 14.2 Contact Instance

*Contact* ({M}#64), all fields encrypted: first/middle/last name, name suffix, phonetic names, nickname, title, company, department, role, comment, birthday (ISO `YYYY-MM-DD` or `--MM-DD`), pre-shared password (for external secure mail §11.10), and repeated aggregates each with type (Appendix A.45), custom type name and value: mail addresses, phone numbers, postal addresses, social IDs, custom dates, websites, relationships, messenger handles, pronouns (language + pronouns).

**Contact photos are not supported in this protocol version.** The photo reference [852] and the contact list's photos list [856] exist in the schema, but there is no service to upload photo content, and no current client writes either field. Clients MUST write null when creating a contact, leave a stored value alone when updating one, and SHOULD ignore non-null values. vCard `PHOTO` properties are dropped on import.

A contact with a value that doesn't decrypt MUST NOT be read as one with that field empty, above all where its password is looked for.

Mail recipients referencing a contact carry the contact ID in the mail-address aggregate.

### 14.3 Contact-List Groups (Shared Address Lists)

`POST/DELETE /rest/{M}/contactlistgroupservice` creates/deletes a *contact list* group (type 11) using the user-area-group pattern (§13.1). Its root ({M}#1333) holds *contact list entries* ({M}#1325: encrypted e-mail address). These groups can be shared like calendars (§14.5).

### 14.4 vCard Interchange

**Export** produces vCard **3.0**:

```
BEGIN:VCARD
VERSION:3.0
FN:<display name>
N:<last>;<first>;<middle>;<title>;<suffix>
[NICKNAME:…] [BDAY:YYYY-MM-DD] [ADR;TYPE=<home|work|…>:…]* [EMAIL;TYPE=…:…]* [TEL;TYPE=…:…]*
[URL:…]* [ORG:<company>] [TITLE:<role>] [NOTE:<comment>]
END:VCARD
```

Lines are folded at 75 octets; values escape `\`, `,`, `;`, newline.

**Import** accepts vCard 2.1/3.0/4.0 with properties FN, N, NICKNAME, BDAY, ADR, EMAIL, TEL (types HOME, WORK, CELL, FAX), URL (types HOME, WORK), ORG, TITLE, ROLE, NOTE, ANNIVERSARY, IMPP, RELATED, PRONOUNS. Property names are case-insensitive. Further rules:

* **Grouped properties** (`ITEM<n>.<property>`): ADR, EMAIL, TEL and URL are read like ungrouped ones. A label property of the same group (`ITEM<n>.X-ABLABEL`) turns the entry into the *custom* type with the label as its custom type name (Appendix A.45).
* **Dates** (BDAY, ANNIVERSARY) are accepted as `YYYY-MM-DD` (a time part is ignored), `YYYYMMDD`, `--MMDD` and `--MM-DD`. The year `1111` means *no year*. ANNIVERSARY becomes a custom date of type *anniversary*.
* **Several NOTE** properties are joined with line breaks.
* **Nothing is lost silently.** Lines that cannot be imported (`X-` properties, unknown properties, unreadable dates, labels without an entry) are appended verbatim to the contact's comment under an explanatory line. Only VERSION, UID and PHOTO are dropped without a note (for PHOTO see §14.2).
* **LANG** is read only as a *parameter* of PRONOUNS (`PRONOUNS;LANG=en:…`), where it gives the language of the pronouns. A `LANG` *property* has no contact field and goes to the comment like any unknown property.

### 14.5 Group Sharing (Calendars, Contact Lists, Templates)

**Invite**: `POST /rest/{M}/groupinvitationservice` ({M}#1002):

1. Generate an invitation session key *IS* and bucket key *BK*.
2. *Shared group data* ({M}#992): capability (Appendix A.46); `v1(IS, raw shared group key)`; `v1(IS, shared group name)`; `v1(IS, inviter name)`; `BK(IS)`; shared group ID and key version; the inviter's user group-info session key and the shared group-info session key, each wrapped with the shared group key; corresponding group-info instance keys and versions.
3. Internal recipient key data per invitee: *BK* encrypted to the invitee's public key (§11.9).

Response lists already-member, invalid and invited addresses. Invitees receive a *received group invitation* (sys#1602) with encrypted shared group key, name, inviter name, capability.

**Session keys of group infos.** Group infos always have a session key: the services that create groups supply it (e.g. the owner-encrypted group-info session key in §8.11 and §13.1). Both group-info session keys in step 2 are therefore REQUIRED (cardinality 1). If either cannot be resolved, the invitation MUST fail; a client MUST NOT substitute empty bytes. The group-info *instance keys* are derived per §7.5.3 (obtaining a KDF nonce first if needed, §7.5.3.2); before inviting, the client runs the instance-key confirmation of §7.10.9 for both group infos.

**Accept**: `PUT /rest/{M}/groupinvitationservice` ({M}#1011): shared group key wrapped with the invitee's user group key (+ versions), invitee group-info session key and instance key wrapped with the shared group key, and the invitation ID. **Decline**: `DELETE` with the invitation ID.

Membership removal: `DELETE /rest/sys/membershipservice`.

---

## 15. Drive (File Storage)

### 15.1 Structure

The user's *file group* (type 7) owns a *drive group root* (drive#45) referencing the root folder, the trash folder and the lists ("bags") of folders and files. Initialisation: `POST /rest/drive/driveservice` (drive#61) with file group ID, owner key version and the root and trash folders' session keys wrapped with the file group key.

* *Drive folder* (drive#0): type (Appendix A.47), encrypted name, created/updated dates, parent, original parent (for restore from trash), and a list of *file refs* (drive#30) pointing to contained files and sub-folders.
* *Drive file* (drive#14): encrypted name, plaintext size, encrypted MIME type, dates, containing folder, original parent, blobs, optional share.

Names MUST be non-empty and are length-limited by the client.

### 15.2 Operations

| Operation | Request |
|---|---|
| Upload file | Encrypt & upload chunks (archive data type *drive file* (4), owner = file group); then `POST /rest/drive/driveitemservice` (drive#67): parent folder and *uploaded file* (drive#55) with reference tokens and a file transfer aggregate (drive#136 → drive#14: session key wrapped with file group key, name, MIME type). Session-key mode. Returns file ID. |
| Create folder | `POST /rest/drive/drivefolderservice` (drive#84) with folder transfer aggregate (drive#123 → drive#0: wrapped session key, name, parent). |
| Rename | `PUT /rest/drive/driveitemservice` (drive#74) with file or folder ID and a name transfer aggregate re-using the item's existing session key/version/nonce. |
| Move | `PUT /rest/drive/drivefolderservice` (drive#97): items (each file or folder, optional new encrypted name `v1(item-SK, name)`) and destination; ≤ 50 per call, same source list. Moving into trash or into own descendant is invalid. |
| Copy | `POST /rest/drive/drivecopyservice` (drive#107): items (with encrypted names) and destination; returns an asynchronous operation ID tracked via `operationStatusUpdate` messages. |
| Move to trash / restore | `DELETE /rest/drive/drivefolderservice` (drive#101): files, folders, restore flag; ≤ 50 per call. |
| Delete from trash | `DELETE /rest/drive/driveitemservice` (drive#79) → operation ID. |
| Download | Read token for archive data type 4 and the file instance; download per §10.6. |

**Key rule for Drive.** Drive files and folders are **always session-key instances**, regardless of the account's encryption scheme (§7.5.1). Every create, rename and copy carries an owner-encrypted session key and owner key version, and the KDF nonce is null. Under the AEAD scheme the values are cipher version 3 (session-key AEAD, KDC `drive/14` or `drive/0`); under the AES-CBC scheme they are version 1. Renames re-use the item's existing session key; copy and move encrypt new names with `v1(itemSK, name)`. The session key is mandatory because share links (§15.3) and copies need it.

### 15.3 Public Share Links

**Create** (owner):

1. `N ← random(32)`.
2. `SHK = BLAKE3-derive-key(context = "driveFileShareShareKey", material = FGK_v ‖ N, out = 32)` where `FGK_v` is the file group key of the file's owner key version.
3. `ENCFSK = SHK(file-session-key)`.
4. Without password: `POST /rest/drive/drivefileshareservice` (drive#168): file, ENCFSK, group key version *v*, nonce *N*, optional expiration date.
5. With password `P`: `SLT = BLAKE3-derive-key("driveFileShareSalt", SHK ‖ N, 16)`; `PWK = Argon2id(P, SLT)`; verifier `SHA256(PWK)`; owner-encrypted password `v1(FGK_v, UTF8(P))`; send these in addition.

The server creates a *drive file share* (drive#153) with a random **access token**.

**Link format**:

```
<share-base-url>/<share-id>?fileShareAccessToken=<accessToken>#shareKey=<B64(SHK)>                      (no password)
<share-base-url>/<share-id>?fileShareAccessToken=<accessToken>#shareKey=<B64(PWK(SHK))>&salt=<B64(SLT)>  (password)
```

The fragment never reaches the server.

**Open** (anonymous):

1. With password: `PWK = Argon2id(P, SLT)`; load `GET /rest/drive/drivefileshare/{share-id}` with headers `driveFileShareAccessToken` and `verifier: B64(SHA256(PWK))`; `SHK = unwrap(PWK, shareKey)`. Without password: load with the access-token header only; `SHK = shareKey`.
2. `FSK = unwrap(SHK, ENCFSK)`; load the file with header `driveFileShareAccessToken` and decrypt with FSK.
3. Obtain a blob token via `POST /rest/drive/drivefilesharetokenservice` (file ID, header `driveFileShareAccessToken`) and download blobs with query parameter `driveFileShareAccessToken`.

**Update**: `PUT /rest/drive/drivefileshareservice` (drive#181: share, optional password update {verifier, owner-encrypted password}, expiration, group key version). **Delete**: `DELETE` with the file.

---

## 16. Templates, Knowledge Base, Notes and Tasks

### 16.1 Templates and Knowledge Base

A *template group* (type 10) is created with `POST /rest/{M}/templategroupservice` (user-area-group pattern) and deleted with `DELETE`. Its root ({M}#1181), loaded directly with the template group ID as element ID (§5.7), holds:

* **E-mail templates** ({M}#1158): encrypted title, encrypted shortcut tag, and per-language contents (language code + text, HTML allowed).
* **Knowledge-base entries** ({M}#1171): encrypted title, encrypted description (rich text) and keywords.

Entries are ordinary encrypted list elements (create/update/delete via §5). Template groups can be shared (§14.5). These entities are the protocol's facility for user-authored reusable notes.

### 16.2 Notes and Tasks

This protocol version defines **no dedicated note or task (to-do) entity types**, no task lists, and no iCalendar VTODO support. Implementations that need such features MUST NOT reuse existing type identifiers; they would require new schema types in a future namespace version. Free-form notes MAY be stored as knowledge-base entries (§16.1) or as files in Drive (§15) without protocol changes.

---

## 17. Push Notifications and Alarms

### 17.1 Push Identifiers

Each device registers a *push identifier* (sys#625) in the user's push identifier list (`POST /rest/sys/pushidentifier/{list-id}`). The list ID comes from the user record's push identifier list [638]. Fields:

| Field | Value |
|---|---|
| service type [632] | Appendix A.48 |
| identifier [633] | platform token, or for SSE a client-generated random identifier |
| language [634] | UI language code |
| app [2426] | **Appendix A.48a**: `0` combined web/desktop client, `1` mail app, `2` calendar app, `3` drive app |
| display name [1498] | encrypted; a human-readable device description |
| disabled [1476] | `"0"` |
| last usage time [1704] | now |
| last notification date [1248] | null |
| area [631] | `"0"` |
| owner [630], owner group [1029] | the user group ID |

(The app codes are *not* the codes of the `app` field in account creation, where mail = 0 and calendar = 1.) Its **session key** (the push identifier's own instance session key) is used to encrypt alarm notification keys for that device; the device stores this key locally.

### 17.2 Mobile Platform Push

For platform push services the server sends wake-up or content-free messages; the app then fetches the missed notification (§17.3). New-mail notifications on some platforms are fully composed by the server from plaintext metadata (sender address, recipient address).

### 17.3 Server-Sent Events (desktop and platforms without platform push)

```
GET <notification-origin>/sse?_body=<JSON of sys#1352: identifier, userIds[]>
Headers: v = <sys version>, cv = <client version>
```

The stream consists of `\n`-separated lines:

* empty line → heartbeat;
* `data: heartbeatTimeout:<seconds>` → the client MUST treat absence of any line for that many seconds as a dead connection;
* `data: notification` → fetch the missed notification.

Reconnection: initial delay 60 s; exponential back-off `min(60 · 2^attempt, 2400)` seconds. 401/403 → the user ID is no longer valid for this identifier; remove it from local state.

**Missed notification**:

```
GET /rest/sys/missednotification/<B64URL(UTF8(identifier))>
Headers: userIds = <comma-separated user IDs>, v, cv, [lastProcessedNotificationId = <id>]
```

Response: *missed notification* (sys#1693): last processed notification ID (echo it on the next request), mail notification infos (recipient address, user ID, mail ID) and alarm notifications. 404 = nothing pending; 403 = user IDs not authorised → invalidate local alarm data. Missed notifications expire after **30 days**; a client that has not checked within that time MUST discard all local alarms and request re-scheduling from the main client.

### 17.4 Alarms (Reminders)

Alarms are scheduled **on each device** from encrypted alarm notifications so that reminders fire without the app being open and without the server learning event content.

Creation (after saving an event): `POST /rest/sys/alarmservice` (sys#1576) in session-key mode, containing:

* a *notification* transfer aggregate: a fresh notification session key *NSK* wrapped with the user group key, and alarm notifications (sys#1564 shape): operation CREATE, encrypted summary, event start, event end, alarm info (alarm identifier — random, trigger string, event reference), repeat rule copy, user ID, and **notification session keys**: for every non-disabled push identifier of the user, `push-identifier-SK(NSK)`;
* *user alarm info* transfer aggregates (one per alarm): owner group, own session key wrapped with the user group key, alarm info. These become *user alarm info* records (sys#1541) in the user's alarm list (user record [1552]).

The alarm service returns **no body**. The client never writes alarm references [946] onto the event itself. The **server** creates the user alarm info records and links them into the referenced event's alarm-info list, using the alarm info's event reference (list ID + element ID). Clients discover their alarms by reading the alarm list and grouping entries by event reference, not by reading the event. When updating an event (§13.6), the client removes its *own* references from the event (identified by list ID = its alarm list) and re-posts alarms. The server deletes the orphaned alarm infos and sends DELETE alarm notifications. The reference client relies on the server for this clean-up and never deletes alarm infos itself, but the server's behaviour has not been observed directly. The two steps are not atomic: if posting the new alarms fails, the event is left without alarms of this user.

**Trigger format**: `(-?\d+)(M|H|D|W)` — minutes, hours, days or weeks **before** the event start (e.g. `15M`, `1D`). A negative value is a reminder **after** the start (`-15M` = 15 minutes later). Readers MUST accept negative values.

The server stores the notification and delivers it to devices (§17.3). A device decrypts *NSK* with its push identifier session key, then decrypts the alarm notification **as an aggregate of a notification instance** (KDC of the notification type, path `1714/<aggregate-id>/…`). Operation DELETE removes the alarm by identifier.

**New device.** When a device registers a push identifier, the server does not replay existing alarms. The client on that device schedules them **locally**: it loads its alarm list and the referenced events, builds alarm notifications, encrypts them with a fresh notification session key wrapped with its own push identifier session key, and hands them to its local scheduler. Nothing is sent to the server. Later changes arrive through §17.3.

Repeating alarms expand occurrences locally from the repeat rule (time zone aware) honouring excluded dates and advanced rules, with the safeguards of §13.6.1.

---

## 18. Counters, Telemetry and Miscellaneous Services

| Service | Purpose |
|---|---|
| `GET/POST /rest/monitor/counterservice` | Read / write counters (Appendix A.49), e.g. unread mails per folder, storage usage |
| `POST /rest/monitor/reporterrorservice` | Submit client error reports (opt-in) |
| `POST/PUT /rest/usage/usagetestassignmentservice`, `POST/DELETE /rest/usage/usagetestparticipationservice` | Opt-in usage experiments (Appendix A.50–A.52) |
| `GET /rest/sys/versionservice` | Version history of an instance |
| `GET /rest/sys/locationservice` | Coarse client location (country) for billing defaults |
| `GET/POST /rest/{M}/newsservice` | In-app news items and acknowledgement |
| `GET /rest/{M}/translationservice` | Server-provided translation strings |
| `POST /rest/{M}/receiveinfoservice` | Admin client reports its language; response flags an outdated client version |
| `GET /rest/sys/rolloutservice` | Scheduled client-side migrations (Appendix A.17) |
| `GET /rest/sys/planservice`, `priceservice`, `upgradepriceservice`, `paymentdataservice`, `invoicedataservice`, `giftcard*`, `referralcodeservice`, `switchaccounttypeservice`, `renewalpreferenceservice`, `subscriptionrevocationservice`, `appstoresubscriptionservice`, `/rest/accounting/customeraccountservice` | Plans, pricing and billing (payment data on the accounting info is encrypted with the accounting-info session key, which the client resolves; the system administrator can also read it via public-key encryption) |
| `customdomainservice`, `customdomaincheckservice`, `brandingdomainservice`, `domainmailaddressavailabilityservice`, `mailaddressaliasservice` | Domains, branding (white-label) and addresses |
| `/rest/{M}/useraccountservice`, `/rest/sys/userservice` (DELETE), `/rest/sys/membershipservice` | User and membership administration |
| `/rest/sys/autologinservice` | Device-key based auto-login for embedded/legacy clients (device token → device key) |
| `/rest/sys/externalpropertiesservice` | Branding/properties for external mailbox pages |
| `/rest/sys/usermigrationservice`, `/rest/sys/affiliatepartnerkpiservice`, `/rest/sys/customeraccountterminationservice`, `/rest/sys/surveyservice`, `/rest/sys/signorderprocessingagreementservice`, `/rest/sys/createcustomerserverproperties`, `/rest/sys/debitservice`, `/rest/sys/customerpublickeyservice` | Administrative and business functions (payloads in Appendix B/C) |

---

### 18.1 Customer Structure

* The user record's customer [99] → *customer* (sys#31): account type, approval status, and lists of user group infos and team group infos.
* The customer → *customer info*: included and promotion storage (GB), registration address, and the *accounting info*.
* The **accounting info** holds invoice name, address and country, VAT ID, payment method and payment interval. It is encrypted with its own session key. Resolve that key through the **public** bucket permission (§7.7.4), which a leader client converts into a symmetric one, or through the admin-encrypted copy from registration.
* Plan limits: `GET /rest/sys/planservice` → (sys#2115) plan configuration (sys#2104): alias count, storage (GB), and flags for sharing, event invites, white-label, multi-user, templates, auto-responder, contact lists, scheduled mails and drive; also custom-domain tier and maximum labels.

### 18.2 Plans, Prices and Upgrades

* **Plan catalogue**: `GET /rest/sys/upgradepriceservice` with (sys#1456): optional campaign and referral code. The response (sys#1469) has per-plan prices (sys#1460):
  * monthly and reference price, first-year discount, additional-user price;
  * included aliases and storage, sharing / business / white-label flags, custom-domain count;
  * plan name and plan configuration;
  * campaign information.
* **Current price**: `GET /rest/sys/priceservice` with (sys#843) both fields null.
  **Price of a change**: (sys#843) with price request (sys#836): booking feature type (Appendix A.58), count delta, reactivate flag, and optionally payment interval, account type and business flag.
  The response (sys#859) contains the period end and the price this period / next period / future (sys#853: total, tax-included flag, interval, items per feature).

  All amounts are decimal strings.
* **Switch plan**: `POST /rest/sys/switchaccounttypeservice` with (sys#772):
  * account type `3` (paid) or `1` (free, i.e. downgrade);
  * target plan (Appendix A.55);
  * customer (null when upgrading oneself);
  * app (Appendix A.66);
  * optional referral code and survey data;
  * date null.

  Failures are precondition errors (412) whose `Precondition` header carries a reason such as `unsubscribe.too_many_users`. The reasons are listed in Appendix A.68.

  A change between a free and a paid plan moves the *customer info* to another list, so its ID changes. A client that waits for the new plan reads the customer and then the customer info, both past the cache. If the customer info returns 404, the move may have happened between the two requests: reload the customer and, if its customer info reference [160] has changed, load the customer info once more from there. If the reference is unchanged, the 404 is a real error.
* **Renewal and cancellation**: `POST /rest/sys/renewalpreferenceservice`, `/rest/sys/customeraccountterminationservice` (sys#2015: termination date, null = end of the current period; optional survey data; the UI offers the options of Appendix A.69), `/rest/sys/subscriptionrevocationservice`.
* **App-store subscriptions**: `GET /rest/sys/appstoresubscriptionservice` for subscriptions bought through Apple or Google (provider Appendix A.64).

### 18.3 Payment Data

`PUT /rest/sys/paymentdataservice` with (sys#793):

| Field | Value |
|---|---|
| payment interval [802] | `1` monthly or `12` yearly (plaintext) |
| invoice name [796] | `""` |
| invoice address [797] | address lines |
| invoice country [798] | ISO 3166-1 alpha-2 code |
| VAT ID [799] | string or `""` |
| payment method [800] | Appendix A.56 |
| payment method info [801] | null |
| payment token [803] | null |
| confirmed country [804] | country code confirmed by the user, or null |
| credit card [1320] | (sys#1313) holder name, number, CVV, expiry month and year; or null |

**All encrypted values in this DTO use cipher version 1 with the accounting info's session key.** This is the one exception to §6.2. The DTO carries no wrapped key; the server decrypts with its own copy of that key, obtained through the system-administrator encryption in §8.11.3.

The response (sys#805) contains a result (Appendix A.63) and, for cards needing 3-D Secure, a request (sys#1828: client token, nonce, BIN). The client completes 3-D Secure with the payment processor's browser SDK and posts the outcome with `POST /rest/sys/paymentdataservice` (sys#1837: client token, nonce).

**PayPal**: `GET /rest/sys/paymentdataservice` with (sys#1861): client type (Appendix A.70) and subscription app. The response (sys#790) gives a URL to open; the accounting info is updated server-side when the user returns.

### 18.4 Invoices, Gift Cards and Referrals

* **Invoice data**: `GET /rest/sys/invoicedataservice` with (sys#2185) the invoice number. The response (sys#2170) contains the invoice type, date, payment method, country, address, VAT ID, VAT rate, VAT amount, subtotal, total, VAT type, and items (sys#2162: amount, item type, single price, total, period). Appendix A.71 lists the enumerations. Rendering the document (PDF, or the XRechnung/UBL e-invoice) is entirely client-side and not part of the protocol.
* **Gift cards** (administrators):
  * *Create*: `POST /rest/sys/giftcardservice` with (sys#1803):
    * key hash [1809] = `SHA256(raw SK)`;
    * a gift-card transfer aggregate [2830]: SK wrapped with the current AGK, value (decimal amount), and encrypted message.

    This is session-key mode (cipher version 3 under AEAD). It returns the gift card ID.
  * *Link*: `<gift-card base URL>#<token>`, where token = `B64URL(9 ID bytes)` (12 characters) ‖ `B64URL(raw SK)`.
  * *Preview*: `GET /rest/sys/giftcardredeemservice` with (sys#1817): gift-card info ID, key hash, country code `""`. Decrypt the response (sys#1821) with SK from the link.
  * *Redeem*: `POST` with the same fields plus the country code. The country code is required if the account has no invoice country.
  * *List*: `GET /rest/sys/giftcardservice`. *Delete*: `DELETE`.
* **Referrals**: `POST /rest/sys/referralcodeservice` (empty body) creates the customer's referral code. The share link is `<referral base URL>?ref=<code>&s=<0|1>`. Validate a code with `GET` (sys#2062).

### 18.5 Domains, Addresses and White-Label

* **Custom domain**: `POST /rest/sys/customdomainservice` with (sys#735): domain, lower-cased and trimmed. The response (sys#731) gives a validation result (Appendix A.36) and missing DNS records.
  * The required TXT verification record is `t-verify=` + lower-case hex of the first 16 bytes of `SHA256(UTF8(domain + customerId))`.
  * Set the catch-all mailbox with `PUT` (catch-all mail group); remove the domain with `DELETE`.
  * Check DNS with `GET /rest/sys/customdomaincheckservice`.
* **Address availability on a domain**: `GET /rest/sys/domainmailaddressavailabilityservice`.
* **Aliases**: `POST /rest/sys/mailaddressaliasservice` (sys#688: group, address) adds an alias. `DELETE` (sys#785: group, address, restore flag) deactivates or reactivates it. `GET` (sys#2095: target group) returns counts.
* **Primary address**: `PUT /rest/{M}/changeprimaryaddressservice` (user, address).
* **White-label (branding) domain with a TLS certificate**:
  1. Generate a session key SK.
  2. Encrypt SK to the **system administrator's** public key (`systemkeysservice`, §7.8.7 rules).
  3. Send `POST /rest/sys/brandingdomainservice` (sys#1149): domain, the encrypted SK with its key version and protocol, and either `v1(SK, PEM private key)` plus `v1(SK, PEM certificate chain)` for a manual certificate, or both null for an automatic (ACME) certificate. Use `PUT` if the domain already exists, `DELETE` (domain) to remove it, and `GET` to list.

### 18.6 Administration Odds and Ends

* **Storage usage**: counters (Appendix A.49) through `GET /rest/monitor/counterservice` (monitor#12: counter type, row name = customer ID, column = user group ID or null for all).
* **Audit log, approval status, features**: read from the customer and customer-info records (Appendix A.54, A.57).
* **Customer server properties** (spam rules, whitelabel and e-mail sender lists, password policy): an encrypted element created with `POST /rest/sys/createcustomerserverproperties`. Its session key is wrapped with the admin key, so it is edited by PATCH like any instance.
* **Delete the whole account**: §8.9.

## 19. Client-Local Storage *(informative)*

* **Credentials** are stored encrypted with a device-held key whose protection is selectable (device lock, system password, biometrics, app password — Appendix A.53).
* **Offline cache**: an encrypted local database (key generated per persistent session) storing decrypted server instances (server-schema form), last processed event batch IDs per group, and the last sync time used for out-of-sync detection (§9.4). Range bookkeeping allows partial list caching.
* **Search index** (web clients without offline database): words are tokenised, each index key is the word encrypted deterministically (unauthenticated AES-256-CBC with a per-database IV under a database key), values are attribute/position lists encrypted (unauthenticated AES-256-CBC, random IV) with the database key; the database key and IV are wrapped with the user group key and stored with its version.
* **Entropy pool**: optional, see §7.1.

None of this is transmitted except the encrypted entropy and the wrapped database key (stored locally).

---

## 20. Security Considerations

* **Key separation**: every AEAD sub-key is bound to namespace, type and attribute path; transferring a ciphertext to another attribute or type invalidates the tag.
* **Legacy formats**: unauthenticated version-0 ciphertexts and AES-128 keys exist only for historic data; clients MUST NOT accept them for AES-256 keys outside the listed relaxed contexts, and SHOULD migrate data (KDF migration, key rotation to AES-256).
* **Non-confidential mail** inherently discloses content to the server (§12.2). User interfaces SHOULD clearly distinguish confidential and non-confidential messages.
* **Reporting** a mail discloses its session key.
* **Metadata**: sender/recipient addresses (plaintext in mail-address aggregates), dates, sizes, folder membership, counts, and calendar event approximate times (±15 days) are visible to the server.
* **Sender authenticity** depends on the hybrid protocol and identity-key verification; RSA-encrypted mail is unauthenticated. Clients SHOULD warn on status 2 (authentication failed) and 5 (RSA despite PQ keys).
* **Password strength**: Argon2id parameters are fixed; servers SHOULD rate-limit verifier attempts (429 + suspension) and require second factors where configured.
* **External mailboxes**: security depends on the pre-shared password, transmitted out of band.
* **Share links**: the fragment carries the share key; anyone holding the full link (and password, if set) can read the file until expiry or revocation.
* **Replay/rollback**: event batch IDs and patch application are server-ordered; clients MUST process batches in order and detect gaps via out-of-sync logic.
* **Constant-time comparison** MUST be used for MAC and tag verification.

---

## 21. Registries and Constants

| Constant | Value |
|---|---|
| Generated ID length | 9 bytes / 12 chars |
| KDF nonce length | 32 bytes |
| IV length | 16 bytes |
| Symmetric tag length | 32 bytes |
| AEAD padding block | 4 bytes, pad byte 0x80 |
| Fixed IV | 16 × 0x88 |
| Unit separator in KDF contexts | 0x1F |
| Max load-multiple / post-multiple / delete-multiple | 100 |
| Max range count | 1000 |
| Max blob plaintext | 10 MiB |
| Max mail body (uncompressed) | 1 MiB |
| Mail bulk operations per request | 50 |
| Event batch retention | 45 days (client threshold 44 days) |
| Missed notification TTL | 30 days |
| Calendar ID time randomisation | ±15 days |
| bcrypt cost | 8 |
| Argon2id | t=4, m=32768 KiB, p=1, 32-byte output |
| RSA | 2048 bits, e=65537 |
| ML-KEM | ML-KEM-1024 |
| Hybrid KEK info | `kek` |
| AEAD domains | `attributeEncIK␟`, `attributeEncSK␟` |
| AEAD KDF contexts | `GK and nonce instanceKey␟`, `IK instanceInstanceKey␟<KDC>`, `SK instanceSessionKey␟<KDC>` |
| Drive KDF contexts | `driveFileShareShareKey`, `driveFileShareSalt` |

(`␟` = byte 0x1F.)


---

## Appendix A. Enumerations (normative)

All enumeration values are transmitted as decimal strings unless noted.

### A.1 Group Types
| Value | Meaning |
|---|---|
| 0 | User |
| 1 | Admin |
| 2 | Mailing list |
| 3 | Customer |
| 4 | External (external user) |
| 5 | Mail (mailbox, personal or shared) |
| 6 | Contact |
| 7 | File |
| 8 | (deprecated local admin) |
| 9 | Calendar |
| 10 | Template |
| 11 | Contact list |

### A.2 Account Types
| 0 system | 1 free | 2 starter | 3 paid | 5 external |
|---|---|---|---|---|

### A.3 Permission Types
| Value | Meaning |
|---|---|
| 0 | Public (bucket permission, public-key encrypted) |
| 1 | Symmetric |
| 2 | Public-symmetric (public permission already converted to symmetric) |
| 3 | Unencrypted |
| 5 | External (bucket permission, symmetric for external users) |
| 8 | Owner list |

### A.4 Bucket Permission Types
| 2 public | 3 external |
|---|---|

### A.5 Session States
| 0 active | 1 expired | 2 deleted | 3 pending (second factor) |
|---|---|---|---|

### A.6 Membership Capability
See A.46.

### A.7 Archive Data Types
| 0 authority requests | 1 attachments | 2 mail details | 3 error reports | 4 drive file |
|---|---|---|---|---|

### A.8 Blob Access Token Kinds
| 0 archive | 1 instances |
|---|---|

### A.9 Second-Factor Types
| 0 U2F (legacy) | 1 TOTP | 2 WebAuthn |
|---|---|---|

### A.10 Crypto Protocol Versions
| Value | Meaning |
|---|---|
| 0 | RSA-OAEP-2048 (§7.8.2) |
| 1 | Symmetric (secure external) |
| 2 | Hybrid X25519 + ML-KEM-1024 (§7.8.5) |

### A.11 KDF Types
| 0 bcrypt (legacy) | 1 Argon2id |
|---|---|

### A.12 Operation Types (entity updates) and Patch Operations
Entity update: `0` create, `1` update, `2` delete. Patch: `0` add items, `1` remove items, `2` replace.

### A.13 Encryption Authentication Status
| Value | Meaning |
|---|---|
| 0 | RSA, no authentication |
| 1 | Hybrid, sender authentication succeeded |
| 2 | Hybrid, sender authentication failed |
| 3 | AES (symmetric, e.g. external mailbox), no authentication |
| 4 | Sent by this user with the hybrid protocol |
| 5 | RSA although recipient had PQ keys |

### A.14 Key Verification States
Stored (local trust DB): `0` no entry, `1` verified manually, `2` verified trust-on-first-use, `3` not supported.
Presentable (stored encrypted per mail): `"0"` none, `"1"` secure (manually verified), `"2"` alert.
Identity-key verification methods: `0` text fingerprint, `1` QR code. QR results: `0` OK, `1` malformed payload, `2` address not found, `3` fingerprint mismatch.

### A.15 Public Key Identifier Types
| 0 mail address | 1 group ID | 2 key rotation ID |
|---|---|---|

### A.16 Public Key Signature Types
| 0 RSA + X25519 | 1 hybrid PQ | 2 former RSA group key |
|---|---|---|

### A.17 Rollout Types
| Value | Client action |
|---|---|
| 0 | Create user identity key pair |
| 1 | Create shared-mailbox identity key pair |
| 2 | Rotate admin or user group key |
| 3 | Rotate other group keys |
| 4 | Apply pending group-key updates |
| 5 | Switch attribute encryption to AEAD |
| 6 | Migrate legacy inbox rules to expanded inbox rules (§11.11.2). Mail clients only: a calendar-only or drive-only client MUST leave this rollout pending |
| 7 | Share instance keys |

### A.18 Group Key Rotation Types
| 0 user | 1 admin (single-user account) | 2 team | 3 user area | 4 customer | 5 admin (multi-user account) | 6 admin (multi-admin account) | 7 instance-key sharing after customer rotation | 8 instance-key sharing after internal mail group rotation |
|---|---|---|---|---|---|---|---|---|

### A.19 Operation Status
| 0 success | 1 in progress | 2 failure |
|---|---|---|

### A.20 Client Platform (`cp` header)
| 0 unknown | 1 iOS mail app | 2 Android mail app | 3 iOS calendar app | 4 Android calendar app | 5 iOS drive app | 6 Android drive app | 7 web | 8 desktop unknown | 9 desktop macOS | 10 desktop Linux | 11 desktop Windows |
|---|---|---|---|---|---|---|---|---|---|---|---|

### A.21 Mail Set Kinds
| 0 custom folder | 1 inbox | 2 sent | 3 trash | 4 archive | 5 spam | 6 drafts | 7 all | 8 label | 9 imported | 10 scheduled |
|---|---|---|---|---|---|---|---|---|---|---|

### A.22 Mail States
| 0 draft | 1 sent | 2 received | 3 sending |
|---|---|---|---|

### A.23 Reply Types
| 0 none | 1 replied | 2 forwarded | 3 replied and forwarded |
|---|---|---|---|

### A.24 Phishing Status
| 0 unknown | 1 suspicious | 2 whitelisted |
|---|---|---|

### A.25 Mail Authentication Status
| Value | Meaning |
|---|---|
| 0 | Authenticated (all checks passed) |
| 1 | Hard fail (domain policy or SPF) |
| 2 | Soft fail (service policy, e.g. missing authentication) |
| 3 | Invalid From header |
| 4 | Missing From header |

### A.26 Mail Method (iCalendar)
| 0 none | 1 PUBLISH | 2 REQUEST | 3 REPLY | 4 ADD | 5 CANCEL | 6 REFRESH | 7 COUNTER | 8 DECLINECOUNTER |
|---|---|---|---|---|---|---|---|---|

### A.27 Inbox Processing State
| Value | Meaning |
|---|---|
| 0 | Rules processed and spam prediction made |
| 1 | Rules not processed |
| 2 | Rule applied |
| 3 | Rules processed, spam prediction pending |
| 4 | Rules not processed, do not run spam prediction |

### A.28 Mail Report Types
| 0 phishing | 1 spam |
|---|---|

### A.29 Conversation Types
| 0 new | 1 reply | 2 forward | 3 unknown |
|---|---|---|---|

### A.30 Inbox Rule Condition Types
| Value | Condition |
|---|---|
| 0 | From equals |
| 1 | To equals |
| 2 | Cc equals |
| 3 | Bcc equals |
| 4 | Subject contains |
| 5 | Header contains |
| 6 | Any recipient equals |
| 7 | Has attachment |
| 8 | Has no attachment |

### A.31 Inbox Rule Action Types
| 0 move | 1 label | 2 mark read | 3 exclude from spam filter |
|---|---|---|---|

### A.32 Server Spam Rules
Rule type: `1` whitelist, `2` blacklist, `3` discard. Field: `0` from, `1` to, `2` cc, `3` bcc, `4` any recipient. Client spam decisions: `0` none, `1` whitelist, `2` blacklist, `3` discard. "Report moved mails" setting: `0` always ask, `1` automatically (spam only), `3` never.

### A.33 Reported Field Types (phishing markers)
| 0 from address (authenticated) | 1 from address (not authenticated) | 2 from domain (authenticated) | 3 from domain (not authenticated) | 4 subject | 5 link URL | 6 link domain |
|---|---|---|---|---|---|---|

Marker status: `0` active, `1` inactive.

### A.34 E-mail Signature Types
| 0 default | 1 custom | 2 none | 3 company |
|---|---|---|---|

### A.35 Out-of-Office Message Types
| 0 default (external) | 1 inside organisation |
|---|---|

### A.36 DNS Record Types (custom domains)
| 0 MX | 1 SPF (TXT) | 2 DKIM (CNAME) | 3 DMARC (TXT) | 4 MTA-STS (CNAME) | 5 verification (TXT) |
|---|---|---|---|---|---|

Custom domain check results: `0` OK, `1` DNS lookup failed, `2` domain not found, `3` name server not found. Validation results additionally: `4` domain not available, `5` validation failed.

### A.37 Mailbox Migration Status
| 0 running | 1 paused | 2 postponed | 3 finished | 4 error | 5 authentication error | 6 cancelled | 7 all-mail mailbox not available via IMAP | 8 all folders permanently deleted |
|---|---|---|---|---|---|---|---|---|

### A.38 Migration Folder Sync Status
| 0 running | 1 paused | 2 finished | 3 not synced | 4 cancelled |
|---|---|---|---|---|

### A.39 Time Format
| 0 24-hour | 1 12-hour |
|---|---|

### A.40 Week Start
| 0 Monday | 1 Sunday | 2 Saturday |
|---|---|---|

### A.41 Calendar Attendee Status
| Value | Meaning | iCalendar PARTSTAT |
|---|---|---|
| 0 | Added (not yet invited) | NEEDS-ACTION |
| 1 | Needs action | NEEDS-ACTION |
| 2 | Accepted | ACCEPTED |
| 3 | Declined | DECLINED |
| 4 | Tentative | TENTATIVE |

### A.42 Repeat Frequency
| 0 daily | 1 weekly | 2 monthly | 3 annually |
|---|---|---|---|

### A.43 Repeat End Type
| 0 never | 1 after count | 2 until date |
|---|---|---|

### A.44 Advanced Repeat Rule Types
| 0 BYMINUTE | 1 BYHOUR | 2 BYDAY | 3 BYMONTHDAY | 4 BYYEARDAY | 5 BYWEEKNO | 6 BYMONTH | 7 BYSETPOS | 8 WKST |
|---|---|---|---|---|---|---|---|---|

Weekday codes in BYDAY/WKST values: `MO TU WE TH FR SA SU`.

### A.45 Contact Field Types
* Address / mail address / website: `0` private, `1` work, `2` other, `3` custom.
* Phone: `0` private, `1` work, `2` mobile, `3` fax, `4` other, `5` custom.
* Social: `0` Twitter/X, `1` Facebook, `2` Xing, `3` LinkedIn, `4` Bluesky, `5` Fediverse, `6` other, `7` custom.
* Relationship: `0` parent, `1` brother, `2` sister, `3` child, `4` friend, `5` relative, `6` spouse, `7` partner, `8` assistant, `9` manager, `10` other, `11` custom.
* Messenger: `0` Signal, `1` WhatsApp, `2` Telegram, `3` Discord, `4` Matrix, `5` other, `6` custom.
* Custom date: `0` anniversary, `1` other, `2` custom.

### A.46 Share Capability
| 0 read | 1 write | 2 invite (manage) |
|---|---|---|

### A.47 Drive Folder Types
| 0 regular | 1 root | 2 trash |
|---|---|---|

### A.48 Push Service Types
| 0 Android (platform push) | 1 iOS (platform push) | 2 e-mail | 3 SSE |
|---|---|---|---|

### A.48a Push Identifier App
| 0 combined web/desktop client | 1 mail app | 2 calendar app | 3 drive app |
|---|---|---|---|

### A.49 Counter Types
| 0 default | 1 signup | 2 unread mails | 3 user storage (legacy) | 4 group storage (legacy) | 5 user storage | 6 group storage |
|---|---|---|---|---|---|---|

### A.50 Usage Test State
| 0 created | 1 live | 2 paused | 3 finished | 4 finalised |
|---|---|---|---|---|

### A.51 Usage Test Metric Types
| 0 number | 1 enum | 2 Likert | 3 string |
|---|---|---|---|

### A.52 Usage Test Participation Mode
| 0 once | 1 unlimited |
|---|---|

### A.53 Local Credential Protection Modes *(informative)*
Device lock · system password · biometrics · app password.

### A.54 Approval Status (customer)
| 0 registration approved | 1 approval needed | 2 sending approved | 3 invoice not paid | 4 spam sender | 6 delayed | 8 paid subscription needed | 9 initial payment pending | 10 no activity | 11 downgrade failed |
|---|---|---|---|---|---|---|---|---|---|

### A.55 Plan Types
| 0 Premium | 2 Pro | 3 Teams | 4 Premium Business | 5 Teams Business | 6 Revolutionary | 7 Legend | 8 Essential | 9 Advanced | 10 Unlimited | 11 Free |
|---|---|---|---|---|---|---|---|---|---|---|

### A.56 Payment Method Types
| 0 invoice | 1 credit card | 2 SEPA | 3 PayPal | 4 account balance | 5 App Store | 6 Google Play |
|---|---|---|---|---|---|---|

### A.57 Feature Flags (customer features)
`0` disable contacts, `1` disable mail export, `2` internal communication only, `3` delete mails on password reset, `4` white-label parent, `5` white-label child, `6` reply only, `7` disable default signature, `8` hide buy dialogs, `9` disable calendar, `10` external e-mail provider, `11` business features, `12` affiliate partner, `13` knowledge base, `14` newsletter, `15` allow upgrade with invoice, `17` multiple users, `18` key verification, `19` client spam classification, `20` quick actions, `21` receives no vendor newsletters, `22` drive (internal beta), `23` solution partner, `24` IMAP sync migration, `25` respect MX record, `26` drive (public beta).

### A.58 Booking Item Feature Types
`0` legacy users, `1` storage, `2` alias, `3` shared mail group, `4` white-label, `5` contact form, `6` white-label child, `7` local admin group, `8` discount, `9` sharing, `10` business, `11` Revolutionary, `12` Legend, `13` Essential, `14` Advanced, `15` Unlimited.

### A.59 Invoice Status
`0` created, `1` published (automatic), `2` published (manual), `3` paid, `4` debit failed, `5` disputed, `6` cancelled, `7` partner-managed, `8` first reminder, `9` refunded, `10` dispute accepted, `11` second reminder.

### A.60 Posting Types
`0` generic, `1` usage fee, `2` credit, `3` dispute, `4` suspension, `5` payment, `6` refund, `7` suspension cancel, `8` gift card, `9` sales commission.

### A.61 Certificate State / Type (custom domains)
State: `0` valid, `1` validating, `2` invalid. Type: `0` manual, `1` automatic (ACME).

### A.62 Deactivation Reasons
`0` user request, `1` anti-spam, `2` unused, `3` payment dispute, `4` custom, `5` mass sign-up.

### A.63 Payment Data Result Types
`0` OK, `1` country mismatch, `2` invalid VAT ID, `3` card declined, `4` CVV invalid, `5` payment provider not available, `6` other provider error, `7` account rejected, `8` could not verify VAT ID, `9` card date invalid, `10` card number invalid, `11` verification limit reached.

### A.64 Subscription Providers
`0` Google, `1` Apple, `2` the service operator.

### A.65 File Import Status
| 0 running | 1 paused | 2 cancelled | 3 finished |
|---|---|---|---|

### A.66 Account-Creation App (field "app" of {M}#648)
| 0 mail | 1 calendar |
|---|---|

### A.67 Client Classifier Types (field "classifier type" of {M}#1756)
| 20 client classification | 21 customer inbox rules |
|---|---|

### A.68 Downgrade / Booking Refusal Reasons (`Precondition` header values)
`unsubscribe.too_many_users`, `unsubscribe.custom_mail_address`, `unsubscribe.too_many_calendars`, `unsubscirbe.invalid_calendar_type` (sic), `unsubscribe.too_many_aliases`, `unsubscribe.too_much_storage`, `unsubscribe.too_many_domains`, `unsubscribe.has_template_group`, `unsubscribe.whitelabel_domain_active`, `unsubscribe.shared_group_active`, `unsubscribe.has_contact_form`, `unsubscribe.not_enough_credit`, `unsubscribe.invoice_not_paid`, `unsubscribe.has_contact_list_group`, `unsubscribe.active_appstore_subscription`, `unsubscribe.label_limit_exceeded`, `unsubscribe.has_scheduled_mails`, `unsubscribe.drive_not_empty`, `unsubscribe.no_payment_method`, `unsubscribe.has_running_migrations`, `unsubscribe.custom_signature_limit_exceeded`; for bookings: `bookingservice.too_many_domains`, `bookingservice.too_many_aliases`, `bookingservice.too_much_storage_used`, `bookingservice.shared_group_active`, `bookingservice.whitelabel_domain_active`, `bookingservice.has_template_group`.

### A.69 Termination Period Options
| 0 end of current period | 1 future date |
|---|---|

### A.70 Client Type (payment requests)
| 0 browser | 1 desktop | 2 app |
|---|---|---|

### A.71 Invoice Enumerations
Invoice type: `0` invoice, `1` credit, `2` referral credit. VAT type: `0` no VAT, `1` VAT added, `2` VAT included (shown), `3` VAT included (hidden), `4` no VAT charged by the operator. Invoice payment method: `0` invoice, `1` credit card, `2` SEPA (unused), `3` PayPal, `4` account balance. Item types are server-defined (e.g. `0` user, `4` storage package, `6` alias package, `8` shared mailbox, `9` white-label, `13` discount, …) and are displayed by name only.

### A.72 Spam Filter Behaviour (mailbox properties [2256])
| 0 default | 1 strict |
|---|---|


---

## Appendix B. Service Endpoint Catalogue (normative)

All services are invoked at `<api-origin>/rest/<namespace>/<service>`. "In" is the request body type, "Out" is the response body type; "—" means no body. Type numbers refer to Appendix C. `{M}` denotes the mail application namespace identifier (§3.2).

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/rest/sys/admingroupkeyrotationservice` | — | Admin Group Key Rotation Get Out (sys#2546) |
| POST | `/rest/sys/admingroupkeyrotationservice` | Admin Group Key Rotation Post In (sys#2364) | — |
| PUT | `/rest/sys/admingroupkeyrotationservice` | Admin Group Key Rotation Put In (sys#2536) | — |
| GET | `/rest/sys/affiliatepartnerkpiservice` | — | Affiliate Partner Kpi Service Get Out (sys#2461) |
| POST | `/rest/sys/alarmservice` | Alarm Service Post (sys#1576) | — |
| GET | `/rest/sys/appstoresubscriptionservice` | App Store Subscription Get In (sys#2500) | App Store Subscription Get Out (sys#2497) |
| GET | `/rest/sys/autologinservice` | Auto Login Data Get (sys#431) | Auto Login Data Return (sys#438) |
| POST | `/rest/sys/autologinservice` | Auto Login Data Return (sys#438) | Auto Login Post Return (sys#441) |
| DELETE | `/rest/sys/autologinservice` | Auto Login Data Delete (sys#435) | — |
| GET | `/rest/sys/brandingdomainservice` | — | Branding Domain Get Return (sys#1723) |
| POST | `/rest/sys/brandingdomainservice` | Branding Domain Data (sys#1149) | — |
| PUT | `/rest/sys/brandingdomainservice` | Branding Domain Data (sys#1149) | — |
| DELETE | `/rest/sys/brandingdomainservice` | Branding Domain Delete Data (sys#1155) | — |
| POST | `/rest/sys/changekdfservice` | Change Kdf Post In (sys#2198) | — |
| POST | `/rest/sys/changepasswordservice` | Change Password Post In (sys#534) | — |
| POST | `/rest/sys/closesessionservice` | Close Session Service Post (sys#1595) | — |
| POST | `/rest/sys/companyemailsignaturemanagementservice` | Company Email Signature Management Post In (sys#3009) | Company Email Signature Management Post Out (sys#3012) |
| DELETE | `/rest/sys/companyemailsignaturemanagementservice` | Company Email Signature Management Delete In (sys#3015) | — |
| POST | `/rest/sys/createcustomerserverproperties` | Create Customer Server Properties Data (sys#961) | Create Customer Server Properties Return (sys#964) |
| GET | `/rest/sys/customdomaincheckservice` | Custom Domain Check Get In (sys#1586) | Custom Domain Check Get Out (sys#1589) |
| POST | `/rest/sys/customdomainservice` | Custom Domain Data (sys#735) | Custom Domain Return (sys#731) |
| PUT | `/rest/sys/customdomainservice` | Custom Domain Data (sys#735) | — |
| DELETE | `/rest/sys/customdomainservice` | Custom Domain Data (sys#735) | — |
| POST | `/rest/sys/customeraccountterminationservice` | Customer Account Termination Post In (sys#2015) | Customer Account Termination Post Out (sys#2018) |
| GET | `/rest/sys/customerpublickeyservice` | — | Public Key Get Out (sys#412) |
| DELETE | `/rest/sys/customerservice` | Delete Customer Data (sys#641) | — |
| PUT | `/rest/sys/debitservice` | Debit Service Put Data (sys#1041) | — |
| GET | `/rest/sys/domainmailaddressavailabilityservice` | Domain Mail Address Availability Data (sys#599) | Domain Mail Address Availability Return (sys#602) |
| GET | `/rest/sys/externalpropertiesservice` | — | External Properties Return (sys#663) |
| GET | `/rest/sys/giftcardredeemservice` | Gift Card Redeem Data (sys#1817) | Gift Card Redeem Get Return (sys#1821) |
| POST | `/rest/sys/giftcardredeemservice` | Gift Card Redeem Data (sys#1817) | — |
| GET | `/rest/sys/giftcardservice` | — | Gift Card Get Return (sys#1798) |
| POST | `/rest/sys/giftcardservice` | Gift Card Create Data (sys#1803) | Gift Card Create Return (sys#1813) |
| DELETE | `/rest/sys/giftcardservice` | Gift Card Delete Data (sys#1810) | — |
| GET | `/rest/sys/groupkeyrotationinfoservice` | — | Group Key Rotation Info Get Out (sys#2342) |
| POST | `/rest/sys/groupkeyrotationservice` | Group Key Rotation Post In (sys#2338) | — |
| GET | `/rest/sys/identitykeyservice` | Identity Key Get In (sys#2590) | Identity Key Get Out (sys#2595) |
| POST | `/rest/sys/identitykeyservice` | Identity Key Post In (sys#2599) | — |
| GET | `/rest/sys/instancekeypermissionservice` | Instance Key Permission Service Get In (sys#2871) | Instance Key Permission Service Get Out (sys#2875) |
| POST | `/rest/sys/instancekeypermissionservice` | Instance Key Permission Service Post In (sys#2867) | — |
| GET | `/rest/sys/invoicedataservice` | Invoice Data Get In (sys#2185) | Invoice Data Get Out (sys#2170) |
| GET | `/rest/sys/locationservice` | — | Location Service Get Return (sys#1321) |
| GET | `/rest/sys/mailaddressaliasservice` | Mail Address Alias Get In (sys#2095) | Mail Address Alias Service Return (sys#692) |
| POST | `/rest/sys/mailaddressaliasservice` | Mail Address Alias Service Data (sys#688) | — |
| DELETE | `/rest/sys/mailaddressaliasservice` | Mail Address Alias Service Data Delete (sys#785) | — |
| POST | `/rest/sys/membershipservice` | Membership Add Data (sys#505) | — |
| PUT | `/rest/sys/membershipservice` | Membership Put In (sys#2404) | — |
| DELETE | `/rest/sys/membershipservice` | Membership Remove Data (sys#867) | — |
| GET | `/rest/sys/multiplemailaddressavailabilityservice` | Multiple Mail Address Availability Data (sys#2030) | Multiple Mail Address Availability Return (sys#2033) |
| GET | `/rest/sys/paymentdataservice` | Payment Data Service Get Data (sys#1861) | Payment Data Service Get Return (sys#790) |
| POST | `/rest/sys/paymentdataservice` | Payment Data Service Post Data (sys#1837) | — |
| PUT | `/rest/sys/paymentdataservice` | Payment Data Service Put Data (sys#793) | Payment Data Service Put Return (sys#805) |
| GET | `/rest/sys/planservice` | — | Plan Service Get Out (sys#2115) |
| GET | `/rest/sys/priceservice` | Price Service Data (sys#843) | Price Service Return (sys#859) |
| GET | `/rest/sys/publickeyservice` | Public Key Get In (sys#409) | Public Key Get Out (sys#412) |
| PUT | `/rest/sys/publickeyservice` | Public Key Put In (sys#2150) | — |
| GET | `/rest/sys/referralcodeservice` | Referral Code Get In (sys#2062) | — |
| POST | `/rest/sys/referralcodeservice` | Referral Code Post In (sys#2065) | Referral Code Post Out (sys#2067) |
| GET | `/rest/sys/registrationcaptchaservice` | Registration Captcha Service Get Data (sys#1479) | Registration Captcha Service Return (sys#678) |
| POST | `/rest/sys/registrationcaptchaservice` | Registration Captcha Service Data (sys#674) | — |
| GET | `/rest/sys/registrationservice` | — | Registration Service Data (sys#316) |
| POST | `/rest/sys/registrationservice` | Registration Service Data (sys#316) | Registration Return (sys#326) |
| POST | `/rest/sys/renewalpreferenceservice` | Renewal Preference Service Post In (sys#2740) | — |
| DELETE | `/rest/sys/resetfactorsservice` | Reset Factors Delete Data (sys#1419) | — |
| POST | `/rest/sys/resetpasswordservice` | Reset Password Post In (sys#584) | — |
| GET | `/rest/sys/rolloutservice` | — | Rollout Get Out (sys#2607) |
| GET | `/rest/sys/saltservice` | Salt Data (sys#417) | Salt Return (sys#420) |
| GET | `/rest/sys/secondfactorauthallowedservice` | — | Second Factor Auth Allowed Return (sys#546) |
| GET | `/rest/sys/secondfactorauthservice` | Second Factor Auth Get Data (sys#1233) | Second Factor Auth Get Return (sys#1236) |
| POST | `/rest/sys/secondfactorauthservice` | Second Factor Auth Data (sys#541) | — |
| DELETE | `/rest/sys/secondfactorauthservice` | Second Factor Auth Delete Data (sys#1755) | — |
| POST | `/rest/sys/sessionservice` | Create Session Data (sys#1211) | Create Session Return (sys#1219) |
| POST | `/rest/sys/signorderprocessingagreementservice` | Sign Order Processing Agreement Data (sys#1342) | — |
| POST | `/rest/sys/subscriptionrevocationservice` | Subscription Revocation Service Post In (sys#2771) | — |
| POST | `/rest/sys/surveyservice` | Survey Data Post In (sys#2563) | — |
| POST | `/rest/sys/switchaccounttypeservice` | Switch Account Type Post In (sys#772) | — |
| GET | `/rest/sys/systemkeysservice` | — | System Keys Return (sys#301) |
| POST | `/rest/sys/takeoverdeletedaddressservice` | Take Over Deleted Address Data (sys#1759) | — |
| GET | `/rest/sys/timelockcaptchaservice` | Timelock Captcha Get In (sys#2629) | Timelock Captcha Get Out (sys#2632) |
| POST | `/rest/sys/updatekdfnonceservice` | Update Kdf Nonce Post In (sys#2752) | Update Kdf Nonce Post Out (sys#2755) |
| POST | `/rest/sys/updatepermissionkeyservice` | Update Permission Key Data (sys#445) | — |
| POST | `/rest/sys/updatesessionkeysservice` | Update Session Keys Post In (sys#2049) | — |
| GET | `/rest/sys/upgradepriceservice` | Upgrade Price Service Data (sys#1456) | Upgrade Price Service Return (sys#1469) |
| POST | `/rest/sys/usergroupkeyrotationservice` | User Group Key Rotation Post In (sys#2471) | — |
| POST | `/rest/sys/usermigrationservice` | User Migration Service Post In (sys#2979) | User Migration Service Post Out (sys#2982) |
| DELETE | `/rest/sys/userservice` | User Data Delete (sys#404) | — |
| POST | `/rest/sys/verifiertokenservice` | Verifier Token Service In (sys#2517) | Verifier Token Service Out (sys#2510) |
| GET | `/rest/sys/versionservice` | Version Data (sys#487) | Version Return (sys#493) |
| POST | `/rest/{M}/applylabelservice` | Apply Label Service Post In ({M}#1504) | — |
| POST | `/rest/{M}/calendarservice` | User Area Group Post Data ({M}#964) | Create Group Post Return ({M}#985) |
| DELETE | `/rest/{M}/calendarservice` | Calendar Delete In ({M}#982) | — |
| PUT | `/rest/{M}/changeprimaryaddressservice` | Change Primary Address Service Put In ({M}#1671) | — |
| POST | `/rest/{M}/clientclassifierresultservice` | Client Classifier Result Post In ({M}#1730) | — |
| POST | `/rest/{M}/contactlistgroupservice` | User Area Group Post Data ({M}#964) | Create Group Post Return ({M}#985) |
| DELETE | `/rest/{M}/contactlistgroupservice` | User Area Group Delete Data ({M}#1190) | — |
| POST | `/rest/{M}/customeraccountservice` | Customer Account Create Data ({M}#648) | — |
| POST | `/rest/{M}/draftservice` | Draft Create Data ({M}#508) | Draft Create Return ({M}#516) |
| PUT | `/rest/{M}/draftservice` | Draft Update Data ({M}#519) | Draft Update Return ({M}#523) |
| POST | `/rest/{M}/encrypt{M}propertiesservice` | Encrypt {M} Properties Data ({M}#473) | — |
| PUT | `/rest/{M}/entropyservice` | Entropy Data ({M}#1122) | — |
| POST | `/rest/{M}/externaluserservice` | External User Data ({M}#145) | — |
| POST | `/rest/{M}/groupinvitationservice` | Group Invitation Post Data ({M}#1002) | Group Invitation Post Return ({M}#1006) |
| PUT | `/rest/{M}/groupinvitationservice` | Group Invitation Put Data ({M}#1011) | — |
| DELETE | `/rest/{M}/groupinvitationservice` | Group Invitation Delete Data ({M}#1016) | — |
| POST | `/rest/{M}/imapfolderservice` | Imap Folder Post In ({M}#1929) | Imap Folder Post Out ({M}#1937) |
| DELETE | `/rest/{M}/imapfolderservice` | Imap Folder Delete In ({M}#1940) | — |
| POST | `/rest/{M}/imapservice` | Imap Post In ({M}#1944) | Imap Post Out ({M}#1955) |
| PUT | `/rest/{M}/imapservice` | Imap Put In ({M}#1979) | — |
| DELETE | `/rest/{M}/imapservice` | Imap Delete In ({M}#1958) | — |
| GET | `/rest/{M}/importmailservice` | Import Mail Get In ({M}#1582) | Import Mail Get Out ({M}#1591) |
| POST | `/rest/{M}/importmailservice` | Import Mail Post In ({M}#1570) | Import Mail Post Out ({M}#1579) |
| POST | `/rest/{M}/listunsubscribeservice` | List Unsubscribe Data ({M}#867) | — |
| POST | `/rest/{M}/mailexporttokenservice` | — | Mail Export Token Service Post Out ({M}#1605) |
| POST | `/rest/{M}/mailfolderservice` | Create Mail Folder Data ({M}#450) | Create Mail Folder Return ({M}#455) |
| PUT | `/rest/{M}/mailfolderservice` | Update Mail Folder Data ({M}#1311) | — |
| DELETE | `/rest/{M}/mailfolderservice` | Delete Mail Folder Data ({M}#458) | — |
| POST | `/rest/{M}/mailgroupservice` | Create Mail Group Data ({M}#707) | Mail Group Post Out ({M}#1668) |
| DELETE | `/rest/{M}/mailgroupservice` | Delete Group Data ({M}#713) | — |
| DELETE | `/rest/{M}/mailservice` | Delete Mail Data ({M}#419) | — |
| POST | `/rest/{M}/mailboxmigrationfolderservice` | Mailbox Migration Folder Post In ({M}#2225) | Mailbox Migration Folder Post Out ({M}#2230) |
| DELETE | `/rest/{M}/mailboxmigrationfolderservice` | Mailbox Migration Folder Delete In ({M}#2233) | — |
| GET | `/rest/{M}/mailboxmigrationoauthconfigservice` | Mailbox Migration Oauth Config Get In ({M}#1969) | Mailbox Migration Oauth Config Get Out ({M}#1972) |
| POST | `/rest/{M}/mailboxmigrationservice` | Mailbox Migration Post In ({M}#2237) | Mailbox Migration Post Out ({M}#2241) |
| PUT | `/rest/{M}/mailboxmigrationservice` | Mailbox Migration Put In ({M}#2247) | — |
| DELETE | `/rest/{M}/mailboxmigrationservice` | Mailbox Migration Delete In ({M}#2244) | — |
| POST | `/rest/{M}/managelabelservice` | Manage Label Service Post In ({M}#1484) | Manage Label Service Post Out ({M}#1490) |
| PUT | `/rest/{M}/managelabelservice` | Manage Label Service Put In ({M}#1493) | — |
| DELETE | `/rest/{M}/managelabelservice` | Manage Label Service Delete In ({M}#1500) | — |
| POST | `/rest/{M}/movemailservice` | Move Mail Data ({M}#445) | Move Mail Post Out ({M}#1721) |
| GET | `/rest/{M}/newsservice` | — | News Out ({M}#1256) |
| POST | `/rest/{M}/newsservice` | News In ({M}#1259) | — |
| POST | `/rest/{M}/populateclientspamtrainingdataservice` | Populate Client Spam Training Data Post In ({M}#1778) | — |
| POST | `/rest/{M}/processinboxservice` | Process Inbox Post In ({M}#1764) | — |
| POST | `/rest/{M}/receiveinfoservice` | Receive Info Service Data ({M}#570) | Receive Info Service Post Out ({M}#1641) |
| POST | `/rest/{M}/reportmailservice` | Report Mail Post Data ({M}#1066) | — |
| GET | `/rest/{M}/resolveconversationsservice` | Resolve Conversations Service Get In ({M}#1645) | Resolve Conversations Service Get Out ({M}#1648) |
| POST | `/rest/{M}/senddraftservice` | Send Draft Data ({M}#547) | Send Draft Return ({M}#557) |
| DELETE | `/rest/{M}/senddraftservice` | Send Draft Delete In ({M}#1785) | — |
| POST | `/rest/{M}/simplemovemailservice` | Simple Move Mail Post In ({M}#1469) | Move Mail Post Out ({M}#1721) |
| POST | `/rest/{M}/templategroupservice` | User Area Group Post Data ({M}#964) | Create Group Post Return ({M}#985) |
| DELETE | `/rest/{M}/templategroupservice` | User Area Group Delete Data ({M}#1190) | — |
| GET | `/rest/{M}/translationservice` | Translation Get In ({M}#1436) | Translation Get Out ({M}#1439) |
| POST | `/rest/{M}/unreadmailstateservice` | Unread Mail State Post In ({M}#1474) | — |
| POST | `/rest/{M}/useraccountservice` | User Account Create Data ({M}#663) | User Account Post Out ({M}#1664) |
| GET | `/rest/storage/archiveenumerationservice` | Archive Enumeration Get In (storage#211) | Archive Enumeration Get Out (storage#215) |
| POST | `/rest/storage/blobaccesstokenservice` | Blob Access Token Post In (storage#77) | Blob Access Token Post Out (storage#81) |
| PUT | `/rest/storage/blobreferenceservice` | Blob Reference Put In (storage#94) | — |
| DELETE | `/rest/storage/blobreferenceservice` | Blob Reference Delete In (storage#100) | — |
| GET | `/rest/storage/blobservice` | Blob Get In (storage#50) | — |
| POST | `/rest/storage/blobservice` | — | Blob Post Out (storage#125) |
| POST | `/rest/drive/drivecopyservice` | Drive Copy Service Post In (drive#107) | Drive Copy Service Post Out (drive#115) |
| POST | `/rest/drive/drivefileshareservice` | Drive File Share Service Post In (drive#168) | — |
| PUT | `/rest/drive/drivefileshareservice` | Drive File Share Service Put In (drive#181) | — |
| DELETE | `/rest/drive/drivefileshareservice` | Drive File Share Service Delete In (drive#187) | — |
| POST | `/rest/drive/drivefilesharetokenservice` | Drive File Share Token Service Post In (drive#200) | Drive File Share Token Service Post Out (drive#203) |
| POST | `/rest/drive/drivefolderservice` | Drive Folder Service Post In (drive#84) | Drive Folder Service Post Out (drive#89) |
| PUT | `/rest/drive/drivefolderservice` | Drive Folder Service Put In (drive#97) | — |
| DELETE | `/rest/drive/drivefolderservice` | Drive Folder Service Delete In (drive#101) | — |
| POST | `/rest/drive/driveitemservice` | Drive Item Post In (drive#67) | Drive Item Post Out (drive#71) |
| PUT | `/rest/drive/driveitemservice` | Drive Item Put In (drive#74) | — |
| DELETE | `/rest/drive/driveitemservice` | Drive Item Delete In (drive#79) | Drive Item Service Delete Out (drive#118) |
| POST | `/rest/drive/driveservice` | Drive Post In (drive#61) | — |
| GET | `/rest/monitor/counterservice` | Read Counter Data (monitor#12) | Read Counter Return (monitor#16) |
| POST | `/rest/monitor/counterservice` | Write Counter Data (monitor#49) | — |
| POST | `/rest/monitor/reporterrorservice` | Report Error In (monitor#335) | — |
| POST | `/rest/usage/usagetestassignmentservice` | Usage Test Assignment In (usage#53) | Usage Test Assignment Out (usage#63) |
| PUT | `/rest/usage/usagetestassignmentservice` | Usage Test Assignment In (usage#53) | Usage Test Assignment Out (usage#63) |
| POST | `/rest/usage/usagetestparticipationservice` | Usage Test Participation In (usage#80) | Usage Test Participation Out (usage#90) |
| DELETE | `/rest/usage/usagetestparticipationservice` | Usage Test Participation Delete In (usage#94) | — |
| GET | `/rest/accounting/customeraccountservice` | — | Customer Account Return (accounting#86) |
| GET | `/rest/base/applicationtypesservice` | — | — |

## Appendix C. Data Model Catalogue (normative)

Kind, Type, Card and association Kind are descriptive renderings of the schema-document strings defined in §6.4 (e.g. "Element" = `ELEMENT_TYPE`, "0..1" = `ZeroOrOne`, "embedded" = `AGGREGATION`).

Each entry lists: the numeric type identifier, a descriptive title, the type kind, the REST resource segment (for persistent types), the schema version in which the namespace is currently published, and whether the type carries encrypted attributes.

Value columns: **Attr** = numeric attribute identifier used as the JSON key on the wire; **Label** = descriptive label (non-normative); **Type** = value type (§4.3); **Card** = cardinality; **Enc** = value is encrypted (§7.4); **Final** = attribute is immutable after creation and MUST NOT be patched; **Maps to** = for transfer aggregates, the attribute identifier of the destination attribute used when computing associated data (§7.6).

Association columns: **Attr**, **Label**, **Kind** (embedded aggregate or reference form), **Target** (namespace#typeId), **Card**.


### C.1 Namespace `sys` (schema version 160)


#### sys#0 — Key Pair

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2 | public RSA key | Bytes | 0..1 |  | ✔ |  |
| 3 | symmetric encrypted private RSA key | Bytes | 0..1 |  | ✔ |  |
| 2144 | public ECC key | Bytes | 0..1 |  | ✔ |  |
| 2145 | symmetric encrypted private ECC key | Bytes | 0..1 |  | ✔ |  |
| 2146 | public ML-KEM key | Bytes | 0..1 |  | ✔ |  |
| 2147 | symmetric encrypted private ML-KEM key | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2589 | signature | embedded | sys#2582 Public Key Signature | 0..1 |

#### sys#5 — Group

Kind: Element (single ID, persistent) · Resource: `/rest/sys/group` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 7 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 8 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 9 | format (system) | Number | 1 |  |  |  |
| 10 | type | Number | 1 |  | ✔ |  |
| 11 | admin group encrypted g key | Bytes | 0..1 |  | ✔ |  |
| 12 | enabled | Boolean | 1 |  | ✔ |  |
| 981 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 982 | external | Boolean | 1 |  | ✔ |  |
| 2270 | admin group key version | Number | 0..1 |  | ✔ |  |
| 2271 | group key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 13 | current keys | embedded | sys#0 Key Pair | 0..1 |
| 224 | admin | ref → element ID | sys#5 Group | 0..1 |
| 225 | user | ref → element ID | sys#84 User | 0..1 |
| 226 | customer | ref → element ID | sys#31 Customer | 0..1 |
| 227 | group info | ref → [list ID, generated ID] | sys#14 Group Info | 1 |
| 228 | invitations | ref → list ID | sys#195 Sent Group Invitation | 1 |
| 229 | members | ref → list ID | sys#216 Group Member | 1 |
| 1881 | archives | embedded | sys#1876 Archive Type | 0..n |
| 2092 | storage counter | ref → element ID | sys#2085 | 0..1 |
| 2273 | former group keys | embedded | sys#2267 Group Keys Ref | 1 |
| 2475 | public admin group encrypted g key | embedded | sys#2384 Pub Enc Key Data | 0..1 |
| 2588 | identity key pair | embedded | sys#2575 Identity Key Pair | 0..1 |

#### sys#14 — Group Info

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/groupinfo` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 16 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 17 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 18 | format (system) | Number | 1 |  |  |  |
| 19 | list encrypted session key (system) | Bytes | 0..1 |  |  |  |
| 21 | name | String | 1 | ✔ |  |  |
| 22 | mail address | String | 0..1 |  | ✔ |  |
| 23 | created | Date | 1 |  | ✔ |  |
| 24 | deleted | Date | 0..1 |  | ✔ |  |
| 983 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 984 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1286 | group type | Number | 0..1 |  | ✔ |  |
| 2225 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2703 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 20 | group | ref → element ID | sys#5 Group | 1 |
| 687 | mail address aliases | embedded | sys#684 Mail Address Alias | 0..n |
| 2882 | former instance keys (system) | embedded | sys#2841 Instance Keys Ref | 0..1 |

#### sys#25 — Group Membership

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 26 | ID (system) | CustomId | 1 |  | ✔ |  |
| 27 | symmetric encrypted g key | Bytes | 1 |  | ✔ |  |
| 28 | admin | Boolean | 1 |  | ✔ |  |
| 1030 | group type | Number | 0..1 |  | ✔ |  |
| 1626 | capability | Number | 0..1 |  | ✔ |  |
| 2246 | group key version | Number | 1 |  | ✔ |  |
| 2247 | symmetric key version | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 29 | group | ref → element ID | sys#5 Group | 1 |
| 30 | group info | ref → [list ID, generated ID] | sys#14 Group Info | 1 |
| 230 | group member | ref → [list ID, generated ID] | sys#216 Group Member | 1 |

#### sys#31 — Customer

Kind: Element (single ID, persistent) · Resource: `/rest/sys/customer` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 33 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 34 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 35 | format (system) | Number | 1 |  |  |  |
| 36 | type | Number | 1 |  | ✔ |  |
| 926 | approval status | Number | 1 |  |  |  |
| 991 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1347 | order processing agreement needed | Boolean | 1 |  |  |  |
| 1754 | business use | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 37 | admin group | ref → element ID | sys#5 Group | 1 |
| 38 | customer group | ref → element ID | sys#5 Group | 1 |
| 39 | admin groups | ref → list ID | sys#14 Group Info | 1 |
| 40 | customer groups | ref → list ID | sys#14 Group Info | 1 |
| 41 | user groups | ref → list ID | sys#14 Group Info | 1 |
| 42 | team groups | ref → list ID | sys#14 Group Info | 1 |
| 160 | customer info | ref → [list ID, generated ID] | sys#148 Customer Info | 1 |
| 662 | properties | ref → element ID | sys#656 Customer Properties | 0..1 |
| 960 | server properties | ref → element ID | sys#954 Customer Server Properties | 0..1 |
| 992 | user area groups | embedded | sys#988 User Area Groups | 0..1 |
| 1161 | audit log | embedded | sys#1114 Audit Log Ref | 0..1 |
| 1256 | customizations | embedded | sys#1253 Feature | 0..n |
| 1276 | whitelabel parent | embedded | sys#1272 Whitelabel Parent | 0..1 |
| 1277 | whitelabel children | embedded | sys#1269 Whitelabel Children Ref | 0..1 |
| 1348 | order processing agreement | ref → [list ID, generated ID] | sys#1326 Order Processing Agreement | 0..1 |
| 1750 | rejected senders | embedded | sys#1747 Rejected Senders Ref | 0..1 |
| 2061 | referral code | ref → element ID | sys#2054 | 0..1 |
| 2815 | plugins | embedded | sys#2812 Customer Plugins | 0..1 |

#### sys#43 — Authenticated Device

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 44 | ID (system) | CustomId | 1 |  | ✔ |  |
| 45 | auth type | Number | 1 |  | ✔ |  |
| 46 | device token | String | 1 |  | ✔ |  |
| 47 | device key | Bytes | 1 |  | ✔ |  |

#### sys#48 — Login

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/login` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 50 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 51 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 52 | format (system) | Number | 1 |  |  |  |
| 53 | time | Date | 1 |  |  |  |
| 993 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

#### sys#54 — Second Factor Authentication

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/secondfactorauthentication` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 56 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 57 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 58 | format (system) | Number | 1 |  |  |  |
| 59 | code | String | 1 |  |  |  |
| 60 | verify count | Number | 1 |  |  |  |
| 61 | finished | Boolean | 1 |  |  |  |
| 62 | service | String | 1 |  |  |  |
| 994 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

#### sys#66 — Variable External Auth Info

Kind: Element (single ID, persistent) · Resource: `/rest/sys/variableexternalauthinfo` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 68 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 69 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 70 | format (system) | Number | 1 |  |  |  |
| 71 | logged in verifier | Bytes | 0..1 |  |  |  |
| 72 | logged in timestamp | Date | 0..1 |  |  |  |
| 73 | logged in IP address hash | Bytes | 0..1 |  |  |  |
| 74 | sent count | Number | 1 |  |  |  |
| 75 | last sent timestamp | Date | 1 |  |  |  |
| 76 | auth update counter | Number | 1 |  |  |  |
| 995 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

#### sys#77 — User External Auth Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 78 | ID (system) | CustomId | 1 |  | ✔ |  |
| 79 | auto authentication ID | GeneratedId | 1 |  | ✔ |  |
| 80 | latest salt hash | Bytes | 0..1 |  |  |  |
| 81 | auto transmit password | String | 0..1 |  |  |  |
| 82 | auth update counter | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 83 | variable auth info | ref → element ID | sys#66 Variable External Auth Info | 1 |

#### sys#84 — User

Kind: Element (single ID, persistent) · Resource: `/rest/sys/user` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 86 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 87 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 88 | format (system) | Number | 1 |  |  |  |
| 90 | salt | Bytes | 0..1 |  | ✔ |  |
| 91 | verifier | Bytes | 1 |  | ✔ |  |
| 92 | account type | Number | 1 |  | ✔ |  |
| 93 | enabled | Boolean | 1 |  | ✔ |  |
| 996 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1117 | require password update | Boolean | 1 |  | ✔ |  |
| 2132 | KDF version | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 95 | user group | embedded | sys#25 Group Membership | 1 |
| 96 | memberships | embedded | sys#25 Group Membership | 0..n |
| 97 | authenticated devices | embedded | sys#43 Authenticated Device | 0..n |
| 98 | external auth info | embedded | sys#77 User External Auth Info | 0..1 |
| 99 | customer | ref → element ID | sys#31 Customer | 0..1 |
| 100 | successful logins | ref → list ID | sys#48 Login | 1 |
| 101 | failed logins | ref → list ID | sys#48 Login | 1 |
| 102 | second factor authentications | ref → list ID | sys#54 Second Factor Authentication | 1 |
| 638 | push identifier list | embedded | sys#635 Push Identifier List | 0..1 |
| 1210 | auth | embedded | sys#1206 User Authentication | 0..1 |
| 1552 | alarm info list | embedded | sys#1549 User Alarm Info List Type | 0..1 |
| 2811 | plugins | embedded | sys#2808 User Plugins | 0..1 |
| 2978 | user migration infos | ref → list ID | sys#2959 User Migration Info | 0..1 |

#### sys#103 — External User Reference

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/externaluserreference` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 105 | ID (system) | CustomId | 1 |  | ✔ |  |
| 106 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 107 | format (system) | Number | 1 |  |  |  |
| 997 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 108 | user | ref → element ID | sys#84 User | 1 |
| 109 | user group | ref → element ID | sys#5 Group | 1 |

#### sys#110 — Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/sys/grouproot` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 112 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 113 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 114 | format (system) | Number | 1 |  |  |  |
| 998 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 116 | external group infos | ref → list ID | sys#14 Group Info | 1 |
| 117 | external user references | ref → list ID | sys#103 External User Reference | 1 |
| 999 | external user area group infos | embedded | sys#988 User Area Groups | 0..1 |

#### sys#118 — Bucket Permission

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/bucketpermission` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 120 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 121 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 122 | format (system) | Number | 1 |  |  |  |
| 123 | type | Number | 1 |  |  |  |
| 124 | symmetric encrypted bucket key | Bytes | 0..1 |  |  |  |
| 125 | public encrypted bucket key | Bytes | 0..1 |  |  |  |
| 126 | public key version | Number | 0..1 |  |  |  |
| 1000 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1001 | owner encrypted bucket key | Bytes | 0..1 |  | ✔ |  |
| 2157 | protocol version | Number | 1 |  | ✔ |  |
| 2248 | owner key version | Number | 0..1 |  | ✔ |  |
| 2249 | symmetric key version | Number | 0..1 |  | ✔ |  |
| 2250 | sender key version | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 128 | group | ref → element ID | sys#5 Group | 1 |

#### sys#129 — Bucket

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 130 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 131 | bucket permissions | ref → list ID | sys#118 Bucket Permission | 1 |

#### sys#132 — Permission

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/permission` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 134 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 135 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 136 | format (system) | Number | 1 |  |  |  |
| 137 | type | Number | 1 |  |  |  |
| 138 | symmetric encrypted session key | Bytes | 0..1 |  |  |  |
| 139 | bucket encrypted session key | Bytes | 0..1 |  |  |  |
| 140 | ops | String | 0..1 |  |  |  |
| 1002 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1003 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1523 | list element type ID | Number | 0..1 |  |  |  |
| 1524 | list element application | String | 0..1 |  |  |  |
| 2242 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2251 | symmetric key version | Number | 0..1 |  | ✔ |  |
| 2879 | symmetric encrypted instance key | Bytes | 0..1 |  | ✔ |  |
| 2880 | instance key version | Number | 0..1 |  | ✔ |  |
| 2881 | bucket encrypted instance key | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 141 | group | ref → element ID | sys#5 Group | 0..1 |
| 142 | bucket | embedded | sys#129 Bucket | 0..1 |

#### sys#143 — Accounting Info

Kind: Element (single ID, persistent) · Resource: `/rest/sys/accountinginfo` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 145 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 146 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 147 | format (system) | Number | 1 |  |  |  |
| 592 | last invoice timestamp | Date | 0..1 |  | ✔ |  |
| 593 | last invoice nbr of sent sms | Number | 1 |  | ✔ |  |
| 762 | invoice name | String | 1 | ✔ |  |  |
| 763 | invoice address | String | 1 | ✔ |  |  |
| 764 | invoice country | String | 0..1 | ✔ |  |  |
| 765 | second country info | Number | 1 | ✔ |  |  |
| 766 | invoice VAT ID no | String | 1 | ✔ |  |  |
| 767 | payment method | Number | 0..1 | ✔ |  |  |
| 768 | payment method info | String | 0..1 | ✔ |  |  |
| 769 | payment interval | Number | 1 |  |  |  |
| 770 | payment provider customer ID | String | 0..1 | ✔ |  |  |
| 1009 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1010 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1060 | payment account identifier | String | 0..1 | ✔ |  |  |
| 1312 | paypal billing agreement | String | 0..1 | ✔ |  |  |
| 1499 | modified (system) | Date | 1 |  | ✔ |  |
| 2223 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2690 | last used offer | String | 0..1 |  | ✔ |  |
| 2712 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 771 | invoice info | ref → element ID | sys#752 Invoice Info | 0..1 |
| 2424 | app store subscription | ref → [list ID, generated ID] | sys#2411 | 0..1 |

#### sys#148 — Customer Info

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/customerinfo` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 150 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 151 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 152 | format (system) | Number | 1 |  |  |  |
| 153 | company | String | 0..1 |  |  |  |
| 154 | domain | String | 1 |  | ✔ |  |
| 155 | creation time | Date | 1 |  | ✔ |  |
| 156 | test end time | Date | 0..1 |  |  |  |
| 157 | activation time | Date | 0..1 |  |  |  |
| 597 | registration mail address | String | 1 |  | ✔ |  |
| 639 | deletion time | Date | 0..1 |  | ✔ |  |
| 640 | deletion reason | String | 0..1 |  | ✔ |  |
| 650 | promotion storage capacity | Number | 1 |  |  |  |
| 725 | source | String | 1 |  |  |  |
| 976 | promotion email aliases | Number | 1 |  |  |  |
| 977 | used shared email aliases | Number | 1 |  | ✔ |  |
| 1011 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1067 | included email aliases | Number | 1 |  |  |  |
| 1068 | included storage capacity | Number | 1 |  |  |  |
| 1381 | erased | Boolean | 1 |  | ✔ |  |
| 2093 | per user storage capacity | Number | 1 |  |  |  |
| 2094 | per user alias count | Number | 1 |  |  |  |
| 2098 | plan | Number | 1 |  |  |  |
| 2682 | promotion ID | String | 0..1 |  | ✔ |  |
| 2691 | confirmed human | Boolean | 1 |  |  |  |
| 2732 | ad attribution campaign ID | String | 0..1 |  | ✔ |  |
| 2781 | renewal reminder sent for subscription end | Date | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 158 | customer | ref → element ID | sys#31 Customer | 1 |
| 159 | accounting info | ref → element ID | sys#143 Accounting Info | 1 |
| 726 | domain infos | embedded | sys#696 Domain Info | 0..n |
| 727 | bookings | embedded | sys#722 Bookings Ref | 0..1 |
| 1076 | takeover customer | ref → element ID | sys#31 Customer | 0..1 |
| 1794 | gift cards | embedded | sys#1791 Gift Cards Ref | 0..1 |
| 2014 | termination request | ref → [list ID, generated ID] | sys#2005 Customer Account Termination Request | 0..1 |
| 2072 | referred by | ref → element ID | sys#31 Customer | 0..1 |
| 2114 | custom plan | embedded | sys#2104 Plan Configuration | 0..1 |
| 2197 | support info | ref → element ID | sys#2189 | 0..1 |
| 2681 | managed by partner | ref → element ID | sys#31 Customer | 0..1 |
| 2683 | partner managed customers | ref → list ID | sys#2672 Partner Managed Customer | 0..1 |
| 2770 | revocation request | ref → [list ID, generated ID] | sys#2759 Subscription Revocation Request | 0..1 |
| 2797 | store notification log | ref → list ID | sys#2790 | 0..1 |

#### sys#195 — Sent Group Invitation

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/sentgroupinvitation` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 197 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 198 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 199 | format (system) | Number | 1 |  |  |  |
| 1018 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1600 | invitee mail address | String | 1 |  |  |  |
| 1601 | capability | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 203 | shared group | ref → element ID | sys#5 Group | 1 |
| 1617 | received invitation | ref → [list ID, generated ID] | sys#1602 Received Group Invitation | 0..1 |

#### sys#204 — Mail Address To Group

Kind: Element (single ID, persistent) · Resource: `/rest/sys/mailaddresstogroup` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 206 | ID (system) | CustomId | 1 |  | ✔ |  |
| 207 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 208 | format (system) | Number | 1 |  |  |  |
| 1019 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 209 | internal group | ref → element ID | sys#5 Group | 0..1 |

#### sys#216 — Group Member

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/groupmember` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 218 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 219 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 220 | format (system) | Number | 1 |  |  |  |
| 1021 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1625 | capability | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 221 | user group info | ref → [list ID, generated ID] | sys#14 Group Info | 1 |
| 222 | group | ref → element ID | sys#5 Group | 1 |
| 223 | user | ref → element ID | sys#84 User | 1 |

#### sys#231 — Root Instance

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/rootinstance` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 233 | ID (system) | CustomId | 1 |  | ✔ |  |
| 234 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 235 | format (system) | Number | 1 |  |  |  |
| 236 | reference | GeneratedId | 1 |  |  |  |
| 1022 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

#### sys#237 — Version Info

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/versioninfo` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 239 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 240 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 241 | format (system) | Number | 1 |  |  |  |
| 242 | app | String | 1 |  |  |  |
| 243 | type | Number | 1 |  |  |  |
| 244 | reference list | GeneratedId | 0..1 |  |  |  |
| 245 | timestamp | Date | 1 |  |  |  |
| 246 | operation | String | 1 |  |  |  |
| 247 | version data | Bytes | 0..1 |  |  |  |
| 1023 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 248 | author | ref → element ID | sys#5 Group | 1 |
| 249 | author group info | ref → [list ID, generated ID] | sys#14 Group Info | 1 |

#### sys#301 — System Keys Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 302 | format (system) | Number | 1 |  |  |  |
| 303 | system admin public RSA key | Bytes | 0..1 |  |  |  |
| 304 | system admin public key version | Number | 1 |  |  |  |
| 305 | free group key | Bytes | 1 |  |  |  |
| 306 | premium group key | Bytes | 1 |  |  |  |
| 2155 | system admin public ECC key | Bytes | 0..1 |  |  |  |
| 2156 | system admin public ML-KEM key | Bytes | 0..1 |  |  |  |
| 2278 | free group key version | Number | 1 |  |  |  |
| 2279 | premium group key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 880 | free group | ref → element ID | sys#5 Group | 0..1 |
| 881 | premium group | ref → element ID | sys#5 Group | 0..1 |

#### sys#316 — Registration Service Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 317 | format (system) | Number | 1 |  |  |  |
| 325 | state | Number | 1 |  |  |  |
| 874 | source | String | 0..1 |  |  |  |

#### sys#326 — Registration Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 327 | format (system) | Number | 1 |  |  |  |
| 328 | auth token | String | 1 |  |  |  |

#### sys#341 — Send Registration Code Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 342 | format (system) | Number | 1 |  |  |  |
| 343 | auth token | String | 1 |  |  |  |
| 344 | language | String | 1 |  |  |  |
| 345 | account type | Number | 1 |  |  |  |
| 346 | mobile phone number | String | 1 |  |  |  |

#### sys#347 — Send Registration Code Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 348 | format (system) | Number | 1 |  |  |  |
| 349 | auth token | String | 1 |  |  |  |

#### sys#351 — Verify Registration Code Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 352 | format (system) | Number | 1 |  |  |  |
| 353 | auth token | String | 1 |  |  |  |
| 354 | code | String | 1 |  |  |  |

#### sys#404 — User Data Delete

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 405 | format (system) | Number | 1 |  |  |  |
| 406 | restore | Boolean | 1 |  |  |  |
| 879 | date | Date | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 407 | user | ref → element ID | sys#84 User | 1 |

#### sys#409 — Public Key Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 410 | format (system) | Number | 1 |  |  |  |
| 411 | identifier | String | 1 |  |  |  |
| 2244 | version | Number | 0..1 |  |  |  |
| 2468 | identifier type | Number | 1 |  |  |  |

#### sys#412 — Public Key Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 413 | format (system) | Number | 1 |  |  |  |
| 414 | public RSA key | Bytes | 0..1 |  |  |  |
| 415 | public key version | Number | 1 |  |  |  |
| 2148 | public ECC key | Bytes | 0..1 |  | ✔ |  |
| 2149 | public ML-KEM key | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2611 | signature | embedded | sys#2582 Public Key Signature | 0..1 |

#### sys#417 — Salt Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 418 | format (system) | Number | 1 |  |  |  |
| 419 | mail address | String | 1 |  |  |  |

#### sys#420 — Salt Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 421 | format (system) | Number | 1 |  |  |  |
| 422 | salt | Bytes | 1 |  |  |  |
| 2133 | KDF version | Number | 1 |  |  |  |

#### sys#431 — Auto Login Data Get

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 432 | format (system) | Number | 1 |  |  |  |
| 434 | device token | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 433 | user ID | ref → element ID | sys#84 User | 1 |

#### sys#435 — Auto Login Data Delete

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 436 | format (system) | Number | 1 |  |  |  |
| 437 | device token | String | 1 |  |  |  |

#### sys#438 — Auto Login Data Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 439 | format (system) | Number | 1 |  |  |  |
| 440 | device key | Bytes | 1 |  |  |  |

#### sys#441 — Auto Login Post Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 442 | format (system) | Number | 1 |  |  |  |
| 443 | device token | String | 1 |  |  |  |

#### sys#445 — Update Permission Key Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 446 | format (system) | Number | 1 |  |  |  |
| 1031 | owner encrypted session key | Bytes | 1 |  |  |  |
| 2245 | owner key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 450 | permission | ref → [list ID, generated ID] | sys#132 Permission | 1 |
| 451 | bucket permission | ref → [list ID, generated ID] | sys#118 Bucket Permission | 1 |

#### sys#462 — Entity Update

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 463 | ID (system) | CustomId | 1 |  | ✔ |  |
| 464 | application | String | 1 |  |  |  |
| 466 | instance list ID | String | 1 |  |  |  |
| 467 | instance ID | String | 1 |  |  |  |
| 624 | operation | Number | 1 |  |  |  |
| 2556 | type ID | Number | 1 |  |  |  |
| 2617 | instance | String | 0..1 |  |  |  |
| 2701 | blob instance | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2618 | patch | embedded | sys#2614 Patch List | 0..1 |

#### sys#480 — Version

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 481 | ID (system) | CustomId | 1 |  | ✔ |  |
| 482 | version | GeneratedId | 1 |  |  |  |
| 483 | timestamp | Date | 1 |  |  |  |
| 484 | operation | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 485 | author | ref → element ID | sys#5 Group | 1 |
| 486 | author group info | ref → [list ID, generated ID] | sys#14 Group Info | 1 |

#### sys#487 — Version Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 488 | format (system) | Number | 1 |  |  |  |
| 489 | application | String | 1 |  |  |  |
| 490 | type ID | Number | 1 |  |  |  |
| 491 | ID | GeneratedId | 1 |  |  |  |
| 492 | list ID | GeneratedId | 0..1 |  |  |  |

#### sys#493 — Version Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 494 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 495 | versions | embedded | sys#480 Version | 0..n |

#### sys#505 — Membership Add Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 506 | format (system) | Number | 1 |  |  |  |
| 507 | symmetric encrypted g key | Bytes | 1 |  |  |  |
| 2276 | symmetric key version | Number | 1 |  |  |  |
| 2277 | group key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 508 | user | ref → element ID | sys#84 User | 1 |
| 509 | group | ref → element ID | sys#5 Group | 1 |

#### sys#534 — Change Password Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 535 | format (system) | Number | 1 |  |  |  |
| 536 | verifier | Bytes | 1 |  |  |  |
| 537 | salt | Bytes | 1 |  |  |  |
| 538 | password encrypted user group key | Bytes | 1 |  |  |  |
| 539 | code | String | 0..1 |  |  |  |
| 1240 | old verifier | Bytes | 0..1 |  |  |  |
| 1418 | recover code verifier | Bytes | 0..1 |  | ✔ |  |
| 2134 | KDF version | Number | 1 |  |  |  |
| 2408 | user group key version | Number | 1 |  |  |  |

#### sys#541 — Second Factor Auth Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 542 | format (system) | Number | 1 |  |  |  |
| 1230 | type | Number | 0..1 |  | ✔ |  |
| 1243 | OTP code | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1231 | U2F | embedded | sys#1225 U2f Response Data | 0..1 |
| 1232 | session | ref → [list ID, custom ID] | sys#1191 Session | 0..1 |
| 1905 | webauthn | embedded | sys#1899 Webauthn Response Data | 0..1 |

#### sys#546 — Second Factor Auth Allowed Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 547 | format (system) | Number | 1 |  |  |  |
| 548 | allowed | Boolean | 1 |  |  |  |

#### sys#584 — Reset Password Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 585 | format (system) | Number | 1 |  |  |  |
| 586 | verifier | Bytes | 1 |  |  |  |
| 587 | salt | Bytes | 1 |  |  |  |
| 588 | password encrypted user group key | Bytes | 1 |  |  |  |
| 2135 | KDF version | Number | 1 |  |  |  |
| 2409 | user group key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 589 | user | ref → element ID | sys#84 User | 1 |

#### sys#599 — Domain Mail Address Availability Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 600 | format (system) | Number | 1 |  |  |  |
| 601 | mail address | String | 1 |  |  |  |

#### sys#602 — Domain Mail Address Availability Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 603 | format (system) | Number | 1 |  |  |  |
| 604 | available | Boolean | 1 |  |  |  |

#### sys#625 — Push Identifier

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/pushidentifier` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 627 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 628 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 629 | format (system) | Number | 1 |  |  |  |
| 630 | owner (system) | GeneratedId | 1 |  | ✔ |  |
| 631 | area (system) | Number | 1 |  | ✔ |  |
| 632 | push service type | Number | 1 |  | ✔ |  |
| 633 | identifier | String | 1 |  |  |  |
| 634 | language | String | 1 |  |  |  |
| 1029 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1248 | last notification date | Date | 0..1 |  |  |  |
| 1476 | disabled | Boolean | 1 |  |  |  |
| 1497 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1498 | display name | String | 1 | ✔ |  |  |
| 1704 | last usage time | Date | 1 |  |  |  |
| 2241 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2426 | app | Number | 1 |  | ✔ |  |
| 2709 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

#### sys#635 — Push Identifier List

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 636 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 637 | list | ref → list ID | sys#625 Push Identifier | 1 |

#### sys#641 — Delete Customer Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 642 | format (system) | Number | 1 |  |  |  |
| 643 | undelete | Boolean | 1 |  |  |  |
| 644 | formatted reason | String | 0..1 |  |  |  |
| 1077 | takeover mail address | String | 0..1 |  |  |  |
| 1325 | auth verifier | Bytes | 0..1 |  |  |  |
| 2659 | reason | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 645 | customer | ref → element ID | sys#31 Customer | 1 |
| 2312 | survey data | embedded | sys#2295 Survey Data | 0..1 |
| 2660 | abuse deactivation infos | embedded | sys#2650 Abuse Info | 0..n |

#### sys#656 — Customer Properties

Kind: Element (single ID, persistent) · Resource: `/rest/sys/customerproperties` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 658 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 659 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 660 | format (system) | Number | 1 |  |  |  |
| 661 | external user welcome message | String | 1 |  |  |  |
| 975 | last upgrade reminder | Date | 0..1 |  |  |  |
| 985 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2025 | usage data opted out | Boolean | 1 |  |  |  |
| 2661 | require two factor | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 922 | small logo | embedded | sys#917 File | 0..1 |
| 923 | big logo | embedded | sys#917 File | 0..1 |
| 1522 | notification mail templates | embedded | sys#1517 Notification Mail Template | 0..n |

#### sys#663 — External Properties Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 664 | format (system) | Number | 1 |  |  |  |
| 665 | message | String | 1 |  |  |  |
| 666 | account type | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 924 | small logo | embedded | sys#917 File | 0..1 |
| 925 | big logo | embedded | sys#917 File | 0..1 |

#### sys#674 — Registration Captcha Service Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 675 | format (system) | Number | 1 |  |  |  |
| 676 | token | String | 1 |  |  |  |
| 677 | visual challenge response | String | 0..1 |  |  |  |
| 2627 | audio challenge response | String | 0..1 |  |  |  |

#### sys#678 — Registration Captcha Service Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 679 | format (system) | Number | 1 |  |  |  |
| 680 | token | String | 1 |  |  |  |
| 681 | challenge | Bytes | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2625 | visual challenge | embedded | sys#2619 Captcha Challenge | 0..1 |
| 2626 | audio challenge | embedded | sys#2619 Captcha Challenge | 0..1 |

#### sys#684 — Mail Address Alias

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 685 | ID (system) | CustomId | 1 |  | ✔ |  |
| 686 | mail address | String | 1 |  | ✔ |  |
| 784 | enabled | Boolean | 1 |  | ✔ |  |

#### sys#688 — Mail Address Alias Service Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 689 | format (system) | Number | 1 |  |  |  |
| 690 | mail address | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 691 | group | ref → element ID | sys#5 Group | 1 |

#### sys#692 — Mail Address Alias Service Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 693 | format (system) | Number | 1 |  |  |  |
| 694 | nbr of free aliases | Number | 1 |  |  |  |
| 1069 | total aliases | Number | 1 |  |  |  |
| 1070 | used aliases | Number | 1 |  |  |  |
| 1071 | enabled aliases | Number | 1 |  |  |  |

#### sys#696 — Domain Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 697 | ID (system) | CustomId | 1 |  | ✔ |  |
| 698 | domain | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1044 | catch all mail group | ref → element ID | sys#5 Group | 0..1 |
| 1136 | whitelabel config | ref → element ID | sys#1127 Whitelabel Config | 0..1 |

#### sys#700 — Booking Item

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 701 | ID (system) | CustomId | 1 |  | ✔ |  |
| 702 | feature type | Number | 1 |  |  |  |
| 703 | current count | Number | 1 |  |  |  |
| 704 | max count | Number | 1 |  |  |  |
| 705 | total invoiced count | Number | 1 |  |  |  |
| 706 | current invoiced count | Number | 1 |  |  |  |
| 707 | price | Number | 1 |  |  |  |
| 708 | price type | Number | 1 |  |  |  |

#### sys#709 — Booking

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/booking` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 711 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 712 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 713 | format (system) | Number | 1 |  |  |  |
| 714 | owner (system) | GeneratedId | 1 |  | ✔ |  |
| 715 | area (system) | Number | 1 |  | ✔ |  |
| 716 | create date | Date | 1 |  |  |  |
| 717 | payment months | Number | 1 |  |  |  |
| 718 | end date | Date | 0..1 |  |  |  |
| 719 | payment interval | Number | 1 |  |  |  |
| 1004 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2103 | bonus month | Number | 1 |  |  |  |
| 2739 | renewal enabled | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 721 | items | embedded | sys#700 Booking Item | 0..n |
| 2738 | subscription reference | embedded | sys#2733 Subscription Reference | 1 |

#### sys#722 — Bookings Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 723 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 724 | items | ref → list ID | sys#709 Booking | 1 |

#### sys#728 — String Wrapper

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 729 | ID (system) | CustomId | 1 |  | ✔ |  |
| 730 | value | String | 1 |  |  |  |

#### sys#731 — Custom Domain Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 732 | format (system) | Number | 1 |  |  |  |
| 733 | validation result | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 734 | invalid DNS records | embedded | sys#728 String Wrapper | 0..n |

#### sys#735 — Custom Domain Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 736 | format (system) | Number | 1 |  |  |  |
| 737 | domain | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1045 | catch all mail group | ref → element ID | sys#5 Group | 0..1 |

#### sys#752 — Invoice Info

Kind: Element (single ID, persistent) · Resource: `/rest/sys/invoiceinfo` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 754 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 755 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 756 | format (system) | Number | 1 |  |  |  |
| 757 | special price user total | Number | 0..1 |  |  |  |
| 758 | special price user single | Number | 0..1 |  |  |  |
| 759 | publish invoices | Boolean | 1 |  |  |  |
| 1008 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1282 | special price branding per user | Number | 0..1 |  |  |  |
| 1283 | special price shared group single | Number | 0..1 |  |  |  |
| 1284 | special price contact form single | Number | 0..1 |  |  |  |
| 1627 | special price sharing per user | Number | 0..1 |  |  |  |
| 1637 | reminder state | Number | 1 |  |  |  |
| 1638 | extended period of payment days | Number | 1 |  |  |  |
| 1639 | persistent payment period extension | Boolean | 1 |  |  |  |
| 1864 | special price business per user | Number | 0..1 |  |  |  |
| 2126 | discount percentage | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1640 | payment error info | embedded | sys#1632 Payment Error Info | 0..1 |
| 2788 | discount eligible plans | embedded | sys#2783 Plan Type Wrapper | 0..n |

#### sys#772 — Switch Account Type Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 773 | format (system) | Number | 1 |  |  |  |
| 774 | account type | Number | 1 |  |  |  |
| 775 | date | Date | 0..1 |  |  |  |
| 1310 | plan | Number | 1 |  |  |  |
| 2123 | customer | GeneratedId | 0..1 |  |  |  |
| 2124 | special price user single | Number | 0..1 |  |  |  |
| 2496 | app | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2071 | referral code | ref → element ID | sys#2054 | 0..1 |
| 2314 | survey data | embedded | sys#2295 Survey Data | 0..1 |

#### sys#785 — Mail Address Alias Service Data Delete

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 786 | format (system) | Number | 1 |  |  |  |
| 787 | mail address | String | 1 |  |  |  |
| 788 | restore | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 789 | group | ref → element ID | sys#5 Group | 1 |

#### sys#790 — Payment Data Service Get Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 791 | format (system) | Number | 1 |  |  |  |
| 792 | login URL | String | 1 |  |  |  |

#### sys#793 — Payment Data Service Put Data

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 794 | format (system) | Number | 1 |  |  |  |
| 796 | invoice name | String | 1 | ✔ |  |  |
| 797 | invoice address | String | 1 | ✔ |  |  |
| 798 | invoice country | String | 0..1 | ✔ |  |  |
| 799 | invoice VAT ID no | String | 1 | ✔ |  |  |
| 800 | payment method | Number | 1 | ✔ |  |  |
| 801 | payment method info | String | 0..1 | ✔ |  |  |
| 802 | payment interval | Number | 1 |  |  |  |
| 803 | payment token | String | 0..1 | ✔ |  |  |
| 804 | confirmed country | String | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1320 | credit card | embedded | sys#1313 Credit Card | 0..1 |

#### sys#805 — Payment Data Service Put Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 806 | format (system) | Number | 1 |  |  |  |
| 807 | result | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1840 | braintree3ds request | embedded | sys#1828 Braintree3ds2 Request | 0..1 |

#### sys#836 — Price Request Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 837 | ID (system) | CustomId | 1 |  | ✔ |  |
| 838 | feature type | Number | 1 |  |  |  |
| 839 | count | Number | 1 |  |  |  |
| 840 | business | Boolean | 0..1 |  |  |  |
| 841 | payment interval | Number | 0..1 |  |  |  |
| 842 | account type | Number | 0..1 |  |  |  |
| 1285 | reactivate | Boolean | 1 |  |  |  |

#### sys#843 — Price Service Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 844 | format (system) | Number | 1 |  |  |  |
| 846 | date | Date | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 845 | price request | embedded | sys#836 Price Request Data | 0..1 |

#### sys#847 — Price Item Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 848 | ID (system) | CustomId | 1 |  | ✔ |  |
| 849 | feature type | Number | 1 |  |  |  |
| 850 | count | Number | 1 |  |  |  |
| 851 | price | Number | 1 |  |  |  |
| 852 | single type | Boolean | 1 |  |  |  |

#### sys#853 — Price Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 854 | ID (system) | CustomId | 1 |  | ✔ |  |
| 855 | price | Number | 1 |  |  |  |
| 856 | tax included | Boolean | 1 |  |  |  |
| 857 | payment interval | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 858 | items | embedded | sys#847 Price Item Data | 0..n |

#### sys#859 — Price Service Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 860 | format (system) | Number | 1 |  |  |  |
| 861 | period end date | Date | 1 |  |  |  |
| 862 | current period added price | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 863 | current price this period | embedded | sys#853 Price Data | 0..1 |
| 864 | current price next period | embedded | sys#853 Price Data | 0..1 |
| 865 | future price next period | embedded | sys#853 Price Data | 0..1 |
| 2745 | future price this period | embedded | sys#853 Price Data | 0..1 |

#### sys#867 — Membership Remove Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 868 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 869 | user | ref → element ID | sys#84 User | 1 |
| 870 | group | ref → element ID | sys#5 Group | 1 |

#### sys#917 — File

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 918 | ID (system) | CustomId | 1 |  | ✔ |  |
| 919 | name | String | 1 |  |  |  |
| 920 | mime type | String | 1 |  |  |  |
| 921 | data | Bytes | 1 |  |  |  |

#### sys#949 — Email Sender List Element

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 950 | ID (system) | CustomId | 1 |  | ✔ |  |
| 951 | hashed value | String | 1 |  |  |  |
| 952 | value | String | 1 | ✔ |  |  |
| 953 | type | Number | 1 |  |  |  |
| 1705 | field | Number | 1 |  |  |  |

#### sys#954 — Customer Server Properties

Kind: Element (single ID, persistent) · Resource: `/rest/sys/customerserverproperties` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 956 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 957 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 958 | format (system) | Number | 1 |  |  |  |
| 986 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 987 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1100 | require password update after reset | Boolean | 1 |  |  |  |
| 1406 | save encrypted IP address in session | Boolean | 1 |  |  |  |
| 2224 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2720 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 959 | email sender list | embedded | sys#949 Email Sender List Element | 0..n |

#### sys#961 — Create Customer Server Properties Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 962 | format (system) | Number | 1 |  |  |  |
| 963 | admin group encrypted session key | Bytes | 1 |  |  |  |
| 2274 | admin group key version | Number | 1 |  |  |  |

#### sys#964 — Create Customer Server Properties Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 965 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 966 | ID | ref → element ID | sys#954 Customer Server Properties | 1 |

#### sys#988 — User Area Groups

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 989 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 990 | list | ref → list ID | sys#14 Group Info | 1 |

#### sys#1041 — Debit Service Put Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1042 | format (system) | Number | 1 |  |  |  |

#### sys#1079 — Entity Event Batch

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/entityeventbatch` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1081 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1082 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1083 | format (system) | Number | 1 |  |  |  |
| 1084 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1085 | events | embedded | sys#462 Entity Update | 0..n |

#### sys#1101 — Audit Log Entry

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/auditlogentry` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1103 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1104 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1105 | format (system) | Number | 1 |  |  |  |
| 1106 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1107 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1108 | actor mail address | String | 1 | ✔ | ✔ |  |
| 1109 | actor IP address | String | 0..1 | ✔ | ✔ |  |
| 1110 | action | String | 1 | ✔ | ✔ |  |
| 1111 | modified entity | String | 1 | ✔ | ✔ |  |
| 1112 | date | Date | 1 | ✔ | ✔ |  |
| 2227 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2706 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1113 | group info | ref → [list ID, generated ID] | sys#14 Group Info | 0..1 |
| 1307 | modified group info | ref → [list ID, generated ID] | sys#14 Group Info | 0..1 |

#### sys#1114 — Audit Log Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1115 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1116 | items | ref → list ID | sys#1101 Audit Log Entry | 1 |

#### sys#1127 — Whitelabel Config

Kind: Element (single ID, persistent) · Resource: `/rest/sys/whitelabelconfig` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1129 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1130 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1131 | format (system) | Number | 1 |  |  |  |
| 1132 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1133 | json theme | String | 1 |  |  |  |
| 1281 | meta tags | String | 1 |  |  |  |
| 1308 | german language code | String | 0..1 |  |  |  |
| 1425 | imprint URL | String | 0..1 |  |  |  |
| 1496 | privacy statement URL | String | 0..1 |  |  |  |
| 1727 | whitelabel code | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1252 | bootstrap customizations | embedded | sys#1249 Bootstrap Feature | 0..n |
| 1728 | whitelabel registration domains | embedded | sys#728 String Wrapper | 0..n |

#### sys#1149 — Branding Domain Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1150 | format (system) | Number | 1 |  |  |  |
| 1151 | domain | String | 1 |  | ✔ |  |
| 1152 | session encrypted pem certificate chain | Bytes | 0..1 |  | ✔ |  |
| 1153 | session encrypted pem private key | Bytes | 0..1 |  | ✔ |  |
| 1154 | system admin public encrypted session key | Bytes | 1 |  | ✔ |  |
| 2161 | system admin public protocol version | Number | 1 |  | ✔ |  |
| 2282 | system admin public key version | Number | 1 |  | ✔ |  |

#### sys#1155 — Branding Domain Delete Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1156 | format (system) | Number | 1 |  |  |  |
| 1157 | domain | String | 1 |  | ✔ |  |

#### sys#1162 — U2f Registered Device

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1163 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1164 | key handle | Bytes | 1 |  | ✔ |  |
| 1165 | app ID | String | 1 |  | ✔ |  |
| 1166 | public key | Bytes | 1 |  | ✔ |  |
| 1167 | counter | Number | 1 |  | ✔ |  |
| 1168 | compromised | Boolean | 1 |  | ✔ |  |

#### sys#1169 — Second Factor

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/secondfactor` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1171 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1172 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1173 | format (system) | Number | 1 |  |  |  |
| 1174 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1175 | type | Number | 1 |  | ✔ |  |
| 1176 | name | String | 1 |  | ✔ |  |
| 1242 | OTP secret | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1177 | U2F | embedded | sys#1162 U2f Registered Device | 0..1 |

#### sys#1178 — U2f Key

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1179 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1180 | key handle | Bytes | 1 |  | ✔ |  |
| 1181 | app ID | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1182 | second factor | ref → [list ID, generated ID] | sys#1169 Second Factor | 1 |

#### sys#1183 — U2f Challenge

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1184 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1185 | challenge | Bytes | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1186 | keys | embedded | sys#1178 U2f Key | 0..n |

#### sys#1187 — Challenge

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1188 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1189 | type | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1190 | U2F | embedded | sys#1183 U2f Challenge | 0..1 |
| 1247 | OTP | embedded | sys#1244 Otp Challenge | 0..1 |

#### sys#1191 — Session

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/session` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1193 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1194 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1195 | format (system) | Number | 1 |  |  |  |
| 1196 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1197 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1198 | client identifier | String | 1 | ✔ |  |  |
| 1199 | login time | Date | 1 | ✔ | ✔ |  |
| 1200 | login IP address | String | 0..1 | ✔ | ✔ |  |
| 1201 | last access time | Date | 1 |  | ✔ |  |
| 1202 | access key | Bytes | 0..1 |  | ✔ |  |
| 1203 | state | Number | 1 |  | ✔ |  |
| 2229 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2714 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1204 | challenges | embedded | sys#1187 Challenge | 0..n |
| 1205 | user | ref → element ID | sys#84 User | 1 |

#### sys#1206 — User Authentication

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1207 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1208 | sessions | ref → list ID | sys#1191 Session | 1 |
| 1209 | second factors | ref → list ID | sys#1169 Second Factor | 1 |
| 1416 | recover code | ref → element ID | sys#1407 Recover Code | 0..1 |

#### sys#1211 — Create Session Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1212 | format (system) | Number | 1 |  |  |  |
| 1213 | mail address | String | 0..1 |  | ✔ |  |
| 1214 | auth verifier | String | 0..1 |  | ✔ |  |
| 1215 | client identifier | String | 1 |  | ✔ |  |
| 1216 | access key | Bytes | 0..1 |  | ✔ |  |
| 1217 | auth token | String | 0..1 |  | ✔ |  |
| 1417 | recover code verifier | String | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1218 | user | ref → element ID | sys#84 User | 0..1 |

#### sys#1219 — Create Session Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1220 | format (system) | Number | 1 |  |  |  |
| 1221 | access token | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1222 | challenges | embedded | sys#1187 Challenge | 0..n |
| 1223 | user | ref → element ID | sys#84 User | 1 |

#### sys#1225 — U2f Response Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1226 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1227 | key handle | String | 1 |  | ✔ |  |
| 1228 | client data | String | 1 |  | ✔ |  |
| 1229 | signature data | String | 1 |  | ✔ |  |

#### sys#1233 — Second Factor Auth Get Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1234 | format (system) | Number | 1 |  |  |  |
| 1235 | access token | String | 1 |  | ✔ |  |

#### sys#1236 — Second Factor Auth Get Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1237 | format (system) | Number | 1 |  |  |  |
| 1238 | second factor pending | Boolean | 1 |  | ✔ |  |

#### sys#1244 — Otp Challenge

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1245 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1246 | second factors | ref → [list ID, generated ID] | sys#1169 Second Factor | 0..n |

#### sys#1249 — Bootstrap Feature

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1250 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1309 | feature | Number | 1 |  |  |  |

#### sys#1253 — Feature

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1254 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1255 | feature | Number | 1 |  |  |  |

#### sys#1257 — Whitelabel Child

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/whitelabelchild` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1259 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1260 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1261 | format (system) | Number | 1 |  |  |  |
| 1262 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1263 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1264 | mail address | String | 1 |  | ✔ |  |
| 1265 | created date | Date | 1 |  | ✔ |  |
| 1266 | deleted date | Date | 0..1 |  |  |  |
| 1267 | comment | String | 1 | ✔ |  |  |
| 2230 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2716 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1268 | customer | ref → element ID | sys#31 Customer | 1 |

#### sys#1269 — Whitelabel Children Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1270 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1271 | items | ref → list ID | sys#1257 Whitelabel Child | 1 |

#### sys#1272 — Whitelabel Parent

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1273 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1274 | customer | ref → element ID | sys#31 Customer | 1 |
| 1275 | whitelabel child in parent | ref → [list ID, generated ID] | sys#1257 Whitelabel Child | 1 |

#### sys#1313 — Credit Card

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1314 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1315 | card holder name | String | 1 | ✔ |  |  |
| 1316 | number | String | 1 | ✔ |  |  |
| 1317 | cvv | String | 1 | ✔ |  |  |
| 1318 | expiration month | String | 1 | ✔ |  |  |
| 1319 | expiration year | String | 1 | ✔ |  |  |

#### sys#1321 — Location Service Get Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1322 | format (system) | Number | 1 |  |  |  |
| 1323 | country | String | 1 |  |  |  |

#### sys#1326 — Order Processing Agreement

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/orderprocessingagreement` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1328 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1329 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1330 | format (system) | Number | 1 |  |  |  |
| 1331 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1332 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1333 | version | String | 1 |  |  |  |
| 1334 | customer address | String | 1 | ✔ |  |  |
| 1335 | signature date | Date | 1 |  |  |  |
| 2231 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2718 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1336 | signer user group info | ref → [list ID, generated ID] | sys#14 Group Info | 1 |
| 1337 | customer | ref → element ID | sys#31 Customer | 1 |

#### sys#1342 — Sign Order Processing Agreement Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1343 | format (system) | Number | 1 |  |  |  |
| 1344 | version | String | 1 |  |  |  |
| 1345 | customer address | String | 1 |  |  |  |

#### sys#1349 — Generated Id Wrapper

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1350 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1351 | value | GeneratedId | 1 |  |  |  |

#### sys#1352 — Sse Connect Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1353 | format (system) | Number | 1 |  |  |  |
| 1354 | identifier | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1355 | user IDs | embedded | sys#1349 Generated Id Wrapper | 0..n |

#### sys#1364 — Notification Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1365 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1366 | mail address | String | 1 |  |  |  |
| 1368 | user ID | GeneratedId | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2319 | mail ID | embedded | sys#2315 Id Tuple Wrapper | 0..1 |

#### sys#1407 — Recover Code

Kind: Element (single ID, persistent) · Resource: `/rest/sys/recovercode` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1409 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1410 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1411 | format (system) | Number | 1 |  |  |  |
| 1412 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1413 | user encrypted recover code | Bytes | 1 |  | ✔ |  |
| 1414 | recover code encrypted user group key | Bytes | 1 |  | ✔ |  |
| 1415 | verifier | Bytes | 1 |  | ✔ |  |
| 2281 | user key version | Number | 1 |  | ✔ |  |

#### sys#1419 — Reset Factors Delete Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1420 | format (system) | Number | 1 |  |  |  |
| 1421 | mail address | String | 1 |  | ✔ |  |
| 1422 | auth verifier | String | 1 |  | ✔ |  |
| 1423 | recover code verifier | String | 1 |  | ✔ |  |

#### sys#1456 — Upgrade Price Service Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1457 | format (system) | Number | 1 |  |  |  |
| 1458 | date | Date | 0..1 |  |  |  |
| 1459 | campaign | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2077 | referral code | ref → element ID | sys#2054 | 0..1 |

#### sys#1460 — Plan Prices

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1461 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1462 | monthly reference price | Number | 1 |  |  |  |
| 1463 | monthly price | Number | 1 |  |  |  |
| 1464 | first year discount | Number | 1 |  |  |  |
| 1465 | additional user price monthly | Number | 1 |  |  |  |
| 1467 | included aliases | Number | 1 |  |  |  |
| 1468 | included storage | Number | 1 |  |  |  |
| 2099 | sharing | Boolean | 1 |  |  |  |
| 2100 | business | Boolean | 1 |  |  |  |
| 2101 | whitelabel | Boolean | 1 |  |  |  |
| 2102 | custom domains | Number | 1 |  |  |  |
| 2128 | plan name | String | 1 |  |  |  |
| 2129 | business plan | Boolean | 1 |  |  |  |
| 2789 | bonus months for yearly plan | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2127 | plan configuration | embedded | sys#2104 Plan Configuration | 1 |

#### sys#1469 — Upgrade Price Service Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1470 | format (system) | Number | 1 |  |  |  |
| 1471 | message text ID | String | 0..1 |  |  |  |
| 1472 | business | Boolean | 1 |  |  |  |
| 2084 | bonus months for yearly plan | Number | 1 |  |  |  |
| 2555 | first month for free for yearly plan | Boolean | 1 |  |  |  |
| 2613 | has global first year discount | Boolean | 1 |  |  |  |
| 2731 | global campaign name | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1473 | premium prices | embedded | sys#1460 Plan Prices | 1 |
| 1474 | pro prices | embedded | sys#1460 Plan Prices | 1 |
| 1729 | teams prices | embedded | sys#1460 Plan Prices | 1 |
| 1866 | premium business prices | embedded | sys#1460 Plan Prices | 1 |
| 1867 | teams business prices | embedded | sys#1460 Plan Prices | 1 |
| 2078 | free prices | embedded | sys#1460 Plan Prices | 1 |
| 2079 | revolutionary prices | embedded | sys#1460 Plan Prices | 1 |
| 2080 | legendary prices | embedded | sys#1460 Plan Prices | 1 |
| 2081 | essential prices | embedded | sys#1460 Plan Prices | 1 |
| 2082 | advanced prices | embedded | sys#1460 Plan Prices | 1 |
| 2083 | unlimited prices | embedded | sys#1460 Plan Prices | 1 |
| 2131 | plans | embedded | sys#1460 Plan Prices | 0..n |

#### sys#1479 — Registration Captcha Service Get Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1480 | format (system) | Number | 1 |  |  |  |
| 1481 | campaign token | String | 0..1 |  |  |  |
| 1482 | mail address | String | 1 |  |  |  |
| 1731 | signup token | String | 0..1 |  |  |  |
| 1751 | paid subscription selected | Boolean | 1 |  |  |  |
| 1752 | business use selected | Boolean | 1 |  |  |  |
| 2623 | timelock challenge solution | String | 0..1 |  |  |  |
| 2624 | language | String | 1 |  |  |  |
| 2640 | is automated browser | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2689 | ad attribution | embedded | sys#2684 Ad Attribution | 0..1 |

#### sys#1483 — Websocket Entity Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1484 | format (system) | Number | 1 |  |  |  |
| 1485 | event batch ID | GeneratedId | 1 |  |  |  |
| 1486 | event batch owner | GeneratedId | 1 |  |  |  |
| 2557 | application version sum | Number | 1 |  |  |  |
| 2558 | application types hash | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1487 | entity updates | embedded | sys#462 Entity Update | 0..n |

#### sys#1488 — Websocket Counter Value

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1489 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1490 | counter ID | GeneratedId | 1 |  |  |  |
| 1491 | count | Number | 1 |  |  |  |

#### sys#1492 — Websocket Counter Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1493 | format (system) | Number | 1 |  |  |  |
| 1494 | mail group | GeneratedId | 1 |  |  |  |
| 2559 | application version sum | Number | 1 |  |  |  |
| 2560 | application types hash | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1495 | counter values | embedded | sys#1488 Websocket Counter Value | 0..n |

#### sys#1500 — Certificate Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1501 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1502 | expiry date | Date | 0..1 |  | ✔ |  |
| 1503 | state | Number | 1 |  | ✔ |  |
| 1504 | type | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1505 | certificate | ref → element ID | sys#1118 | 0..1 |

#### sys#1517 — Notification Mail Template

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1518 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1519 | language | String | 1 |  |  |  |
| 1520 | body | String | 1 |  |  |  |
| 1521 | subject | String | 1 |  |  |  |

#### sys#1532 — Calendar Event Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1533 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1534 | element ID | CustomId | 1 |  | ✔ |  |
| 1535 | list ID | GeneratedId | 1 |  | ✔ |  |

#### sys#1536 — Alarm Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1537 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1538 | trigger | String | 1 | ✔ | ✔ |  |
| 1539 | alarm identifier | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1540 | calendar ref | embedded | sys#1532 Calendar Event Ref | 1 |

#### sys#1541 — User Alarm Info

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/useralarminfo` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1543 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1544 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1545 | format (system) | Number | 1 |  |  |  |
| 1546 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1547 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2233 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2702 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1548 | alarm info | embedded | sys#1536 Alarm Info | 1 |

#### sys#1549 — User Alarm Info List Type

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1550 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1551 | alarms | ref → list ID | sys#1541 User Alarm Info | 1 |

#### sys#1553 — Notification Session Key

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1554 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1556 | push identifier session encrypted session key | Bytes | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1555 | push identifier | ref → [list ID, generated ID] | sys#625 Push Identifier | 1 |

#### sys#1557 — Repeat Rule

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1558 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1559 | frequency | Number | 1 | ✔ |  |  |
| 1560 | end type | Number | 1 | ✔ |  |  |
| 1561 | end value | Number | 0..1 | ✔ |  |  |
| 1562 | interval | Number | 1 | ✔ |  |  |
| 1563 | time zone | String | 1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2076 | excluded dates | embedded | sys#2073 Date Wrapper | 0..n |
| 2525 | advanced rules | embedded | sys#2521 Calendar Advanced Repeat Rule | 0..n |

#### sys#1564 — Alarm Notification

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1565 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1566 | operation | Number | 1 |  | ✔ |  |
| 1567 | summary | String | 1 | ✔ | ✔ |  |
| 1568 | event start | Date | 1 | ✔ | ✔ |  |
| 1569 | event end | Date | 1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1570 | alarm info | embedded | sys#1536 Alarm Info | 1 |
| 1571 | repeat rule | embedded | sys#1557 Repeat Rule | 0..1 |
| 1572 | notification session keys | embedded | sys#1553 Notification Session Key | 0..n |
| 1573 | user | ref → element ID | sys#84 User | 1 |

#### sys#1576 — Alarm Service Post

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1577 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1578 | alarm notifications | embedded | sys#1564 Alarm Notification | 0..n |
| 2730 | user alarm info data | embedded | sys#2722 User Alarm Info Data | 0..n |
| 2935 | notification | embedded | sys#2929 Notification Transfer Aggregated Type | 0..1 |
| 2936 | user alarm info | embedded | sys#2895 User Alarm Info Transfer Aggregated Type | 0..n |

#### sys#1581 — Dns Record

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1582 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1583 | subdomain | String | 0..1 |  |  |  |
| 1584 | type | Number | 1 |  |  |  |
| 1585 | value | String | 1 |  |  |  |

#### sys#1586 — Custom Domain Check Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1587 | format (system) | Number | 1 |  |  |  |
| 1588 | domain | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2053 | customer | ref → element ID | sys#31 Customer | 0..1 |

#### sys#1589 — Custom Domain Check Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1590 | format (system) | Number | 1 |  |  |  |
| 1591 | check result | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1592 | missing records | embedded | sys#1581 Dns Record | 0..n |
| 1593 | invalid records | embedded | sys#1581 Dns Record | 0..n |
| 1758 | required records | embedded | sys#1581 Dns Record | 0..n |

#### sys#1595 — Close Session Service Post

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1596 | format (system) | Number | 1 |  |  |  |
| 1597 | access token | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1598 | session ID | ref → [list ID, custom ID] | sys#1191 Session | 1 |

#### sys#1602 — Received Group Invitation

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/receivedgroupinvitation` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1604 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1605 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1606 | format (system) | Number | 1 |  |  |  |
| 1607 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1608 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1609 | shared group key | Bytes | 1 | ✔ |  |  |
| 1610 | shared group name | String | 1 | ✔ |  |  |
| 1611 | inviter mail address | String | 1 |  |  |  |
| 1612 | inviter name | String | 1 | ✔ |  |  |
| 1613 | invitee mail address | String | 1 |  |  |  |
| 1614 | capability | Number | 1 |  |  |  |
| 1868 | group type | Number | 0..1 |  | ✔ |  |
| 2234 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2280 | shared group key version | Number | 1 |  |  |  |
| 2705 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1615 | shared group | ref → element ID | sys#5 Group | 1 |
| 1616 | sent invitation | ref → [list ID, generated ID] | sys#195 Sent Group Invitation | 1 |

#### sys#1618 — User Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/sys/usergrouproot` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1620 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1621 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1622 | format (system) | Number | 1 |  |  |  |
| 1623 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1624 | invitations | ref → list ID | sys#1602 Received Group Invitation | 1 |
| 2294 | key rotations | embedded | sys#2291 Key Rotations Ref | 1 |
| 2383 | group key updates | embedded | sys#2380 Group Key Updates Ref | 0..1 |

#### sys#1632 — Payment Error Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1633 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1634 | error time | Date | 1 |  | ✔ |  |
| 1635 | error code | String | 1 |  | ✔ |  |
| 1636 | third party error ID | String | 1 |  | ✔ |  |

#### sys#1641 — Invoice Item

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1642 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1643 | amount | Number | 1 | ✔ | ✔ |  |
| 1644 | type | Number | 1 | ✔ | ✔ |  |
| 1645 | single price | Number | 0..1 | ✔ | ✔ |  |
| 1646 | total price | Number | 1 | ✔ | ✔ |  |
| 1647 | start date | Date | 0..1 | ✔ | ✔ |  |
| 1648 | end date | Date | 0..1 | ✔ | ✔ |  |
| 1649 | single type | Boolean | 1 | ✔ | ✔ |  |

#### sys#1650 — Invoice

Kind: Element (single ID, persistent) · Resource: `/rest/sys/invoice` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1652 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1653 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1654 | format (system) | Number | 1 |  |  |  |
| 1655 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1656 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1657 | type | Number | 1 | ✔ | ✔ |  |
| 1658 | date | Date | 1 | ✔ | ✔ |  |
| 1659 | payment method | Number | 1 | ✔ |  |  |
| 1660 | country | String | 1 | ✔ | ✔ |  |
| 1661 | address | String | 1 | ✔ |  |  |
| 1662 | business | Boolean | 1 | ✔ | ✔ |  |
| 1663 | VAT ID number | String | 0..1 | ✔ | ✔ |  |
| 1664 | VAT rate | Number | 1 | ✔ | ✔ |  |
| 1665 | VAT | Number | 1 | ✔ | ✔ |  |
| 1666 | sub total | Number | 1 | ✔ | ✔ |  |
| 1667 | grand total | Number | 1 | ✔ | ✔ |  |
| 1668 | admin user | String | 0..1 | ✔ | ✔ |  |
| 1669 | reason | String | 0..1 | ✔ |  |  |
| 2235 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2710 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1670 | items | embedded | sys#1641 Invoice Item | 0..n |
| 1671 | customer | ref → element ID | sys#31 Customer | 1 |
| 1672 | bookings | ref → [list ID, generated ID] | sys#709 Booking | 0..n |

#### sys#1693 — Missed Notification

Kind: Element (single ID, persistent) · Resource: `/rest/sys/missednotification` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1695 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1696 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1697 | format (system) | Number | 1 |  |  |  |
| 1698 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1699 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1722 | last processed notification ID | GeneratedId | 0..1 |  | ✔ |  |
| 2236 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2713 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1702 | notification infos | embedded | sys#1364 Notification Info | 0..n |
| 1703 | alarm notifications | embedded | sys#1564 Alarm Notification | 0..n |

#### sys#1706 — Notification

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/notification` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1708 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1709 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1710 | format (system) | Number | 1 |  |  |  |
| 1711 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1712 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2237 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2715 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1713 | mails | embedded | sys#1364 Notification Info | 0..n |
| 1714 | alarms | embedded | sys#1564 Alarm Notification | 0..n |

#### sys#1723 — Branding Domain Get Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1724 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1725 | certificate info | embedded | sys#1500 Certificate Info | 0..1 |

#### sys#1736 — Rejected Sender

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/rejectedsender` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1738 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1739 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1740 | format (system) | Number | 1 |  |  |  |
| 1741 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1742 | sender mail address | String | 1 |  | ✔ |  |
| 1743 | sender IP | String | 1 |  | ✔ |  |
| 1744 | sender hostname | String | 1 |  | ✔ |  |
| 1745 | recipient mail address | String | 1 |  | ✔ |  |
| 1746 | reason | String | 1 |  | ✔ |  |

#### sys#1747 — Rejected Senders Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1748 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1749 | items | ref → list ID | sys#1736 Rejected Sender | 1 |

#### sys#1755 — Second Factor Auth Delete Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1756 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1757 | session | ref → [list ID, custom ID] | sys#1191 Session | 1 |

#### sys#1759 — Take Over Deleted Address Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1760 | format (system) | Number | 1 |  |  |  |
| 1761 | mail address | String | 1 |  |  |  |
| 1762 | auth verifier | String | 1 |  |  |  |
| 1763 | recover code verifier | String | 0..1 |  |  |  |
| 1764 | target account mail address | String | 1 |  |  |  |

#### sys#1766 — Websocket Leader Status

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1767 | format (system) | Number | 1 |  |  |  |
| 1768 | leader status | Boolean | 1 |  |  |  |
| 2561 | application version sum | Number | 0..1 |  |  |  |
| 2562 | application types hash | String | 0..1 |  |  |  |

#### sys#1769 — Gift Card

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/giftcard` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1771 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1772 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1773 | format (system) | Number | 1 |  |  |  |
| 1774 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1775 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1776 | status | Number | 1 |  | ✔ |  |
| 1777 | value | Number | 1 |  | ✔ |  |
| 1778 | message | String | 1 | ✔ |  |  |
| 1779 | order date | Date | 1 |  | ✔ |  |
| 1993 | migrated | Boolean | 1 |  |  |  |
| 2238 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2717 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

#### sys#1791 — Gift Cards Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1792 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1793 | items | ref → list ID | sys#1769 Gift Card | 1 |

#### sys#1795 — Gift Card Option

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1796 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1797 | value | Number | 1 |  |  |  |

#### sys#1798 — Gift Card Get Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1799 | format (system) | Number | 1 |  |  |  |
| 1800 | max per period | Number | 1 |  |  |  |
| 1801 | period | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1802 | options | embedded | sys#1795 Gift Card Option | 0..n |

#### sys#1803 — Gift Card Create Data

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1804 | format (system) | Number | 1 |  |  |  |
| 1805 | message | String | 0..1 | ✔ |  |  |
| 1806 | owner encrypted session key | Bytes | 0..1 |  |  |  |
| 1807 | value | Number | 0..1 |  |  |  |
| 1809 | key hash | Bytes | 1 |  |  |  |
| 2275 | owner key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2830 | gift card | embedded | sys#2816 Gift Card Transfer Aggregated Type | 0..1 |

#### sys#1810 — Gift Card Delete Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1811 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1812 | gift card | ref → [list ID, generated ID] | sys#1769 Gift Card | 1 |

#### sys#1813 — Gift Card Create Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1814 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1815 | gift card | ref → [list ID, generated ID] | sys#1769 Gift Card | 1 |

#### sys#1817 — Gift Card Redeem Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1818 | format (system) | Number | 1 |  |  |  |
| 1820 | key hash | Bytes | 1 |  |  |  |
| 1995 | country code | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1819 | gift card info | ref → element ID | sys#1781 | 1 |

#### sys#1821 — Gift Card Redeem Get Return

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1822 | format (system) | Number | 1 |  |  |  |
| 1824 | message | String | 0..1 | ✔ | ✔ |  |
| 1825 | value | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1823 | gift card | ref → [list ID, generated ID] | sys#1769 Gift Card | 1 |
| 2831 | gift card for message and value | embedded | sys#2823 Gift Card Redeem Transfer Aggregated Type | 0..1 |

#### sys#1828 — Braintree3ds2 Request

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1829 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1830 | client token | String | 1 |  |  |  |
| 1831 | nonce | String | 1 |  |  |  |
| 1832 | bin | String | 1 |  |  |  |

#### sys#1833 — Braintree3ds2 Response

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1834 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1835 | client token | String | 1 |  |  |  |
| 1836 | nonce | String | 1 |  |  |  |

#### sys#1837 — Payment Data Service Post Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1838 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1839 | braintree3ds response | embedded | sys#1833 Braintree3ds2 Response | 1 |

#### sys#1861 — Payment Data Service Get Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1862 | format (system) | Number | 1 |  |  |  |
| 1863 | client type | Number | 0..1 |  |  |  |
| 2638 | subscription app | Number | 1 |  |  |  |

#### sys#1869 — Type Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1870 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1871 | application | String | 1 |  |  |  |
| 1872 | type ID | Number | 1 |  |  |  |

#### sys#1873 — Archive Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1874 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1875 | archive ID | GeneratedId | 1 |  | ✔ |  |

#### sys#1876 — Archive Type

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1877 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1878 | type | embedded | sys#1869 Type Info | 1 |
| 1879 | active | embedded | sys#1873 Archive Ref | 1 |
| 1880 | inactive | embedded | sys#1873 Archive Ref | 0..n |

#### sys#1882 — Blob

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1883 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1884 | archive ID | GeneratedId | 1 |  |  |  |
| 1898 | size | Number | 1 |  |  |  |
| 1906 | blob ID | GeneratedId | 1 |  |  |  |

#### sys#1899 — Webauthn Response Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1900 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1901 | key handle | Bytes | 1 |  | ✔ |  |
| 1902 | client data | Bytes | 1 |  | ✔ |  |
| 1903 | authenticator data | Bytes | 1 |  | ✔ |  |
| 1904 | signature | Bytes | 1 |  | ✔ |  |

#### sys#1990 — Blob Reference Token Wrapper

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1991 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1992 | blob reference token | String | 1 |  | ✔ |  |

#### sys#2005 — Customer Account Termination Request

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/customeraccountterminationrequest` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2007 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2008 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2009 | format (system) | Number | 1 |  |  |  |
| 2010 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2012 | termination date | Date | 1 |  | ✔ |  |
| 2013 | termination request date | Date | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2011 | customer | ref → element ID | sys#31 Customer | 1 |

#### sys#2015 — Customer Account Termination Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2016 | format (system) | Number | 1 |  |  |  |
| 2017 | termination date | Date | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2313 | survey data | embedded | sys#2295 Survey Data | 0..1 |

#### sys#2018 — Customer Account Termination Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2019 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2020 | termination request | ref → [list ID, generated ID] | sys#2005 Customer Account Termination Request | 1 |

#### sys#2026 — Mail Address Availability

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2027 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2028 | mail address | String | 1 |  |  |  |
| 2029 | available | Boolean | 1 |  |  |  |

#### sys#2030 — Multiple Mail Address Availability Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2031 | format (system) | Number | 1 |  |  |  |
| 2612 | signup token | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2032 | mail addresses | embedded | sys#728 String Wrapper | 0..n |

#### sys#2033 — Multiple Mail Address Availability Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2034 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2035 | availabilities | embedded | sys#2026 Mail Address Availability | 0..n |

#### sys#2037 — Instance Session Key

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2038 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2040 | instance list | GeneratedId | 1 |  | ✔ |  |
| 2041 | instance ID | GeneratedId | 1 |  | ✔ |  |
| 2042 | symmetric encrypted session key | Bytes | 1 |  | ✔ |  |
| 2159 | encryption auth status | Bytes | 0..1 |  | ✔ |  |
| 2254 | symmetric key version | Number | 1 |  | ✔ |  |
| 2639 | key verification state | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2039 | type info | embedded | sys#1869 Type Info | 1 |

#### sys#2043 — Bucket Key

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2044 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2045 | public encrypted bucket key | Bytes | 0..1 |  | ✔ |  |
| 2046 | group encrypted bucket key | Bytes | 0..1 |  | ✔ |  |
| 2158 | protocol version | Number | 1 |  | ✔ |  |
| 2252 | recipient key version | Number | 1 |  | ✔ |  |
| 2253 | sender key version | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2047 | key group | ref → element ID | sys#5 Group | 0..1 |
| 2048 | bucket encrypted session keys | embedded | sys#2037 Instance Session Key | 0..n |

#### sys#2049 — Update Session Keys Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2050 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2051 | owner encrypted session keys | embedded | sys#2037 Instance Session Key | 0..n |

#### sys#2062 — Referral Code Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2063 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2064 | referral code | ref → element ID | sys#2054 | 1 |

#### sys#2065 — Referral Code Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2066 | format (system) | Number | 1 |  |  |  |

#### sys#2067 — Referral Code Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2068 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2069 | referral code | ref → element ID | sys#2054 | 1 |

#### sys#2073 — Date Wrapper

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2074 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2075 | date | Date | 1 | ✔ | ✔ |  |

#### sys#2095 — Mail Address Alias Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2096 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2097 | target group | ref → element ID | sys#5 Group | 1 |

#### sys#2104 — Plan Configuration

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2105 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2106 | nbr of aliases | Number | 1 |  | ✔ |  |
| 2107 | storage gb | Number | 1 |  | ✔ |  |
| 2108 | sharing | Boolean | 1 |  | ✔ |  |
| 2109 | event invites | Boolean | 1 |  | ✔ |  |
| 2110 | whitelabel | Boolean | 1 |  | ✔ |  |
| 2111 | custom domain type | Number | 1 |  | ✔ |  |
| 2112 | multi user | Boolean | 1 |  | ✔ |  |
| 2113 | templates | Boolean | 1 |  | ✔ |  |
| 2130 | auto responder | Boolean | 1 |  | ✔ |  |
| 2136 | contact list | Boolean | 1 |  | ✔ |  |
| 2526 | max labels | Number | 1 |  | ✔ |  |
| 2662 | scheduled mails | Boolean | 1 |  |  |  |
| 2700 | drive | Boolean | 1 |  |  |  |

#### sys#2115 — Plan Service Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2116 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2117 | config | embedded | sys#2104 Plan Configuration | 1 |

#### sys#2150 — Public Key Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2151 | format (system) | Number | 1 |  |  |  |
| 2152 | public ECC key | Bytes | 1 |  | ✔ |  |
| 2153 | symmetric encrypted private ECC key | Bytes | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2154 | key group | ref → element ID | sys#5 Group | 1 |

#### sys#2162 — Invoice Data Item

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2163 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2164 | amount | Number | 1 |  | ✔ |  |
| 2165 | item type | Number | 1 |  | ✔ |  |
| 2166 | single price | Number | 0..1 |  | ✔ |  |
| 2167 | total price | Number | 1 |  | ✔ |  |
| 2168 | start date | Date | 0..1 |  | ✔ |  |
| 2169 | end date | Date | 0..1 |  | ✔ |  |

#### sys#2170 — Invoice Data Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2171 | format (system) | Number | 1 |  |  |  |
| 2172 | invoice ID | GeneratedId | 1 |  | ✔ |  |
| 2173 | invoice type | Number | 1 |  | ✔ |  |
| 2174 | date | Date | 1 |  | ✔ |  |
| 2175 | payment method | Number | 1 |  |  |  |
| 2176 | country | String | 1 |  | ✔ |  |
| 2177 | address | String | 1 |  |  |  |
| 2178 | VAT ID number | String | 0..1 |  | ✔ |  |
| 2179 | VAT rate | Number | 1 |  | ✔ |  |
| 2180 | VAT | Number | 1 |  | ✔ |  |
| 2181 | sub total | Number | 1 |  | ✔ |  |
| 2182 | grand total | Number | 1 |  | ✔ |  |
| 2183 | VAT type | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2184 | items | embedded | sys#2162 Invoice Data Item | 0..n |

#### sys#2185 — Invoice Data Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2186 | format (system) | Number | 1 |  |  |  |
| 2187 | invoice number | String | 1 |  |  |  |

#### sys#2198 — Change Kdf Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2199 | format (system) | Number | 1 |  |  |  |
| 2200 | verifier | Bytes | 1 |  |  |  |
| 2201 | salt | Bytes | 1 |  |  |  |
| 2202 | password encrypted user group key | Bytes | 1 |  |  |  |
| 2203 | old verifier | Bytes | 1 |  |  |  |
| 2204 | KDF version | Number | 1 |  |  |  |
| 2410 | user group key version | Number | 1 |  |  |  |

#### sys#2255 — Group Key

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/groupkey` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2257 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2258 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2259 | format (system) | Number | 1 |  |  |  |
| 2260 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2261 | owner encrypted g key | Bytes | 1 |  |  |  |
| 2262 | owner key version | Number | 1 |  |  |  |
| 2263 | admin group encrypted g key | Bytes | 0..1 |  |  |  |
| 2265 | admin group key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2266 | key pair | embedded | sys#0 Key Pair | 0..1 |
| 2476 | public admin group encrypted g key | embedded | sys#2384 Pub Enc Key Data | 0..1 |

#### sys#2267 — Group Keys Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2268 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2269 | list | ref → list ID | sys#2255 Group Key | 1 |

#### sys#2283 — Key Rotation

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/keyrotation` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2285 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2286 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2287 | format (system) | Number | 1 |  |  |  |
| 2288 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2289 | target key version | Number | 1 |  | ✔ |  |
| 2290 | group key rotation type | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2482 | admin public key MAC | embedded | sys#2477 Key Mac | 0..1 |
| 2528 | dist encrypted admin group symmetric key | embedded | sys#2384 Pub Enc Key Data | 0..1 |
| 2529 | dist key MAC | embedded | sys#2477 Key Mac | 0..1 |
| 2530 | admin dist key pair | embedded | sys#0 Key Pair | 0..1 |

#### sys#2291 — Key Rotations Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2292 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2293 | list | ref → list ID | sys#2283 Key Rotation | 1 |

#### sys#2295 — Survey Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2296 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2297 | category | Number | 1 |  | ✔ |  |
| 2298 | reason | Number | 1 |  | ✔ |  |
| 2299 | details | String | 0..1 |  | ✔ |  |
| 2300 | version | Number | 1 |  | ✔ |  |
| 2646 | client version | String | 1 |  | ✔ |  |
| 2647 | client platform | Number | 1 |  | ✔ |  |

#### sys#2315 — Id Tuple Wrapper

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2316 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2317 | list ID | GeneratedId | 1 |  | ✔ |  |
| 2318 | list element ID | GeneratedId | 1 |  | ✔ |  |

#### sys#2320 — User Group Key Distribution

Kind: Element (single ID, persistent) · Resource: `/rest/sys/usergroupkeydistribution` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2322 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2323 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2324 | format (system) | Number | 1 |  |  |  |
| 2325 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2326 | distribution encrypted user group key | Bytes | 1 |  | ✔ |  |
| 2327 | user group key version | Number | 1 |  | ✔ |  |

#### sys#2328 — Group Key Rotation Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2329 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2332 | group key version | Number | 1 |  |  |  |
| 2333 | group encrypted previous group key | Bytes | 1 |  |  |  |
| 2334 | admin group encrypted group key | Bytes | 0..1 |  |  |  |
| 2335 | admin group key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2336 | group | ref → element ID | sys#5 Group | 1 |
| 2337 | key pair | embedded | sys#0 Key Pair | 0..1 |
| 2397 | group key updates for members | embedded | sys#2391 Group Key Update Data | 0..n |
| 2432 | group membership update data | embedded | sys#2427 Group Membership Update Data | 0..n |

#### sys#2338 — Group Key Rotation Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2339 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2340 | group key updates | embedded | sys#2328 Group Key Rotation Data | 0..n |

#### sys#2342 — Group Key Rotation Info Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2343 | format (system) | Number | 1 |  |  |  |
| 2344 | user or admin group key rotation scheduled | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2407 | group key updates | ref → [list ID, generated ID] | sys#2369 Group Key Update | 0..n |

#### sys#2346 — Recover Code Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2347 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2348 | user key version | Number | 1 |  |  |  |
| 2349 | recovery code encrypted user group key | Bytes | 1 |  |  |  |
| 2350 | user encrypted recovery code | Bytes | 1 |  |  |  |
| 2351 | recovery code verifier | Bytes | 1 |  |  |  |

#### sys#2352 — User Group Key Rotation Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2353 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2354 | passphrase encrypted user group key | Bytes | 1 |  |  |  |
| 2355 | distribution key encrypted user group key | Bytes | 1 |  |  |  |
| 2356 | user group key version | Number | 1 |  |  |  |
| 2357 | user group encrypted previous group key | Bytes | 1 |  |  |  |
| 2359 | admin group encrypted user group key | Bytes | 0..1 |  |  |  |
| 2360 | admin group key version | Number | 1 |  |  |  |
| 2362 | auth verifier | Bytes | 1 |  |  |  |
| 2550 | user group encrypted admin group key | Bytes | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2358 | key pair | embedded | sys#0 Key Pair | 1 |
| 2361 | group | ref → element ID | sys#5 Group | 1 |
| 2363 | recover code data | embedded | sys#2346 Recover Code Data | 0..1 |
| 2470 | public admin group encrypted user group key | embedded | sys#2384 Pub Enc Key Data | 0..1 |

#### sys#2364 — Admin Group Key Rotation Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2365 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2366 | admin group key data | embedded | sys#2328 Group Key Rotation Data | 1 |
| 2367 | user group key data | embedded | sys#2352 User Group Key Rotation Data | 1 |
| 2483 | admin public key MAC list | embedded | sys#2477 Key Mac | 0..n |
| 2535 | distribution | embedded | sys#2531 Admin Group Key Distribution Element | 0..n |

#### sys#2369 — Group Key Update

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/groupkeyupdate` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2371 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2372 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2373 | format (system) | Number | 1 |  |  |  |
| 2374 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2375 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2376 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2377 | group key | Bytes | 1 | ✔ | ✔ |  |
| 2378 | group key version | Number | 1 |  | ✔ |  |
| 2719 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2379 | bucket key | embedded | sys#2043 Bucket Key | 1 |

#### sys#2380 — Group Key Updates Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2381 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2382 | list | ref → list ID | sys#2369 Group Key Update | 1 |

#### sys#2384 — Pub Enc Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2385 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2386 | recipient identifier | String | 1 |  | ✔ |  |
| 2387 | public encrypted symmetric key | Bytes | 1 |  | ✔ |  |
| 2388 | recipient key version | Number | 1 |  | ✔ |  |
| 2389 | sender key version | Number | 0..1 |  | ✔ |  |
| 2390 | protocol version | Number | 1 |  | ✔ |  |
| 2469 | recipient identifier type | Number | 1 |  | ✔ |  |
| 2551 | sender identifier | String | 0..1 |  | ✔ |  |
| 2552 | sender identifier type | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2553 | symmetric key MAC | embedded | sys#2477 Key Mac | 0..1 |

#### sys#2391 — Group Key Update Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2392 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2393 | session key encrypted group key version | Number | 1 |  |  |  |
| 2394 | session key encrypted group key | Bytes | 1 |  |  |  |
| 2395 | bucket key encrypted session key | Bytes | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2396 | public encrypted bucket key data | embedded | sys#2384 Pub Enc Key Data | 1 |

#### sys#2398 — Group Membership Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2399 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2401 | group key version | Number | 1 |  |  |  |
| 2402 | symmetric key version | Number | 1 |  |  |  |
| 2403 | symmetric encrypted g key | Bytes | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2400 | group | ref → element ID | sys#5 Group | 1 |

#### sys#2404 — Membership Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2405 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2406 | group key updates | embedded | sys#2398 Group Membership Key Data | 0..n |

#### sys#2427 — Group Membership Update Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2428 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2430 | user encrypted group key | Bytes | 1 |  |  |  |
| 2431 | user key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2429 | user ID | ref → element ID | sys#84 User | 1 |

#### sys#2453 — Affiliate Partner Kpi Month Summary

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2454 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2455 | month timestamp | Number | 1 |  |  |  |
| 2456 | new free | Number | 1 |  |  |  |
| 2457 | new paid | Number | 1 |  |  |  |
| 2458 | total free | Number | 1 |  |  |  |
| 2459 | total paid | Number | 1 |  |  |  |
| 2460 | commission | Number | 1 |  |  |  |

#### sys#2461 — Affiliate Partner Kpi Service Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2462 | format (system) | Number | 1 |  |  |  |
| 2463 | promotion ID | String | 1 |  |  |  |
| 2464 | accumulated commission | Number | 1 |  |  |  |
| 2465 | credited commission | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2466 | kpis | embedded | sys#2453 Affiliate Partner Kpi Month Summary | 0..n |

#### sys#2471 — User Group Key Rotation Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2472 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2473 | user group key data | embedded | sys#2352 User Group Key Rotation Data | 1 |

#### sys#2477 — Key Mac

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2478 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2480 | tagged key version | Number | 1 |  |  |  |
| 2481 | tag | Bytes | 1 |  |  |  |
| 2527 | tagging key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2479 | tagging group | ref → element ID | sys#5 Group | 1 |

#### sys#2497 — App Store Subscription Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2498 | format (system) | Number | 1 |  |  |  |
| 2499 | app | Number | 1 |  |  |  |

#### sys#2500 — App Store Subscription Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2501 | format (system) | Number | 1 |  |  |  |
| 2502 | subscription ID | String | 1 |  |  |  |

#### sys#2510 — Verifier Token Service Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2511 | format (system) | Number | 1 |  |  |  |
| 2512 | token | String | 1 |  |  |  |

#### sys#2517 — Verifier Token Service In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2518 | format (system) | Number | 1 |  |  |  |
| 2519 | auth verifier | Bytes | 1 |  |  |  |

#### sys#2521 — Calendar Advanced Repeat Rule

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2522 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2523 | rule type | Number | 1 | ✔ |  |  |
| 2524 | interval | String | 1 | ✔ |  |  |

#### sys#2531 — Admin Group Key Distribution Element

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2532 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2533 | user group ID | ref → element ID | sys#5 Group | 1 |
| 2534 | dist encrypted admin group key | embedded | sys#2384 Pub Enc Key Data | 1 |

#### sys#2536 — Admin Group Key Rotation Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2537 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2538 | dist key MAC | embedded | sys#2477 Key Mac | 1 |
| 2539 | admin dist key pair | embedded | sys#0 Key Pair | 1 |

#### sys#2540 — Pub Distribution Key

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2541 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2544 | public ECC key | Bytes | 1 |  | ✔ |  |
| 2545 | public ML-KEM key | Bytes | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2542 | user group ID | ref → element ID | sys#5 Group | 1 |
| 2543 | public key MAC | embedded | sys#2477 Key Mac | 1 |

#### sys#2546 — Admin Group Key Rotation Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2547 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2548 | user group IDs missing distribution keys | ref → element ID | sys#5 Group | 0..n |
| 2549 | distribution keys | embedded | sys#2540 Pub Distribution Key | 0..n |

#### sys#2563 — Survey Data Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2564 | format (system) | Number | 1 |  |  |  |
| 2782 | survey type | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2565 | survey data | embedded | sys#2295 Survey Data | 1 |

#### sys#2567 — Patch

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2568 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2569 | patch operation | Number | 1 |  |  |  |
| 2570 | attribute path | String | 1 |  |  |  |
| 2571 | value | String | 0..1 |  |  |  |

#### sys#2575 — Identity Key Pair

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2576 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2577 | identity key version | Number | 1 |  |  |  |
| 2578 | encrypting key version | Number | 1 |  |  |  |
| 2579 | public ed25519 key | Bytes | 1 |  |  |  |
| 2580 | private ed25519 key | Bytes | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2581 | public key MAC | embedded | sys#2477 Key Mac | 1 |

#### sys#2582 — Public Key Signature

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2583 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2584 | signature | Bytes | 1 |  |  |  |
| 2585 | signing key version | Number | 1 |  |  |  |
| 2586 | signature type | Number | 1 |  |  |  |
| 2587 | public key version | Number | 1 |  |  |  |

#### sys#2590 — Identity Key Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2591 | format (system) | Number | 1 |  |  |  |
| 2592 | version | Number | 0..1 |  |  |  |
| 2593 | identifier type | Number | 1 |  |  |  |
| 2594 | identifier | String | 1 |  |  |  |

#### sys#2595 — Identity Key Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2596 | format (system) | Number | 1 |  |  |  |
| 2597 | public identity key | Bytes | 1 |  |  |  |
| 2598 | public identity key version | Number | 1 |  |  |  |

#### sys#2599 — Identity Key Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2600 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2601 | identity key pair | embedded | sys#2575 Identity Key Pair | 1 |
| 2602 | signatures | embedded | sys#2582 Public Key Signature | 0..n |

#### sys#2604 — Rollout

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2605 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2606 | rollout type | Number | 1 |  |  |  |

#### sys#2607 — Rollout Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2608 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2609 | rollouts | embedded | sys#2604 Rollout | 0..n |

#### sys#2614 — Patch List

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2615 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2616 | patches | embedded | sys#2567 Patch | 0..n |

#### sys#2619 — Captcha Challenge

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2620 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2621 | challenge | Bytes | 1 |  |  |  |
| 2622 | description | String | 1 |  |  |  |

#### sys#2629 — Timelock Captcha Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2630 | format (system) | Number | 1 |  |  |  |
| 2631 | signup token | String | 1 |  |  |  |
| 2645 | time to solve calibration challenge | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2644 | device info | embedded | sys#2641 Client Performance Info | 0..1 |

#### sys#2632 — Timelock Captcha Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2633 | format (system) | Number | 1 |  |  |  |
| 2634 | difficulty | String | 1 |  |  |  |
| 2635 | modulus | String | 1 |  |  |  |
| 2636 | base | String | 1 |  |  |  |

#### sys#2641 — Client Performance Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2642 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2643 | is automated browser | Boolean | 1 |  |  |  |

#### sys#2650 — Abuse Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2651 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2652 | criterion | String | 1 |  | ✔ |  |
| 2653 | value | String | 1 |  | ✔ |  |

#### sys#2672 — Partner Managed Customer

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/partnermanagedcustomer` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2674 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2675 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2676 | format (system) | Number | 1 |  |  |  |
| 2677 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2680 | customer info | ref → [list ID, generated ID] | sys#148 Customer Info | 1 |

#### sys#2684 — Ad Attribution

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2685 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2686 | attribution ID | String | 1 |  | ✔ |  |
| 2687 | attribution type | Number | 1 |  | ✔ |  |

#### sys#2692 — Operation Status Update

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2693 | format (system) | Number | 1 |  |  |  |
| 2694 | application version sum | Number | 1 |  |  |  |
| 2695 | application types hash | String | 1 |  |  |  |
| 2696 | operation ID | GeneratedId | 1 |  |  |  |
| 2697 | status | Number | 1 |  |  |  |
| 2698 | status code | Number | 0..1 |  |  |  |
| 2699 | reason | String | 0..1 |  |  |  |

#### sys#2722 — User Alarm Info Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2723 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2724 | owner encrypted session key | Bytes | 1 |  | ✔ |  |
| 2725 | owner key version | Number | 1 |  | ✔ |  |
| 2727 | encrypted trigger | Bytes | 1 |  | ✔ |  |
| 2728 | alarm identifier | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2726 | owner group | ref → element ID | sys#5 Group | 1 |
| 2729 | calendar event ref | embedded | sys#1532 Calendar Event Ref | 1 |

#### sys#2733 — Subscription Reference

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2734 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2735 | subscription provider | Number | 1 |  |  |  |
| 2736 | foreign key | String | 0..1 |  |  |  |
| 2737 | subscription app | Number | 1 |  |  |  |

#### sys#2740 — Renewal Preference Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2741 | format (system) | Number | 1 |  |  |  |
| 2742 | is enabled | Boolean | 1 |  |  |  |
| 2743 | customer ID | GeneratedId | 1 |  |  |  |

#### sys#2746 — Instance Kdf Nonce

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2747 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2749 | instance list | GeneratedId | 0..1 |  | ✔ |  |
| 2750 | instance ID | GeneratedId | 0..1 |  | ✔ |  |
| 2751 | KDF nonce | Bytes | 1 |  | ✔ |  |
| 2832 | instance custom ID | CustomId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2748 | type info | embedded | sys#1869 Type Info | 1 |

#### sys#2752 — Update Kdf Nonce Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2753 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2754 | instance KDF nonce | embedded | sys#2746 Instance Kdf Nonce | 1 |

#### sys#2755 — Update Kdf Nonce Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2756 | format (system) | Number | 1 |  |  |  |
| 2757 | KDF nonce | Bytes | 1 |  |  |  |

#### sys#2759 — Subscription Revocation Request

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/subscriptionrevocationrequest` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2761 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2762 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2763 | format (system) | Number | 1 |  |  |  |
| 2764 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2766 | revocation request date | Date | 1 |  | ✔ |  |
| 2767 | is refund processed | Boolean | 1 |  |  |  |
| 2768 | latest downgrade failed notification | Date | 0..1 |  |  |  |
| 2769 | downgrade grace period end | Date | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2765 | customer | ref → element ID | sys#31 Customer | 1 |

#### sys#2771 — Subscription Revocation Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2772 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2773 | survey data | embedded | sys#2295 Survey Data | 0..1 |

#### sys#2783 — Plan Type Wrapper

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2784 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2785 | plan | Number | 1 |  |  |  |

#### sys#2798 — Plugin Configuration

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/pluginconfiguration` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2800 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2801 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2802 | format (system) | Number | 1 |  |  |  |
| 2803 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2804 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2805 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2806 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2807 | config json | String | 1 | ✔ |  |  |

#### sys#2808 — User Plugins

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2809 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2810 | plugin configs | ref → list ID | sys#2798 Plugin Configuration | 1 |

#### sys#2812 — Customer Plugins

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2813 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2814 | plugin configs | ref → list ID | sys#2798 Plugin Configuration | 1 |

#### sys#2816 — Gift Card Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1769

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2817 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2818 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1775 |
| 2819 | owner key version (system) | Number | 0..1 |  | ✔ | 2238 |
| 2820 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 2717 |
| 2821 | value | Number | 1 |  | ✔ | 1777 |
| 2822 | message | String | 1 | ✔ |  | 1778 |

#### sys#2823 — Gift Card Redeem Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1769

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2824 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2825 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1775 |
| 2826 | owner key version (system) | Number | 0..1 |  | ✔ | 2238 |
| 2827 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 2717 |
| 2828 | value | Number | 1 |  | ✔ | 1777 |
| 2829 | message | String | 1 | ✔ |  | 1778 |

#### sys#2833 — Instance Key

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/instancekey` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2835 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2836 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2837 | format (system) | Number | 1 |  |  |  |
| 2838 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2839 | symmetric encrypted instance key | Bytes | 1 |  | ✔ |  |
| 2840 | symmetric key version | Number | 1 |  | ✔ |  |

#### sys#2841 — Instance Keys Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2842 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2843 | list | ref → list ID | sys#2833 Instance Key | 1 |

#### sys#2844 — Instance Key Permission Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2845 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2847 | symmetric key version | Number | 0..1 |  |  |  |
| 2848 | symmetric encrypted session key | Bytes | 0..1 |  |  |  |
| 2849 | symmetric encrypted instance key | Bytes | 1 |  |  |  |
| 2850 | instance key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2846 | sharing permission | ref → [list ID, generated ID] | sys#132 Permission | 1 |
| 2851 | public encrypted key data | embedded | sys#2384 Pub Enc Key Data | 0..1 |

#### sys#2852 — Former Instance Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2853 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2854 | symmetric encrypted instance key | Bytes | 1 |  |  |  |
| 2855 | symmetric key version | Number | 1 |  |  |  |
| 2856 | instance key version | Number | 1 |  |  |  |

#### sys#2857 — Instance Reference Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2858 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2860 | instance list ID | GeneratedId | 0..1 |  |  |  |
| 2861 | instance element ID | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2859 | type info | embedded | sys#1869 Type Info | 1 |

#### sys#2862 — Instance Key Instance Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2863 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2864 | shared instance reference data | embedded | sys#2857 Instance Reference Data | 1 |
| 2865 | former instance keys | embedded | sys#2852 Former Instance Key Data | 0..n |
| 2866 | permission data | embedded | sys#2844 Instance Key Permission Data | 0..n |

#### sys#2867 — Instance Key Permission Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2868 | format (system) | Number | 1 |  |  |  |
| 2869 | key rotation type | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2870 | permission data per instance | embedded | sys#2862 Instance Key Instance Data | 0..n |

#### sys#2871 — Instance Key Permission Service Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2872 | format (system) | Number | 1 |  |  |  |
| 2873 | key rotation type | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2874 | potential instances to migrate | embedded | sys#2857 Instance Reference Data | 0..n |

#### sys#2875 — Instance Key Permission Service Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2876 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2877 | confirmed instances to migrate | embedded | sys#2857 Instance Reference Data | 0..n |

#### sys#2883 — Date Wrapper Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#2073

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2884 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2885 | date | Date | 1 | ✔ | ✔ | 2075 |

#### sys#2886 — Calendar Event Ref Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1532

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2887 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2888 | element ID | CustomId | 1 |  | ✔ | 1534 |
| 2889 | list ID | GeneratedId | 1 |  | ✔ | 1535 |

#### sys#2890 — Alarm Info Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1536

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2891 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2892 | trigger | String | 1 | ✔ | ✔ | 1538 |
| 2893 | alarm identifier | String | 1 |  | ✔ | 1539 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2894 | calendar ref | embedded | sys#2886 Calendar Event Ref Transfer Aggregated Type | 1 |

#### sys#2895 — User Alarm Info Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1541

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2896 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2897 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1547 |
| 2898 | owner key version (system) | Number | 0..1 |  | ✔ | 2233 |
| 2899 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 2702 |
| 2900 | owner group (system) | GeneratedId | 0..1 |  | ✔ | 1546 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2901 | alarm info | embedded | sys#2890 Alarm Info Transfer Aggregated Type | 1 |

#### sys#2902 — Calendar Advanced Repeat Rule Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#2521

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2903 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2904 | rule type | Number | 1 | ✔ |  | 2523 |
| 2905 | interval | String | 1 | ✔ |  | 2524 |

#### sys#2906 — Repeat Rule Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1557

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2907 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2908 | frequency | Number | 1 | ✔ |  | 1559 |
| 2909 | end type | Number | 1 | ✔ |  | 1560 |
| 2910 | end value | Number | 0..1 | ✔ |  | 1561 |
| 2912 | interval | Number | 1 | ✔ |  | 1562 |
| 2913 | time zone | String | 1 | ✔ |  | 1563 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2911 | excluded dates | embedded | sys#2883 Date Wrapper Transfer Aggregated Type | 0..n |
| 2914 | advanced rules | embedded | sys#2902 Calendar Advanced Repeat Rule Transfer Aggregated Type | 0..n |

#### sys#2915 — Notification Session Key Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1553

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2916 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2918 | push identifier session encrypted session key | Bytes | 1 |  |  | 1556 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2917 | push identifier | ref → [list ID, generated ID] | sys#625 Push Identifier | 1 |

#### sys#2919 — Alarm Notification Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1564

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2920 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2921 | operation | Number | 1 |  | ✔ | 1566 |
| 2922 | summary | String | 1 | ✔ | ✔ | 1567 |
| 2923 | event start | Date | 1 | ✔ | ✔ | 1568 |
| 2924 | event end | Date | 1 | ✔ | ✔ | 1569 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2925 | alarm info | embedded | sys#2890 Alarm Info Transfer Aggregated Type | 1 |
| 2926 | repeat rule | embedded | sys#2906 Repeat Rule Transfer Aggregated Type | 0..1 |
| 2927 | notification session keys | embedded | sys#2915 Notification Session Key Transfer Aggregated Type | 0..n |
| 2928 | user | ref → element ID | sys#84 User | 1 |

#### sys#2929 — Notification Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#1706

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2930 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2931 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1712 |
| 2932 | owner key version (system) | Number | 0..1 |  | ✔ | 2237 |
| 2933 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 2715 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2934 | alarms | embedded | sys#2919 Alarm Notification Transfer Aggregated Type | 0..n |

#### sys#2937 — O Auth Token

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2938 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2939 | access token | String | 1 | ✔ |  |  |
| 2940 | refresh token | String | 0..1 | ✔ |  |  |
| 2941 | expires in | Number | 0..1 | ✔ |  |  |
| 2942 | token type | String | 1 | ✔ |  |  |

#### sys#2943 — O Auth Token Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#2937

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2944 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2945 | access token | String | 1 | ✔ |  | 2939 |
| 2946 | refresh token | String | 0..1 | ✔ |  | 2940 |
| 2947 | expires in | Number | 0..1 | ✔ |  | 2941 |
| 2948 | token type | String | 1 | ✔ |  | 2942 |

#### sys#2949 — User Migration Credential

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2950 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2951 | username | String | 1 | ✔ |  |  |
| 2952 | password | String | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2953 | o auth token | embedded | sys#2937 O Auth Token | 0..1 |

#### sys#2954 — User Migration Credential Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#2949

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2955 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2956 | username | String | 1 | ✔ |  | 2951 |
| 2957 | password | String | 0..1 | ✔ |  | 2952 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2958 | o auth token | embedded | sys#2943 O Auth Token Transfer Aggregated Type | 0..1 |

#### sys#2959 — User Migration Info

Kind: List element (ID tuple, persistent) · Resource: `/rest/sys/usermigrationinfo` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2961 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2962 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2963 | format (system) | Number | 1 |  |  |  |
| 2964 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2965 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2966 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2967 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2968 | provider | Number | 1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2969 | credential | embedded | sys#2949 User Migration Credential | 1 |
| 2970 | mailbox migration sync states | embedded | sys#2315 Id Tuple Wrapper | 0..n |

#### sys#2971 — User Migration Info Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#2959

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2972 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2973 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 2965 |
| 2974 | owner key version (system) | Number | 0..1 |  | ✔ | 2966 |
| 2975 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 2967 |
| 2976 | provider | Number | 1 | ✔ | ✔ | 2968 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2977 | credential | embedded | sys#2954 User Migration Credential Transfer Aggregated Type | 1 |

#### sys#2979 — User Migration Service Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2980 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2981 | user migration info | embedded | sys#2971 User Migration Info Transfer Aggregated Type | 1 |

#### sys#2982 — User Migration Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2983 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2984 | user migration info | ref → [list ID, generated ID] | sys#2959 User Migration Info | 1 |

#### sys#2993 — Company Email Signature Template

Kind: Element (single ID, persistent) · Resource: `/rest/sys/companyemailsignaturetemplate` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2995 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2996 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2997 | format (system) | Number | 1 |  |  |  |
| 2998 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2999 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 3000 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 3001 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 3002 | signature template | String | 1 |  |  |  |

#### sys#3003 — Company Email Signature Template Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for sys#2993

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 3004 | ID (system) | CustomId | 1 |  | ✔ |  |
| 3005 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 2999 |
| 3006 | owner key version (system) | Number | 0..1 |  | ✔ | 3000 |
| 3007 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 3001 |
| 3008 | signature template | String | 1 |  |  | 3002 |

#### sys#3009 — Company Email Signature Management Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 3010 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 3011 | company email signature template | embedded | sys#3003 Company Email Signature Template Transfer Aggregated Type | 1 |

#### sys#3012 — Company Email Signature Management Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 3013 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 3014 | company email signature template | ref → element ID | sys#2993 Company Email Signature Template | 1 |

#### sys#3015 — Company Email Signature Management Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 3016 | format (system) | Number | 1 |  |  |  |

#### sys#3018 — Customer Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/sys/customergrouproot` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 3020 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 3021 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 3022 | format (system) | Number | 1 |  |  |  |
| 3023 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 3024 | company email signature template | ref → element ID | sys#2993 Company Email Signature Template | 0..1 |

### C.2 Namespace `{M}` (schema version 119)


#### {M}#11 — Subfiles

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 12 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 27 | files | ref → list ID | {M}#13 File | 1 |

#### {M}#13 — File

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/file` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 15 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 16 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 17 | format (system) | Number | 1 |  |  |  |
| 18 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 21 | name | String | 1 | ✔ |  |  |
| 22 | size | Number | 1 |  | ✔ |  |
| 23 | mime type | String | 0..1 | ✔ | ✔ |  |
| 580 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 924 | content-ID | String | 0..1 | ✔ | ✔ |  |
| 1391 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1831 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 25 | parent | ref → [list ID, generated ID] | {M}#13 File | 0..1 |
| 26 | sub files | embedded | {M}#11 Subfiles | 0..1 |
| 1225 | blobs | embedded | sys#1882 Blob | 0..n |

#### {M}#28 — File System

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/filesystem` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 30 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 31 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 32 | format (system) | Number | 1 |  |  |  |
| 581 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 582 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1392 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1834 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 35 | files | ref → list ID | {M}#13 File | 1 |

#### {M}#44 — Contact Mail Address

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 45 | ID (system) | CustomId | 1 |  | ✔ |  |
| 46 | type | Number | 1 | ✔ |  |  |
| 47 | address | String | 1 | ✔ |  |  |
| 48 | custom type name | String | 1 | ✔ |  |  |

#### {M}#49 — Contact Phone Number

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 50 | ID (system) | CustomId | 1 |  | ✔ |  |
| 51 | type | Number | 1 | ✔ |  |  |
| 52 | number | String | 1 | ✔ |  |  |
| 53 | custom type name | String | 1 | ✔ |  |  |

#### {M}#54 — Contact Address

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 55 | ID (system) | CustomId | 1 |  | ✔ |  |
| 56 | type | Number | 1 | ✔ |  |  |
| 57 | address | String | 1 | ✔ |  |  |
| 58 | custom type name | String | 1 | ✔ |  |  |

#### {M}#59 — Contact Social Id

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 60 | ID (system) | CustomId | 1 |  | ✔ |  |
| 61 | type | Number | 1 | ✔ |  |  |
| 62 | social ID | String | 1 | ✔ |  |  |
| 63 | custom type name | String | 1 | ✔ |  |  |

#### {M}#64 — Contact

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/contact` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 66 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 67 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 68 | format (system) | Number | 1 |  |  |  |
| 69 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 72 | first name | String | 1 | ✔ |  |  |
| 73 | last name | String | 1 | ✔ |  |  |
| 74 | company | String | 1 | ✔ |  |  |
| 75 | role | String | 1 | ✔ |  |  |
| 76 | old birthday date | Date | 0..1 | ✔ |  |  |
| 77 | comment | String | 1 | ✔ |  |  |
| 79 | preshared password | String | 0..1 | ✔ |  |  |
| 585 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 849 | nickname | String | 0..1 | ✔ |  |  |
| 850 | title | String | 0..1 | ✔ |  |  |
| 1083 | birthday ISO | String | 0..1 | ✔ |  |  |
| 1380 | middle name | String | 0..1 | ✔ |  |  |
| 1381 | name suffix | String | 0..1 | ✔ |  |  |
| 1382 | phonetic first | String | 0..1 | ✔ |  |  |
| 1383 | phonetic middle | String | 0..1 | ✔ |  |  |
| 1384 | phonetic last | String | 0..1 | ✔ |  |  |
| 1385 | department | String | 0..1 | ✔ |  |  |
| 1394 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1837 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 80 | mail addresses | embedded | {M}#44 Contact Mail Address | 0..n |
| 81 | phone numbers | embedded | {M}#49 Contact Phone Number | 0..n |
| 82 | addresses | embedded | {M}#54 Contact Address | 0..n |
| 83 | social IDs | embedded | {M}#59 Contact Social Id | 0..n |
| 851 | old birthday aggregate | embedded | {M}#844 Birthday | 0..1 |
| 852 | photo | ref → [list ID, generated ID] | {M}#13 File | 0..1 |
| 1386 | custom date | embedded | {M}#1356 Contact Custom Date | 0..n |
| 1387 | websites | embedded | {M}#1361 Contact Website | 0..n |
| 1388 | relationships | embedded | {M}#1366 Contact Relationship | 0..n |
| 1389 | messenger handles | embedded | {M}#1371 Contact Messenger Handle | 0..n |
| 1390 | pronouns | embedded | {M}#1376 Contact Pronouns | 0..n |

#### {M}#84 — Conversation Entry

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/conversationentry` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 118 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 119 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 120 | format (system) | Number | 1 |  |  |  |
| 121 | message ID | String | 1 |  | ✔ |  |
| 122 | conversation type | Number | 1 |  | ✔ |  |
| 588 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 123 | previous | ref → [list ID, generated ID] | {M}#84 Conversation Entry | 0..1 |
| 124 | mail | ref → [list ID, generated ID] | {M}#97 Mail | 0..1 |

#### {M}#92 — Mail Address

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 93 | ID (system) | CustomId | 1 |  | ✔ |  |
| 94 | name | String | 1 | ✔ | ✔ |  |
| 95 | address | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 96 | contact | ref → [list ID, generated ID] | {M}#64 Contact | 0..1 |

#### {M}#97 — Mail

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/mail` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 99 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 100 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 101 | format (system) | Number | 1 |  |  |  |
| 102 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 105 | subject | String | 1 | ✔ | ✔ |  |
| 107 | received date | Date | 1 |  | ✔ |  |
| 108 | state | Number | 1 |  | ✔ |  |
| 109 | unread | Boolean | 1 |  |  |  |
| 426 | confidential | Boolean | 1 | ✔ | ✔ |  |
| 466 | reply type | Number | 1 | ✔ |  |  |
| 587 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 617 | different envelope sender | String | 0..1 | ✔ | ✔ |  |
| 866 | list unsubscribe | Boolean | 1 | ✔ |  |  |
| 896 | moved time | Date | 0..1 |  | ✔ |  |
| 1021 | phishing status | Number | 1 |  |  |  |
| 1022 | auth status | Number | 0..1 |  |  |  |
| 1120 | method | Number | 1 | ✔ | ✔ |  |
| 1307 | recipient count | Number | 1 |  | ✔ |  |
| 1346 | encryption auth status | Number | 0..1 | ✔ | ✔ |  |
| 1395 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1728 | processing state | Number | 1 |  |  |  |
| 1769 | process needed | Boolean | 1 |  |  |  |
| 1784 | send at | Date | 0..1 |  | ✔ |  |
| 1814 | server classification data | String | 0..1 |  | ✔ |  |
| 1839 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 111 | sender | embedded | {M}#92 Mail Address | 1 |
| 115 | attachments | ref → [list ID, generated ID] | {M}#13 File | 0..n |
| 117 | conversation entry | ref → [list ID, generated ID] | {M}#84 Conversation Entry | 1 |
| 1306 | first recipient | embedded | {M}#92 Mail Address | 0..1 |
| 1308 | mail details | ref → [archive ID, blob element ID] | {M}#1298 Mail Details Blob | 0..1 |
| 1309 | mail details draft | ref → [list ID, generated ID] | {M}#1290 Mail Details Draft | 0..1 |
| 1310 | bucket key | embedded | sys#2043 Bucket Key | 0..1 |
| 1465 | sets | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..n |
| 1729 | client spam classifier result | embedded | {M}#1724 Client Spam Classifier Result | 0..1 |

#### {M}#125 — Mail Box

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/mailbox` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 127 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 128 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 129 | format (system) | Number | 1 |  |  |  |
| 569 | last info date | Date | 1 |  | ✔ |  |
| 590 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 591 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1396 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1840 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 133 | sent attachments | ref → list ID | {M}#13 File | 1 |
| 134 | received attachments | ref → list ID | {M}#13 File | 1 |
| 443 | mail sets | embedded | {M}#440 Mail Set Ref | 1 |
| 1220 | spam results | embedded | {M}#1217 Spam Results | 1 |
| 1318 | mail details drafts | embedded | {M}#1315 Mail Details Drafts Ref | 0..1 |
| 1463 | archived mail bags | embedded | {M}#1460 Mail Bag | 0..n |
| 1464 | current mail bag | embedded | {M}#1460 Mail Bag | 0..1 |
| 1512 | imported attachments | ref → list ID | {M}#13 File | 1 |
| 1585 | import file mail states | ref → list ID | {M}#1559 Import File Mail State | 1 |
| 1710 | extracted features | ref → list ID | {M}#1678 | 1 |
| 1754 | client spam training data | ref → list ID | {M}#1736 Client Spam Training Datum | 1 |
| 1755 | modified client spam training data index | ref → list ID | {M}#1747 Client Spam Training Datum Index Entry | 1 |
| 1962 | mailbox migration sync states | ref → list ID | {M}#1911 Mailbox Migration Sync State | 0..1 |
| 1963 | deduplicated imported attachments | ref → list ID | {M}#1883 Deduplicated Imported Attachment | 0..1 |

#### {M}#138 — Create External User Group Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 139 | ID (system) | CustomId | 1 |  | ✔ |  |
| 141 | mail address | String | 1 |  |  |  |
| 142 | external password encrypted user group key | Bytes | 1 |  |  |  |
| 143 | internal user encrypted user group key | Bytes | 1 |  |  |  |
| 1433 | internal user group key version | Number | 1 |  |  |  |

#### {M}#145 — External User Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 146 | format (system) | Number | 1 |  |  |  |
| 148 | external user encrypted mail group key | Bytes | 1 |  |  |  |
| 149 | verifier | Bytes | 1 |  |  |  |
| 150 | external user encrypted user group info session key | Bytes | 1 |  |  |  |
| 412 | external user encrypted entropy | Bytes | 1 |  |  |  |
| 669 | internal mail encrypted user group info session key | Bytes | 1 |  |  |  |
| 670 | external mail encrypted mail group info session key | Bytes | 1 |  |  |  |
| 671 | internal mail encrypted mail group info session key | Bytes | 1 |  |  |  |
| 672 | external user encrypted {M} properties session key | Bytes | 1 |  |  |  |
| 673 | external mail encrypted mail box session key | Bytes | 1 |  |  |  |
| 1323 | KDF version | Number | 1 |  |  |  |
| 1429 | internal mail group key version | Number | 1 |  |  |  |
| 2105 | external mail encrypted mail group info instance key | Bytes | 0..1 |  |  |  |
| 2106 | external mail group info instance key version | Number | 0..1 |  |  |  |
| 2107 | external user encrypted user group info instance key | Bytes | 0..1 |  |  |  |
| 2108 | external user group info instance key version | Number | 0..1 |  |  |  |
| 2109 | external user group info KDF nonce | Bytes | 0..1 |  |  |  |
| 2110 | external mail group info KDF nonce | Bytes | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 151 | user group data | embedded | {M}#138 Create External User Group Data | 1 |

#### {M}#153 — Contact List

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/contactlist` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 155 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 156 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 157 | format (system) | Number | 1 |  |  |  |
| 592 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 593 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1397 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1843 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 160 | contacts | ref → list ID | {M}#64 Contact | 1 |
| 856 | photos | embedded | {M}#853 Photos Ref | 0..1 |

#### {M}#183 — Remote Imap Sync Info

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/remoteimapsyncinfo` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 185 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 186 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 187 | format (system) | Number | 1 |  |  |  |
| 189 | seen | Boolean | 1 |  |  |  |
| 594 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 188 | message | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#190 — Imap Folder

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 191 | ID (system) | CustomId | 1 |  | ✔ |  |
| 192 | name | String | 1 |  |  |  |
| 193 | lastseenuid | String | 1 |  |  |  |
| 194 | uidvalidity | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 195 | sync info | ref → list ID | {M}#183 Remote Imap Sync Info | 1 |

#### {M}#196 — Imap Sync State

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/imapsyncstate` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 198 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 199 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 200 | format (system) | Number | 1 |  |  |  |
| 595 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 201 | folders | embedded | {M}#190 Imap Folder | 0..n |

#### {M}#209 — Imap Sync Configuration

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 210 | ID (system) | CustomId | 1 |  | ✔ |  |
| 211 | host | String | 1 |  |  |  |
| 212 | port | Number | 1 |  |  |  |
| 213 | user | String | 1 |  |  |  |
| 214 | password | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 215 | IMAP sync state | ref → element ID | {M}#196 Imap Sync State | 0..1 |

#### {M}#216 — {M} Properties

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/{M}properties` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 218 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 219 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 220 | format (system) | Number | 1 |  |  |  |
| 410 | user encrypted entropy | Bytes | 0..1 |  |  |  |
| 418 | notification mail language | String | 0..1 |  |  |  |
| 469 | default sender | String | 0..1 |  |  |  |
| 470 | default unconfidential | Boolean | 1 |  |  |  |
| 471 | custom email signature legacy | String | 1 | ✔ |  |  |
| 472 | email signature type for new mails | Number | 1 |  |  |  |
| 568 | no automatic contacts | Boolean | 1 | ✔ |  |  |
| 597 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 598 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 676 | send plaintext only | Boolean | 1 | ✔ |  |  |
| 897 | last seen announcement | Number | 1 |  |  |  |
| 1398 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1434 | user key version | Number | 0..1 |  |  |  |
| 1510 | default label created | Boolean | 1 |  |  |  |
| 1851 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2279 | email signature type for replies and forwards | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 221 | last pushed mail | ref → [list ID, generated ID] | {M}#97 Mail | 0..1 |
| 222 | IMAP sync config | embedded | {M}#209 Imap Sync Configuration | 0..n |
| 578 | inbox rules | embedded | {M}#573 Inbox Rule | 0..n |
| 2280 | default custom email signature for new messages | ref → [list ID, generated ID] | {M}#2257 Custom Email Signature | 0..1 |
| 2281 | default custom email signature for replies and forwards | ref → [list ID, generated ID] | {M}#2257 Custom Email Signature | 0..1 |
| 2282 | custom email signatures | ref → list ID | {M}#2257 Custom Email Signature | 0..1 |
| 2283 | company email signature values | embedded | {M}#2268 Company Email Signature Values | 0..1 |

#### {M}#223 — Notification Mail

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 224 | ID (system) | CustomId | 1 |  | ✔ |  |
| 225 | subject | String | 1 |  |  |  |
| 226 | body text | String | 1 |  |  |  |
| 227 | recipient mail address | String | 1 |  |  |  |
| 228 | recipient name | String | 1 |  |  |  |
| 417 | mailbox link | String | 1 |  |  |  |

#### {M}#419 — Delete Mail Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 420 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 421 | mails | ref → [list ID, generated ID] | {M}#97 Mail | 0..n |
| 724 | folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#429 — Mail Set

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/mailset` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 431 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 432 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 433 | format (system) | Number | 1 |  |  |  |
| 434 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 435 | name | String | 1 | ✔ |  |  |
| 436 | folder type | Number | 1 |  | ✔ |  |
| 589 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1399 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1479 | color | String | 0..1 | ✔ |  |  |
| 1847 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 439 | parent folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 1459 | entries | ref → list ID | {M}#1450 Mail Set Entry | 1 |

#### {M}#440 — Mail Set Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 441 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 442 | mail sets | ref → list ID | {M}#429 Mail Set | 1 |

#### {M}#445 — Move Mail Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 446 | format (system) | Number | 1 |  |  |  |
| 1714 | move reason | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 447 | target folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |
| 448 | mails | ref → [list ID, generated ID] | {M}#97 Mail | 0..n |
| 1644 | exclude mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#450 — Create Mail Folder Data

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 451 | format (system) | Number | 1 |  |  |  |
| 453 | folder name | String | 0..1 | ✔ | ✔ |  |
| 454 | owner encrypted session key | Bytes | 0..1 |  | ✔ |  |
| 1268 | owner group | GeneratedId | 0..1 |  | ✔ |  |
| 1414 | owner key version | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 452 | parent folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 2079 | mail set | embedded | {M}#2071 Mail Set Transfer Aggregated Type | 0..1 |

#### {M}#455 — Create Mail Folder Return

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 456 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 457 | new folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |

#### {M}#458 — Delete Mail Folder Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 459 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 460 | folders | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..n |

#### {M}#473 — Encrypt {M} Properties Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 474 | format (system) | Number | 1 |  |  |  |
| 476 | symmetric encrypted session key | Bytes | 1 |  |  |  |
| 1428 | symmetric key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 475 | properties | ref → element ID | {M}#216 {M} Properties | 1 |

#### {M}#482 — Draft Recipient

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 483 | ID (system) | CustomId | 1 |  | ✔ |  |
| 484 | name | String | 1 | ✔ | ✔ |  |
| 485 | mail address | String | 1 |  | ✔ |  |

#### {M}#486 — New Draft Attachment

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 487 | ID (system) | CustomId | 1 |  | ✔ |  |
| 488 | encrypted file name | Bytes | 0..1 |  | ✔ |  |
| 489 | encrypted mime type | Bytes | 0..1 |  | ✔ |  |
| 925 | encrypted content-ID | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1226 | reference tokens | embedded | sys#1990 Blob Reference Token Wrapper | 0..n |
| 2068 | file | embedded | {M}#2021 File Transfer Aggregated Type | 0..1 |

#### {M}#491 — Draft Attachment

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 492 | ID (system) | CustomId | 1 |  | ✔ |  |
| 493 | owner encrypted file session key | Bytes | 0..1 |  | ✔ |  |
| 1430 | owner key version | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 494 | new file | embedded | {M}#486 New Draft Attachment | 0..1 |
| 495 | existing file | ref → [list ID, generated ID] | {M}#13 File | 0..1 |

#### {M}#496 — Draft Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 497 | ID (system) | CustomId | 1 |  | ✔ |  |
| 498 | subject | String | 0..1 | ✔ | ✔ |  |
| 499 | body text | String | 0..1 | ✔ | ✔ |  |
| 500 | sender mail address | String | 0..1 |  | ✔ |  |
| 501 | sender name | String | 0..1 | ✔ | ✔ |  |
| 502 | confidential | Boolean | 0..1 | ✔ | ✔ |  |
| 1116 | method | Number | 0..1 | ✔ | ✔ |  |
| 1194 | compressed body text | CompressedString | 0..1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 503 | to recipients | embedded | {M}#482 Draft Recipient | 0..n |
| 504 | cc recipients | embedded | {M}#482 Draft Recipient | 0..n |
| 505 | bcc recipients | embedded | {M}#482 Draft Recipient | 0..n |
| 506 | added attachments | embedded | {M}#491 Draft Attachment | 0..n |
| 507 | removed attachments | ref → [list ID, generated ID] | {M}#13 File | 0..n |
| 819 | reply tos | embedded | {M}#612 Encrypted Mail Address | 0..n |
| 2069 | mail | embedded | {M}#2058 Mail Transfer Aggregated Type | 0..1 |
| 2070 | mail details blob | embedded | {M}#2052 Mail Details Blob Transfer Aggregated Type | 0..1 |

#### {M}#508 — Draft Create Data

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 509 | format (system) | Number | 1 |  |  |  |
| 510 | previous message ID | String | 0..1 |  | ✔ |  |
| 511 | conversation type | Number | 1 |  | ✔ |  |
| 512 | owner encrypted session key | Bytes | 0..1 |  | ✔ |  |
| 1427 | owner key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 515 | draft data | embedded | {M}#496 Draft Data | 1 |

#### {M}#516 — Draft Create Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 517 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 518 | draft | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#519 — Draft Update Data

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 520 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 521 | draft data | embedded | {M}#496 Draft Data | 1 |
| 522 | draft | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#523 — Draft Update Return

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 524 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 525 | attachments | ref → [list ID, generated ID] | {M}#13 File | 0..n |

#### {M}#527 — Internal Recipient Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 528 | ID (system) | CustomId | 1 |  | ✔ |  |
| 529 | mail address | String | 1 |  | ✔ |  |
| 530 | public encrypted bucket key | Bytes | 1 |  | ✔ |  |
| 531 | recipient key version | Number | 1 |  | ✔ |  |
| 1352 | protocol version | Number | 1 |  | ✔ |  |
| 1431 | sender key version | Number | 0..1 |  | ✔ |  |

#### {M}#532 — Secure External Recipient Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 533 | ID (system) | CustomId | 1 |  | ✔ |  |
| 534 | mail address | String | 1 |  | ✔ |  |
| 536 | password verifier | Bytes | 1 |  | ✔ |  |
| 538 | salt | Bytes | 0..1 |  | ✔ |  |
| 539 | salt hash | Bytes | 0..1 |  | ✔ |  |
| 540 | password encrypted communication key | Bytes | 0..1 |  | ✔ |  |
| 599 | owner encrypted bucket key | Bytes | 1 |  | ✔ |  |
| 1324 | KDF version | Number | 1 |  | ✔ |  |
| 1417 | owner key version | Number | 1 |  | ✔ |  |
| 1445 | user group key version | Number | 1 |  |  |  |

#### {M}#542 — Attachment Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 543 | ID (system) | CustomId | 1 |  | ✔ |  |
| 544 | bucket encrypted file session key | Bytes | 0..1 |  | ✔ |  |
| 545 | file session key | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 546 | file | ref → [list ID, generated ID] | {M}#13 File | 1 |

#### {M}#547 — Send Draft Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 548 | format (system) | Number | 1 |  |  |  |
| 549 | language | String | 1 |  | ✔ |  |
| 550 | mail session key | Bytes | 0..1 |  | ✔ |  |
| 551 | bucket encrypted mail session key | Bytes | 0..1 |  | ✔ |  |
| 552 | sender name unencrypted | String | 0..1 |  | ✔ |  |
| 675 | plaintext | Boolean | 1 |  | ✔ |  |
| 1117 | calendar method | Boolean | 1 |  |  |  |
| 1444 | session encrypted encryption auth status | Bytes | 0..1 |  | ✔ |  |
| 1809 | send at | Date | 0..1 |  |  |  |
| 1822 | allow undo | Boolean | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 553 | internal recipient key data | embedded | {M}#527 Internal Recipient Key Data | 0..n |
| 554 | secure external recipient key data | embedded | {M}#532 Secure External Recipient Key Data | 0..n |
| 555 | attachment key data | embedded | {M}#542 Attachment Key Data | 0..n |
| 556 | mail | ref → [list ID, generated ID] | {M}#97 Mail | 1 |
| 1353 | symmetric encrypted internal recipient key data | embedded | {M}#1347 Sym Enc Internal Recipient Key Data | 0..n |
| 1810 | parameters | embedded | {M}#1788 Send Draft Parameters | 0..1 |

#### {M}#557 — Send Draft Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 558 | format (system) | Number | 1 |  |  |  |
| 559 | message ID | String | 1 |  |  |  |
| 560 | sent date | Date | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 561 | notifications | embedded | {M}#223 Notification Mail | 0..n |
| 562 | sent mail | ref → [list ID, generated ID] | {M}#97 Mail | 1 |
| 1823 | send job | ref → [list ID, generated ID] | {M}#906 | 0..1 |

#### {M}#570 — Receive Info Service Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 571 | format (system) | Number | 1 |  |  |  |
| 1121 | language | String | 1 |  | ✔ |  |

#### {M}#573 — Inbox Rule

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 574 | ID (system) | CustomId | 1 |  | ✔ |  |
| 575 | type | String | 1 | ✔ |  |  |
| 576 | value | String | 1 | ✔ |  |  |
| 1783 | exclude from spam filter | Boolean | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 577 | target folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |

#### {M}#612 — Encrypted Mail Address

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 613 | ID (system) | CustomId | 1 |  | ✔ |  |
| 614 | name | String | 1 | ✔ | ✔ |  |
| 615 | address | String | 1 | ✔ | ✔ |  |

#### {M}#622 — User Account User Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 623 | ID (system) | CustomId | 1 |  | ✔ |  |
| 624 | mail address | String | 1 |  |  |  |
| 625 | encrypted name | Bytes | 1 |  |  |  |
| 626 | salt | Bytes | 1 |  |  |  |
| 627 | verifier | Bytes | 1 |  |  |  |
| 629 | password encrypted user group key | Bytes | 1 |  |  |  |
| 630 | user encrypted customer group key | Bytes | 1 |  |  |  |
| 631 | user encrypted mail group key | Bytes | 1 |  |  |  |
| 632 | user encrypted contact group key | Bytes | 1 |  |  |  |
| 633 | user encrypted file group key | Bytes | 1 |  |  |  |
| 634 | user encrypted entropy | Bytes | 1 |  |  |  |
| 635 | user encrypted {M} properties session key | Bytes | 1 |  |  |  |
| 636 | mail encrypted mail box session key | Bytes | 1 |  |  |  |
| 637 | contact encrypted contact list session key | Bytes | 1 |  |  |  |
| 638 | file encrypted file system session key | Bytes | 1 |  |  |  |
| 639 | customer encrypted mail group info session key | Bytes | 1 |  |  |  |
| 640 | customer encrypted contact group info session key | Bytes | 1 |  |  |  |
| 641 | customer encrypted file group info session key | Bytes | 1 |  |  |  |
| 892 | user encrypted recover code | Bytes | 1 |  |  |  |
| 893 | recover code encrypted user group key | Bytes | 1 |  |  |  |
| 894 | recover code verifier | Bytes | 1 |  |  |  |
| 1322 | KDF version | Number | 1 |  |  |  |
| 1426 | customer key version | Number | 1 |  |  |  |

#### {M}#642 — Internal Group Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 643 | ID (system) | CustomId | 1 |  | ✔ |  |
| 644 | public RSA key | Bytes | 0..1 |  |  |  |
| 645 | group encrypted private RSA key | Bytes | 0..1 |  |  |  |
| 646 | admin encrypted group key | Bytes | 1 |  |  |  |
| 647 | owner encrypted group info session key | Bytes | 1 |  |  |  |
| 1342 | public ECC key | Bytes | 0..1 |  | ✔ |  |
| 1343 | group encrypted private ECC key | Bytes | 0..1 |  | ✔ |  |
| 1344 | public ML-KEM key | Bytes | 0..1 |  | ✔ |  |
| 1345 | group encrypted private ML-KEM key | Bytes | 0..1 |  | ✔ |  |
| 1415 | admin key version | Number | 1 |  |  |  |
| 1416 | owner key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 874 | admin group | ref → element ID | sys#5 Group | 0..1 |

#### {M}#648 — Customer Account Create Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 649 | format (system) | Number | 1 |  |  |  |
| 650 | auth token | String | 1 |  |  |  |
| 651 | date | Date | 0..1 |  |  |  |
| 652 | lang | String | 1 |  |  |  |
| 654 | user encrypted admin group key | Bytes | 1 |  |  |  |
| 655 | user encrypted account group key | Bytes | 1 |  |  |  |
| 659 | admin encrypted accounting info session key | Bytes | 1 |  |  |  |
| 660 | system admin public encrypted accounting info session key | Bytes | 1 |  |  |  |
| 661 | admin encrypted customer server properties session key | Bytes | 1 |  |  |  |
| 873 | code | String | 1 |  |  |  |
| 1355 | system admin public protocol version | Number | 1 |  | ✔ |  |
| 1421 | account group key version | Number | 1 |  |  |  |
| 1422 | system admin public key version | Number | 1 |  |  |  |
| 1511 | app | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 653 | user data | embedded | {M}#622 User Account User Data | 1 |
| 656 | user group data | embedded | {M}#642 Internal Group Data | 1 |
| 657 | admin group data | embedded | {M}#642 Internal Group Data | 1 |
| 658 | customer group data | embedded | {M}#642 Internal Group Data | 1 |

#### {M}#663 — User Account Create Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 664 | format (system) | Number | 1 |  |  |  |
| 665 | date | Date | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 666 | user data | embedded | {M}#622 User Account User Data | 1 |
| 667 | user group data | embedded | {M}#642 Internal Group Data | 1 |

#### {M}#677 — Mailbox Server Properties

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/mailboxserverproperties` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 679 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 680 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 681 | format (system) | Number | 1 |  |  |  |
| 682 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

#### {M}#693 — Mailbox Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/mailboxgrouproot` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 695 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 696 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 697 | format (system) | Number | 1 |  |  |  |
| 698 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 699 | mailbox | ref → element ID | {M}#125 Mail Box | 1 |
| 700 | server properties | ref → element ID | {M}#677 Mailbox Server Properties | 1 |
| 1119 | calendar event updates | embedded | {M}#1113 Calendar Event Update List | 0..1 |
| 1150 | out of office notification | ref → element ID | {M}#1131 Out Of Office Notification | 0..1 |
| 1151 | out of office notification recipient list | embedded | {M}#1147 Out Of Office Notification Recipient List | 0..1 |
| 1203 | mailbox properties | ref → element ID | {M}#1195 Mailbox Properties | 0..1 |
| 2019 | inbox rules | embedded | {M}#2016 Expanded Inbox Rule List | 0..1 |

#### {M}#707 — Create Mail Group Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 708 | format (system) | Number | 1 |  |  |  |
| 709 | mail address | String | 1 |  |  |  |
| 710 | encrypted name | Bytes | 1 |  |  |  |
| 711 | mail encrypted mailbox session key | Bytes | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 712 | group data | embedded | {M}#642 Internal Group Data | 1 |

#### {M}#713 — Delete Group Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 714 | format (system) | Number | 1 |  |  |  |
| 715 | restore | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 716 | group | ref → element ID | sys#5 Group | 1 |

#### {M}#844 — Birthday

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 845 | ID (system) | CustomId | 1 |  | ✔ |  |
| 846 | day | Number | 1 |  |  |  |
| 847 | month | Number | 1 |  |  |  |
| 848 | year | Number | 0..1 |  |  |  |

#### {M}#853 — Photos Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 854 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 855 | files | ref → list ID | {M}#13 File | 1 |

#### {M}#867 — List Unsubscribe Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 868 | format (system) | Number | 1 |  |  |  |
| 871 | post link | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 869 | mail | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#926 — Calendar Repeat Rule

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 927 | ID (system) | CustomId | 1 |  | ✔ |  |
| 928 | frequency | Number | 1 | ✔ |  |  |
| 929 | end type | Number | 1 | ✔ |  |  |
| 930 | end value | Number | 0..1 | ✔ |  |  |
| 931 | interval | Number | 1 | ✔ |  |  |
| 932 | time zone | String | 1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1319 | excluded dates | embedded | sys#2073 Date Wrapper | 0..n |
| 1590 | advanced rules | embedded | {M}#1586 Advanced Repeat Rule | 0..n |

#### {M}#933 — Calendar Event

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/calendarevent` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 935 | ID (system) | CustomId | 1 |  | ✔ |  |
| 936 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 937 | format (system) | Number | 1 |  |  |  |
| 938 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 939 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 940 | summary | String | 1 | ✔ |  |  |
| 941 | description | String | 1 | ✔ |  |  |
| 942 | start time | Date | 1 | ✔ |  |  |
| 943 | end time | Date | 1 | ✔ |  |  |
| 944 | location | String | 1 | ✔ |  |  |
| 988 | UID | String | 0..1 | ✔ |  |  |
| 1088 | hashed UID | Bytes | 0..1 |  |  |  |
| 1089 | sequence | Number | 1 | ✔ |  |  |
| 1090 | invited confidentially | Boolean | 0..1 | ✔ |  |  |
| 1320 | recurrence ID | Date | 0..1 | ✔ |  |  |
| 1401 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1812 | sender | String | 0..1 | ✔ |  |  |
| 1813 | pending invitation | Boolean | 0..1 | ✔ |  |  |
| 1845 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 1984 | start time zone | String | 0..1 | ✔ |  |  |
| 1985 | end time zone | String | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 945 | repeat rule | embedded | {M}#926 Calendar Repeat Rule | 0..1 |
| 946 | alarm infos | ref → [list ID, generated ID] | sys#1541 User Alarm Info | 0..n |
| 1091 | attendees | embedded | {M}#1084 Calendar Event Attendee | 0..n |
| 1092 | organizer | embedded | {M}#612 Encrypted Mail Address | 0..1 |

#### {M}#947 — Calendar Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/calendargrouproot` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 949 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 950 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 951 | format (system) | Number | 1 |  |  |  |
| 952 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 953 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1402 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1848 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 954 | short events | ref → list ID | {M}#933 Calendar Event | 1 |
| 955 | long events | ref → list ID | {M}#933 Calendar Event | 1 |
| 1103 | index | embedded | {M}#1100 Calendar Event Index Ref | 0..1 |

#### {M}#956 — User Area Group Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 957 | ID (system) | CustomId | 1 |  | ✔ |  |
| 958 | group encrypted group root session key | Bytes | 1 |  |  |  |
| 959 | admin encrypted group key | Bytes | 0..1 |  |  |  |
| 960 | customer encrypted group info session key | Bytes | 1 |  |  |  |
| 961 | user encrypted group key | Bytes | 1 |  |  |  |
| 962 | group info encrypted name | Bytes | 1 |  |  |  |
| 1423 | admin key version | Number | 0..1 |  |  |  |
| 1424 | customer key version | Number | 1 |  |  |  |
| 1425 | user key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 963 | admin group | ref → element ID | sys#5 Group | 0..1 |

#### {M}#964 — User Area Group Post Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 965 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 966 | group data | embedded | {M}#956 User Area Group Data | 1 |

#### {M}#968 — Group Settings

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 969 | ID (system) | CustomId | 1 |  | ✔ |  |
| 971 | color | String | 1 | ✔ |  |  |
| 1020 | name | String | 0..1 | ✔ |  |  |
| 1468 | source URL | String | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 970 | group | ref → element ID | sys#5 Group | 1 |
| 1449 | default alarms list | embedded | {M}#1446 Default Alarm Info | 0..n |

#### {M}#972 — User Settings Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/usersettingsgrouproot` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 974 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 975 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 976 | format (system) | Number | 1 |  |  |  |
| 977 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 978 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 980 | time format | Number | 1 | ✔ |  |  |
| 981 | start of the week | Number | 1 | ✔ |  |  |
| 1234 | usage data opted in | Boolean | 0..1 | ✔ |  |  |
| 1403 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1735 | birthday calendar color | String | 0..1 | ✔ |  |  |
| 1850 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2224 | satisfaction dialog disabled | Boolean | 1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 979 | group settings | embedded | {M}#968 Group Settings | 0..n |

#### {M}#982 — Calendar Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 983 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 984 | group root ID | ref → element ID | {M}#947 Calendar Group Root | 1 |

#### {M}#985 — Create Group Post Return

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 986 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 987 | group | ref → element ID | sys#5 Group | 1 |

#### {M}#992 — Shared Group Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 993 | ID (system) | CustomId | 1 |  | ✔ |  |
| 994 | capability | Number | 1 |  |  |  |
| 995 | session encrypted shared group key | Bytes | 1 |  |  |  |
| 996 | session encrypted shared group name | Bytes | 1 |  |  |  |
| 997 | session encrypted inviter name | Bytes | 1 |  |  |  |
| 998 | bucket encrypted invitation session key | Bytes | 1 |  |  |  |
| 999 | shared group encrypted inviter group info session key | Bytes | 1 |  | ✔ |  |
| 1000 | shared group encrypted shared group info session key | Bytes | 1 |  | ✔ |  |
| 1001 | shared group | GeneratedId | 1 |  |  |  |
| 1420 | shared group key version | Number | 1 |  | ✔ |  |
| 2099 | shared group encrypted inviter group info instance key | Bytes | 0..1 |  | ✔ |  |
| 2100 | inviter group info instance key version | Number | 0..1 |  | ✔ |  |
| 2101 | shared group encrypted shared group info instance key | Bytes | 0..1 |  | ✔ |  |
| 2102 | shared group info instance key version | Number | 0..1 |  | ✔ |  |

#### {M}#1002 — Group Invitation Post Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1003 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1004 | shared group data | embedded | {M}#992 Shared Group Data | 1 |
| 1005 | internal key data | embedded | {M}#527 Internal Recipient Key Data | 0..n |

#### {M}#1006 — Group Invitation Post Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1007 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1008 | existing mail addresses | embedded | {M}#92 Mail Address | 0..n |
| 1009 | invalid mail addresses | embedded | {M}#92 Mail Address | 0..n |
| 1010 | invited mail addresses | embedded | {M}#92 Mail Address | 0..n |

#### {M}#1011 — Group Invitation Put Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1012 | format (system) | Number | 1 |  |  |  |
| 1013 | user group encrypted group key | Bytes | 1 |  | ✔ |  |
| 1014 | shared group encrypted invitee group info session key | Bytes | 1 |  | ✔ |  |
| 1418 | user group key version | Number | 1 |  |  |  |
| 1419 | shared group key version | Number | 1 |  | ✔ |  |
| 2103 | shared group encrypted invitee group info instance key | Bytes | 0..1 |  | ✔ |  |
| 2104 | invitee group info instance key version | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1015 | received invitation | ref → [list ID, generated ID] | sys#1602 Received Group Invitation | 1 |

#### {M}#1016 — Group Invitation Delete Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1017 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1018 | received invitation | ref → [list ID, generated ID] | sys#1602 Received Group Invitation | 1 |

#### {M}#1023 — Reported Mail Field Marker

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1024 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1025 | marker | String | 1 |  |  |  |
| 1026 | status | Number | 1 |  |  |  |

#### {M}#1034 — Phishing Marker Websocket Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1035 | format (system) | Number | 1 |  |  |  |
| 1036 | last ID | GeneratedId | 1 |  |  |  |
| 1652 | application version sum | Number | 1 |  |  |  |
| 1653 | application types hash | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1037 | markers | embedded | {M}#1023 Reported Mail Field Marker | 0..n |

#### {M}#1066 — Report Mail Post Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1067 | format (system) | Number | 1 |  |  |  |
| 1068 | mail session key | Bytes | 1 |  |  |  |
| 1082 | report type | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1069 | mail ID | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#1084 — Calendar Event Attendee

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1085 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1086 | status | Number | 1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1087 | address | embedded | {M}#612 Encrypted Mail Address | 1 |

#### {M}#1093 — Calendar Event Uid Index

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/calendareventuidindex` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1095 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1096 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1097 | format (system) | Number | 1 |  |  |  |
| 1098 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1099 | progenitor | ref → [list ID, custom ID] | {M}#933 Calendar Event | 0..1 |
| 1321 | altered instances | ref → [list ID, custom ID] | {M}#933 Calendar Event | 0..n |

#### {M}#1100 — Calendar Event Index Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1101 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1102 | list | ref → list ID | {M}#1093 Calendar Event Uid Index | 1 |

#### {M}#1104 — Calendar Event Update

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/calendareventupdate` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1106 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1107 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1108 | format (system) | Number | 1 |  |  |  |
| 1109 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1110 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1111 | sender | String | 1 | ✔ | ✔ |  |
| 1405 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1838 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1112 | file | ref → [list ID, generated ID] | {M}#13 File | 1 |

#### {M}#1113 — Calendar Event Update List

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1114 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1115 | list | ref → list ID | {M}#1104 Calendar Event Update | 1 |

#### {M}#1122 — Entropy Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1123 | format (system) | Number | 1 |  |  |  |
| 1124 | user encrypted entropy | Bytes | 1 |  |  |  |
| 1432 | user key version | Number | 1 |  |  |  |

#### {M}#1126 — Out Of Office Notification Message

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1127 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1128 | subject | String | 1 |  |  |  |
| 1129 | message | String | 1 |  |  |  |
| 1130 | type | Number | 1 |  |  |  |

#### {M}#1131 — Out Of Office Notification

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/outofofficenotification` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1133 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1134 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1135 | format (system) | Number | 1 |  |  |  |
| 1136 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1137 | enabled | Boolean | 1 |  |  |  |
| 1138 | start date | Date | 0..1 |  |  |  |
| 1139 | end date | Date | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1140 | notifications | embedded | {M}#1126 Out Of Office Notification Message | 0..n |

#### {M}#1141 — Out Of Office Notification Recipient

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/outofofficenotificationrecipient` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1143 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1144 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1145 | format (system) | Number | 1 |  |  |  |
| 1146 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

#### {M}#1147 — Out Of Office Notification Recipient List

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1148 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1149 | list | ref → list ID | {M}#1141 Out Of Office Notification Recipient | 1 |

#### {M}#1154 — Email Template Content

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1155 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1156 | text | String | 1 | ✔ |  |  |
| 1157 | language code | String | 1 | ✔ |  |  |

#### {M}#1158 — Email Template

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/emailtemplate` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1160 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1161 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1162 | format (system) | Number | 1 |  |  |  |
| 1163 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1164 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1165 | title | String | 1 | ✔ |  |  |
| 1166 | tag | String | 1 | ✔ |  |  |
| 1406 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1841 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1167 | contents | embedded | {M}#1154 Email Template Content | 0..n |

#### {M}#1168 — Knowledge Base Entry Keyword

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1169 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1170 | keyword | String | 1 | ✔ |  |  |

#### {M}#1171 — Knowledge Base Entry

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/knowledgebaseentry` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1173 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1174 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1175 | format (system) | Number | 1 |  |  |  |
| 1176 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1177 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1178 | title | String | 1 | ✔ |  |  |
| 1179 | description | String | 1 | ✔ |  |  |
| 1413 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1842 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1180 | keywords | embedded | {M}#1168 Knowledge Base Entry Keyword | 0..n |

#### {M}#1181 — Template Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/templategrouproot` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1183 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1184 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1185 | format (system) | Number | 1 |  |  |  |
| 1186 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1187 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1412 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1844 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1188 | templates | ref → list ID | {M}#1158 Email Template | 1 |
| 1189 | knowledge base | ref → list ID | {M}#1171 Knowledge Base Entry | 1 |

#### {M}#1190 — User Area Group Delete Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1191 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1192 | group | ref → element ID | sys#5 Group | 1 |

#### {M}#1195 — Mailbox Properties

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/mailboxproperties` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1197 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1198 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1199 | format (system) | Number | 1 |  |  |  |
| 1200 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1201 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1202 | report moved mails | Number | 1 | ✔ |  |  |
| 1411 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1846 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2256 | spam filter behavior | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1267 | mail address properties | embedded | {M}#1263 Mail Address Properties | 0..n |
| 2020 | inbox rule order | embedded | sys#2315 Id Tuple Wrapper | 0..n |

#### {M}#1217 — Spam Results

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1218 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1219 | list | ref → list ID | {M}#1208 | 1 |

#### {M}#1245 — News Id

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1246 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1247 | news item name | String | 1 |  |  |  |
| 1248 | news item ID | GeneratedId | 1 |  |  |  |

#### {M}#1256 — News Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1257 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1258 | news item IDs | embedded | {M}#1245 News Id | 0..n |

#### {M}#1259 — News In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1260 | format (system) | Number | 1 |  |  |  |
| 1261 | news item ID | GeneratedId | 0..1 |  |  |  |

#### {M}#1263 — Mail Address Properties

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1264 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1265 | mail address | String | 1 | ✔ | ✔ |  |
| 1266 | sender name | String | 1 | ✔ |  |  |

#### {M}#1269 — Header

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1270 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1271 | headers | String | 0..1 | ✔ | ✔ |  |
| 1272 | compressed headers | CompressedString | 0..1 | ✔ | ✔ |  |

#### {M}#1273 — Body

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1274 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1275 | text | String | 0..1 | ✔ | ✔ |  |
| 1276 | compressed text | CompressedString | 0..1 | ✔ | ✔ |  |

#### {M}#1277 — Recipients

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1278 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1279 | to recipients | embedded | {M}#92 Mail Address | 0..n |
| 1280 | cc recipients | embedded | {M}#92 Mail Address | 0..n |
| 1281 | bcc recipients | embedded | {M}#92 Mail Address | 0..n |

#### {M}#1282 — Mail Details

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1283 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1284 | sent date | Date | 1 |  | ✔ |  |
| 1289 | auth status | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1285 | reply tos | embedded | {M}#612 Encrypted Mail Address | 0..n |
| 1286 | recipients | embedded | {M}#1277 Recipients | 1 |
| 1287 | headers | embedded | {M}#1269 Header | 0..1 |
| 1288 | body | embedded | {M}#1273 Body | 1 |

#### {M}#1290 — Mail Details Draft

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/maildetailsdraft` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1292 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1293 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1294 | format (system) | Number | 1 |  |  |  |
| 1295 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1296 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1407 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1830 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1297 | details | embedded | {M}#1282 Mail Details | 1 |

#### {M}#1298 — Mail Details Blob

Kind: Blob element (ID tuple, stored in blob archive) · Resource: `/rest/{M}/maildetailsblob` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1300 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1301 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1302 | format (system) | Number | 1 |  |  |  |
| 1303 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1304 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1408 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1833 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1305 | details | embedded | {M}#1282 Mail Details | 1 |

#### {M}#1311 — Update Mail Folder Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1312 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1313 | folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |
| 1314 | new parent | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#1315 — Mail Details Drafts Ref

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1316 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1317 | list | ref → list ID | {M}#1290 Mail Details Draft | 1 |

#### {M}#1325 — Contact List Entry

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/contactlistentry` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1327 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1328 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1329 | format (system) | Number | 1 |  |  |  |
| 1330 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1331 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1332 | email address | String | 1 | ✔ |  |  |
| 1409 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1835 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

#### {M}#1333 — Contact List Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/contactlistgrouproot` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1335 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1336 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1337 | format (system) | Number | 1 |  |  |  |
| 1338 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1339 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1410 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1836 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1340 | entries | ref → list ID | {M}#1325 Contact List Entry | 1 |

#### {M}#1347 — Sym Enc Internal Recipient Key Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1348 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1349 | mail address | String | 1 |  | ✔ |  |
| 1350 | symmetric encrypted bucket key | Bytes | 1 |  | ✔ |  |
| 1435 | symmetric key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1351 | key group | ref → element ID | sys#5 Group | 1 |

#### {M}#1356 — Contact Custom Date

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1357 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1358 | type | Number | 1 | ✔ |  |  |
| 1359 | custom type name | String | 1 | ✔ |  |  |
| 1360 | date ISO | String | 1 | ✔ |  |  |

#### {M}#1361 — Contact Website

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1362 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1363 | type | Number | 1 | ✔ |  |  |
| 1364 | custom type name | String | 1 | ✔ |  |  |
| 1365 | URL | String | 1 | ✔ |  |  |

#### {M}#1366 — Contact Relationship

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1367 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1368 | type | Number | 1 | ✔ |  |  |
| 1369 | custom type name | String | 1 | ✔ |  |  |
| 1370 | person | String | 1 | ✔ |  |  |

#### {M}#1371 — Contact Messenger Handle

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1372 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1373 | type | Number | 1 | ✔ |  |  |
| 1374 | custom type name | String | 1 | ✔ |  |  |
| 1375 | handle | String | 1 | ✔ |  |  |

#### {M}#1376 — Contact Pronouns

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1377 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1378 | language | String | 1 | ✔ |  |  |
| 1379 | pronouns | String | 1 | ✔ |  |  |

#### {M}#1436 — Translation Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1437 | format (system) | Number | 1 |  |  |  |
| 1438 | lang | String | 1 |  | ✔ |  |

#### {M}#1439 — Translation Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1440 | format (system) | Number | 1 |  |  |  |
| 1441 | gift card subject | String | 1 |  |  |  |
| 1442 | invitation subject | String | 1 |  |  |  |

#### {M}#1446 — Default Alarm Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1447 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1448 | trigger | String | 1 | ✔ | ✔ |  |

#### {M}#1450 — Mail Set Entry

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/mailsetentry` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1452 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1453 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1454 | format (system) | Number | 1 |  |  |  |
| 1455 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1456 | mail | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#1460 — Mail Bag

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1461 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1462 | mails | ref → list ID | {M}#97 Mail | 1 |

#### {M}#1469 — Simple Move Mail Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1470 | format (system) | Number | 1 |  |  |  |
| 1472 | destination set type | Number | 1 |  |  |  |
| 1713 | move reason | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1471 | mails | ref → [list ID, generated ID] | {M}#97 Mail | 0..n |

#### {M}#1474 — Unread Mail State Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1475 | format (system) | Number | 1 |  |  |  |
| 1477 | unread | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1476 | mails | ref → [list ID, generated ID] | {M}#97 Mail | 0..n |

#### {M}#1480 — Manage Label Service Label Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1481 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1482 | name | String | 1 | ✔ |  |  |
| 1483 | color | String | 1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1989 | parent label | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#1484 — Manage Label Service Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1485 | format (system) | Number | 1 |  |  |  |
| 1486 | owner encrypted session key | Bytes | 0..1 |  |  |  |
| 1487 | owner key version | Number | 0..1 |  |  |  |
| 1488 | owner group | GeneratedId | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1489 | data | embedded | {M}#1480 Manage Label Service Label Data | 0..1 |
| 2098 | mail set | embedded | {M}#2088 Label Post Transfer Aggregated Type | 0..1 |

#### {M}#1490 — Manage Label Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1491 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1492 | label | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |

#### {M}#1493 — Manage Label Service Put In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1494 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1498 | label | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |
| 1499 | data | embedded | {M}#1480 Manage Label Service Label Data | 0..1 |
| 2097 | mail set | embedded | {M}#2080 Label Put Transfer Aggregated Type | 0..1 |

#### {M}#1500 — Manage Label Service Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1501 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1502 | label | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |

#### {M}#1504 — Apply Label Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1505 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1506 | mails | ref → [list ID, generated ID] | {M}#97 Mail | 0..n |
| 1507 | added labels | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..n |
| 1508 | removed labels | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..n |

#### {M}#1513 — Import Mail Data Mail Reference

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1514 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1515 | reference | String | 1 |  |  |  |

#### {M}#1516 — New Import Attachment

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1517 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1518 | owner encrypted file hash session key | Bytes | 0..1 |  | ✔ |  |
| 1519 | encrypted file hash | Bytes | 0..1 |  | ✔ |  |
| 1520 | encrypted file name | Bytes | 0..1 |  | ✔ |  |
| 1521 | encrypted mime type | Bytes | 0..1 |  | ✔ |  |
| 1522 | encrypted content-ID | Bytes | 0..1 |  | ✔ |  |
| 1894 | owner key version | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1523 | reference tokens | embedded | sys#1990 Blob Reference Token Wrapper | 0..n |
| 2204 | deduplicated imported attachment | embedded | {M}#2198 Imported Deduplicated Imported Attachment | 0..1 |
| 2205 | file | embedded | {M}#2021 File Transfer Aggregated Type | 0..1 |

#### {M}#1524 — Import Attachment

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1525 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1526 | owner encrypted file session key | Bytes | 0..1 |  | ✔ |  |
| 1527 | owner file key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1528 | new attachment | embedded | {M}#1516 New Import Attachment | 0..1 |
| 1529 | existing attachment file | ref → [list ID, generated ID] | {M}#13 File | 0..1 |

#### {M}#1530 — Import Mail Data

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1531 | format (system) | Number | 1 |  |  |  |
| 1532 | owner encrypted session key | Bytes | 1 |  |  |  |
| 1533 | owner key version | Number | 1 |  |  |  |
| 1534 | subject | String | 1 | ✔ | ✔ |  |
| 1535 | compressed body text | CompressedString | 1 | ✔ | ✔ |  |
| 1536 | date | Date | 1 |  | ✔ |  |
| 1537 | state | Number | 1 |  | ✔ |  |
| 1538 | unread | Boolean | 1 |  | ✔ |  |
| 1539 | message ID | String | 0..1 |  | ✔ |  |
| 1540 | in reply to | String | 0..1 |  | ✔ |  |
| 1541 | confidential | Boolean | 1 | ✔ | ✔ |  |
| 1542 | method | Number | 1 | ✔ | ✔ |  |
| 1543 | reply type | Number | 1 | ✔ |  |  |
| 1544 | different envelope sender | String | 0..1 | ✔ | ✔ |  |
| 1545 | phishing status | Number | 1 |  | ✔ |  |
| 1546 | compressed headers | CompressedString | 1 | ✔ | ✔ |  |
| 1965 | IMAP mod seq | Number | 0..1 |  |  |  |
| 1966 | IMAP UID | Number | 0..1 |  |  |  |
| 2254 | source ID | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1547 | references | embedded | {M}#1513 Import Mail Data Mail Reference | 0..n |
| 1548 | sender | embedded | {M}#92 Mail Address | 1 |
| 1549 | reply tos | embedded | {M}#612 Encrypted Mail Address | 0..n |
| 1550 | recipients | embedded | {M}#1277 Recipients | 1 |
| 1551 | imported attachments | embedded | {M}#1524 Import Attachment | 0..n |
| 1993 | labels | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..n |

#### {M}#1552 — Imported File Mail

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/importedfilemail` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1554 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1555 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1556 | format (system) | Number | 1 |  |  |  |
| 1557 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1558 | mail set entry | ref → [list ID, custom ID] | {M}#1450 Mail Set Entry | 1 |

#### {M}#1559 — Import File Mail State

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/importfilemailstate` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1561 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1562 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1563 | format (system) | Number | 1 |  |  |  |
| 1564 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1565 | status | Number | 1 |  |  |  |
| 1566 | successful mails | Number | 1 |  |  |  |
| 1567 | failed mails | Number | 1 |  |  |  |
| 1600 | total mails | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1568 | imported mails | ref → list ID | {M}#1552 Imported File Mail | 1 |
| 1569 | target folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |

#### {M}#1570 — Import Mail Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1571 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1577 | import file mail state | ref → [list ID, generated ID] | {M}#1559 Import File Mail State | 0..1 |
| 1578 | encrypted imports | embedded | sys#728 String Wrapper | 0..n |
| 1964 | mailbox migration folder sync state | ref → [list ID, generated ID] | {M}#1895 Mailbox Migration Folder Sync State | 0..1 |
| 2216 | encrypted imports2 | embedded | sys#728 String Wrapper | 0..n |

#### {M}#1579 — Import Mail Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1580 | format (system) | Number | 1 |  |  |  |

#### {M}#1582 — Import Mail Get In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1583 | format (system) | Number | 1 |  |  |  |
| 1594 | owner group | GeneratedId | 1 |  |  |  |
| 1595 | owner key version | Number | 1 |  |  |  |
| 1596 | owner encrypted session key | Bytes | 1 |  |  |  |
| 1597 | new imported mail set name | String | 1 | ✔ |  |  |
| 1598 | total mails | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1599 | target mail folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |

#### {M}#1586 — Advanced Repeat Rule

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1587 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1588 | rule type | Number | 1 | ✔ |  |  |
| 1589 | interval | String | 1 | ✔ |  |  |

#### {M}#1591 — Import Mail Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1592 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1593 | import file mail state | ref → [list ID, generated ID] | {M}#1559 Import File Mail State | 1 |

#### {M}#1605 — Mail Export Token Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1606 | format (system) | Number | 1 |  |  |  |
| 1607 | mail export token | String | 1 |  |  |  |

#### {M}#1618 — Support Topic

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1619 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1620 | last updated | Date | 1 |  |  |  |
| 1621 | issue en | String | 1 |  |  |  |
| 1622 | issue de | String | 1 |  |  |  |
| 1623 | solution html en | String | 1 |  |  |  |
| 1624 | solution html de | String | 1 |  |  |  |
| 1625 | visibility | Number | 1 |  |  |  |
| 1654 | contact template html en | String | 1 |  |  |  |
| 1655 | contact template html de | String | 1 |  |  |  |
| 1656 | help text en | String | 1 |  |  |  |
| 1657 | help text de | String | 1 |  |  |  |
| 1658 | contact support text en | String | 0..1 |  |  |  |
| 1659 | contact support text de | String | 0..1 |  |  |  |

#### {M}#1626 — Support Category

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1627 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1628 | name en | String | 1 |  |  |  |
| 1629 | name de | String | 1 |  |  |  |
| 1630 | introduction en | String | 1 |  |  |  |
| 1631 | introduction de | String | 1 |  |  |  |
| 1632 | icon | String | 1 |  |  |  |
| 1660 | contact template html en | String | 1 |  |  |  |
| 1661 | contact template html de | String | 1 |  |  |  |
| 1662 | help text en | String | 1 |  |  |  |
| 1663 | help text de | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1633 | topics | embedded | {M}#1618 Support Topic | 0..n |

#### {M}#1634 — Support Data

Kind: Element (single ID, persistent) · Resource: `/rest/{M}/supportdata` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1636 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1637 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1638 | format (system) | Number | 1 |  |  |  |
| 1639 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1640 | categories | embedded | {M}#1626 Support Category | 0..n |

#### {M}#1641 — Receive Info Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1642 | format (system) | Number | 1 |  |  |  |
| 1643 | outdated version | Boolean | 1 |  | ✔ |  |

#### {M}#1645 — Resolve Conversations Service Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1646 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1647 | conversation lists | embedded | sys#1349 Generated Id Wrapper | 0..n |

#### {M}#1648 — Resolve Conversations Service Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1649 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1650 | mail IDs | embedded | sys#2315 Id Tuple Wrapper | 0..n |

#### {M}#1664 — User Account Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1665 | format (system) | Number | 1 |  |  |  |
| 1666 | user ID | GeneratedId | 1 |  |  |  |
| 1667 | user group | GeneratedId | 1 |  |  |  |

#### {M}#1668 — Mail Group Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1669 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1670 | mail group | ref → element ID | sys#5 Group | 1 |

#### {M}#1671 — Change Primary Address Service Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1672 | format (system) | Number | 1 |  |  |  |
| 1674 | address | String | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1673 | user | ref → element ID | sys#84 User | 1 |

#### {M}#1716 — Moved Mails

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1717 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1718 | target folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |
| 1719 | source folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |
| 1720 | mail IDs | embedded | sys#2315 Id Tuple Wrapper | 0..n |

#### {M}#1721 — Move Mail Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1722 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1723 | moved mails | embedded | {M}#1716 Moved Mails | 0..n |

#### {M}#1724 — Client Spam Classifier Result

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1725 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1726 | spam decision | Number | 1 |  |  |  |
| 1727 | confidence | Number | 1 |  |  |  |

#### {M}#1730 — Client Classifier Result Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1731 | format (system) | Number | 1 |  |  |  |
| 1733 | is prediction made | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1732 | mails | ref → [list ID, generated ID] | {M}#97 Mail | 0..n |

#### {M}#1736 — Client Spam Training Datum

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/clientspamtrainingdatum` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1738 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1739 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1740 | format (system) | Number | 1 |  |  |  |
| 1741 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1742 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1743 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1744 | confidence | Number | 1 |  |  |  |
| 1745 | spam decision | Number | 1 |  |  |  |
| 1746 | vector legacy | Bytes | 1 | ✔ | ✔ |  |
| 1817 | vector with server classifiers | Bytes | 0..1 | ✔ | ✔ |  |
| 1849 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

#### {M}#1747 — Client Spam Training Datum Index Entry

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/clientspamtrainingdatumindexentry` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1749 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1750 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1751 | format (system) | Number | 1 |  |  |  |
| 1752 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1753 | client spam training datum element ID | GeneratedId | 1 |  |  |  |

#### {M}#1756 — Process Inbox Datum

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1757 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1758 | owner encrypted vector session key | Bytes | 1 |  |  |  |
| 1759 | owner key version | Number | 1 |  |  |  |
| 1762 | classifier type | Number | 0..1 |  |  |  |
| 1763 | encrypted vector legacy | Bytes | 1 |  | ✔ |  |
| 1815 | encrypted vector with server classifiers | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1760 | mail ID | ref → [list ID, generated ID] | {M}#97 Mail | 1 |
| 1761 | target move folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 1 |
| 1811 | owner encrypted mail session keys | embedded | sys#2037 Instance Session Key | 0..n |

#### {M}#1764 — Process Inbox Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1765 | format (system) | Number | 1 |  |  |  |
| 1766 | mail owner group | GeneratedId | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1767 | process inbox data | embedded | {M}#1756 Process Inbox Datum | 0..n |

#### {M}#1770 — Populate Client Spam Training Datum

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1771 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1772 | owner encrypted vector session key | Bytes | 1 |  |  |  |
| 1773 | owner key version | Number | 1 |  |  |  |
| 1775 | is spam | Boolean | 1 |  |  |  |
| 1776 | confidence | Number | 1 |  |  |  |
| 1777 | encrypted vector legacy | Bytes | 1 |  | ✔ |  |
| 1816 | encrypted vector with server classifiers | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1774 | mail ID | ref → [list ID, generated ID] | {M}#97 Mail | 1 |

#### {M}#1778 — Populate Client Spam Training Data Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1779 | format (system) | Number | 1 |  |  |  |
| 1780 | mail owner group | GeneratedId | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1781 | populate client spam training data | embedded | {M}#1770 Populate Client Spam Training Datum | 0..n |

#### {M}#1785 — Send Draft Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1786 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1787 | mail | ref → [list ID, generated ID] | {M}#97 Mail | 1 |
| 1824 | send job | ref → [list ID, generated ID] | {M}#906 | 0..1 |

#### {M}#1788 — Send Draft Parameters

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1789 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1791 | language | String | 1 |  | ✔ |  |
| 1792 | mail session key | Bytes | 0..1 |  | ✔ |  |
| 1793 | bucket encrypted mail session key | Bytes | 0..1 |  | ✔ |  |
| 1794 | sender name unencrypted | String | 0..1 |  | ✔ |  |
| 1795 | plaintext | Boolean | 1 |  | ✔ |  |
| 1796 | calendar method | Boolean | 1 |  |  |  |
| 1801 | session encrypted encryption auth status | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1790 | mail | ref → [list ID, generated ID] | {M}#97 Mail | 1 |
| 1797 | internal recipient key data | embedded | {M}#527 Internal Recipient Key Data | 0..n |
| 1798 | secure external recipient key data | embedded | {M}#532 Secure External Recipient Key Data | 0..n |
| 1799 | symmetric encrypted internal recipient key data | embedded | {M}#1347 Sym Enc Internal Recipient Key Data | 0..n |
| 1800 | attachment key data | embedded | {M}#542 Attachment Key Data | 0..n |

#### {M}#1860 — O Auth Token Endpoint Response Legacy

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1861 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1862 | access token | String | 1 | ✔ |  |  |
| 1863 | refresh token | String | 0..1 | ✔ |  |  |
| 1864 | expires in | Number | 0..1 | ✔ |  |  |
| 1865 | token type | String | 1 | ✔ |  |  |

#### {M}#1866 — Mailbox Migration Imap Configuration

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1867 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1868 | host | String | 1 | ✔ |  |  |
| 1869 | port | Number | 1 | ✔ |  |  |
| 1870 | shared username | String | 0..1 | ✔ | ✔ |  |
| 1871 | shared password | String | 0..1 | ✔ |  |  |
| 1987 | ignore certificate errors | Boolean | 1 |  |  |  |
| 1988 | custom certificate data | Bytes | 0..1 | ✔ |  |  |
| 1994 | use ssl | Boolean | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1872 | legacy oauth token | embedded | {M}#1860 O Auth Token Endpoint Response Legacy | 0..1 |

#### {M}#1873 — Imported Migration Mail

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/importedmigrationmail` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1875 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1876 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1877 | format (system) | Number | 1 |  |  |  |
| 1878 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1879 | source ID | String | 1 |  | ✔ |  |
| 1880 | IMAP mod seq | Number | 0..1 |  | ✔ |  |
| 1881 | message ID | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1882 | mail set entry | ref → [list ID, custom ID] | {M}#1450 Mail Set Entry | 1 |

#### {M}#1883 — Deduplicated Imported Attachment

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/deduplicatedimportedattachment` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1885 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1886 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1887 | format (system) | Number | 1 |  |  |  |
| 1888 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1889 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1890 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1891 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 1892 | attachment hash | String | 1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1893 | attachment | ref → [list ID, generated ID] | {M}#13 File | 1 |

#### {M}#1895 — Mailbox Migration Folder Sync State

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/mailboxmigrationfoldersyncstate` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1897 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1898 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1899 | format (system) | Number | 1 |  |  |  |
| 1900 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1901 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1902 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1903 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 1904 | source ID | String | 1 | ✔ |  |  |
| 1908 | status | Number | 1 |  |  |  |
| 1976 | uidvalidity | Number | 0..1 |  |  |  |
| 1977 | uidnext | Number | 0..1 |  |  |  |
| 1978 | highestmodseq | Number | 0..1 |  |  |  |
| 1990 | special use | String | 0..1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1909 | imported mails | ref → list ID | {M}#1873 Imported Migration Mail | 1 |
| 1910 | mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 1928 | mailbox migration sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |

#### {M}#1911 — Mailbox Migration Sync State

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/mailboxmigrationsyncstate` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1913 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 1914 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 1915 | format (system) | Number | 1 |  |  |  |
| 1916 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 1917 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 1918 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 1919 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 1921 | postponed until | Number | 1 | ✔ |  |  |
| 1922 | legacy provider | Number | 0..1 | ✔ | ✔ |  |
| 1923 | status | Number | 1 |  |  |  |
| 1968 | imported mail count | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1924 | mailbox migration folder sync states | ref → list ID | {M}#1895 Mailbox Migration Folder Sync State | 1 |
| 1925 | IMAP configuration | embedded | {M}#1866 Mailbox Migration Imap Configuration | 0..1 |
| 1926 | root import mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 1927 | sync label | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#1929 — Imap Folder Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1930 | format (system) | Number | 1 |  |  |  |
| 1931 | owner encrypted session key | Bytes | 0..1 |  | ✔ |  |
| 1932 | owner key version | Number | 0..1 |  | ✔ |  |
| 1933 | owner group | GeneratedId | 0..1 |  | ✔ |  |
| 1934 | path | String | 0..1 | ✔ | ✔ |  |
| 1991 | should sync | Boolean | 1 |  |  |  |
| 1992 | IMAP special use | String | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1935 | IMAP account sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |
| 1936 | mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 2120 | IMAP folder sync state | embedded | {M}#2111 Mailbox Migration Folder Sync State Transfer Aggregated Type | 0..1 |

#### {M}#1937 — Imap Folder Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1938 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1939 | IMAP folder sync state | ref → [list ID, generated ID] | {M}#1895 Mailbox Migration Folder Sync State | 1 |

#### {M}#1940 — Imap Folder Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1941 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1942 | IMAP folder sync state | ref → [list ID, generated ID] | {M}#1895 Mailbox Migration Folder Sync State | 1 |

#### {M}#1944 — Imap Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1945 | format (system) | Number | 1 |  |  |  |
| 1946 | owner encrypted session key | Bytes | 0..1 |  | ✔ |  |
| 1947 | owner key version | Number | 0..1 |  | ✔ |  |
| 1948 | owner group | GeneratedId | 0..1 |  | ✔ |  |
| 1949 | max quota | Number | 0..1 | ✔ | ✔ |  |
| 1950 | postponed until | Number | 0..1 | ✔ | ✔ |  |
| 1951 | provider | Number | 0..1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1952 | IMAP account | embedded | {M}#1866 Mailbox Migration Imap Configuration | 0..1 |
| 1954 | root import mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 1967 | sync label | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 2149 | IMAP account sync state | embedded | {M}#2137 Mailbox Migration Sync State Transfer Aggregated Type | 0..1 |

#### {M}#1955 — Imap Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1956 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1957 | IMAP account sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |

#### {M}#1958 — Imap Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1959 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1960 | IMAP account sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |

#### {M}#1969 — Mailbox Migration Oauth Config Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1970 | format (system) | Number | 1 |  |  |  |
| 1971 | client ID | String | 1 |  | ✔ |  |

#### {M}#1972 — Mailbox Migration Oauth Config Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1973 | format (system) | Number | 1 |  |  |  |
| 1974 | client secret | String | 1 |  |  |  |

#### {M}#1979 — Imap Put In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1980 | format (system) | Number | 1 |  |  |  |
| 1982 | new IMAP account sync status | Number | 1 |  |  |  |
| 1983 | new IMAP folder sync status | Number | 1 |  |  |  |
| 1986 | new postponed until | String | 0..1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 1981 | IMAP account sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |
| 2223 | IMAP account sync state with new postponed until | embedded | {M}#2217 Update Mailbox Migration Sync State Transfer Aggregated Type | 0..1 |

#### {M}#1995 — Inbox Rule Condition

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1996 | ID (system) | CustomId | 1 |  | ✔ |  |
| 1997 | type | String | 1 | ✔ |  |  |
| 1998 | value | String | 1 | ✔ |  |  |

#### {M}#1999 — Inbox Rule Action

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2000 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2001 | type | String | 1 | ✔ |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2002 | value | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#2003 — Expanded Inbox Rule

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/expandedinboxrule` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2005 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2006 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2007 | format (system) | Number | 1 |  |  |  |
| 2008 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2009 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2010 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2011 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2012 | name | String | 1 | ✔ |  |  |
| 2013 | enabled | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2014 | conditions | embedded | {M}#1995 Inbox Rule Condition | 0..n |
| 2015 | actions | embedded | {M}#1999 Inbox Rule Action | 0..n |

#### {M}#2016 — Expanded Inbox Rule List

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2017 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2018 | list | ref → list ID | {M}#2003 Expanded Inbox Rule | 1 |

#### {M}#2021 — File Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#13

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2022 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2023 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 18 |
| 2024 | owner key version (system) | Number | 0..1 |  | ✔ | 1391 |
| 2025 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1831 |
| 2026 | name | String | 1 | ✔ |  | 21 |
| 2027 | mime type | String | 0..1 | ✔ | ✔ | 23 |
| 2028 | content-ID | String | 0..1 | ✔ | ✔ | 924 |

#### {M}#2029 — Mail Address Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#92

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2030 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2031 | name | String | 1 | ✔ | ✔ | 94 |
| 2032 | address | String | 1 |  | ✔ | 95 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2033 | contact | ref → [list ID, generated ID] | {M}#64 Contact | 0..1 |

#### {M}#2034 — Encrypted Mail Address Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#612

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2035 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2036 | name | String | 1 | ✔ | ✔ | 614 |
| 2037 | address | String | 1 | ✔ | ✔ | 615 |

#### {M}#2038 — Body Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1273

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2039 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2040 | text | String | 0..1 | ✔ | ✔ | 1275 |
| 2041 | compressed text | CompressedString | 0..1 | ✔ | ✔ | 1276 |

#### {M}#2042 — Recipients Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1277

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2043 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2044 | to recipients | embedded | {M}#2029 Mail Address Transfer Aggregated Type | 0..n |
| 2045 | cc recipients | embedded | {M}#2029 Mail Address Transfer Aggregated Type | 0..n |
| 2046 | bcc recipients | embedded | {M}#2029 Mail Address Transfer Aggregated Type | 0..n |

#### {M}#2047 — Mail Details Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1282

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2048 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2049 | reply tos | embedded | {M}#2034 Encrypted Mail Address Transfer Aggregated Type | 0..n |
| 2050 | recipients | embedded | {M}#2042 Recipients Transfer Aggregated Type | 1 |
| 2051 | body | embedded | {M}#2038 Body Transfer Aggregated Type | 1 |

#### {M}#2052 — Mail Details Blob Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1298

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2053 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2054 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1304 |
| 2055 | owner key version (system) | Number | 0..1 |  | ✔ | 1408 |
| 2056 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1833 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2057 | details | embedded | {M}#2047 Mail Details Transfer Aggregated Type | 1 |

#### {M}#2058 — Mail Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#97

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2059 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2060 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 102 |
| 2061 | owner key version (system) | Number | 0..1 |  | ✔ | 1395 |
| 2062 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1839 |
| 2063 | subject | String | 1 | ✔ | ✔ | 105 |
| 2064 | confidential | Boolean | 1 | ✔ | ✔ | 426 |
| 2065 | method | Number | 1 | ✔ | ✔ | 1120 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2066 | sender | embedded | {M}#2029 Mail Address Transfer Aggregated Type | 1 |
| 2067 | first recipient | embedded | {M}#2029 Mail Address Transfer Aggregated Type | 0..1 |

#### {M}#2071 — Mail Set Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#429

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2072 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2073 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 434 |
| 2074 | owner key version (system) | Number | 0..1 |  | ✔ | 1399 |
| 2075 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1847 |
| 2076 | owner group (system) | GeneratedId | 0..1 |  | ✔ | 589 |
| 2077 | name | String | 1 | ✔ |  | 435 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2078 | parent folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#2080 — Label Put Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#429

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2081 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2082 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 434 |
| 2083 | owner key version (system) | Number | 0..1 |  | ✔ | 1399 |
| 2084 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1847 |
| 2085 | name | String | 1 | ✔ |  | 435 |
| 2087 | color | String | 0..1 | ✔ |  | 1479 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2086 | parent folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#2088 — Label Post Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#429

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2089 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2090 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 434 |
| 2091 | owner key version (system) | Number | 0..1 |  | ✔ | 1399 |
| 2092 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1847 |
| 2093 | owner group (system) | GeneratedId | 0..1 |  | ✔ | 589 |
| 2094 | name | String | 1 | ✔ |  | 435 |
| 2096 | color | String | 0..1 | ✔ |  | 1479 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2095 | parent folder | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#2111 — Mailbox Migration Folder Sync State Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1895

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2112 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2113 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1901 |
| 2114 | owner key version (system) | Number | 0..1 |  | ✔ | 1902 |
| 2115 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1903 |
| 2116 | owner group (system) | GeneratedId | 0..1 |  | ✔ | 1900 |
| 2117 | source ID | String | 1 | ✔ |  | 1904 |
| 2118 | special use | String | 0..1 | ✔ | ✔ | 1990 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2119 | mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#2121 — O Auth Token Endpoint Response Legacy Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1860

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2122 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2123 | access token | String | 1 | ✔ |  | 1862 |
| 2124 | refresh token | String | 0..1 | ✔ |  | 1863 |
| 2125 | expires in | Number | 0..1 | ✔ |  | 1864 |
| 2126 | token type | String | 1 | ✔ |  | 1865 |

#### {M}#2127 — Mailbox Migration Imap Configuration Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1866

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2128 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2129 | host | String | 1 | ✔ |  | 1868 |
| 2130 | port | Number | 1 | ✔ |  | 1869 |
| 2131 | shared username | String | 0..1 | ✔ | ✔ | 1870 |
| 2132 | shared password | String | 0..1 | ✔ |  | 1871 |
| 2133 | ignore certificate errors | Boolean | 1 |  |  | 1987 |
| 2134 | custom certificate data | Bytes | 0..1 | ✔ |  | 1988 |
| 2135 | use ssl | Boolean | 0..1 | ✔ |  | 1994 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2136 | legacy oauth token | embedded | {M}#2121 O Auth Token Endpoint Response Legacy Transfer Aggregated Type | 0..1 |

#### {M}#2137 — Mailbox Migration Sync State Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1911

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2138 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2139 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1917 |
| 2140 | owner key version (system) | Number | 0..1 |  | ✔ | 1918 |
| 2141 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1919 |
| 2142 | owner group (system) | GeneratedId | 0..1 |  | ✔ | 1916 |
| 2144 | postponed until | Number | 1 | ✔ |  | 1921 |
| 2145 | legacy provider | Number | 0..1 | ✔ | ✔ | 1922 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2146 | IMAP configuration | embedded | {M}#2127 Mailbox Migration Imap Configuration Transfer Aggregated Type | 0..1 |
| 2147 | root import mail set | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |
| 2148 | sync label | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..1 |

#### {M}#2150 — Imported Mail Address

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#92

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2151 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2152 | name | String | 1 | ✔ | ✔ | 94 |
| 2153 | address | String | 1 |  | ✔ | 95 |

#### {M}#2154 — Imported Recipients

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1277

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2155 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2156 | to recipients | embedded | {M}#2150 Imported Mail Address | 0..n |
| 2157 | cc recipients | embedded | {M}#2150 Imported Mail Address | 0..n |
| 2158 | bcc recipients | embedded | {M}#2150 Imported Mail Address | 0..n |

#### {M}#2159 — Imported Header

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1269

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2160 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2161 | compressed headers | CompressedString | 0..1 | ✔ | ✔ | 1272 |

#### {M}#2162 — Imported Body

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1273

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2163 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2164 | compressed text | CompressedString | 0..1 | ✔ | ✔ | 1276 |

#### {M}#2165 — Imported Mail Details

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1282

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2166 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2167 | sent date | Date | 1 |  | ✔ | 1284 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2168 | reply tos | embedded | {M}#612 Encrypted Mail Address | 0..n |
| 2169 | recipients | embedded | {M}#2154 Imported Recipients | 1 |
| 2170 | headers | embedded | {M}#2159 Imported Header | 0..1 |
| 2171 | body | embedded | {M}#2162 Imported Body | 1 |

#### {M}#2172 — Imported Mail Details Blob

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1298

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2173 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2174 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1304 |
| 2175 | owner key version (system) | Number | 0..1 |  | ✔ | 1408 |
| 2176 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1833 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2177 | details | embedded | {M}#2165 Imported Mail Details | 1 |

#### {M}#2178 — Imported Mail

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#97

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2179 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2180 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 102 |
| 2181 | owner key version (system) | Number | 0..1 |  | ✔ | 1395 |
| 2182 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1839 |
| 2183 | subject | String | 1 | ✔ | ✔ | 105 |
| 2184 | received date | Date | 1 |  | ✔ | 107 |
| 2185 | state | Number | 1 |  | ✔ | 108 |
| 2186 | unread | Boolean | 1 |  |  | 109 |
| 2187 | confidential | Boolean | 1 | ✔ | ✔ | 426 |
| 2188 | reply type | Number | 1 | ✔ |  | 466 |
| 2189 | different envelope sender | String | 0..1 | ✔ | ✔ | 617 |
| 2190 | phishing status | Number | 1 |  |  | 1021 |
| 2191 | method | Number | 1 | ✔ | ✔ | 1120 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2192 | sender | embedded | {M}#2150 Imported Mail Address | 1 |
| 2193 | first recipient | embedded | {M}#2150 Imported Mail Address | 0..1 |

#### {M}#2194 — Imported Imported Migration Mail

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1873

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2195 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2196 | source ID | String | 1 |  | ✔ | 1879 |
| 2197 | IMAP mod seq | Number | 0..1 |  | ✔ | 1880 |

#### {M}#2198 — Imported Deduplicated Imported Attachment

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1883

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2199 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2200 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1889 |
| 2201 | owner key version (system) | Number | 0..1 |  | ✔ | 1890 |
| 2202 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1891 |
| 2203 | attachment hash | String | 1 | ✔ | ✔ | 1892 |

#### {M}#2206 — Import Mail Data2

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2207 | format (system) | Number | 1 |  |  |  |
| 2208 | message ID | String | 0..1 |  | ✔ |  |
| 2209 | in reply to | String | 0..1 |  | ✔ |  |
| 2255 | IMAP UID | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2210 | labels | ref → [list ID, generated ID] | {M}#429 Mail Set | 0..n |
| 2211 | references | embedded | {M}#1513 Import Mail Data Mail Reference | 0..n |
| 2212 | mail | embedded | {M}#2178 Imported Mail | 1 |
| 2213 | mail details blob | embedded | {M}#2172 Imported Mail Details Blob | 1 |
| 2214 | import attachments | embedded | {M}#1524 Import Attachment | 0..n |
| 2215 | imported migration mail | embedded | {M}#2194 Imported Imported Migration Mail | 0..1 |

#### {M}#2217 — Update Mailbox Migration Sync State Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for {M}#1911

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2218 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2219 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 1917 |
| 2220 | owner key version (system) | Number | 0..1 |  | ✔ | 1918 |
| 2221 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 1919 |
| 2222 | postponed until | Number | 1 | ✔ |  | 1921 |

#### {M}#2225 — Mailbox Migration Folder Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2226 | format (system) | Number | 1 |  |  |  |
| 2227 | should sync | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2228 | mailbox migration sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |
| 2229 | mailbox migration folder sync state | embedded | {M}#2111 Mailbox Migration Folder Sync State Transfer Aggregated Type | 1 |

#### {M}#2230 — Mailbox Migration Folder Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2231 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2232 | mailbox migration folder sync state | ref → [list ID, generated ID] | {M}#1895 Mailbox Migration Folder Sync State | 1 |

#### {M}#2233 — Mailbox Migration Folder Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2234 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2235 | mailbox migration folder sync state | ref → [list ID, generated ID] | {M}#1895 Mailbox Migration Folder Sync State | 1 |

#### {M}#2237 — Mailbox Migration Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2238 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2239 | user migration info | ref → [list ID, generated ID] | sys#2959 User Migration Info | 1 |
| 2240 | mailbox migration sync state | embedded | {M}#2137 Mailbox Migration Sync State Transfer Aggregated Type | 1 |

#### {M}#2241 — Mailbox Migration Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2242 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2243 | mailbox migration sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |

#### {M}#2244 — Mailbox Migration Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2245 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2246 | mailbox migration sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |

#### {M}#2247 — Mailbox Migration Put In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2248 | format (system) | Number | 1 |  |  |  |
| 2250 | new mailbox migration sync status | Number | 1 |  |  |  |
| 2251 | new mailbox migration folder sync status | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 2249 | mailbox migration sync state | ref → [list ID, generated ID] | {M}#1911 Mailbox Migration Sync State | 1 |
| 2252 | mailbox migration sync state with new postponed until | embedded | {M}#2217 Update Mailbox Migration Sync State Transfer Aggregated Type | 0..1 |

#### {M}#2257 — Custom Email Signature

Kind: List element (ID tuple, persistent) · Resource: `/rest/{M}/customemailsignature` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2259 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 2260 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 2261 | format (system) | Number | 1 |  |  |  |
| 2262 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 2263 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 2264 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 2265 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |
| 2266 | name | String | 1 | ✔ |  |  |
| 2267 | value | String | 1 | ✔ |  |  |

#### {M}#2268 — Company Email Signature Values

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2269 | ID (system) | CustomId | 1 |  | ✔ |  |
| 2270 | name | String | 0..1 | ✔ |  |  |
| 2271 | email | String | 0..1 | ✔ |  |  |
| 2272 | phone number | String | 0..1 | ✔ |  |  |
| 2273 | mobile number | String | 0..1 | ✔ |  |  |
| 2274 | role | String | 0..1 | ✔ |  |  |
| 2275 | department | String | 0..1 | ✔ |  |  |
| 2276 | address | String | 0..1 | ✔ |  |  |
| 2277 | custom1 | String | 0..1 | ✔ |  |  |
| 2278 | custom2 | String | 0..1 | ✔ |  |  |

### C.3 Namespace `storage` (schema version 17)


#### storage#50 — Blob Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 51 | format (system) | Number | 1 |  |  |  |
| 52 | archive ID | GeneratedId | 1 |  |  |  |
| 110 | blob ID | GeneratedId | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 193 | blob IDs | embedded | storage#144 Blob Id | 0..n |

#### storage#73 — Blob Write Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 74 | ID (system) | CustomId | 1 |  | ✔ |  |
| 75 | archive owner group | GeneratedId | 1 |  |  |  |

#### storage#77 — Blob Access Token Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 78 | format (system) | Number | 1 |  |  |  |
| 180 | archive data type | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 80 | write | embedded | storage#73 Blob Write Data | 0..1 |
| 181 | read | embedded | storage#175 Blob Read Data | 0..1 |

#### storage#81 — Blob Access Token Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 82 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 161 | blob access info | embedded | storage#157 Blob Server Access Info | 1 |

#### storage#94 — Blob Reference Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 95 | format (system) | Number | 1 |  |  |  |
| 97 | instance list ID | GeneratedId | 0..1 |  |  |  |
| 107 | instance ID | GeneratedId | 1 |  |  |  |
| 123 | archive data type | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 122 | reference tokens | embedded | sys#1990 Blob Reference Token Wrapper | 0..n |

#### storage#100 — Blob Reference Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 101 | format (system) | Number | 1 |  |  |  |
| 102 | instance list ID | GeneratedId | 0..1 |  |  |  |
| 103 | instance ID | GeneratedId | 1 |  |  |  |
| 124 | archive data type | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 105 | blobs | embedded | sys#1882 Blob | 0..n |

#### storage#125 — Blob Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 126 | format (system) | Number | 1 |  |  |  |
| 127 | blob reference token | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 208 | blob reference tokens | embedded | sys#1990 Blob Reference Token Wrapper | 0..n |

#### storage#129 — Blob Archive Ref

Kind: List element (ID tuple, persistent) · Resource: `/rest/storage/blobarchiveref` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 131 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 132 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 133 | format (system) | Number | 1 |  |  |  |
| 134 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 135 | archive | ref → element ID | storage#22 | 1 |

#### storage#144 — Blob Id

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 145 | ID (system) | CustomId | 1 |  | ✔ |  |
| 146 | blob ID | GeneratedId | 1 |  |  |  |

#### storage#154 — Blob Server Url

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 155 | ID (system) | CustomId | 1 |  | ✔ |  |
| 156 | URL | String | 1 |  |  |  |

#### storage#157 — Blob Server Access Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 158 | ID (system) | CustomId | 1 |  | ✔ |  |
| 159 | blob access token | String | 1 |  |  |  |
| 192 | expires | Date | 1 |  |  |  |
| 209 | token kind | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 160 | servers | embedded | storage#154 Blob Server Url | 0..n |

#### storage#172 — Instance Id

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 173 | ID (system) | CustomId | 1 |  | ✔ |  |
| 174 | instance ID | GeneratedId | 0..1 |  | ✔ |  |

#### storage#175 — Blob Read Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 176 | ID (system) | CustomId | 1 |  | ✔ |  |
| 177 | archive ID | GeneratedId | 1 |  |  |  |
| 178 | instance list ID | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 179 | instance IDs | embedded | storage#172 Instance Id | 0..n |

#### storage#211 — Archive Enumeration Get In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 212 | format (system) | Number | 1 |  |  |  |
| 214 | archive type | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 213 | group | ref → element ID | sys#5 Group | 1 |

#### storage#215 — Archive Enumeration Get Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 216 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 217 | archives | ref → element ID | storage#22 | 0..n |
| 223 | archive metadata | embedded | storage#219 Archive Metadata | 0..n |

#### storage#219 — Archive Metadata

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 220 | ID (system) | CustomId | 1 |  | ✔ |  |
| 222 | calculated size | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 221 | archive ID | ref → element ID | storage#22 | 1 |

### C.4 Namespace `drive` (schema version 6)


#### drive#0 — Drive Folder

Kind: List element (ID tuple, persistent) · Resource: `/rest/drive/drivefolder` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 2 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 3 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 4 | format (system) | Number | 1 |  |  |  |
| 5 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 6 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 7 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 8 | type | Number | 1 |  | ✔ |  |
| 9 | name | String | 1 | ✔ | ✔ |  |
| 10 | created date | Date | 1 |  | ✔ |  |
| 11 | updated date | Date | 1 |  | ✔ |  |
| 121 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 12 | parent | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |
| 13 | original parent | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |
| 38 | files | ref → list ID | drive#30 Drive File Ref | 1 |

#### drive#14 — Drive File

Kind: List element (ID tuple, persistent) · Resource: `/rest/drive/drivefile` · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 16 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 17 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 18 | format (system) | Number | 1 |  |  |  |
| 19 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 20 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 21 | owner key version (system) | Number | 0..1 |  | ✔ |  |
| 22 | name | String | 1 | ✔ | ✔ |  |
| 23 | size | Number | 1 |  | ✔ |  |
| 24 | mime type | String | 1 | ✔ | ✔ |  |
| 25 | created date | Date | 1 |  | ✔ |  |
| 26 | updated date | Date | 1 |  | ✔ |  |
| 122 | KDF nonce (system) | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 27 | folder | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |
| 28 | blobs | embedded | sys#1882 Blob | 0..n |
| 29 | original parent | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |
| 167 | share | ref → element ID | drive#153 Drive File Share | 0..1 |

#### drive#30 — Drive File Ref

Kind: List element (ID tuple, persistent) · Resource: `/rest/drive/drivefileref` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 32 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 33 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 34 | format (system) | Number | 1 |  |  |  |
| 35 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 36 | file | ref → [list ID, generated ID] | drive#14 Drive File | 0..1 |
| 37 | folder | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |

#### drive#39 — Drive File Bag

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 40 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 41 | files | ref → list ID | drive#14 Drive File | 1 |

#### drive#42 — Drive Folder Bag

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 43 | ID (system) | CustomId | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 44 | folders | ref → list ID | drive#0 Drive Folder | 1 |

#### drive#45 — Drive Group Root

Kind: Element (single ID, persistent) · Resource: `/rest/drive/drivegrouproot` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 47 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 48 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 49 | format (system) | Number | 1 |  |  |  |
| 50 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 51 | file bags | embedded | drive#39 Drive File Bag | 0..n |
| 52 | folder bags | embedded | drive#42 Drive Folder Bag | 0..n |
| 53 | root | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |
| 54 | trash | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |

#### drive#55 — Drive Uploaded File

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 56 | ID (system) | CustomId | 1 |  | ✔ |  |
| 57 | file name | String | 0..1 | ✔ | ✔ |  |
| 58 | mime type | String | 0..1 | ✔ | ✔ |  |
| 59 | owner encrypted session key | Bytes | 0..1 |  | ✔ |  |
| 112 | owner key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 60 | reference tokens | embedded | sys#1990 Blob Reference Token Wrapper | 0..n |
| 149 | file | embedded | drive#136 Drive File Transfer Aggregated Type | 0..1 |

#### drive#61 — Drive Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 62 | format (system) | Number | 1 |  |  |  |
| 64 | owner encrypted root folder session key | Bytes | 1 |  | ✔ |  |
| 65 | owner encrypted trash folder session key | Bytes | 1 |  | ✔ |  |
| 113 | owner key version | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 63 | file group ID | ref → element ID | sys#5 Group | 1 |

#### drive#67 — Drive Item Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 68 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 69 | parent | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |
| 70 | uploaded file | embedded | drive#55 Drive Uploaded File | 1 |

#### drive#71 — Drive Item Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 72 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 73 | created file | ref → [list ID, generated ID] | drive#14 Drive File | 1 |

#### drive#74 — Drive Item Put In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 75 | format (system) | Number | 1 |  |  |  |
| 76 | new name | String | 0..1 | ✔ | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 77 | file | ref → [list ID, generated ID] | drive#14 Drive File | 0..1 |
| 78 | folder | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |
| 150 | file with new name | embedded | drive#143 Drive File Name Transfer Aggregated Type | 0..1 |
| 151 | folder with new name | embedded | drive#130 Drive Folder Name Transfer Aggregated Type | 0..1 |

#### drive#79 — Drive Item Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 80 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 81 | files | ref → [list ID, generated ID] | drive#14 Drive File | 0..n |
| 82 | folders | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..n |

#### drive#84 — Drive Folder Service Post In

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 85 | format (system) | Number | 1 |  |  |  |
| 86 | folder name | String | 0..1 | ✔ | ✔ |  |
| 87 | owner encrypted session key | Bytes | 0..1 |  | ✔ |  |
| 114 | owner key version | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 88 | parent | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |
| 152 | folder | embedded | drive#123 Drive Folder Transfer Aggregated Type | 0..1 |

#### drive#89 — Drive Folder Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 90 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 91 | folder | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |

#### drive#92 — Drive Rename Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 93 | ID (system) | CustomId | 1 |  | ✔ |  |
| 94 | encrypted new name | Bytes | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 95 | file | ref → [list ID, generated ID] | drive#14 Drive File | 0..1 |
| 96 | folder | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |

#### drive#97 — Drive Folder Service Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 98 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 99 | items | embedded | drive#92 Drive Rename Data | 0..n |
| 100 | destination | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |

#### drive#101 — Drive Folder Service Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 102 | format (system) | Number | 1 |  |  |  |
| 105 | restore | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 103 | files | ref → [list ID, generated ID] | drive#14 Drive File | 0..n |
| 104 | folders | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..n |

#### drive#107 — Drive Copy Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 108 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 109 | items | embedded | drive#92 Drive Rename Data | 0..n |
| 110 | destination | ref → [list ID, generated ID] | drive#0 Drive Folder | 1 |

#### drive#115 — Drive Copy Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 116 | format (system) | Number | 1 |  |  |  |
| 117 | operation ID | GeneratedId | 1 |  |  |  |

#### drive#118 — Drive Item Service Delete Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 119 | format (system) | Number | 1 |  |  |  |
| 120 | operation ID | GeneratedId | 1 |  |  |  |

#### drive#123 — Drive Folder Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for drive#0

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 124 | ID (system) | CustomId | 1 |  | ✔ |  |
| 125 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 6 |
| 126 | owner key version (system) | Number | 0..1 |  | ✔ | 7 |
| 127 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 121 |
| 128 | name | String | 1 | ✔ | ✔ | 9 |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 129 | parent | ref → [list ID, generated ID] | drive#0 Drive Folder | 0..1 |

#### drive#130 — Drive Folder Name Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for drive#0

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 131 | ID (system) | CustomId | 1 |  | ✔ |  |
| 132 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 6 |
| 133 | owner key version (system) | Number | 0..1 |  | ✔ | 7 |
| 134 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 121 |
| 135 | name | String | 1 | ✔ | ✔ | 9 |

#### drive#136 — Drive File Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for drive#14

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 137 | ID (system) | CustomId | 1 |  | ✔ |  |
| 138 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 20 |
| 139 | owner key version (system) | Number | 0..1 |  | ✔ | 21 |
| 140 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 122 |
| 141 | name | String | 1 | ✔ | ✔ | 22 |
| 142 | mime type | String | 1 | ✔ | ✔ | 24 |

#### drive#143 — Drive File Name Transfer Aggregated Type

Kind: Aggregate (embedded) · Encrypted: no · Transfer aggregate for drive#14

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 144 | ID (system) | CustomId | 1 |  | ✔ |  |
| 145 | owner encrypted session key (system) | Bytes | 0..1 |  | ✔ | 20 |
| 146 | owner key version (system) | Number | 0..1 |  | ✔ | 21 |
| 147 | KDF nonce (system) | Bytes | 0..1 |  | ✔ | 122 |
| 148 | name | String | 1 | ✔ | ✔ | 22 |

#### drive#153 — Drive File Share

Kind: Element (single ID, persistent) · Resource: `/rest/drive/drivefileshare` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 155 | ID (system) | GeneratedId | 1 |  | ✔ |  |
| 156 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 157 | format (system) | Number | 1 |  |  |  |
| 158 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 160 | access token | String | 1 |  | ✔ |  |
| 161 | verifier | Bytes | 0..1 |  | ✔ |  |
| 162 | expiration date | Date | 0..1 |  | ✔ |  |
| 163 | share key encrypted file session key | Bytes | 1 |  | ✔ |  |
| 164 | owner encrypted password | Bytes | 0..1 |  | ✔ |  |
| 165 | group key version | Number | 1 |  | ✔ |  |
| 166 | nonce | Bytes | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 159 | file | ref → [list ID, generated ID] | drive#14 Drive File | 1 |

#### drive#168 — Drive File Share Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 169 | format (system) | Number | 1 |  |  |  |
| 171 | expiration date | Date | 0..1 |  | ✔ |  |
| 172 | share key encrypted file session key | Bytes | 1 |  | ✔ |  |
| 173 | owner encrypted password | Bytes | 0..1 |  | ✔ |  |
| 174 | group key version | Number | 1 |  | ✔ |  |
| 175 | verifier | Bytes | 0..1 |  | ✔ |  |
| 176 | nonce | Bytes | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 170 | file | ref → [list ID, generated ID] | drive#14 Drive File | 1 |

#### drive#177 — Drive File Share Service Password Update

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 178 | ID (system) | CustomId | 1 |  | ✔ |  |
| 179 | verifier | Bytes | 1 |  | ✔ |  |
| 180 | owner encrypted password | Bytes | 1 |  | ✔ |  |

#### drive#181 — Drive File Share Service Put In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 182 | format (system) | Number | 1 |  |  |  |
| 185 | expiration date | Date | 0..1 |  | ✔ |  |
| 186 | group key version | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 183 | share | ref → element ID | drive#153 Drive File Share | 1 |
| 184 | password update | embedded | drive#177 Drive File Share Service Password Update | 0..1 |

#### drive#187 — Drive File Share Service Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 188 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 189 | file | ref → [list ID, generated ID] | drive#14 Drive File | 1 |

#### drive#191 — Blob Server Url

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 192 | ID (system) | CustomId | 1 |  | ✔ |  |
| 193 | URL | String | 1 |  |  |  |

#### drive#194 — Blob Server Access Info

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 195 | ID (system) | CustomId | 1 |  | ✔ |  |
| 196 | blob access token | String | 1 |  |  |  |
| 197 | expires | Date | 1 |  |  |  |
| 198 | token kind | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 199 | servers | embedded | drive#191 Blob Server Url | 0..n |

#### drive#200 — Drive File Share Token Service Post In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 201 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 202 | file | ref → [list ID, generated ID] | drive#14 Drive File | 1 |

#### drive#203 — Drive File Share Token Service Post Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 204 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 205 | blob access info | embedded | drive#194 Blob Server Access Info | 1 |

### C.5 Namespace `monitor` (schema version 44)


#### monitor#12 — Read Counter Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 13 | format (system) | Number | 1 |  |  |  |
| 14 | row name | String | 1 |  |  |  |
| 15 | column name | GeneratedId | 0..1 |  |  |  |
| 299 | counter type | Number | 1 |  |  |  |

#### monitor#16 — Read Counter Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 17 | format (system) | Number | 1 |  |  |  |
| 18 | value | Number | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 304 | counter values | embedded | monitor#300 Counter Value | 0..n |

#### monitor#49 — Write Counter Data

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 50 | format (system) | Number | 1 |  |  |  |
| 51 | row | String | 1 |  |  |  |
| 52 | column | GeneratedId | 1 |  |  |  |
| 53 | value | Number | 1 |  |  |  |
| 215 | counter type | Number | 0..1 |  |  |  |

#### monitor#221 — Approval Mail

Kind: List element (ID tuple, persistent) · Resource: `/rest/monitor/approvalmail` · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 223 | ID (system) | CustomId | 1 |  | ✔ |  |
| 224 | permissions (system) | GeneratedId | 1 |  | ✔ |  |
| 225 | format (system) | Number | 1 |  |  |  |
| 226 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 227 | range | String | 0..1 |  | ✔ |  |
| 228 | date | Date | 0..1 |  | ✔ |  |
| 229 | text | String | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 230 | customer | ref → element ID | sys#31 Customer | 0..1 |

#### monitor#300 — Counter Value

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 301 | ID (system) | CustomId | 1 |  | ✔ |  |
| 302 | counter ID | GeneratedId | 1 |  |  |  |
| 303 | value | Number | 1 |  |  |  |

#### monitor#305 — Error Report File

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 306 | ID (system) | CustomId | 1 |  | ✔ |  |
| 307 | name | String | 1 |  | ✔ |  |
| 308 | content | String | 1 |  | ✔ |  |

#### monitor#316 — Error Report Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 317 | ID (system) | CustomId | 1 |  | ✔ |  |
| 318 | time | Date | 1 |  | ✔ |  |
| 319 | app version | String | 1 |  | ✔ |  |
| 320 | client type | Number | 1 |  | ✔ |  |
| 321 | user ID | String | 0..1 |  | ✔ |  |
| 322 | error class | String | 1 |  | ✔ |  |
| 323 | error message | String | 0..1 |  | ✔ |  |
| 324 | stack trace | String | 1 |  | ✔ |  |
| 325 | user message | String | 0..1 |  | ✔ |  |
| 326 | additional info | String | 1 |  | ✔ |  |

#### monitor#335 — Report Error In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 336 | format (system) | Number | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 337 | data | embedded | monitor#316 Error Report Data | 1 |
| 338 | files | embedded | monitor#305 Error Report File | 0..n |

### C.6 Namespace `usage` (schema version 5)


#### usage#8 — Usage Test Metric Config Value

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 9 | ID (system) | CustomId | 1 |  | ✔ |  |
| 10 | key | String | 1 |  |  |  |
| 11 | value | String | 1 |  |  |  |

#### usage#12 — Usage Test Metric Config

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 13 | ID (system) | CustomId | 1 |  | ✔ |  |
| 14 | name | String | 1 |  | ✔ |  |
| 15 | type | Number | 1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 16 | config values | embedded | usage#8 Usage Test Metric Config Value | 0..n |

#### usage#17 — Usage Test Metric Data

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 18 | ID (system) | CustomId | 1 |  | ✔ |  |
| 19 | name | String | 1 |  | ✔ |  |
| 20 | value | String | 1 |  | ✔ |  |

#### usage#35 — Usage Test Stage

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 36 | ID (system) | CustomId | 1 |  | ✔ |  |
| 37 | name | String | 1 |  |  |  |
| 87 | min pings | Number | 1 |  |  |  |
| 88 | max pings | Number | 1 |  |  |  |
| 101 | is final stage | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 38 | metrics | embedded | usage#12 Usage Test Metric Config | 0..n |

#### usage#53 — Usage Test Assignment In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 54 | format (system) | Number | 1 |  |  |  |
| 55 | test device ID | GeneratedId | 0..1 |  |  |  |

#### usage#56 — Usage Test Assignment

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 57 | ID (system) | CustomId | 1 |  | ✔ |  |
| 58 | test ID | GeneratedId | 1 |  | ✔ |  |
| 59 | name | String | 1 |  |  |  |
| 60 | variant | Number | 0..1 |  | ✔ |  |
| 61 | send pings | Boolean | 1 |  |  |  |
| 110 | variant name | String | 0..1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 62 | stages | embedded | usage#35 Usage Test Stage | 0..n |

#### usage#63 — Usage Test Assignment Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 64 | format (system) | Number | 1 |  |  |  |
| 65 | test device ID | GeneratedId | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 66 | assignments | embedded | usage#56 Usage Test Assignment | 0..n |

#### usage#80 — Usage Test Participation In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 81 | format (system) | Number | 1 |  |  |  |
| 82 | test ID | GeneratedId | 1 |  |  |  |
| 83 | stage | Number | 1 |  |  |  |
| 84 | test device ID | GeneratedId | 1 |  |  |  |
| 100 | is final ping for stage | Boolean | 1 |  |  |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 85 | metrics | embedded | usage#17 Usage Test Metric Data | 0..n |

#### usage#90 — Usage Test Participation Out

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 91 | format (system) | Number | 1 |  |  |  |
| 92 | ping list ID | GeneratedId | 1 |  |  |  |
| 93 | ping ID | GeneratedId | 1 |  |  |  |

#### usage#94 — Usage Test Participation Delete In

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 95 | format (system) | Number | 1 |  |  |  |
| 96 | test ID | GeneratedId | 1 |  |  |  |
| 97 | test device ID | GeneratedId | 1 |  |  |  |
| 98 | ping list ID | GeneratedId | 1 |  |  |  |
| 99 | ping ID | GeneratedId | 1 |  |  |  |

### C.7 Namespace `accounting` (schema version 9)


#### accounting#79 — Customer Account Posting

Kind: Aggregate (embedded) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 80 | ID (system) | CustomId | 1 |  | ✔ |  |
| 81 | type | Number | 1 | ✔ | ✔ |  |
| 82 | value date | Date | 1 | ✔ | ✔ |  |
| 83 | invoice number | String | 0..1 | ✔ | ✔ |  |
| 84 | amount | Number | 1 | ✔ | ✔ |  |

#### accounting#86 — Customer Account Return

Kind: Data-transfer object (service payload) · Encrypted: yes

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 87 | format (system) | Number | 1 |  |  |  |
| 88 | owner group (system) | GeneratedId | 0..1 |  | ✔ |  |
| 89 | owner public encrypted session key (system) | Bytes | 0..1 |  | ✔ |  |
| 92 | outstanding bookings price | Number | 1 |  |  |  |
| 94 | balance | Number | 1 | ✔ | ✔ |  |
| 96 | public crypto protocol version (system) | Number | 0..1 |  | ✔ |  |

| Attr | Label | Kind | Target | Card |
|---|---|---|---|---|
| 90 | postings | embedded | accounting#79 Customer Account Posting | 0..n |

### C.8 Namespace `base` (schema version 2)


#### base#0 — Persistence Resource Post Return

Kind: Data-transfer object (service payload) · Encrypted: no

| Attr | Label | Type | Card | Enc | Final | Maps to |
|---|---|---|---|---|---|---|
| 1 | format (system) | Number | 1 |  |  |  |
| 2 | generated ID | GeneratedId | 0..1 |  |  |  |
| 3 | permission list ID | GeneratedId | 1 |  |  |  |
