# Email bridges

A Cargo workspace with two independent libraries, one per service protocol:

| Crate | Spec | Contents |
|---|---|---|
| [`protected_email_bridge`](crates/protected_email_bridge) | `SPECIFICATION_PROTECTED.md` | Local Encrypted-Mail Gateway: an end-to-end encrypted mail API bridged to IMAP/SMTP, plus the mobile, management, vault, calendar, file-storage and video-meeting client profiles |
| [`safe_email_bridge`](crates/safe_email_bridge) | `SPECIFICATION_SAFE.md` | End-to-end encrypted mail, calendar, contacts and storage service client (empty skeleton) |

Each crate keeps its spec, README (module table, "Not included", testing) and
tests in its own directory. Dependency versions and the dev-profile
opt-levels live in the root `Cargo.toml`.

```sh
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
