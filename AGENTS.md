# AGENTS.md

Cargo workspace (edition 2024) with two independent library crates, one per service protocol. Both crates live under `crates/`, and the root README lists them.

- `crates/protected_email_bridge`: implements the Local Encrypted-Mail Gateway in `SPECIFICATION_PROTECTED.md`: an end-to-end encrypted mail API bridged to IMAP/SMTP, plus the mobile, management, vault, calendar, file-storage and video-meeting client profiles. Picacho uses it (`../Picacho`, pinned by git `rev` with the `tls-cipher` feature).
- `crates/safe_email_bridge`: implements the service in `SPECIFICATION_SAFE.md` (mail, calendar, contacts, drive, push over an entity/blob protocol). Picacho uses it for Tuta, pinned to the same `rev`.

Picacho uses both crates straight from this repository: nothing patches or vendors them. What Picacho needs from them is changed here, and Picacho then moves its `rev`.

The crates share no code; don't add a dependency between them or a third crate. Dependency versions go in the root `[workspace.dependencies]`; members use `name.workspace = true`.

`vendor/openmls` is a patched openmls (why: `vendor/README.md`); don't edit it beyond its patch file.

Each crate's spec, README and tests sit in its directory. Paths below are relative to the crate.

- Code map: the module table in the crate's `README.md` (module → spec section → contents). `src/lib.rs` has the same list in short.
- Spec: `SPECIFICATION_PROTECTED.md` is ~18k lines, `SPECIFICATION_SAFE.md` ~11k. Don't read either whole: `rg -n '^#+ 17\.6'` for a section heading, or grep the term. Section numbers differ between the two specs. Code and comments cite them as `§N.N`; keep doing that.
- What isn't implemented, and why: the crate's `README.md` → "Not included". Update it when that changes.
- Tests: the crate's `README.md` → "Testing".

## protected_email_bridge

Stub-Service integration tests are `src/mobile/tests.rs`, `src/calendar/tests.rs`, `src/drive/tests.rs`, `src/meet/tests.rs`; OpenPGP round-trips are `tests/crypto_roundtrip.rs`, keys and messages of older rPGP versions `tests/openpgp_vectors.rs`.

One module per profile: `api` (transport, endpoints, pinning, `observe`), `srp`/`auth`, `keys`/`crypto`/`keyops`, `imap`, `smtp`, `sync`, `account`/`gateway`, `push`, `mobile`, `manage`, `pass`, `calendar`, `drive`, `meet`. Shared helpers in `util.rs`, `mime/`, `literal.rs`.

Large files (`drive/api.rs`, `calendar/itip.rs`, `calendar/edit.rs`, `manage/fork.rs`): use `rg`, read around the symbol.

## Before finishing

```sh
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked          # run a subset first, e.g. `cargo test --locked -p protected_email_bridge drive::`
```

The tree isn't rustfmt-formatted. Don't run `cargo fmt`; match the surrounding style.

## Don't

- Raise `rust-version` (1.98).
- Regenerate the stored-data vectors (`tests/testdata/openpgp_0_22.json`, `src/crypto/testdata/ml_kem1024_0_2.json`) with a newer version: they check that it still opens what older ones wrote.
- Hand out a rewritten secret key without `crypto::armored_secret_key` or `secret_key_binary`, which read it back first (rpgp#987).
- Drop the `[profile.dev.package.*]` opt-levels (root `Cargo.toml`; Cargo ignores profiles in members): Argon2 and 4 MiB file blocks are unusably slow without them.
- Break `protected_email_bridge`'s public API without saying so: Picacho calls it directly (`pass`, `drive`, `api::observe`, `push`…).
- Use the local clock for data signatures: use `crypto::signature_time` (Service-synchronised).
- Weaken constant-time code (`subtle`, SRP arithmetic) or zeroizing of secrets.
- Touch `target` (a symlink to a shared cache).
- Push, tag, or bump Picacho's pinned `rev` unless asked.

## Code Comments & Writing Style
### Code Comments
- **Explain *why*, never *what*.** Do not narrate code (`// increment counter`, `// fetch user`, `// return early`). Only comment non-obvious workarounds, edge cases, constraints, or business rules. A `§` reference is often the best *why*.
- **Keep comments sparse.** No section banners (`// === Helpers ===`), no inline change narration (`// added null check`), and no repeating what the function or variable name already says.
- **No docstrings on internal helpers.** Skip docstrings/type-narration on private functions, small utilities, or self-explanatory methods. Public items get a short doc comment.

### No AI-Speak (Docs, Commits & Replies)
- **Ban AI buzzwords.** Avoid words like *delve, seamless, effortlessly, streamline, elevate, empower, unlock, robust, leverage, comprehensive,* and *crucial*.
- **Avoid robotic phrasing.** Skip "Not just X — it's Y" constructions, excessive em-dashes, filler adverbs (*simply, easily, seamlessly*), and sycophantic or overly polite openers (*"Great!", "Feel free to..."*).
- **Default to brevity.** Cut throat-clearing, hedging, and redundant adjectives. Say it in 5 words instead of 15; if a word adds no information, delete it.

## Commits

Conventional Commits in plain voice, naming the API that changed: `feat: a proxy for the API client's requests (ClientOptions::proxy)`. New or changed behaviour also goes in the README's module table or "Not included".
