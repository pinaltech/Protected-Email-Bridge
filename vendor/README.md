# vendor

`openmls` is openmls 0.10.0 as published on crates.io, without its tests,
benches, examples and development dependencies, plus
`openmls-empty-authenticated-data.patch`.

Why: meeting groups have the `safe_aad` component (0x0002) in their context,
but every message carries empty `authenticated_data` (§21.19.5 of
`crates/protected_email_bridge/SPECIFICATION_PROTECTED.md`). openmls follows
the MLS extensions draft, which wants an encoded `SafeAAD` there: it writes an
empty one and refuses messages without it, and has no option for that. The
field is signed and hashed into the transcript, so it cannot be changed
outside the library. The patch leaves the structure out when there are no
items and accepts empty `authenticated_data`.

It is a path dependency because `[patch]` does not reach the applications
that use this repository by git.

To update: replace `openmls` with the new release, remove the same
directories and manifest sections, and apply the patch with
`patch -p1 -d openmls`. The tests of
`meet::coordination::mls` fail without it.
