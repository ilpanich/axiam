# The registry of cryptographic algorithms, and the gate that holds it

**Status:** enforced in CI (`scripts/check-crypto-primitives.py`, job `Architecture Invariants`)
**Introduced by:** CA-05, [#1107](https://github.com/ilpanich/axiam/issues/1107); design in
[`crypto-keyring-design.md`](crypto-keyring-design.md), section 3

[`crates/axiam-core/src/crypto_policy.rs`](../crates/axiam-core/src/crypto_policy.rs) has one entry for each
purpose AXIAM uses cryptography for. It answers "where do we still use X, and what does it take to
replace it".

| Field | Meaning |
|---|---|
| `id` | A stable name, such as `jwt-signing` |
| `allowed` | Everything accepted today, old forms included |
| `current` | What is produced today, or the default where the caller or the peer chooses |
| `deprecated` | The part of `allowed` that has to go, each with a reason |
| `parameters` | Sizes and costs, such as `output_bytes` |
| `keys` | The deployment secrets behind it, by their names in `secrets.rs` |
| `libraries` | The Cargo packages that do the work |
| `owner` | The files that may use these libraries for this purpose |

The registry is **data, not a switch**. No server path reads it, and changing a value changes no behaviour.

## What keeps it true

1. **Equality tests**, beside the code. Each compares a real constant or a real output (the header of a
   token just signed, the groups of the TLS provider) with the entry. Change one side alone and the test
   fails. Look for `crypto_policy::find` in the crate.
2. **The gate.** It fails when a file uses a primitive library that no entry gives it, and when an entry
   names a file or a library without a use left. `--list` prints every use it found; the header of the
   script lists what it cannot see.
3. **Tests of the registry itself**: unique ids, `current` allowed and not deprecated, known keys, existing
   files.

## I got a failure. What now?

- **A file uses a library and no entry owns it.** Look first for a helper that already does it. If the
  use is needed, add the file to the `owner` list of the entry with that purpose, or add an entry for a new
  purpose together with its equality test. A new purpose or a new algorithm is a decision for the review;
  say why in the commit.
- **An entry names a file or a library without a use.** The code moved or went away. Correct `owner` or
  `libraries`, or delete the entry with its last use.
- **An equality test fails.** Code and registry disagree. If the change of the algorithm was meant, change
  the entry too, and put the old form in `deprecated` for as long as it is still accepted.

Not every owner file has its own equality test: a digest computed inside a longer function (the purge job, an
`ETag`) is guarded by the gate only.
