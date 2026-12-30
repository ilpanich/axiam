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

## The CBOM

Each release publishes the registry as a cryptographic bill of materials,
`axiam.cbom.cdx.json` (CycloneDX 1.6), beside the SBOMs.

- `axiam-server --dump-crypto-policy` prints `REGISTRY` as JSON. It needs no
  configuration and no database.
- `scripts/gen-cbom.py` adds the crate versions of `Cargo.lock` and writes the
  document; its header says what is where. The same input gives the same bytes.
- `release.yml`: the x86_64 leg of `build-binary` dumps the registry from the
  binary it releases, and the job `sbom` generates the file. It is attested and
  attached to the release like the SBOMs.
- `ci.yml`: job **Architecture Invariants** runs the self-test, which fails when an
  algorithm of the registry has no classification in the script; job **Build**
  generates the document from the built binary and validates it against the schema
  vendored in `scripts/schemas/cyclonedx-1.6/`.

**A new algorithm** needs a line in `ALGORITHMS` of `scripts/gen-cbom.py`, in the
same commit. A new field of `CryptoUse` needs a place in the document; the script
refuses one it does not know.

**Limits.** The CBOM is the registry, so it covers the server crates only: not the
admin UI, the SDKs, the database, or the TLS that a library sets up. A crate in
`Cargo.lock` in two versions is listed with both, without saying which one a use
compiles against. There is no edge from a library to the algorithms it
implements, because the registry records both per use only.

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
