#!/usr/bin/env python3
"""Build the KV v2 payload that seeds AXIAM's secrets, preserving what exists.

Split out of `vault-seed.sh` so it can be tested. The shell script does I/O —
talking to Vault — and this does the one decision that carries real risk.

# The rule this exists to enforce

**A secret already present is never regenerated.** That is not politeness:

- Regenerating `opaque_setup_key` makes every OPAQUE registration record in
  every tenant unopenable, requiring a password reset for every user.
- Regenerating `auth_pepper` invalidates every stored password hash.
- Dropping a field is as bad as regenerating it. The write replaces the whole
  secret, so every field that was read is written back, including those this
  script has never heard of: `saml_pairwise_key` cannot be made again, and the
  next release or the operator may keep more here.
- Regenerating `pki_encryption_key` makes every stored CA private key
  undecryptable.
- Regenerating `audit_signing_key_pem` leaves every signed audit batch without the
  key that verifies it.
- Regenerating `gdpr_pseudonym_pepper` breaks the link between existing audit
  pseudonyms and future ones.

Re-running the seeder is something an operator will do — after adding a key,
after a restore, by accident. It must be safe.

# Why the read is interpreted here too

`build()` only preserves what it is *told* exists, so the guarantee above is
worth exactly as much as the read that feeds it. The shell used to collapse
every failed read — a sealed or standby Vault, a revoked token, a TLS error, a
truncated body — into `{}`, which `build()` cannot tell apart from an empty
Vault and answers by minting a full set of new keys. A read that fails and a
write that then succeeds is all it takes to rotate `opaque_setup_key` under a
live datastore, and the only symptom is every login answering

    Cryptography error: AES-GCM decrypt: aead::Error

[`interpret_read`] therefore lives here, next to the rule it protects: only an
HTTP 200 (or a 404, which is Vault stating positively that the path holds
nothing) may reach `build()`. Anything else aborts without writing.

The version it returns is sent back as KV v2's `cas`, so even a correct read
followed by somebody else's write cannot be overwritten blindly.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys

#: 256-bit keys, hex-encoded. Names match `axiam_core::secrets`' constants
#: exactly; that mapping is the entire interface between this and the server.
KEY_NAMES = [
    "opaque_session_key",
    "opaque_setup_key",
    "mfa_encryption_key",
    "federation_encryption_key",
    "email_encryption_key",
    "gdpr_pseudonym_pepper",
    "pki_encryption_key",
    "amqp_signing_key",
]

#: Text secrets, which are not keys. The pepper is free text; the JWT keys are
#: PEM documents.
PEM_NAMES = ["jwt_private_key_pem", "jwt_public_key_pem"]

#: Datastore and broker credentials (T-132's follow-up, R-5). Names match
#: `axiam_core::secrets`' constants, as above.
#:
#: These are the one class of secret this seeder **never mints**, and the reason
#: is the difference between a key and a credential. A 256-bit key is
#: meaningful only to AXIAM, so minting one into an empty slot is safe and is
#: the whole point of seeding. A datastore password has to match what the
#: datastore was configured with, and a broker URL has to name a broker that
#: exists — inventing either produces a Vault that looks configured and a server
#: that cannot connect, which is strictly worse than an empty slot the operator
#: is told about.
#:
#: So they are carried forward when present, taken from the environment when the
#: caller supplies them (which is how `just prod-up` moves them in), and
#: otherwise left absent, with the server falling back to its environment
#: variable and saying so at WARN. T-231's rule holds throughout: an existing
#: value is never overwritten.
#:
#: The environment variable each one is supplied under is the second column.
#: These are the shipped names the server already reads — `axiam_core::secrets::
#: env_var_override` is the same table on the Rust side, and the two must agree
#: or an operator's variable seeds nothing.
CREDENTIAL_ENV = {
    "db_username": "AXIAM__DB__USERNAME",
    "db_password": "AXIAM__DB__PASSWORD",
    "amqp_url": "AXIAM__AMQP__URL",
}

#: The Vault field names, in order. Derived from the table above rather than
#: written out again: two lists that must agree are one list too many, and a
#: bare `["db_username", "db_password", …]` reads to a secret scanner as a
#: username next to a password. A FIELD NAME is not a credential, and the
#: honest way to say so is not to write the literal — `.gitguardian.yaml` is
#: for published RFC test vectors and nothing else.
CREDENTIAL_NAMES = list(CREDENTIAL_ENV)


def generate_ed25519_keypair():
    """Mint an Ed25519 keypair, PEM-encoded, as `(private, public)`.

    Shells out to `openssl` rather than importing `cryptography`, for two
    reasons. This script runs on operator machines during deployment, where
    "pip install" is a worse ask than "you already have openssl" — and openssl
    is already a hard requirement of `gen-broker-tls.sh`, `gen-vault-tls.sh`
    and the `run-local` recipe, so it adds no new dependency.

    The key never touches disk: openssl writes the private PEM to stdout and
    reads it back from stdin to derive the public half. `just prod-up` writes
    its keypair to `docker/.secrets/` because a Compose stack has to mount it;
    a Vault-backed deployment has no such need, and not creating the file is
    strictly better than creating one and remembering to protect it.
    """
    private = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ed25519"],
        capture_output=True,
        check=True,
    ).stdout.decode()
    public = subprocess.run(
        ["openssl", "pkey", "-pubout"],
        input=private.encode(),
        capture_output=True,
        check=True,
    ).stdout.decode()
    return private, public


def generate_p384_key():
    """Mint the P-384 private key that signs the audit log, as PKCS#8 PEM. See
    `generate_ed25519_keypair` for why openssl, and why no file."""
    return subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        capture_output=True,
        check=True,
    ).stdout.decode()


def public_keys(pem_text):
    """The DER of every PEM public key in `pem_text`, so that keys are compared
    rather than their line endings or wrapping. Text holding none is compared as
    itself."""
    found = []
    for body in re.findall(
        r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", pem_text, re.S
    ):
        try:
            found.append(base64.b64decode("".join(body.split()), validate=True))
        except binascii.Error:
            pass
    return found or ([pem_text.strip().encode()] if pem_text.strip() else [])


def key_id(der):
    """AXIAM's `kid` of a public key: the first 64 bits of SHA-256 over the raw
    key at the end of its DER. That is 32 bytes for Ed25519, and the 97 bytes of
    the uncompressed point for P-384, whose DER has 120."""
    raw = der[-97:] if len(der) == 120 else der[-32:]
    return hashlib.sha256(raw).hexdigest()[:16]


def check_supplied_pair(existing_fields, supplied):
    """Refuse a supplied pair that must not become the signing key."""
    if not all(supplied.values()):
        raise SeedAbort(
            "Only one half of the JWT key pair was supplied. Set both "
            "JWT_PRIVATE_KEY_PEM and JWT_PUBLIC_KEY_PEM, or neither. Nothing "
            "has been written."
        )
    retired = set(public_keys(existing_fields.get("jwt_previous_public_keys_pem") or ""))
    for der in public_keys(supplied["jwt_public_key_pem"]):
        if der in retired:
            raise SeedAbort(
                f"The supplied JWT key (key id {key_id(der)}) is listed in "
                "jwt_previous_public_keys_pem: it is the key being retired, and "
                "writing it would make it the signing key again. The files it "
                "was read from are stale (docker/.secrets/jwt_ed25519.pem and "
                ".pub.pem on the Compose stack): replace them with the current "
                "pair. Nothing has been written."
            )


def build(existing_fields, env, keygen=generate_ed25519_keypair, audit_keygen=generate_p384_key):
    """Return `(fields, minted_names)`.

    `existing_fields` is the `data.data` object of a KV v2 read, or `{}`.
    `env` supplies `JWT_PRIVATE_KEY_PEM` / `JWT_PUBLIC_KEY_PEM` when the caller
    has them on disk. The generators are injectable for the tests.
    """
    # Everything that was read is written back; the rules below only fill in
    # what is missing, apart from a JWT pair the caller supplies.
    out, minted = dict(existing_fields), []

    for name in KEY_NAMES:
        if not out.get(name):
            out[name] = secrets.token_hex(32)
            minted.append(name)

    if not out.get("auth_pepper"):
        # URL-safe rather than hex: it is free text, so there is no reason to
        # constrain it to an even number of hex nibbles.
        out["auth_pepper"] = secrets.token_urlsafe(48)
        minted.append("auth_pepper")

    if not out.get("audit_signing_key_pem"):
        out["audit_signing_key_pem"] = audit_keygen()
        minted.append("audit_signing_key_pem")

    # The JWT keypair, in precedence order: an explicitly supplied pair wins,
    # then whatever Vault already holds, and only a genuinely empty slot is
    # minted.
    supplied = {name: env.get(name.upper()) for name in PEM_NAMES}
    if any(supplied.values()):
        # A caller that explicitly hands us a keypair wins: this is how
        # `just prod-up` moves the JWT keys it generated on disk into Vault.
        # Overwriting is intended here and nowhere else.
        check_supplied_pair(existing_fields, supplied)
        for name in PEM_NAMES:
            if not out.get(name):
                minted.append(name)
            out[name] = supplied[name]
    elif not all(out.get(name) for name in PEM_NAMES):
        # Neither supplied nor present: mint one. Both halves are replaced
        # together — a private key from one pair beside a public key from
        # another verifies nothing, and half a pair in Vault is a worse state
        # than none, because it looks configured.
        private, public = keygen()
        out["jwt_private_key_pem"] = private
        out["jwt_public_key_pem"] = public
        minted.extend(PEM_NAMES)

    # Datastore and broker credentials. Never minted — see CREDENTIAL_NAMES.
    # An existing value always wins over a supplied one: T-231's rule is that
    # the seeder never overwrites a credential an operator rotated, and a
    # rotated datastore password is exactly the case where a stale environment
    # variable would silently undo the rotation.
    for name in CREDENTIAL_NAMES:
        if not out.get(name) and env.get(CREDENTIAL_ENV[name]):
            out[name] = env[CREDENTIAL_ENV[name]]
            minted.append(name)

    return out, minted


class SeedAbort(Exception):
    """The read cannot be trusted, so nothing may be written.

    Raised instead of falling back to an empty view of the Vault. Every
    instance of this is a case where minting would be indistinguishable from
    seeding a fresh deployment, and would silently rotate keys under a live
    datastore.
    """


def interpret_read(http_status, body_text):
    """Turn a KV v2 read into `(existing_fields, cas_version)`.

    `http_status` is the numeric status of `GET <mount>/data/<path>`; `0` is
    the conventional "the request never got an answer" (curl's `%{http_code}`
    for a connection or TLS failure).

    Only two statuses are a statement about the *contents* of the path:

    - **200** — the path holds data. The fields are preserved and the write is
      pinned to the version that was read.
    - **404** — there is nothing to read. For a path that never existed there is
      no metadata and the write is pinned to version 0 ("create only"). Metadata
      with a version means the latest one was deleted (`vault kv delete`): the
      keys are still there, so this is refused.

    Everything else — 403 from a revoked or under-scoped token, 503 from a
    sealed Vault, 500 from a node that has been unsealed but has not yet become
    active, 0 from a TLS failure — says nothing about the contents, and is
    raised as [`SeedAbort`].
    """
    if http_status not in (200, 404):
        raise SeedAbort(
            f"Vault answered HTTP {http_status or '(no response)'} to the read of "
            "the existing secret. That is not a statement that the path is "
            "empty, so seeding would mint a fresh set of keys over whatever is "
            "actually there — refusing.\n"
            "  503 = sealed, 500 = unsealed but not yet the active node, "
            "403 = the token is revoked or lacks read on this path, "
            "(no response) = the address or the CA bundle is wrong."
        )

    try:
        body = json.loads(body_text or "{}")
    except json.JSONDecodeError as exc:
        raise SeedAbort(
            f"Vault's reply to the read was not JSON ({exc}). Refusing to treat "
            "an unreadable answer as an empty Vault."
        ) from exc

    data = body.get("data") or {}
    metadata = data.get("metadata") or {}
    version = metadata.get("version")

    if http_status == 404:
        if isinstance(version, int) and version > 0:
            raise SeedAbort(
                f"The latest version ({version}) of the secret was deleted or destroyed. "
                "Seeding would mint new keys while the data sealed with the old ones "
                "is still stored. Restore it (`vault kv undelete -versions="
                f"{version} <mount>/<path>`, or roll back to an earlier version), or, "
                "only for a deployment with no data to keep, remove it for good with "
                "`vault kv metadata delete <mount>/<path>`. Nothing has been written."
            )
        return {}, 0

    fields = data.get("data")
    if not isinstance(fields, dict):
        raise SeedAbort(
            "Vault answered 200 but the reply carried no `data.data` object. "
            "Refusing to treat a shape we do not recognise as an empty Vault."
        )
    if not isinstance(version, int):
        raise SeedAbort(
            "Vault answered 200 but the reply carried no `data.metadata.version`. "
            "Without it the write cannot be pinned to the version that was read, "
            "and an unpinned write is how secrets get overwritten."
        )
    return fields, version


def assert_preserved(existing_fields, out, overwritable=()):
    """Fail loudly if `build()` replaced or dropped a value that was there.

    Belt and braces over the property the unit tests already assert: it costs
    nothing, and it runs on the operator's machine rather than in CI, which is
    where an accident would actually be paid for. `overwritable` names the
    fields whose replacement the caller has decided is intended — only ever the
    JWT pair, and only in the two cases `main` documents. No field may be
    dropped, those included.
    """
    clobbered = [
        name
        for name, value in existing_fields.items()
        if value and (name not in out or (name not in overwritable and out[name] != value))
    ]
    if clobbered:
        raise SeedAbort(
            "Refusing to write: the payload would replace or drop secrets that "
            "already exist in Vault — " + ", ".join(sorted(clobbered)) + ". This is a bug "
            "in the seeder, not an operator error; nothing has been written."
        )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the KV v2 payload that seeds AXIAM's secrets.",
    )
    parser.add_argument(
        "--http-status",
        type=int,
        required=True,
        help="numeric status of the GET that produced BODY (0 = no response)",
    )
    args = parser.parse_args(argv)

    # The reply holds every secret, so it arrives on stdin: an argument is
    # readable by every user of the host in /proc/<pid>/cmdline.
    try:
        fields, cas = interpret_read(args.http_status, sys.stdin.read())
        out, minted = build(fields, os.environ)
    except SeedAbort as exc:
        sys.stderr.write(f"✗ {exc}\n")
        return 1

    # The JWT pair has two documented, intended replacement paths — a keypair
    # supplied by the caller (how `just prod-up` moves the one it generated on
    # disk into Vault), and a stored pair that is only half there, which is
    # replaced wholesale because a private key from one pair beside a public key
    # from another verifies nothing. Everything else — the eight keys and the
    # pepper — has no such path, and a payload that would replace one is a bug
    # in this file rather than an operator error.
    supplied = any(os.environ.get(name.upper()) for name in PEM_NAMES)
    stored_pair_complete = all(fields.get(name) for name in PEM_NAMES)
    overwritable = PEM_NAMES if (supplied or not stored_pair_complete) else ()

    try:
        assert_preserved(fields, out, overwritable=overwritable)
    except SeedAbort as exc:
        sys.stderr.write(f"✗ {exc}\n")
        return 1

    if supplied and stored_pair_complete:
        old, new = (
            ", ".join(map(key_id, public_keys(source["jwt_public_key_pem"])))
            for source in (fields, out)
        )
        if old != new:
            sys.stderr.write(
                f"→ The supplied JWT pair replaces the stored one: key {old} -> {new}\n"
            )

    # `cas` makes the write conditional on the version that was read: 0 creates
    # the path and fails if it exists, N updates it and fails if anything wrote
    # in between. A read this script trusted can still be stale by the time the
    # write lands, and a blind overwrite of ten secrets is not something to
    # leave to timing.
    # Nothing to add: no payload, and so no new version.
    if out != fields:
        print(json.dumps({"options": {"cas": cas}, "data": out}))
    sys.stderr.write(
        "→ Minting: " + ", ".join(minted) + "\n"
        if minted
        else "→ All secrets already present; nothing minted\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
