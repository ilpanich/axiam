#!/usr/bin/env python3
"""Tests for the Vault seeding payload builder.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from vault_seed_payload import (
    CREDENTIAL_ENV,
    CREDENTIAL_NAMES,
    KEY_NAMES,
    PEM_NAMES,
    SeedAbort,
    assert_preserved,
    build,
    generate_ed25519_keypair,
    interpret_read,
    main,
)


class PreservesExistingSecrets(unittest.TestCase):
    """The property that makes re-running the seeder safe."""

    def test_an_existing_key_is_never_regenerated(self):
        # Regenerating opaque_setup_key would require a password reset for
        # every user in every tenant.
        existing = {name: f"existing-{name}" for name in KEY_NAMES}
        out, minted = build(existing, {}, keygen=lambda: ("p", "u"))
        for name in KEY_NAMES:
            self.assertEqual(out[name], f"existing-{name}")
        self.assertNotIn("opaque_setup_key", minted)

    def test_an_existing_pepper_is_never_regenerated(self):
        # Regenerating it invalidates every stored password hash.
        out, minted = build({"auth_pepper": "keep-me"}, {}, keygen=lambda: ("p", "u"))
        self.assertEqual(out["auth_pepper"], "keep-me")
        self.assertNotIn("auth_pepper", minted)

    def test_the_previous_pepper_survives_and_is_never_minted(self):
        # The KV write replaces the whole secret: a re-seed in the middle of a
        # rotation would lock out everyone not rewritten yet.
        existing = {"auth_pepper": "new", "auth_pepper_previous": "old"}
        out, minted = build(existing, {}, keygen=lambda: ("p", "u"))
        self.assertEqual(out["auth_pepper_previous"], "old")
        self.assertNotIn("auth_pepper_previous", minted)
        fresh, _ = build({}, {}, keygen=lambda: ("p", "u"))
        self.assertNotIn("auth_pepper_previous", fresh)

    def test_the_jwt_rollover_keys_survive_and_are_never_minted(self):
        # A re-seed during a signing-key rollover would otherwise drop the
        # public keys that tokens of the other pair still verify under.
        names = (
            "jwt_second_private_key_pem",
            "jwt_second_public_key_pem",
            "jwt_next_public_keys_pem",
            "jwt_previous_public_keys_pem",
        )
        existing = {name: f"existing-{name}" for name in names}
        # Nothing in the environment may stand in for them.
        env = {name.upper(): "from-env" for name in names}
        out, minted = build(existing, env, keygen=lambda: ("p", "u"))
        for name in names:
            self.assertEqual(out[name], f"existing-{name}")
            self.assertNotIn(name, minted)
        fresh, _ = build({}, env, keygen=lambda: ("p", "u"))
        for name in names:
            self.assertNotIn(name, fresh)

    def test_the_previous_encryption_keys_survive_and_are_never_minted(self):
        # A re-seed in the middle of a key change would otherwise drop the key
        # that rows not yet re-encrypted are still sealed with.
        names = tuple(
            f"{name}_previous"
            for name in (
                "mfa_encryption_key",
                "federation_encryption_key",
                "email_encryption_key",
                "directory_encryption_key",
                "pki_encryption_key",
                "opaque_setup_key",
                "opaque_session_key",
            )
        )
        existing = {name: f"existing-{name}" for name in names}
        env = {name.upper(): "from-env" for name in names}
        out, minted = build(existing, env, keygen=lambda: ("p", "u"))
        for name in names:
            self.assertEqual(out[name], f"existing-{name}")
            self.assertNotIn(name, minted)
        fresh, _ = build({}, env, keygen=lambda: ("p", "u"))
        for name in names:
            self.assertNotIn(name, fresh)

    def test_seeding_twice_is_a_no_op(self):
        first, _ = build({}, {}, keygen=lambda: ("p", "u"))
        second, minted = build(first, {}, keygen=lambda: ("p", "u"))
        self.assertEqual(first, second)
        self.assertEqual(minted, [])

    def test_only_the_missing_key_is_minted(self):
        existing = {name: "v" for name in KEY_NAMES if name != "pki_encryption_key"}
        existing["auth_pepper"] = "v"
        existing["jwt_private_key_pem"] = "v"
        existing["jwt_public_key_pem"] = "v"
        existing["audit_signing_key_pem"] = "v"
        _, minted = build(existing, {}, keygen=lambda: ("p", "u"))
        self.assertEqual(minted, ["pki_encryption_key"])


def server_secret_names():
    """Every name the server reads, taken from its own lists in secrets.rs, so
    that a secret added there is covered here without anyone remembering to."""
    source = (Path(__file__).parent.parent / "crates/axiam-core/src/secrets.rs").read_text()
    constants = dict(re.findall(r'pub const (\w+): &str = "(\w+)";', source))
    names = []
    for list_name in ("ALL_KEYS", "ALL_SECRETS"):
        body = re.search(rf"pub const {list_name}: &\[&str\] = &\[(.*?)\];", source, re.S)
        names += [constants[c] for c in re.findall(r"\b[A-Z][A-Z0-9_]+\b", body.group(1))]
    return names


class ARewriteLosesNothing(unittest.TestCase):
    """The KV write replaces the whole secret, so a field left out is deleted."""

    def test_every_secret_the_server_reads_survives(self):
        names = server_secret_names()
        self.assertIn("saml_pairwise_key", names)
        self.assertIn("jwt_private_key_pem", names)
        existing = {name: f"existing-{name}" for name in names}
        out, minted = build(existing, {}, keygen=lambda: ("p", "u"))
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(out.get(name), existing[name])
        self.assertEqual(minted, [])

    def test_a_field_the_seeder_does_not_know_survives(self):
        existing = {"added_by_a_later_release": "a", "an_operators_own": "b"}
        out, minted = build(existing, {}, keygen=lambda: ("p", "u"))
        for name, value in existing.items():
            self.assertEqual(out.get(name), value)
            self.assertNotIn(name, minted)

    def test_a_payload_that_drops_a_field_is_refused(self):
        with self.assertRaises(SeedAbort) as caught:
            assert_preserved({"saml_pairwise_key": "x"}, {})
        self.assertIn("saml_pairwise_key", str(caught.exception))

    def test_dropping_a_field_that_may_be_replaced_is_refused_too(self):
        with self.assertRaises(SeedAbort):
            assert_preserved(
                {"jwt_public_key_pem": "x"}, {}, overwritable=("jwt_public_key_pem",)
            )


class MintsWhatIsAbsent(unittest.TestCase):
    def test_every_key_is_minted_on_an_empty_vault(self):
        out, minted = build({}, {})
        for name in KEY_NAMES:
            self.assertIn(name, out)
            self.assertIn(name, minted)

    def test_the_audit_signing_key_is_a_p384_key(self):
        # An Ed25519 key would be refused at the server's start.
        out, minted = build({}, {})
        self.assertIn("audit_signing_key_pem", minted)
        shown = subprocess.run(
            ["openssl", "pkey", "-noout", "-text"],
            input=out["audit_signing_key_pem"].encode(),
            capture_output=True,
            check=True,
        ).stdout.decode()
        self.assertIn("384", shown)

    def test_keys_are_32_bytes_of_hex(self):
        # The server refuses anything else, and it should fail here rather than
        # at the operator's next startup.
        out, _ = build({}, {})
        for name in KEY_NAMES:
            self.assertEqual(len(out[name]), 64, name)
            int(out[name], 16)  # raises if it is not hex

    def test_each_key_is_distinct(self):
        # A loop bug that reused one value would be invisible in the output and
        # would collapse several independent blast radii into one.
        out, _ = build({}, {})
        values = [out[name] for name in KEY_NAMES]
        self.assertEqual(len(set(values)), len(values))

    def test_two_runs_against_an_empty_vault_differ(self):
        # i.e. it is actually random, not seeded.
        self.assertNotEqual(build({}, {})[0], build({}, {})[0])


class JwtKeysComeFromTheCaller(unittest.TestCase):
    """Precedence when the caller supplies a keypair.

    The "absent everywhere" case used to mean "leave it out of the payload".
    It now means "mint one" — see `MintsTheJwtKeypair` — because leaving it out
    produced a Vault that looked seeded and a server that would not start.
    """

    KEYGEN = staticmethod(lambda: ("MINTED-PRIV", "MINTED-PUB"))

    def test_supplied_keys_are_stored(self):
        env = {"JWT_PRIVATE_KEY_PEM": "PRIV", "JWT_PUBLIC_KEY_PEM": "PUB"}
        out, minted = build({}, env, keygen=self.KEYGEN)
        self.assertEqual(out["jwt_private_key_pem"], "PRIV")
        self.assertEqual(out["jwt_public_key_pem"], "PUB")
        self.assertIn("jwt_private_key_pem", minted)

    def test_supplied_keys_override_stored_ones(self):
        # This is how `just prod-up` moves an on-disk keypair into Vault. It is
        # the one intended overwrite in the whole builder.
        env = {"JWT_PRIVATE_KEY_PEM": "NEW", "JWT_PUBLIC_KEY_PEM": "NEW-PUB"}
        out, _ = build({"jwt_private_key_pem": "OLD"}, env, keygen=self.KEYGEN)
        self.assertEqual(out["jwt_private_key_pem"], "NEW")

    def test_a_complete_stored_pair_survives_when_the_caller_has_none(self):
        existing = {"jwt_private_key_pem": "KEEP", "jwt_public_key_pem": "KEEP-PUB"}
        out, minted = build(existing, {}, keygen=self.KEYGEN)
        self.assertEqual(out["jwt_private_key_pem"], "KEEP")
        self.assertNotIn("jwt_private_key_pem", minted)

    def test_absent_everywhere_now_mints_rather_than_omitting(self):
        # The old behaviour omitted the field. That wrote a Vault which
        # `vault-status` reported as seeded and which the server then refused
        # to start against, complaining about PEM parsing rather than about a
        # secret nobody had set.
        out, minted = build({}, {}, keygen=self.KEYGEN)
        self.assertEqual(out["jwt_private_key_pem"], "MINTED-PRIV")
        self.assertIn("jwt_private_key_pem", minted)

    def test_an_empty_env_value_is_not_treated_as_supplied(self):
        existing = {"jwt_private_key_pem": "KEEP", "jwt_public_key_pem": "KEEP-PUB"}
        out, _ = build(existing, {"JWT_PRIVATE_KEY_PEM": ""}, keygen=self.KEYGEN)
        self.assertEqual(out["jwt_private_key_pem"], "KEEP")


def key_id(public_pem):
    """AXIAM's `kid`: 64 bits of SHA-256 over the raw Ed25519 key."""
    body = "".join(public_pem.strip().splitlines()[1:-1])
    return hashlib.sha256(base64.b64decode(body)[-32:]).hexdigest()[:16]


def supplied(pair):
    return {"JWT_PRIVATE_KEY_PEM": pair[0], "JWT_PUBLIC_KEY_PEM": pair[1]}


def stored(pair, **more):
    return {"jwt_private_key_pem": pair[0], "jwt_public_key_pem": pair[1], **more}


class AStaleSuppliedPairIsRefused(unittest.TestCase):
    """`just prod-up` supplies whatever pair is on disk. After a rollover, a
    stale file must not make the old key the signing key again."""

    @classmethod
    def setUpClass(cls):
        cls.old = generate_ed25519_keypair()
        cls.new = generate_ed25519_keypair()
        cls.other = generate_ed25519_keypair()

    def test_a_supplied_key_listed_as_previous_aborts(self):
        existing = stored(self.new, jwt_previous_public_keys_pem=self.old[1])
        with self.assertRaises(SeedAbort) as caught:
            build(existing, supplied(self.old))
        self.assertIn(key_id(self.old[1]), str(caught.exception))

    def test_keys_are_compared_rather_than_text(self):
        # Another line ending, another line length, and second in a list.
        head, *lines, tail = self.old[1].strip().splitlines()
        body = "".join(lines)
        rewrapped = "\r\n".join([head, body[:20], body[20:], tail])
        existing = stored(
            self.new, jwt_previous_public_keys_pem=self.other[1] + rewrapped
        )
        with self.assertRaises(SeedAbort):
            build(existing, supplied(self.old))

    def test_half_a_supplied_pair_aborts(self):
        for name in ("JWT_PRIVATE_KEY_PEM", "JWT_PUBLIC_KEY_PEM"):
            with self.subTest(name=name), self.assertRaises(SeedAbort):
                build(stored(self.new), {name: supplied(self.old)[name]})

    def test_a_current_pair_is_accepted_during_a_rollover(self):
        existing = stored(self.new, jwt_previous_public_keys_pem=self.old[1])
        out, _ = build(existing, supplied(self.new))
        self.assertEqual(out["jwt_public_key_pem"], self.new[1])

    def _main(self, fields, env):
        body = json.dumps({"data": {"data": fields, "metadata": {"version": 2}}})
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch("sys.stdin", io.StringIO(body)):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["--http-status", "200"])
        return code, out.getvalue(), err.getvalue()

    def test_a_refusal_emits_no_payload(self):
        existing = stored(self.new, jwt_previous_public_keys_pem=self.old[1])
        code, stdout, _ = self._main(existing, supplied(self.old))
        self.assertEqual((code, stdout), (1, ""))

    def test_a_replacement_names_both_key_ids(self):
        code, _, stderr = self._main(stored(self.old), supplied(self.new))
        self.assertEqual(code, 0)
        self.assertIn(f"{key_id(self.old[1])} -> {key_id(self.new[1])}", stderr)

    def test_the_stored_pair_supplied_again_reports_no_replacement(self):
        code, _, stderr = self._main(stored(self.new), supplied(self.new))
        self.assertEqual(code, 0)
        self.assertNotIn("->", stderr)


class MintsTheJwtKeypair(unittest.TestCase):
    """The gap that made a fresh Vault unusable without `just prod-up`."""

    def keygen(self):
        self.generated = getattr(self, "generated", 0) + 1
        return ("PRIV-PEM", "PUB-PEM")

    def test_an_empty_vault_gets_a_freshly_minted_keypair(self):
        # Before this, a fresh Vault came up with no signing key at all unless
        # the caller happened to export one, and the server failed to start
        # with an error about PEM parsing rather than about a missing secret.
        out, minted = build({}, {}, keygen=self.keygen)
        self.assertEqual(out["jwt_private_key_pem"], "PRIV-PEM")
        self.assertEqual(out["jwt_public_key_pem"], "PUB-PEM")
        self.assertIn("jwt_private_key_pem", minted)
        self.assertIn("jwt_public_key_pem", minted)

    def test_an_existing_keypair_is_never_regenerated(self):
        # Regenerating it invalidates every token AXIAM has issued.
        existing = {"jwt_private_key_pem": "keep-priv", "jwt_public_key_pem": "keep-pub"}
        out, minted = build(existing, {}, keygen=self.keygen)
        self.assertEqual(out["jwt_private_key_pem"], "keep-priv")
        self.assertEqual(out["jwt_public_key_pem"], "keep-pub")
        self.assertNotIn("jwt_private_key_pem", minted)
        self.assertEqual(getattr(self, "generated", 0), 0)

    def test_a_supplied_keypair_still_wins(self):
        # `just prod-up` moves a keypair it generated on disk into Vault.
        env = {"JWT_PRIVATE_KEY_PEM": "from-disk", "JWT_PUBLIC_KEY_PEM": "from-disk-pub"}
        out, _ = build({}, env, keygen=self.keygen)
        self.assertEqual(out["jwt_private_key_pem"], "from-disk")
        self.assertEqual(getattr(self, "generated", 0), 0)

    def test_a_supplied_keypair_overrides_an_existing_one(self):
        existing = {"jwt_private_key_pem": "old", "jwt_public_key_pem": "old-pub"}
        env = {"JWT_PRIVATE_KEY_PEM": "new", "JWT_PUBLIC_KEY_PEM": "new-pub"}
        out, _ = build(existing, env, keygen=self.keygen)
        self.assertEqual(out["jwt_private_key_pem"], "new")

    def test_half_a_pair_in_vault_is_replaced_wholesale(self):
        # A private key from one pair beside a public key from another verifies
        # nothing. Half a pair is worse than none, because it looks configured.
        out, minted = build({"jwt_private_key_pem": "lonely"}, {}, keygen=self.keygen)
        self.assertEqual(out["jwt_private_key_pem"], "PRIV-PEM")
        self.assertEqual(out["jwt_public_key_pem"], "PUB-PEM")
        self.assertEqual(sorted(n for n in minted if n in PEM_NAMES), sorted(PEM_NAMES))

    def test_seeding_twice_still_mints_nothing_the_second_time(self):
        first, _ = build({}, {}, keygen=self.keygen)
        second, minted = build(first, {}, keygen=self.keygen)
        self.assertEqual(first, second)
        self.assertEqual(minted, [])


class CoversEverySecretTheServerReads(unittest.TestCase):
    """The seeder and `axiam_core::secrets` must not drift apart."""

    def test_the_amqp_signing_key_is_seeded(self):
        # Mandatory in a release build — there is no unsigned AMQP path — and
        # it was the one secret with no provider route at all.
        self.assertIn("amqp_signing_key", KEY_NAMES)
        out, _ = build({}, {}, keygen=lambda: ("p", "u"))
        self.assertEqual(len(out["amqp_signing_key"]), 64)

    def test_every_key_is_256_bits_of_hex(self):
        out, _ = build({}, {}, keygen=lambda: ("p", "u"))
        for name in KEY_NAMES:
            with self.subTest(name=name):
                self.assertEqual(len(out[name]), 64)
                bytes.fromhex(out[name])

    def test_two_runs_never_produce_the_same_key(self):
        # A seeder that produced a deterministic key would be catastrophic and
        # would look exactly like a working one.
        a, _ = build({}, {}, keygen=lambda: ("p", "u"))
        b, _ = build({}, {}, keygen=lambda: ("p", "u"))
        for name in KEY_NAMES:
            with self.subTest(name=name):
                self.assertNotEqual(a[name], b[name])
        self.assertNotEqual(a["auth_pepper"], b["auth_pepper"])


class ARefusedReadIsNeverAnEmptyVault(unittest.TestCase):
    """The regression that cost a live deployment every one of its keys.

    `build()` cannot tell "the Vault is empty" from "the read failed" — both
    arrive as `{}` — so the distinction has to be made before it is called. It
    used to be made by `curl --fail || echo '{}'`, which is to say not at all:
    a Vault that answered 500 because it had been unsealed a moment earlier and
    had not yet taken leadership produced a full set of freshly minted keys, a
    successful write over the real ones, and a `→ Seeded` on the way out. The
    only symptom was every login answering, from then on,

        Cryptography error: AES-GCM decrypt: aead::Error
    """

    OK_BODY = json.dumps(
        {"data": {"data": {"opaque_setup_key": "keep"}, "metadata": {"version": 7}}}
    )

    def test_a_populated_read_is_preserved_and_pinned_to_its_version(self):
        fields, cas = interpret_read(200, self.OK_BODY)
        self.assertEqual(fields, {"opaque_setup_key": "keep"})
        self.assertEqual(cas, 7)

    def test_a_standby_node_aborts_rather_than_minting(self):
        # HTTP 500 "local node not active but active cluster node not found" —
        # what Raft-backed Vault answers between `sys/unseal` returning and the
        # node winning leadership, which is exactly where `just prod-up` used
        # to seed.
        with self.assertRaises(SeedAbort):
            interpret_read(500, '{"errors":["local node not active"]}')

    def test_a_sealed_vault_aborts_rather_than_minting(self):
        with self.assertRaises(SeedAbort):
            interpret_read(503, '{"errors":["Vault is sealed"]}')

    def test_a_revoked_or_underscoped_token_aborts_rather_than_minting(self):
        # A token with write but not read on the path is the deterministic
        # version of this bug: the read fails, the write succeeds.
        with self.assertRaises(SeedAbort):
            interpret_read(403, '{"errors":["permission denied"]}')

    def test_no_answer_at_all_aborts_rather_than_minting(self):
        # curl reports `000` for a connection refused or a TLS trust failure.
        with self.assertRaises(SeedAbort):
            interpret_read(0, "")

    def test_a_body_that_is_not_json_aborts(self):
        with self.assertRaises(SeedAbort):
            interpret_read(200, "<html>proxy error</html>")

    def test_a_200_without_a_data_object_aborts(self):
        with self.assertRaises(SeedAbort):
            interpret_read(200, '{"data":{"metadata":{"version":1}}}')

    def test_a_200_without_a_version_aborts(self):
        # Without it the write cannot be pinned, and an unpinned write is how
        # secrets get overwritten.
        with self.assertRaises(SeedAbort):
            interpret_read(200, '{"data":{"data":{},"metadata":{}}}')

    def test_the_abort_message_names_the_status(self):
        with self.assertRaises(SeedAbort) as caught:
            interpret_read(503, "{}")
        self.assertIn("503", str(caught.exception))


class AFourOhFourIsAPositiveStatement(unittest.TestCase):
    """404 is the one failure status that *is* about the contents."""

    def test_a_path_that_never_existed_is_created_with_cas_zero(self):
        fields, cas = interpret_read(404, '{"errors":[]}')
        self.assertEqual(fields, {})
        # cas 0 means "create, and fail if anything is already there".
        self.assertEqual(cas, 0)

    def test_a_deleted_latest_version_is_not_an_empty_vault(self):
        # `vault kv delete` leaves the keys recoverable; minting here would
        # replace every one of them under a datastore that still needs them.
        body = json.dumps(
            {"data": {"data": None, "metadata": {"version": 4, "deletion_time": "now"}}}
        )
        with self.assertRaises(SeedAbort) as caught:
            interpret_read(404, body)
        self.assertIn("undelete", str(caught.exception))

    def test_an_empty_body_is_tolerated(self):
        self.assertEqual(interpret_read(404, ""), ({}, 0))


class TheWriteIsPinnedToTheReadThroughMain(unittest.TestCase):
    """`main()` is what `vault-seed.sh` actually calls."""

    def _run(self, status, body, env=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env or {}, clear=False), mock.patch(
            "sys.stdin", io.StringIO(body)
        ):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["--http-status", str(status)])
        return code, out.getvalue(), err.getvalue()

    def test_a_good_read_emits_a_cas_pinned_payload(self):
        body = json.dumps(
            {"data": {"data": {"opaque_setup_key": "keep"}, "metadata": {"version": 3}}}
        )
        code, stdout, _ = self._run(200, body)
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["options"]["cas"], 3)
        self.assertEqual(payload["data"]["opaque_setup_key"], "keep")

    def test_a_complete_vault_emits_no_payload(self):
        # KV v2 keeps every version written, so a write that changes nothing
        # still pushes an older one out.
        fields, _ = build({}, {}, keygen=lambda: ("p", "u"), audit_keygen=lambda: "a")
        body = json.dumps({"data": {"data": fields, "metadata": {"version": 3}}})
        code, stdout, stderr = self._run(
            200, body, env={"JWT_PRIVATE_KEY_PEM": "", "JWT_PUBLIC_KEY_PEM": ""}
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout.strip(), "")

    def test_a_refused_read_exits_non_zero_and_emits_no_payload(self):
        # `vault-seed.sh` runs under `set -e`, so a non-zero exit here is what
        # stops the write from happening at all.
        code, stdout, stderr = self._run(503, '{"errors":["Vault is sealed"]}')
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("503", stderr)

    def test_replacing_half_a_stored_jwt_pair_is_still_allowed(self):
        # `build()` replaces an incomplete pair wholesale on purpose, so the
        # clobber guard must not mistake it for the accident it exists to catch.
        body = json.dumps(
            {
                "data": {
                    "data": {"opaque_setup_key": "keep", "jwt_private_key_pem": "lonely"},
                    "metadata": {"version": 1},
                }
            }
        )
        code, stdout, _ = self._run(200, body)
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertNotEqual(payload["data"]["jwt_private_key_pem"], "lonely")
        self.assertEqual(payload["data"]["opaque_setup_key"], "keep")

    def test_a_complete_stored_jwt_pair_is_protected_when_none_is_supplied(self):
        # Nothing should replace it, and the guard is armed in case something
        # one day tries to.
        body = json.dumps(
            {
                "data": {
                    "data": {
                        "jwt_private_key_pem": "keep-priv",
                        "jwt_public_key_pem": "keep-pub",
                    },
                    "metadata": {"version": 1},
                }
            }
        )
        code, stdout, _ = self._run(200, body, env={"JWT_PRIVATE_KEY_PEM": "", "JWT_PUBLIC_KEY_PEM": ""})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["data"]["jwt_private_key_pem"], "keep-priv")


class NothingAlreadyThereIsEverReplaced(unittest.TestCase):
    """Belt and braces over `build()`, checked on the operator's machine."""

    def test_an_untouched_payload_passes(self):
        existing = {"opaque_setup_key": "keep"}
        assert_preserved(existing, {"opaque_setup_key": "keep", "mfa_encryption_key": "new"})

    def test_a_replaced_secret_is_refused(self):
        with self.assertRaises(SeedAbort) as caught:
            assert_preserved({"opaque_setup_key": "keep"}, {"opaque_setup_key": "clobbered"})
        self.assertIn("opaque_setup_key", str(caught.exception))

    def test_a_deliberately_supplied_jwt_key_is_allowed_through(self):
        # The one intended overwrite: `just prod-up` moving an on-disk keypair
        # into Vault.
        assert_preserved(
            {"jwt_private_key_pem": "old"},
            {"jwt_private_key_pem": "from-disk"},
            overwritable=("jwt_private_key_pem",),
        )


class DatastoreAndBrokerCredentials(unittest.TestCase):
    """T-132's follow-up (R-5): the three credentials the seeder carries but
    never invents."""

    def _keygen(self):
        return ("PRIVATE", "PUBLIC")

    def test_a_credential_is_never_minted(self):
        """A key is meaningful only to AXIAM, so minting one into an empty slot
        is the point of seeding. A datastore password has to match what the
        datastore was configured with; inventing one produces a Vault that
        looks configured and a server that cannot connect."""
        out, minted = build({}, {}, keygen=self._keygen)
        for name in CREDENTIAL_NAMES:
            self.assertNotIn(name, out, f"{name} must not be invented")
            self.assertNotIn(name, minted)

    def test_a_supplied_credential_is_seeded(self):
        env = {var: f"value-for-{name}" for name, var in CREDENTIAL_ENV.items()}
        out, minted = build({}, env, keygen=self._keygen)
        for name in CREDENTIAL_NAMES:
            self.assertEqual(out[name], f"value-for-{name}")
            self.assertIn(name, minted)

    def test_an_existing_credential_is_never_overwritten(self):
        """T-231's rule. The case it protects is an operator who rotated the
        datastore password in Vault while a stale variable is still set in the
        shell that runs the seeder — which would otherwise undo the rotation
        silently, under a live datastore."""
        existing = {name: f"rotated-{name}" for name in CREDENTIAL_NAMES}
        env = {var: "stale-environment-value" for var in CREDENTIAL_ENV.values()}
        out, minted = build(existing, env, keygen=self._keygen)
        for name in CREDENTIAL_NAMES:
            self.assertEqual(out[name], f"rotated-{name}")
            self.assertNotIn(name, minted)

    def test_a_second_run_writes_nothing_new(self):
        """Idempotence over the whole payload, credentials included."""
        env = {var: f"value-for-{name}" for name, var in CREDENTIAL_ENV.items()}
        first, _ = build({}, env, keygen=self._keygen)
        second, minted = build(first, env, keygen=self._keygen)
        self.assertEqual(first, second)
        self.assertEqual(minted, [])

    def test_the_environment_table_matches_the_shipped_variable_names(self):
        """The same table exists in `axiam_core::secrets::env_var_override`.
        If the two disagree, an operator's variable seeds a field the server
        never reads."""
        self.assertEqual(
            CREDENTIAL_ENV,
            {
                "db_username": "AXIAM__DB__USERNAME",
                "db_password": "AXIAM__DB__PASSWORD",
                "amqp_url": "AXIAM__AMQP__URL",
            },
        )


if __name__ == "__main__":
    unittest.main()
