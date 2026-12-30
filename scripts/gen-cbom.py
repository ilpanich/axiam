#!/usr/bin/env python3
"""Write the cryptographic bill of materials (CBOM) of axiam-server.

Why this exists
---------------
The release publishes SBOMs, which say which packages are in the server. They do
not say which algorithms it uses, for what, and which of those are on their way
out. ``crates/axiam-core/src/crypto_policy.rs`` does (CA-05, #1107), and
``scripts/check-crypto-primitives.py`` keeps it true to the source. This script
turns it into CycloneDX 1.6 JSON, the first CycloneDX version with
``cryptographic-asset`` components.

Input: what ``axiam-server --dump-crypto-policy`` prints, and ``Cargo.lock``.

What is where in the document
-----------------------------
* ``metadata.component``: axiam-server and its version.
* One ``cryptographic-asset`` component per algorithm, key-exchange group and TLS
  version. Cipher suites are listed in their TLS version's component. The
  ``axiam:use``, ``axiam:current-in`` and ``axiam:deprecated-in`` properties of a
  component name the uses it belongs to.
* One ``library`` component for each version of each crate the registry names, as
  ``Cargo.lock`` has it, with a purl. ``axiam:use`` says which uses name it.
* The uses, in the document's own ``properties``: ``axiam:use`` lists the ids, and
  ``axiam:use:<id>:<field>`` holds purpose, current, allowed, deprecated,
  parameter, key (the NAME of a secret, never a value), library and owner. A field
  with several values is repeated, in the registry's order (it is the order of
  preference where there is one).

There is no ``dependencies`` graph: the registry names libraries and algorithms
per use, not which library implements which algorithm, so a ``provides`` edge
would be a guess.

The limits
----------
It lists what the registry lists: the server crates. Not the admin UI, the SDKs,
the database, or the TLS that a library sets up for itself. A crate that is in
``Cargo.lock`` in two versions is listed in both, whichever of them a use compiles
against, and whether or not the build's features include it.

The output depends on the input alone: no timestamp, no serial number.

A new algorithm needs a line in ``ALGORITHMS`` below. Without one the run fails,
and ``--self-test`` compares that table with ``crypto_policy.rs``, so CI notices
without building the server.

Usage:
    axiam-server --dump-crypto-policy | scripts/gen-cbom.py -o axiam.cbom.cdx.json
    scripts/gen-cbom.py --policy policy.json --lock Cargo.lock -o axiam.cbom.cdx.json
    scripts/gen-cbom.py --validate axiam.cbom.cdx.json  # needs the jsonschema package
    scripts/gen-cbom.py --self-test

Exit status:
    0 = done
    1 = something cannot be listed (unclassified algorithm, library not in the
        lockfile), the document is not valid CycloneDX 1.6, or the self-test failed
    2 = the script could not run (unreadable input, no jsonschema for --validate)
"""

import argparse
import copy
import json
import os
import re
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
REGISTRY_PATH = os.path.join(REPO_ROOT, "crates/axiam-core/src/crypto_policy.rs")
# The official schemas, vendored: see the README beside them.
SCHEMA_DIR = os.path.join(HERE, "schemas/cyclonedx-1.6")
SERVER = "axiam-server"


class Refused(Exception):
    """Something would be missing from the document, or be wrong in it."""


class CannotRun(Exception):
    """The input cannot be read."""


# ---------------------------------------------------------------------------
# What each algorithm is, in the words of the CycloneDX 1.6 schema
# ---------------------------------------------------------------------------


def _alg(primitive, functions, parameter=None, curve=None, mode=None, padding=None):
    properties = {"primitive": primitive}
    for key, value in (
        ("parameterSetIdentifier", parameter),
        ("curve", curve),
        ("mode", mode),
        ("padding", padding),
    ):
        if value is not None:
            properties[key] = value
    properties["cryptoFunctions"] = functions
    return ("algorithm", properties)


def _hash(bits):
    return _alg("hash", ["digest"], bits)


def _mac(bits):
    return _alg("mac", ["tag", "verify"], bits)


def _kdf(parameter=None):
    return _alg("kdf", ["keyderive"], parameter)


def _sign(curve=None, padding=None):
    return _alg("signature", ["sign", "verify"], curve=curve, padding=padding)


def _agree(curve):
    return _alg("key-agree", ["keygen", "keyderive"], curve=curve)


def _hybrid(parameter, curve):
    return _alg("kem", ["keygen", "encapsulate", "decapsulate"], parameter, curve)


def _cipher(primitive, mode):
    return _alg(primitive, ["encrypt", "decrypt"], "256", mode=mode)


def _tls(version):
    return ("protocol", version)


def _suite(version, *code):
    return ("suite", (version, list(code)))


# By the name `Alg` has in crypto_policy.rs.
ALGORITHMS = {
    "SHA-1": _hash("160"),
    "SHA-256": _hash("256"),
    "HMAC-SHA-1": _mac("160"),
    "HMAC-SHA-256": _mac("256"),
    "HMAC-SHA-512": _mac("512"),
    "HKDF-SHA-256": _kdf("256"),
    "Argon2id": _kdf(),
    "scrypt": _kdf(),
    "AES-256-GCM": _cipher("ae", "gcm"),
    "AES-256-CFB": _cipher("block-cipher", "cfb"),
    "AES-256-CBC with HMAC-SHA-256": _cipher("ae", "cbc"),
    "RSAES-PKCS1-v1_5": _alg("pke", ["encrypt", "decrypt"], padding="pkcs1v15"),
    "Ed25519": _sign(curve="Ed25519"),
    "RSASSA-PKCS1-v1_5 with SHA-1": _sign(padding="pkcs1v15"),
    "RSASSA-PKCS1-v1_5 with SHA-256": _sign(padding="pkcs1v15"),
    "RSASSA-PKCS1-v1_5 with SHA-384": _sign(padding="pkcs1v15"),
    "RSASSA-PKCS1-v1_5 with SHA-512": _sign(padding="pkcs1v15"),
    # The schema has no value for PSS padding.
    "RSASSA-PSS with SHA-256": _sign(padding="other"),
    "RSASSA-PSS with SHA-384": _sign(padding="other"),
    "RSASSA-PSS with SHA-512": _sign(padding="other"),
    "ECDSA with SHA-1": _sign(),
    "ECDSA with SHA-256": _sign(),
    "ECDSA with SHA-384": _sign(),
    "ECDSA with SHA-512": _sign(),
    "ECDSA P-256 with SHA-256": _sign("secp256r1"),
    "ECDSA P-256 with SHA-384": _sign("secp256r1"),
    "ECDSA P-256 with SHA-512": _sign("secp256r1"),
    "ECDSA P-384 with SHA-256": _sign("secp384r1"),
    "ECDSA P-384 with SHA-384": _sign("secp384r1"),
    "ECDSA P-384 with SHA-512": _sign("secp384r1"),
    "ECDSA P-521 with SHA-256": _sign("secp521r1"),
    "ECDSA P-521 with SHA-384": _sign("secp521r1"),
    "ECDSA P-521 with SHA-512": _sign("secp521r1"),
    "OPAQUE-3DH, ristretto255, SHA-512": _agree("ristretto255"),
    "TLS 1.3": _tls("1.3"),
    "TLS 1.2": _tls("1.2"),
    "X25519MLKEM768": _hybrid("768", "x25519"),
    "SecP256r1MLKEM768": _hybrid("768", "secp256r1"),
    "SecP384r1MLKEM1024": _hybrid("1024", "secp384r1"),
    "x25519": _agree("x25519"),
    "secp256r1": _agree("secp256r1"),
    "secp384r1": _agree("secp384r1"),
    # Cipher suites, with their IANA code points.
    "TLS_AES_256_GCM_SHA384": _suite("1.3", "0x13", "0x02"),
    "TLS_AES_128_GCM_SHA256": _suite("1.3", "0x13", "0x01"),
    "TLS_CHACHA20_POLY1305_SHA256": _suite("1.3", "0x13", "0x03"),
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": _suite("1.2", "0xC0", "0x2C"),
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": _suite("1.2", "0xC0", "0x2B"),
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": _suite("1.2", "0xCC", "0xA9"),
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": _suite("1.2", "0xC0", "0x30"),
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": _suite("1.2", "0xC0", "0x2F"),
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": _suite("1.2", "0xCC", "0xA8"),
}

# The fields of a `CryptoUse`. A new one must be given a place in the document.
USE_FIELDS = {
    "id", "purpose", "allowed", "current", "deprecated", "parameters", "keys",
    "libraries", "owner",
}


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------


def lock_versions(lock: dict) -> dict:
    """Package name to its versions in Cargo.lock."""
    versions = {}
    for package in lock.get("package", []):
        versions.setdefault(package["name"], set()).add(package["version"])
    return {name: sorted(found) for name, found in versions.items()}


def _prop(name: str, value) -> dict:
    return {"name": name, "value": str(value)}


def check_uses(uses) -> list:
    """The uses, sorted by id, or a refusal naming what cannot be listed."""
    if not isinstance(uses, list) or not uses:
        raise CannotRun("the policy is not a list of uses")
    for use in uses:
        if not isinstance(use, dict) or set(use) != USE_FIELDS:
            raise Refused(
                "a use does not have exactly the fields this script writes: "
                f"{sorted(use) if isinstance(use, dict) else use!r}"
            )
    unknown = sorted(
        {
            name
            for use in uses
            for name in [*use["allowed"], use["current"], *(d["alg"] for d in use["deprecated"])]
            if name not in ALGORITHMS
        }
    )
    if unknown:
        raise Refused(
            "no classification for the algorithm(s) "
            + ", ".join(repr(n) for n in unknown)
            + " (add them to ALGORITHMS in scripts/gen-cbom.py)"
        )
    ids = [use["id"] for use in uses]
    if len(ids) != len(set(ids)):
        raise Refused("two uses have the same id")
    return sorted(uses, key=lambda use: use["id"])


def use_properties(uses: list) -> list:
    out = [_prop("axiam:use", use["id"]) for use in uses]
    for use in uses:
        fields = [
            ("purpose", [use["purpose"]]),
            ("current", [use["current"]]),
            ("allowed", use["allowed"]),
            ("deprecated", [f"{d['alg']}: {d['reason']}" for d in use["deprecated"]]),
            ("parameter", [f"{name}={value}" for name, value in use["parameters"]]),
            ("key", use["keys"]),
            ("library", use["libraries"]),
            ("owner", use["owner"]),
        ]
        out += [
            _prop(f"axiam:use:{use['id']}:{field}", value)
            for field, values in fields
            for value in values
        ]
    return out


def _uses_of(name: str, uses: list) -> list:
    """The properties that tie the component of one algorithm to its uses."""
    return (
        [_prop("axiam:use", u["id"]) for u in uses if name in u["allowed"]]
        + [_prop("axiam:current-in", u["id"]) for u in uses if u["current"] == name]
        + [
            _prop("axiam:deprecated-in", u["id"])
            for u in uses
            if any(d["alg"] == name for d in u["deprecated"])
        ]
    )


def cipher_suites(version: str, uses: list) -> list:
    """The suites of one TLS version, in the registry's order of preference."""
    suites = []
    for use in uses:
        for name in use["allowed"]:
            kind, what = ALGORITHMS[name]
            if kind == "suite" and what[0] == version:
                suite = {"name": name, "identifiers": what[1]}
                if suite not in suites:
                    suites.append(suite)
    return suites


def algorithm_components(uses: list) -> list:
    names = sorted({name for use in uses for name in use["allowed"]})
    listed_versions = {ALGORITHMS[n][1] for n in names if ALGORITHMS[n][0] == "protocol"}
    components = []
    for name in names:
        kind, what = ALGORITHMS[name]
        if kind == "suite":
            if what[0] not in listed_versions:
                raise Refused(f"{name} belongs to TLS {what[0]}, which no use allows")
            continue
        if kind == "protocol":
            crypto = {
                "assetType": "protocol",
                "protocolProperties": {"type": "tls", "version": what},
            }
            suites = cipher_suites(what, uses)
            if suites:
                crypto["protocolProperties"]["cipherSuites"] = suites
            ref = f"protocol:{name}"
        else:
            crypto = {"assetType": "algorithm", "algorithmProperties": copy.deepcopy(what)}
            ref = f"algorithm:{name}"
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": name,
                "cryptoProperties": crypto,
                "properties": _uses_of(name, uses),
            }
        )
    return components


def library_components(uses: list, versions: dict) -> list:
    components = []
    for name in sorted({lib for use in uses for lib in use["libraries"]}):
        if name not in versions:
            raise Refused(f"the library {name!r} is not in Cargo.lock")
        for version in versions[name]:
            purl = f"pkg:cargo/{name}@{version}"
            components.append(
                {
                    "type": "library",
                    "bom-ref": purl,
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "properties": [
                        _prop("axiam:use", u["id"]) for u in uses if name in u["libraries"]
                    ],
                }
            )
    return components


def build(policy, lock: dict) -> dict:
    uses = check_uses(policy)
    versions = lock_versions(lock)
    if len(versions.get(SERVER, [])) != 1:
        raise CannotRun(f"Cargo.lock does not have exactly one {SERVER}")
    version = versions[SERVER][0]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"pkg:cargo/{SERVER}@{version}",
                "name": SERVER,
                "version": version,
                "purl": f"pkg:cargo/{SERVER}@{version}",
            }
        },
        "components": algorithm_components(uses) + library_components(uses, versions),
        "properties": use_properties(uses),
    }


def render(document: dict) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Validation against the vendored schema
# ---------------------------------------------------------------------------


def schema_errors(document: dict) -> list:
    """What the CycloneDX 1.6 schema has against the document. Nothing is fetched."""
    try:
        import jsonschema
        import referencing
    except ImportError as error:
        raise CannotRun(f"validation needs the jsonschema package: {error}") from error
    schemas = {}
    for name in ("bom-1.6", "spdx", "jsf-0.82"):
        with open(os.path.join(SCHEMA_DIR, f"{name}.schema.json"), encoding="utf-8") as f:
            schemas[name] = json.load(f)
    # A registry without a retrieval function refuses every reference it was not given.
    registry = referencing.Registry().with_resources(
        (schema["$id"], referencing.Resource.from_contents(schema))
        for schema in schemas.values()
    )
    validator = jsonschema.Draft7Validator(schemas["bom-1.6"], registry=registry)
    return [
        f"{error.json_path}: {error.message[:300]}"
        for error in validator.iter_errors(document)
    ]


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def registry_names(source: str) -> list:
    """The names of `Alg`, read out of the `algorithms!` invocation."""
    block = re.search(r"^algorithms! \{\n(.*?)^\}", source, re.M | re.S)
    if not block:
        raise CannotRun("crypto_policy.rs has no `algorithms!` block")
    names = re.findall(r'^\s*\w+ = "([^"]*)",', block.group(1), re.M)
    if not names:
        raise CannotRun("the `algorithms!` block has no names")
    return names


def self_test() -> int:
    failed = []
    count = 0

    def check(what: str, ok: bool) -> None:
        nonlocal count
        count += 1
        if not ok:
            failed.append(what)

    def refused(policy, lock, part: str) -> bool:
        try:
            build(policy, lock)
        except Refused as error:
            return part in str(error)
        return False

    with open(REGISTRY_PATH, encoding="utf-8") as f:
        source = f.read()
    names = registry_names(source)
    check(
        f"not classified here: {sorted(set(names) - set(ALGORITHMS))}",
        set(names) <= set(ALGORITHMS),
    )
    check(
        f"classified here, gone from crypto_policy.rs: {sorted(set(ALGORITHMS) - set(names))}",
        set(ALGORITHMS) <= set(names),
    )
    with open(os.path.join(REPO_ROOT, "Cargo.lock"), "rb") as f:
        locked = lock_versions(tomllib.load(f))
    named = {
        lib
        for found in re.findall(r"^\s*libraries: &\[([^\]]*)\]", source, re.M)
        for lib in re.findall(r'"([^"]+)"', found)
    }
    check("the registry names no library", bool(named))
    check(f"not in Cargo.lock: {sorted(named - set(locked))}", named <= set(locked))

    lock = {
        "package": [
            {"name": SERVER, "version": "9.9.9"},
            {"name": "sha2", "version": "0.11.0"},
            {"name": "sha2", "version": "0.10.0"},
            {"name": "rustls", "version": "0.23.0"},
        ]
    }

    def use(ident, allowed, **more):
        entry = {
            "id": ident,
            "purpose": "p",
            "allowed": allowed,
            "current": allowed[0],
            "deprecated": [],
            "parameters": [],
            "keys": [],
            "libraries": ["sha2"],
            "owner": ["a.rs"],
        }
        entry.update(more)
        return entry

    policy = [
        use(
            "tls",
            ["TLS 1.3", "TLS 1.2", "TLS_AES_128_GCM_SHA256"],
            libraries=["rustls"],
            deprecated=[{"alg": "TLS 1.2", "reason": "old"}],
        ),
        use("digest", ["SHA-256"], parameters=[["output_bytes", 8]], keys=["a_secret"]),
    ]
    document = build(policy, lock)
    by_ref = {c["bom-ref"]: c for c in document["components"]}
    properties = [(p["name"], p["value"]) for p in document["properties"]]
    check("the same input gives the same bytes", render(document) == render(build(policy[::-1], lock)))
    check(
        "both versions of a package",
        {"pkg:cargo/sha2@0.10.0", "pkg:cargo/sha2@0.11.0"} <= set(by_ref),
    )
    check("the server's version", document["metadata"]["component"]["version"] == "9.9.9")
    check(
        "a suite is in its TLS version",
        by_ref["protocol:TLS 1.3"]["cryptoProperties"]["protocolProperties"]["cipherSuites"]
        == [{"name": "TLS_AES_128_GCM_SHA256", "identifiers": ["0x13", "0x01"]}],
    )
    check(
        "a deprecation is on the component",
        {"name": "axiam:deprecated-in", "value": "tls"} in by_ref["protocol:TLS 1.2"]["properties"],
    )
    check(
        "a use is in the properties",
        {
            ("axiam:use", "digest"),
            ("axiam:use:digest:parameter", "output_bytes=8"),
            ("axiam:use:digest:key", "a_secret"),
            ("axiam:use:digest:owner", "a.rs"),
            ("axiam:use:tls:deprecated", "TLS 1.2: old"),
        }
        <= set(properties),
    )
    check("an unknown algorithm", refused([use("x", ["ROT13"])], lock, "'ROT13'"))
    check(
        "an unknown current algorithm",
        refused([use("x", ["SHA-256"], current="ROT13")], lock, "'ROT13'"),
    )
    check(
        "a library that is not locked",
        refused([use("x", ["SHA-256"], libraries=["md5"])], lock, "'md5'"),
    )
    check("a field this script does not write", refused([use("x", ["SHA-256"], new=1)], lock, "fields"))
    check("an id twice", refused([use("x", ["SHA-256"]), use("x", ["SHA-1"])], lock, "same id"))
    check(
        "a suite without its version",
        refused([use("x", ["TLS_AES_128_GCM_SHA256"])], lock, "no use allows"),
    )

    # Every classification must be a document the schema takes; this part needs
    # the validator, which the job without a build does not install.
    try:
        import jsonschema  # noqa: F401
    except ImportError:
        print("self-test: jsonschema is not installed, the schema cases did not run")
    else:
        everything = build([use("all", list(ALGORITHMS))], lock)
        check(f"every classification is valid: {schema_errors(everything)[:3]}", not schema_errors(everything))
        for what, spoil in (
            ("a primitive the schema does not have", ("cryptoProperties", "algorithmProperties", "primitive")),
            ("an asset type the schema does not have", ("cryptoProperties", "assetType")),
            ("a component type the schema does not have", ("type",)),
        ):
            bad = copy.deepcopy(everything)
            target = next(c for c in bad["components"] if c["bom-ref"] == "algorithm:SHA-256")
            for key in spoil[:-1]:
                target = target[key]
            target[spoil[-1]] = "nonsense"
            check(what, bool(schema_errors(bad)))
        bad = copy.deepcopy(everything)
        bad["metadata"]["component"]["licenses"] = [{"license": {"id": "Not-An-SPDX-Id"}}]
        check("the SPDX schema is used", bool(schema_errors(bad)))

    for what in failed:
        print(f"self-test FAILED: {what}", file=sys.stderr)
    print(f"self-test: {count - len(failed)}/{count} passed")
    return 1 if failed else 0


# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--policy", help="the dumped registry (default: standard input)")
    parser.add_argument("--lock", default=os.path.join(REPO_ROOT, "Cargo.lock"))
    parser.add_argument("-o", "--output", help="default: standard output")
    parser.add_argument("--validate", metavar="FILE", help="check a document against the schema")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        if args.self_test:
            return self_test()
        if args.validate:
            with open(args.validate, encoding="utf-8") as f:
                errors = schema_errors(json.load(f))
            for error in errors:
                print(error, file=sys.stderr)
            if errors:
                print(f"{args.validate}: not valid CycloneDX 1.6", file=sys.stderr)
                return 1
            print(f"{args.validate}: valid CycloneDX 1.6")
            return 0
        if args.policy:
            with open(args.policy, encoding="utf-8") as f:
                policy = json.load(f)
        else:
            policy = json.load(sys.stdin)
        with open(args.lock, "rb") as f:
            lock = tomllib.load(f)
        text = render(build(policy, lock))
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0
    except Refused as error:
        print(f"gen-cbom: {error}", file=sys.stderr)
        return 1
    except (CannotRun, OSError, ValueError) as error:
        print(f"gen-cbom: cannot run: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
