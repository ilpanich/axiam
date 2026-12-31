#!/usr/bin/env python3
"""Assert that every use of a cryptographic primitive is in the registry.

Why this exists
---------------
AXIAM's algorithm choices are spread over many crates, for good reasons: the
code that signs a token belongs next to the token. ``CryptoPolicy``
(``crates/axiam-core/src/crypto_policy.rs``) is the one list of them. A list
nobody has to update is wrong by the next release, so this gate compares it
with the source, in both directions:

* a file uses a primitive library, and no registry entry names that file as an
  owner together with that library;
* a registry entry names an owner file or a library, and no use is left.

The registry is the policy; this script holds none of its own. It reads
``REGISTRY`` out of the Rust source, so there is no second list to keep.

What counts as a use
--------------------
A path or a ``use`` that names one of ``WATCHED`` (below) in ``crates/*/src``,
outside comments, strings and test-only code. The names are resolved per
crate through its ``Cargo.toml``, so ``sha2_v10 = { package = "sha2" }`` is
``sha2``, and ``use sha2 as digest`` is seen at the ``use``. Test-only code is
what ``#[cfg(test)]`` (or ``cfg(all(test, ..))``) removes: items, statements,
and whole files behind ``#[cfg(test)] mod name;``. ``cfg(any(test, ..))`` can
ship, so it is scanned.

What it cannot see
------------------
This reads text; it does not resolve names as the compiler does.

* **Libraries it does not know.** ``WATCHED`` is a list of names. A new
  cryptographic crate that is not on it passes; add it there in review.
* **Re-exports.** ``pub use`` of a watched library is refused outright, and
  the best-known type names (``TYPE_NAMES``) are found even when they arrive
  through ``use super::*``. A ``pub type`` alias, a wrapper function, or a less
  known name through a glob import is not followed.
* **Macros.** A macro's body is scanned where it is written, not where it is
  expanded. ``include!`` is not followed.
* **Algorithms chosen by configuration or inside a library:** a cipher list
  given to ``openssl`` as a string, the TLS that ``reqwest``, ``lapin``, ``tonic``
  or the database client builds itself, SurrealQL's ``crypto::`` functions.
* **Which algorithm.** The unit is (file, library). A file that owns a
  use of ``sha2`` may add another ``sha2`` call unnoticed. The equality tests
  beside each constant guard the values; this gate guards the places.
* Randomness (``rand``, ``getrandom``), constant-time comparison (``subtle``), and
  parsers (``x509-parser`` other than its ``verify_signature``, ``pem``) are not
  primitives here.

Usage:
    scripts/check-crypto-primitives.py             # check this tree
    scripts/check-crypto-primitives.py --list      # print every use found
    scripts/check-crypto-primitives.py --self-test # run the gate's own fixtures
    scripts/check-crypto-primitives.py --root DIR  # check another copy

Exit status:
    0 = source and registry agree
    1 = they do not
    2 = the gate could not run (no registry, unparseable manifest)
"""

import os
import re
import sys
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
REGISTRY_PATH = "crates/axiam-core/src/crypto_policy.rs"

# Cargo package names. The ones the workspace does not use are here so that the
# first use of them is a finding.
WATCHED = {
    # digests, MACs, key derivation, password hashes
    "sha1", "sha2", "sha3", "md-5", "md5", "blake2", "blake3", "ripemd", "hmac",
    "cmac", "poly1305", "hkdf", "pbkdf2", "scrypt", "argon2", "bcrypt",
    "crypto-common", "digest",
    # ciphers and hybrid encryption
    "aes", "aes-gcm", "aes-gcm-siv", "aes-siv", "aes-kw", "cbc", "ctr", "des", "rc4",
    "chacha20", "chacha20poly1305", "xsalsa20poly1305", "crypto_secretbox",
    "crypto_box", "hpke", "ecies", "age", "orion", "dryoc", "sodiumoxide",
    # signatures and key agreement
    "ring", "aws-lc-rs", "aws-lc-sys", "openssl", "openssl-sys", "boring", "rsa", "dsa",
    "ecdsa", "ed25519", "ed25519-dalek", "curve25519-dalek", "x25519-dalek",
    "elliptic-curve", "p256", "p384", "p521", "k256", "secp256k1", "signature",
    "ml-dsa", "ml-kem", "slh-dsa", "pqcrypto", "fips204", "fips203",
    # protocol libraries that choose or take algorithms
    "jsonwebtoken", "josekit", "jwt-simple", "biscuit", "opaque-ke", "voprf", "pgp",
    "samael", "xmlsec", "rcgen", "totp-rs", "webauthn-rs", "webauthn-rs-core",
    "rustls", "tokio-rustls", "rustls-webpki", "native-tls",
}

# Packages whose library name is not the package name with `_` for `-`.
LIB_NAMES = {"md-5": "md5", "rustls-webpki": "webpki"}

# Names that mean the library wherever they come from, `use super::*` included.
TYPE_NAMES = {
    "Sha1": "sha1", "Sha224": "sha2", "Sha256": "sha2", "Sha384": "sha2",
    "Sha512": "sha2", "Hmac": "hmac", "SimpleHmac": "hmac", "Hkdf": "hkdf",
    "Aes256Gcm": "aes-gcm", "Aes128Gcm": "aes-gcm", "Argon2": "argon2",
    "EncodingKey": "jsonwebtoken", "DecodingKey": "jsonwebtoken",
}

# Re-exports that stay, each with its reason. A path through one of them under
# the library's own name is still found as a use.
REEXPORTS = {
    ("crates/axiam-federation/src/saml_idp/mod.rs", "openssl"):
        "test_support hands the tests of other crates the library of a service provider",
    ("crates/axiam-federation/src/saml_idp/mod.rs", "samael"):
        "the same",
}

# Library names that are also common module names, so that they count at the
# start of a path only.
GENERIC = {"signature", "digest", "age", "ctr", "cbc", "biscuit"}


class GateError(Exception):
    """The gate could not run -- distinct from the gate finding a violation."""


# ---------------------------------------------------------------------------
# Rust source, reduced to the code that ships
# ---------------------------------------------------------------------------

RAW_STRING = re.compile(r'(?:b|c)?r(#*)"')
CHAR = re.compile(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^\\'\n])'", re.S)


def mask(src: str) -> str:
    """Blank out comments, strings and characters; keep length and newlines."""
    out = list(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, len(out))):
            if out[k] != "\n":
                out[k] = " "

    i, n = 0, len(src)
    while i < n:
        c = src[i]
        starts_word = i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        if src.startswith("//", i):
            end = src.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif starts_word and c in "rbc" and (m := RAW_STRING.match(src, i)):
            close = '"' + m.group(1)
            end = src.find(close, m.end())
            end = n if end < 0 else end + len(close)
            blank(i, end)
            i = end
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'" and (m := CHAR.match(src, i)):
            blank(i, m.end())
            i = m.end()
        else:
            i += 1
    return "".join(out)


OPEN, CLOSE = "([{", ")]}"


def match_bracket(code: str, i: int) -> int:
    """Index just after the bracket that closes the one at `i`."""
    depth = 0
    for j in range(i, len(code)):
        if code[j] in OPEN:
            depth += 1
        elif code[j] in CLOSE:
            depth -= 1
            if depth == 0:
                return j + 1
    return len(code)


def split_args(text: str) -> list[str]:
    parts, depth, start = [], 0, 0
    for i, c in enumerate(text):
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def only_in_tests(predicate: str) -> bool:
    """Whether a `cfg` predicate can hold only in a test build."""
    predicate = predicate.strip()
    if predicate == "test":
        return True
    m = re.fullmatch(r"(all|any)\s*\((.*)\)", predicate, re.S)
    if not m:
        return False  # `not(..)`, features, targets: ships as far as we know
    parts = [only_in_tests(p) for p in split_args(m.group(2))]
    return any(parts) if m.group(1) == "all" else bool(parts) and all(parts)


BRACED = re.compile(
    r"(?:pub\s*(?:\([^)]*\)\s*)?)?(?:default\s+)?"
    r"(?:(?:const\s+|async\s+|unsafe\s+|extern\s+)*fn\b|(?:unsafe\s+)?(?:impl|trait|mod|extern)\b"
    r"|struct\b|enum\b|union\s+\w|macro_rules\s*!|if\b|for\b|while\b|loop\b|match\b|\{)"
)
TO_SEMICOLON = re.compile(r"(?:pub\s*(?:\([^)]*\)\s*)?)?(?:use|const|static|type|let)\b")


def item_end(code: str, i: int) -> int:
    """Where the item, statement, field or arm that starts at `i` ends.

    When in doubt it ends early: a rest left over is a false alarm somebody
    sees, while one swallowed too many is a use nobody sees.
    """
    braced = BRACED.match(code, i)
    semicolon = TO_SEMICOLON.match(code, i) and not braced
    while i < len(code):
        c = code[i]
        if c in OPEN:
            i = match_bracket(code, i)
            if c == "{" and braced:
                return i
        elif c in CLOSE:
            return i
        elif c == ";" or (c == "," and not braced and not semicolon):
            return i + 1
        else:
            i += 1
    return i


ATTRIBUTE = re.compile(r"#(!?)\s*\[")
CFG = re.compile(r"\s*cfg\s*\((.*)\)\s*", re.S)
FILE_MOD = re.compile(r"(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+(?:r#)?(\w+)\s*;")
PATH_ATTR = re.compile(r'\s*path\s*=\s*"([^"]+)"')


def strip_tests(src: str) -> tuple[str, list[tuple[str, str | None]]]:
    """Return the shipping code of a file, and the module files only tests have.

    A file that is test-only as a whole (`#![cfg(test)]`) comes back empty. Each
    module is (name, `#[path]` or None).
    """
    code = mask(src)
    modules: list[tuple[str, str | None]] = []
    i = 0
    while m := ATTRIBUTE.search(code, i):
        end = match_bracket(code, m.end() - 1)
        cfg = CFG.fullmatch(code[m.end():end - 1])
        if not (cfg and only_in_tests(cfg.group(1))):
            i = end
            continue
        if m.group(1):
            return "", modules  # an inner `#![cfg(test)]`
        # Attributes may stand on either side of the `cfg`.
        path = None
        before = code[:m.start()].rstrip()
        while before.endswith("]"):
            start = before.rfind("#[")
            if start < 0 or match_bracket(before, start + 1) != len(before):
                break
            if p := PATH_ATTR.match(src[start + 2:len(before)]):
                path = p.group(1)
            before = before[:start].rstrip()
        item = end
        while a := re.compile(r"\s*#\s*\[").match(code, item):
            if p := PATH_ATTR.match(src[a.end():]):
                path = p.group(1)
            item = match_bracket(code, a.end() - 1)
        item += len(code[item:]) - len(code[item:].lstrip())
        if f := FILE_MOD.match(code, item):
            modules.append((f.group(1), path))
        stop = item_end(code, item)
        code = code[:m.start()] + re.sub(r"[^\n]", " ", code[m.start():stop]) + code[stop:]
        i = stop
    return code, modules


def module_files(parent: str, name: str, path: str | None) -> list[str]:
    """The file or directory prefixes a `mod name;` in `parent` can mean."""
    folder, base = os.path.split(parent)
    stem = os.path.splitext(base)[0]
    if path:
        return [os.path.normpath(os.path.join(folder, path))]
    if stem not in ("lib", "main", "mod"):
        folder = os.path.join(folder, stem)
    return [os.path.join(folder, name + ".rs"), os.path.join(folder, name) + os.sep]


# ---------------------------------------------------------------------------
# Uses of watched libraries
# ---------------------------------------------------------------------------

MODULE = re.compile(r"\bmod\s+(\w+)")
USE = re.compile(r"\b(pub\s*(?:\([^)]*\)\s*)?)?use\s+([^;]*);")
EXTERN = re.compile(r"\b(pub\s*(?:\([^)]*\)\s*)?)?extern\s+crate\s+(\w+)")
PATH = re.compile(r"(?<![\w:])(?:::\s*)?(?:r#)?[A-Za-z_]\w*(?:\s*::\s*(?:r#)?[A-Za-z_]\w*)*\s*::")


def flatten_use(tree: str, prefix: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], str]]:
    """`a::{b as c, d::*}` -> [(("a", "b"), "c"), (("a", "d", "*"), "*")]."""
    found = []
    for part in split_args(tree):
        head, brace, rest = part.partition("{")
        names = [s.strip().removeprefix("r#") for s in head.split("::") if s.strip()]
        if brace:
            found += flatten_use(rest[: rest.rfind("}")], prefix + tuple(names))
            continue
        leaf, _, alias = names[-1].partition(" as ") if names else ("", "", "")
        full = prefix + tuple(names[:-1])
        full += () if leaf.strip() == "self" and full else (leaf.strip(),)
        found.append((full, alias.strip() or full[-1]))
    return found


def is_own(root: str) -> bool:
    return root in ("crate", "self", "super") or root.startswith("axiam_")


def uses(code: str, names: dict[str, str], modules: set[str]) -> dict[str, list[tuple[int, bool]]]:
    """Watched packages in one file's shipping code: {package: [(line, exported)]}.

    `modules` are the modules of the workspace itself, for `crate::pgp`.
    """
    found: dict[str, list[tuple[int, bool]]] = {}

    def hit(package: str, pos: int, exported: bool = False) -> None:
        found.setdefault(package, []).append((code.count("\n", 0, pos) + 1, exported))

    local = set(MODULE.findall(code))
    imports = []
    for m in USE.finditer(code):
        absolute = m.group(2).lstrip().startswith("::")
        for path, alias in flatten_use(m.group(2)):
            imports.append((path, alias, absolute, bool(m.group(1)), m.start()))
            if alias in names and len(path) > 1:
                # `use crate::pgp;` is our module, `use ring::signature;` is ring's,
                # which the import itself reports.
                local.add(alias)

    def packages(path: tuple[str, ...], absolute: bool) -> set[str]:
        if path[0] in local and not absolute:
            return set()
        if path[0] in names:
            return {names[path[0]]}
        # A re-export under the library's own name: `tonic::rustls::ClientConfig`,
        # `axiam_x::openssl::sign`.
        ours = modules if is_own(path[0]) else set()
        return {names[s] for s in path[1:] if s in names and s not in GENERIC | ours}

    for path, _alias, absolute, exported, pos in imports:
        for package in packages(path, absolute):
            hit(package, pos, exported)
    for m in EXTERN.finditer(code):
        if m.group(2) in names:
            hit(names[m.group(2)], m.start(), bool(m.group(1)))

    rest = USE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), code)
    for m in PATH.finditer(rest):
        text = m.group(0).strip()
        path = tuple(re.findall(r"\w+", text.replace("r#", "")))
        for package in packages(path, text.startswith("::")):
            hit(package, m.start())
    for name, package in TYPE_NAMES.items():
        for m in re.finditer(rf"(?<![\w:.]){name}\s*::|<\s*{name}\s*[,>]", rest):
            hit(package, m.start())
    if "x509_parser" in rest or "x509_parser" in code:
        for m in re.finditer(r"(?<!\bfn )\bverify_signature\s*\(", rest):
            hit("x509-parser", m.start())
    return found


def crate_names(root: str, crate: str, workspace: dict) -> dict[str, str]:
    """Name in the source -> watched package, renames in the manifest included."""
    names = {LIB_NAMES.get(p, p.replace("-", "_")): p for p in WATCHED}
    manifest = os.path.join(root, "crates", crate, "Cargo.toml")
    data = load_toml(manifest)
    tables = [data, *data.get("target", {}).values()]
    for table in tables:
        for section in ("dependencies", "dev-dependencies"):
            for key, spec in table.get(section, {}).items():
                if isinstance(spec, dict) and spec.get("workspace"):
                    spec = workspace.get(key, {})
                package = spec.get("package") if isinstance(spec, dict) else None
                if package in WATCHED:
                    names[key.replace("-", "_")] = package
    return names


def load_toml(path: str) -> dict:
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise GateError(f"cannot read {path}: {exc}") from exc


def scan(root: str) -> dict[str, dict[str, list[tuple[int, bool]]]]:
    """{file: {package: [(line, exported)]}} for the shipping code of every crate."""
    crates = os.path.join(root, "crates")
    if not os.path.isdir(crates):
        raise GateError(f"no crates directory at {crates}")
    workspace = load_toml(os.path.join(root, "Cargo.toml"))
    workspace = workspace.get("workspace", {}).get("dependencies", {})

    shipping: dict[str, tuple[str, dict[str, str]]] = {}
    for crate in sorted(os.listdir(crates)):
        src = os.path.join(crates, crate, "src")
        if not os.path.isdir(src):
            continue
        names = crate_names(root, crate, workspace)
        code: dict[str, str] = {}
        test_only: list[str] = []
        for folder, _dirs, files in os.walk(src):
            for name in files:
                if not name.endswith(".rs"):
                    continue
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as fh:
                    code[path], modules = strip_tests(fh.read())
                for module, attr in modules:
                    test_only += module_files(path, module, attr)
        for path, text in code.items():
            shipping[path] = (text, names)
            if any(path == t or (t.endswith(os.sep) and path.startswith(t)) for t in test_only):
                del shipping[path]
    modules = {m for text, _ in shipping.values() for m in MODULE.findall(text)}
    result = {}
    for path, (text, names) in shipping.items():
        if found := uses(text, names, modules):
            result[os.path.relpath(path, root).replace(os.sep, "/")] = found
    return result


# ---------------------------------------------------------------------------
# The registry, read out of its Rust source
# ---------------------------------------------------------------------------

def in_comment(src: str, pos: int) -> bool:
    return "//" in src[src.rfind("\n", 0, pos) + 1:pos]


def read_registry(root: str) -> dict[str, tuple[list[str], list[str]]]:
    """{entry id: (libraries, owner files)}."""
    path = os.path.join(root, REGISTRY_PATH)
    try:
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
    except OSError as exc:
        raise GateError(f"cannot read the registry: {exc}") from exc
    code = mask(src)
    start = re.search(r"\bREGISTRY\s*:[^=]*=\s*&\s*\[", code)
    if not start:
        raise GateError(f"{REGISTRY_PATH} has no `REGISTRY: .. = &[`")
    end = match_bracket(code, start.end() - 1)

    entries: dict[str, tuple[list[str], list[str]]] = {}
    i = start.end()
    while m := re.compile(r"\bCryptoUse\s*\{").search(code, i, end):
        stop = match_bracket(code, m.end() - 1)

        def literals(field: str) -> list[str]:
            f = re.compile(rf"\b{field}\s*:(\s*&\s*\[)?").search(code, m.end(), stop)
            if not f:
                line = code.count("\n", 0, m.start()) + 1
                raise GateError(f"{REGISTRY_PATH}:{line}: an entry without `{field}`")
            begin = f.end()
            if f.group(1):
                begin -= 1
                last = match_bracket(code, begin)
            else:
                last = src.index('"', src.index('"', begin) + 1) + 1
            # Literals only: a constant or a comment's words must not slip through.
            spans = re.finditer(r'"([^"\n]*)"', src[begin:last])
            return [q.group(1) for q in spans if code[begin + q.start()] == " "
                    and not in_comment(src, begin + q.start())]

        ident = literals("id")[0]
        if ident in entries:
            raise GateError(f"the registry has two entries with the id {ident}")
        entries[ident] = (literals("libraries"), literals("owner"))
        i = stop
    if not entries:
        raise GateError("the registry is empty, or its layout is not the one this gate reads")
    return entries


# ---------------------------------------------------------------------------
# The comparison
# ---------------------------------------------------------------------------

def check(found: dict, registry: dict, reexports: dict = REEXPORTS) -> list[str]:
    """Return a list of human-readable findings; empty means the gate passes."""
    findings = []
    for path in sorted(found):
        for package, hits in sorted(found[path].items()):
            lines = sorted({line for line, _ in hits})
            where = ", ".join(map(str, lines[:5])) + (", .." if len(lines) > 5 else "")
            exported = any(exported for _, exported in hits)
            if exported and (path, package) not in reexports:
                findings.append(
                    f"{path} (line {where}) re-exports `{package}`. This gate cannot follow "
                    f"a primitive that travels under another path: import it where it is used."
                )
            if not any(package in libs and path in owner for libs, owner in registry.values()):
                findings.append(
                    f"{path} (line {where}) uses `{package}`, and no registry entry covers it. "
                    f"If a function for this purpose exists already, call that one. If this is a "
                    f"new use, or one that moved, name the file in `owner` (and the library in "
                    f"`libraries`) of its entry in {REGISTRY_PATH}, or add an entry."
                )
    for path, package in reexports:
        if not any(exported for _, exported in found.get(path, {}).get(package, [])):
            findings.append(
                f"REEXPORTS excuses {path} for `{package}`, which it does not re-export any "
                f"more. Drop the line from scripts/check-crypto-primitives.py."
            )
    for ident, (libraries, owner) in registry.items():
        for library in libraries:
            if library not in WATCHED and library != "x509-parser":
                findings.append(
                    f"entry `{ident}` names the library `{library}`, which this gate does not "
                    f"look for. Correct the name, or add it to WATCHED in "
                    f"scripts/check-crypto-primitives.py."
                )
            elif not any(library in found.get(path, {}) for path in owner):
                findings.append(
                    f"entry `{ident}` names the library `{library}`, but none of its owner "
                    f"files uses it. Remove the library from the entry in {REGISTRY_PATH}."
                )
        for path in owner:
            if not set(libraries) & set(found.get(path, {})):
                findings.append(
                    f"entry `{ident}` names the owner {path}, which uses none of "
                    f"{', '.join(libraries) or '(no library)'} any more (or does not exist). "
                    f"Remove it from `owner` in {REGISTRY_PATH}, or name the file the use "
                    f"moved to."
                )
    return findings


# ---------------------------------------------------------------------------
# Self-test -- a small workspace for each case, so that the gate's own failure
# modes are exercised on a day when the real tree is clean.
# ---------------------------------------------------------------------------

FIXTURE_MANIFEST = """
[package]
name = "axiam-a"
[dependencies]
sha2 = { workspace = true }
sha2_v10 = { package = "sha2", version = "0.10" }
mac = { workspace = true }
"""
FIXTURE_WORKSPACE = """
[workspace.dependencies]
sha2 = "0.11"
mac = { package = "hmac", version = "0.13" }
"""
OWNER = "crates/axiam-a/src/owner.rs"
OWNER_USE = "use sha2::Digest;\n"


def fixture_registry(*entries: tuple[str, list[str], list[str]]) -> str:
    def quoted(items: list[str]) -> str:
        return ", ".join(f'"{i}"' for i in items)

    body = "".join(
        f'    // "commented/out.rs"\n'
        f'    CryptoUse {{\n        id: "{ident}",\n        purpose: "it \\\n  is // [\\"",\n'
        f"        keys: &[secrets::A],\n        libraries: &[{quoted(libs)}],\n"
        f"        owner: &[\n            // \"not/this.rs\"\n            {quoted(owner)}],\n    }},\n"
        for ident, libs, owner in entries
    )
    return (
        "pub struct CryptoUse { pub id: &'static str }\n"
        f"pub const REGISTRY: &[CryptoUse] = &[\n{body}];\n"
    )


def self_test() -> int:
    owned = fixture_registry(("digest-use", ["sha2"], [OWNER]))

    # (label, the text of other.rs, whether it uses a primitive)
    sources: list[tuple[str, str, bool]] = [
        ("a plain import", "use sha2::Sha256;", True),
        ("a path without an import", "fn f() { let h = sha2::Sha256::new(); }", True),
        ("an absolute path", "fn f() { ::sha2::Sha256::new(); }", True),
        ("a qualified path", "fn f() { <sha2::Sha256 as Digest>::digest(b); }", True),
        ("an import in braces", "use {std::fmt, sha2::{Digest, Sha256 as S}};", True),
        ("a renamed crate import", "use sha2 as innocent;", True),
        ("a renamed crate import in braces", "use {std::fmt, sha2 as innocent};", True),
        ("extern crate", "extern crate sha2 as innocent;", True),
        ("a crate renamed in the manifest", "use sha2_v10::Sha512;", True),
        ("a crate renamed in the workspace manifest", "use mac::Mac;", True),
        ("a library nobody uses yet", "use blake3::hash;", True),
        ("a re-export of a library we do not watch", "use tonic::rustls::ServerConfig;", True),
        ("a re-export of our own", "use axiam_b::hands_out::openssl::sign::Signer;", True),
        ("a well-known type through a glob", "use super::*; fn f() { Sha256::new(); }", True),
        ("inside a macro call", "fn f() { vec![sha2::Sha256::new()]; }", True),
        ("after a character that looks like a quote",
         "fn f<'a>(c: char) { if c == '\"' {} sha2::x(); let d = '\\''; }", True),
        ("after a raw string that ends early for a naive reader",
         'fn f() { let a = r#"quote " here"#; sha2::x(); }', True),
        ("after an item only tests have",
         "#[cfg(test)]\nuse a::{b, c};\nuse sha2::Sha256;", True),
        ("after a test-only function with a brace in a string",
         '#[cfg(test)]\nfn f() -> [u8; 2] { let a = "}"; [0; 2] }\nuse sha2::Sha256;', True),
        ("code that some non-test build has",
         '#[cfg(any(test, feature = "x"))]\nmod m { use sha2::Sha256; }', True),
        ("code that every non-test build has", "#[cfg(not(test))]\nuse sha2::Sha256;", True),
        ("Ordering:: is not ring::", "fn f() { a.load(Ordering::SeqCst); b(String::new()); }",
         False),
        ("a line comment", "// use sha2::Sha256;\n/// sha2::Sha256\n//! sha2::Sha256", False),
        ("a nested block comment", "/* a /* b */ use sha2::Sha256; */", False),
        ("a string", 'const A: &str = "\\" sha2::Sha256";', False),
        ("a string over several lines", 'const A: &str = "one\n  use sha2::Sha256;\n";', False),
        ("a raw string", 'const A: &str = r##"a "# sha2::Sha256"##;', False),
        ("a byte raw string", 'const A: &[u8] = br#"sha2::Sha256"#;', False),
        ("a test module",
         "#[cfg(test)]\n#[allow(clippy::all)]\nmod tests { use sha2::Sha256; fn f() {} }", False),
        ("a test module behind all()",
         '#[cfg(all(test, feature = "x"))]\nmod tests { use sha2::Sha256; }', False),
        ("a test-only import", "#[cfg(test)]\nuse sha2::{Digest, Sha256};\nfn f() {}", False),
        ("a test-only function",
         "#[cfg(test)]\npub(crate) async fn f<T, U>(a: [u8; 2]) -> T { sha2::x() }", False),
        ("a test-only statement and field",
         "struct A {\n #[cfg(test)]\n h: sha2::Sha256,\n b: u8 }\n"
         "fn f() {\n #[cfg(test)]\n let h = sha2::x(1, 2);\n }", False),
        ("a file that is a test as a whole", "#![cfg(test)]\nuse sha2::Sha256;", False),
        ("our own module of the same name",
         "mod pgp { pub fn f() {} }\nuse crate::pgp::f;\nfn g() { pgp::f(); }", False),
    ]

    cases: list[tuple[str, dict[str, str], str, int]] = []
    for label, text, is_use in sources:
        cases.append((
            f"{label}: {'a use' if is_use else 'no use'}",
            {OWNER: OWNER_USE, "crates/axiam-a/src/other.rs": text},
            owned,
            1 if is_use else 0,
        ))
        if is_use and "_v10" not in text and "innocent" not in text:
            continue
        # The same text as the only use of an owner: the other direction.
        cases.append((
            f"{label}: {'keeps' if is_use else 'does not keep'} an owner",
            {OWNER: text},
            owned,
            0 if is_use else 2,  # the owner and the library of the entry
        ))

    other = "crates/axiam-a/src/other.rs"
    cases += [
        ("an owner that does not exist fails", {other: ""}, owned, 2),
        ("a second owner without a use fails",
         {OWNER: OWNER_USE, other: ""},
         fixture_registry(("digest-use", ["sha2"], [OWNER, other])), 1),
        ("a library without a use fails",
         {OWNER: OWNER_USE},
         fixture_registry(("digest-use", ["sha2", "hmac"], [OWNER])), 1),
        ("a second library in an owner's file fails",
         {OWNER: OWNER_USE + "use mac::Mac;"}, owned, 1),
        ("that library under another entry passes",
         {OWNER: OWNER_USE + "use mac::Mac;"},
         fixture_registry(("digest-use", ["sha2"], [OWNER]), ("mac-use", ["hmac"], [OWNER])), 0),
        ("a library the gate does not know fails",
         {OWNER: OWNER_USE},
         fixture_registry(("digest-use", ["sha2", "homemade"], [OWNER])), 1),
        ("a public re-export fails, even in an owner",
         {OWNER: "pub use sha2::Sha256;"}, owned, 1),
        ("a module file behind cfg(test) is not scanned",
         {OWNER: OWNER_USE + "#[cfg(test)]\nmod tests;",
          "crates/axiam-a/src/owner/tests.rs": "use sha2::Sha512;\nmod deeper;",
          "crates/axiam-a/src/owner/tests/deeper.rs": "use sha2::Sha512;"}, owned, 0),
        ("nor one that names its path",
         {OWNER: OWNER_USE + '#[cfg(test)]\n#[path = "elsewhere.rs"]\nmod tests;',
          "crates/axiam-a/src/elsewhere.rs": "use sha2::Sha512;"}, owned, 0),
        ("nor one with the path first",
         {OWNER: OWNER_USE + '#[path = "elsewhere.rs"]\n#[cfg(test)]\nmod tests;',
          "crates/axiam-a/src/elsewhere.rs": "use sha2::Sha512;"}, owned, 0),
        ("an ordinary module file is",
         {OWNER: OWNER_USE + "mod inner;",
          "crates/axiam-a/src/owner/inner.rs": "use sha2::Sha512;"}, owned, 1),
        ("x509-parser's verification as a method fails",
         {OWNER: OWNER_USE, other: "use x509_parser::prelude::*; fn f() { c.verify_signature(k); }"},
         owned, 1),
        ("as an associated function too",
         {OWNER: OWNER_USE,
          other: "use x509_parser::prelude::*; fn f() { X509Certificate::verify_signature(&c, k); }"},
         owned, 1),
        ("and as a free function",
         {OWNER: OWNER_USE,
          other: "fn f() { x509_parser::verify::verify_signature(k, a, s, d); }"}, owned, 1),
        ("a function of our own by that name passes",
         {OWNER: OWNER_USE, other: "use x509_parser::prelude::*; fn verify_signature(a: A) {}"},
         owned, 0),
        ("tests/ is not part of the shipped source",
         {OWNER: OWNER_USE, "crates/axiam-a/tests/t.rs": "use sha2::Sha512;"}, owned, 0),
    ]

    failures = 0

    def report(label: str, ok: bool, detail: list[str]) -> None:
        nonlocal failures
        print(f"  {'ok  ' if ok else 'FAIL'} {label}")
        if not ok:
            failures += 1
            for line in detail:
                print(f"         {line}")

    def findings_of(files: dict[str, str], registry: str, reexports: dict) -> list[str]:
        with tempfile.TemporaryDirectory() as root:
            tree = {
                "Cargo.toml": FIXTURE_WORKSPACE,
                "crates/axiam-a/Cargo.toml": FIXTURE_MANIFEST,
                REGISTRY_PATH: registry,
                "crates/axiam-core/Cargo.toml": "",
                **files,
            }
            for name, text in tree.items():
                path = os.path.join(root, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            return check(scan(root), read_registry(root), reexports)

    for label, files, registry, expected in cases:
        findings = findings_of(files, registry, {})
        report(label, len(findings) == expected, findings or ["no finding"])

    excused = {(OWNER, "sha2"): "a fixture"}
    findings = findings_of({OWNER: "pub use sha2::Sha256;"}, owned, excused)
    report("an excused re-export passes", not findings, findings)
    findings = findings_of({OWNER: OWNER_USE}, owned, excused)
    report("an excuse nobody needs fails", len(findings) == 1, findings)

    for label, registry in [
        ("an empty registry", fixture_registry()),
        ("a registry the gate cannot find", "pub const OTHER: &[CryptoUse] = &[];"),
        ("two entries with one id",
         fixture_registry(("x", ["sha2"], [OWNER]), ("x", ["sha2"], [OWNER]))),
    ]:
        try:
            findings_of({OWNER: OWNER_USE}, registry, {})
            report(f"{label} stops the gate", False, ["it ran"])
        except GateError:
            report(f"{label} stops the gate", True, [])

    total = len(cases) + 5
    if failures:
        print(f"\nself-test FAILED: {failures} of {total} case(s)", file=sys.stderr)
        return 1
    print(f"\nself-test OK: {total} case(s)")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    root = REPO_ROOT
    if "--root" in argv:
        at = argv.index("--root") + 1
        if at >= len(argv):
            print("--root needs a directory", file=sys.stderr)
            return 2
        root = os.path.abspath(argv[at])

    try:
        found = scan(root)
        if "--list" in argv:
            for path in sorted(found):
                print(f"{path}: {', '.join(sorted(found[path]))}")
            return 0
        registry = read_registry(root)
    except GateError as exc:
        print(f"crypto primitive gate could not run: {exc}", file=sys.stderr)
        return 2

    findings = check(found, registry)
    if findings:
        print("Crypto primitive check FAILED:\n", file=sys.stderr)
        for f in findings:
            print(f"  - {f}\n", file=sys.stderr)
        print(
            f"{len(findings)} problem(s). `scripts/check-crypto-primitives.py --list` prints "
            f"every use; claude_dev/crypto-policy.md says how the registry works.",
            file=sys.stderr,
        )
        return 1
    print(
        f"Crypto primitives OK: {sum(map(len, found.values()))} use(s) of a primitive library "
        f"in {len(found)} file(s), all covered by {len(registry)} registry entries."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
