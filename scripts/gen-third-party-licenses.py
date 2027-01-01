#!/usr/bin/env python3
"""The licences and licence texts of everything a release artifact is built from.

Written when an artifact is built, never kept by hand, from the locked graph:

* ``--cargo MANIFEST:PACKAGE``: the crates ``cargo tree`` resolves for the
  package's normal dependencies, for this host or ``--target``. The texts come
  out of cargo's downloaded ``.crate`` files, each checked against the SHA-256
  in ``Cargo.lock``.
* ``--npm DIR``: the packages of ``DIR/package-lock.json`` that are not
  development dependencies, and those ``--npm-also`` names, because a build tool
  puts code of its own into the bundle. The texts come out of
  ``DIR/node_modules``, as ``npm ci`` verified and unpacked it.

It needs nothing but Python and compiles nothing. It FAILS, and so does the
build that runs it, when

* a component declares no licence, or one ``deny.toml`` does not allow;
* a component ships no licence text and declares no licence whose standard text
  is in this repository (``LICENSE``, ``licenses/``, and MIT below);
* ``THIRD_PARTY_NOTICES.md`` does not name exactly the components of ``--cargo``
  that are under a licence that is not permissive, or ``licenses/`` no longer
  holds SurrealDB's licence word for word (``--notices``);
* an image label leaves out a licence of the graph (``--label DOCKERFILE``), or
  release.yml annotates the image with another expression.

Usage::

    scripts/gen-third-party-licenses.py --cargo Cargo.toml:axiam-server \\
        --features jemalloc --notices -o THIRD_PARTY_LICENSES.txt
    scripts/gen-third-party-licenses.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOTICES = "THIRD_PARTY_NOTICES.md"
SWAGGER_UI = "licenses/swagger-ui-5.32.6.txt"
SURREALDB = "licenses/BUSL-1.1-SurrealDB.txt"

#: Licences THIRD_PARTY_NOTICES.md lists by component.
NOT_PERMISSIVE = {"BUSL-1.1", "MPL-2.0"}
#: Standard texts, for a component that declares the licence and ships no text.
STANDARD = {"Apache-2.0": "LICENSE", "MPL-2.0": "licenses/MPL-2.0.txt"}
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

LICENCE_FILE = re.compile(r"(licen[sc]e|copying|copyright|notice|unlicense)", re.IGNORECASE)
CODE = (".rs", ".py", ".pl", ".js", ".ts", ".mjs", ".cjs", ".html", ".map", ".go", ".sh")


class Refused(Exception):
    """A reason not to ship the artifact."""


@dataclass
class Component:
    name: str
    version: str
    licence: str | None
    source: str = ""
    authors: list[str] = field(default_factory=list)
    texts: dict[str, str] = field(default_factory=dict)  # file name -> text


# --------------------------------------------------------------------------
# SPDX expressions
# --------------------------------------------------------------------------


def alternatives(expression: str) -> list[frozenset[str]]:
    """The ways to satisfy *expression*, each as the licences that then apply.

    ``WITH`` binds its exception to the licence; cargo's old ``MIT/Apache-2.0``
    means ``OR``.
    """
    tokens = re.findall(r"\(|\)|[^\s()/]+|/", expression)
    position = 0

    def peek() -> str | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> str:
        nonlocal position
        if position >= len(tokens):
            raise Refused(f"cannot read the licence expression {expression!r}")
        position += 1
        return tokens[position - 1]

    def term() -> list[frozenset[str]]:
        token = take()
        if token == "(":
            inner = either()
            if take() != ")":
                raise Refused(f"cannot read the licence expression {expression!r}")
            return inner
        if token in (")", "/", "AND", "OR", "WITH"):
            raise Refused(f"cannot read the licence expression {expression!r}")
        if peek() == "WITH":
            take()
            token = f"{token} WITH {take()}"
        return [frozenset([token])]

    def both() -> list[frozenset[str]]:
        left = term()
        while peek() == "AND":
            take()
            right = term()
            left = [a | b for a in left for b in right]
        return left

    def either() -> list[frozenset[str]]:
        left = both()
        while peek() in ("OR", "/"):
            take()
            left = left + both()
        return left

    result = either()
    if peek() is not None:
        raise Refused(f"cannot read the licence expression {expression!r}")
    return result


def applied(component: Component, allowed: set[str]) -> frozenset[str]:
    """The licences *component* is distributed under: of its alternatives the
    first that is permissive, else the first that is allowed."""
    if not component.licence:
        raise Refused("declares no licence")
    options = [o for o in alternatives(component.licence) if o <= allowed]
    if not options:
        raise Refused(f"is under {component.licence!r}, which deny.toml does not allow")
    # Common licences first, so that the label stays as short as it can be true.
    common = ("Apache-2.0", "MIT", "BSD-3-Clause", "ISC")

    def rank(option: frozenset[str]) -> tuple[int, int]:
        return (
            len(option & NOT_PERMISSIVE),
            sum(common.index(x) if x in common else len(common) for x in option),
        )

    return min(options, key=rank)


def policy(deny_toml: str) -> tuple[set[str], dict[str, set[str]]]:
    """(licences allowed for all, further ones by component) of deny.toml."""
    licences = tomllib.loads(deny_toml)["licenses"]
    exceptions: dict[str, set[str]] = {}
    for entry in licences.get("exceptions", []):
        exceptions.setdefault(entry["name"], set()).update(entry["allow"])
    return set(licences["allow"]), exceptions


# --------------------------------------------------------------------------
# Collecting
# --------------------------------------------------------------------------


def decode(raw: bytes) -> str:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").split("\n")).strip("\n") + "\n"


def is_licence_file(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    return bool(LICENCE_FILE.match(base)) and not base.lower().endswith(CODE)


def read_crate(raw: bytes, name: str, version: str) -> Component:
    """A component from the bytes of its ``.crate`` file."""
    prefix = f"{name}-{version}/"
    component = Component(name, version, None)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        members = {m.name: m for m in archive.getmembers() if m.isfile()}

        def content(member: str) -> bytes:
            return archive.extractfile(members[member]).read()  # type: ignore[union-attr]

        package = tomllib.loads(content(prefix + "Cargo.toml").decode())["package"]
        component.licence = package.get("license")
        component.source = package.get("repository") or package.get("homepage") or ""
        component.authors = [re.sub(r"\s*<[^>]*>", "", a) for a in package.get("authors", [])]
        declared = package.get("license-file")
        for member in sorted(members):
            path = member.removeprefix(prefix)
            if is_licence_file(path) or path == declared:
                component.texts[path] = decode(content(member))
        if name == "utoipa-swagger-ui":
            # The server serves the Swagger UI this crate's build script embeds.
            wanted = re.search(r"swagger-ui-(.+)\.txt", SWAGGER_UI).group(1)  # type: ignore[union-attr]
            if wanted not in content(prefix + "build.rs").decode():
                raise Refused(f"embeds another Swagger UI than {SWAGGER_UI} describes")
    return component


def crates(manifest: Path, package: str, features: str, target: str | None) -> list[Component]:
    command = ["cargo", "tree", "--locked", "--manifest-path", str(manifest), "-p", package,
               "-e", "normal", "--prefix", "none", "-f", "{p}"]
    if features:
        command += ["--features", features]
    if target:
        command += ["--target", target]
    done = subprocess.run(command, check=False, stdout=subprocess.PIPE, text=True)
    if done.returncode:
        raise Refused(f"cargo tree failed for {package}")
    tree = done.stdout
    lock = tomllib.loads((manifest.parent / "Cargo.lock").read_text(encoding="utf-8"))
    checksums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    cache = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo") / "registry" / "cache"

    found: dict[tuple[str, str], Component] = {}
    for line in tree.splitlines():
        match = re.match(r"(\S+) v(\S+)(.*)", line)
        if not match:
            continue
        name, version, rest = match.groups()
        if (name, version) in found or "(/" in rest:
            continue  # seen, or a crate of this repository
        checksum = checksums.get((name, version))
        if not checksum:
            raise Refused(f"{name} {version} is not a registry crate of Cargo.lock")
        files = list(cache.glob(f"*/{name}-{version}.crate"))
        if not files:
            raise Refused(f"{name}-{version}.crate is not in {cache}; run `cargo fetch --locked`")
        raw = files[0].read_bytes()
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise Refused(f"{files[0]} is not the file Cargo.lock names")
        try:
            found[name, version] = read_crate(raw, name, version)
        except Refused as reason:
            raise Refused(f"{name} {version} {reason}") from None
    if not found:
        raise Refused(f"cargo tree found no dependency of {package}")
    return list(found.values())


def npm_packages(directory: Path, also: list[str]) -> list[Component]:
    lock = json.loads((directory / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    missing = set(also)
    found = []
    for path, entry in lock.items():
        if not path:
            continue
        name = path.rsplit("node_modules/", 1)[1]
        if path == f"node_modules/{name}" and name in missing:
            missing.discard(name)
        elif entry.get("dev") or entry.get("devOptional"):
            continue
        root = directory / path
        if not (root / "package.json").is_file():
            if entry.get("optional"):
                continue  # for another platform, so not in this bundle
            raise Refused(f"{root} is not installed; run `npm ci`")
        package = json.loads((root / "package.json").read_text(encoding="utf-8"))
        if package["version"] != entry["version"]:
            raise Refused(f"{root} is {package['version']}, the lock file says {entry['version']}")
        repository = package.get("repository") or ""
        author = package.get("author") or ""
        found.append(Component(
            name=name,
            version=entry["version"],
            licence=package.get("license") if isinstance(package.get("license"), str) else None,
            source=repository if isinstance(repository, str) else repository.get("url", ""),
            authors=[re.sub(r"\s*<.*", "", author if isinstance(author, str) else author.get("name", ""))]
            if author else [],
            texts={f.name: decode(f.read_bytes()) for f in sorted(root.iterdir())
                   if f.is_file() and is_licence_file(f.name)},
        ))
    if missing:
        raise Refused(f"package-lock.json has no {', '.join(sorted(missing))}")
    if not found:
        raise Refused(f"{directory} has no dependency")
    return found


# --------------------------------------------------------------------------
# Checking and writing
# --------------------------------------------------------------------------


def complete(component: Component, licences: frozenset[str]) -> None:
    """Give a component that ships no text the standard text of its licence."""
    if component.texts:
        return
    for licence in sorted(licences):
        if licence in STANDARD:
            text = decode((ROOT / STANDARD[licence]).read_bytes())
        elif licence == "MIT":
            names = ", ".join(component.authors) or f"the {component.name} authors"
            text = f"MIT License. Authors named by the package: {names}\n\n{MIT}"
        else:
            raise Refused(f"ships no licence text, and there is no standard text of {licence} here")
        component.texts[f"{licence} (standard text; the package ships none)"] = text


def check_notices(components: dict[Component, frozenset[str]] | list, notices: str) -> list[str]:
    """Differences between the graph and the component table of the notices."""
    graph = {c.name: lic & NOT_PERMISSIVE for c, lic in components if lic & NOT_PERMISSIVE}
    listed: dict[str, set[str]] = {}
    for line in notices.splitlines():
        row = re.match(r"\| `([^`]+)` \| ([A-Z]+-[0-9.]+) \|", line)
        if row:
            listed.setdefault(row.group(1), set()).add(row.group(2))
    problems = [f"{NOTICES} does not list {n} ({', '.join(sorted(graph[n]))})"
                for n in sorted(graph) if listed.get(n) != set(graph[n])]
    problems += [f"{NOTICES} lists {n}, which the server does not contain"
                 for n in sorted(listed) if n not in graph]
    return problems


def label_of(dockerfile: str) -> str:
    found = re.findall(r'org\.opencontainers\.image\.licenses="([^"]*)"', dockerfile)
    if len(found) != 1:
        raise Refused("expected one org.opencontainers.image.licenses label")
    return found[0]


def check_label(label: str, licences: set[str], release: str) -> list[str]:
    options = alternatives(label)
    if len(options) != 1:
        return [f"the label {label!r} offers a choice; it must name what applies"]
    problems = [f"the label does not name {x}" for x in sorted(licences - options[0])]
    if f'licenses: "{label}"' not in release:
        problems.append("release.yml annotates the image with another expression")
    return problems


def render(title: str, components: list[tuple[Component, frozenset[str]]]) -> str:
    out = [title, "=" * len(title), "",
           "Written by scripts/gen-third-party-licenses.py when this artifact was built.",
           f"See {NOTICES} for the components under licences that are not permissive",
           "and for the operating-system packages.", "",
           "Components", "----------", ""]
    texts: dict[str, list[str]] = {}
    for component, _ in components:
        label = f"{component.name} {component.version}"
        out.append(f"{label}: {component.licence}" + (f" <{component.source}>" if component.source else ""))
        for name, text in component.texts.items():
            texts.setdefault(text, []).append(f"{label} ({name})")
    out += ["", "Licence texts", "-------------"]
    for text, users in sorted(texts.items(), key=lambda item: item[1][0].lower()):
        out += ["", "=" * 78, *users, "-" * 78, "", text.rstrip("\n")]
    return "\n".join(out) + "\n"


def run(args: argparse.Namespace) -> int:
    allowed, exceptions = policy((ROOT / "deny.toml").read_text(encoding="utf-8"))
    components: list[Component] = []
    for spec in args.cargo:
        manifest, _, package = spec.rpartition(":")
        components += crates(Path(manifest).resolve(), package, args.features, args.target)
    for directory in args.npm:
        components += npm_packages(Path(directory), args.npm_also)
    components = sorted({(c.name, c.version): c for c in components}.values(),
                        key=lambda c: (c.name.lower(), c.version))

    problems: list[str] = []
    checked: list[tuple[Component, frozenset[str]]] = []
    for component in components:
        extra = exceptions.get(component.name, set())
        try:
            if component.licence is None and component.texts and len(extra) == 1:
                # A licence file and no SPDX name: deny.toml says what it is.
                component.licence = next(iter(extra))
            licences = applied(component, allowed | extra)
            complete(component, licences)
            if "BUSL-1.1" in licences:
                ours = decode((ROOT / SURREALDB).read_bytes())
                if ours not in component.texts.values():
                    raise Refused(f"ships another licence than {SURREALDB}")
        except Refused as reason:
            problems.append(f"{component.name} {component.version} {reason}")
            continue
        checked.append((component, licences))
        if component.name == "utoipa-swagger-ui":
            version = SWAGGER_UI.removesuffix(".txt").rsplit("-", 1)[1]
            checked.append((Component(
                "swagger-ui", version, "Apache-2.0", "https://github.com/swagger-api/swagger-ui",
                texts={"LICENSE": decode((ROOT / "LICENSE").read_bytes()),
                       "NOTICE": decode((ROOT / SWAGGER_UI).read_bytes())}), frozenset(["Apache-2.0"])))

    licences = {x for _, lic in checked for x in lic}
    if args.notices:
        problems += check_notices(checked, (ROOT / NOTICES).read_text(encoding="utf-8"))
    for dockerfile in args.label:
        label = label_of(Path(dockerfile).read_text(encoding="utf-8"))
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        problems += [f"{dockerfile}: {p}" for p in check_label(label, licences, release)]
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1

    if args.output:
        Path(args.output).write_text(render(args.title, checked), encoding="utf-8")
    print(f"{len(checked)} components, each with its licence and text: {' AND '.join(sorted(licences))}")
    return 0


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------


def self_test() -> int:
    failures: list[str] = []

    def expect(label: str, got: object, want: object) -> None:
        if got != want:
            failures.append(f"{label}: got {got!r}, want {want!r}")

    def refusal(action) -> str:
        try:
            action()
        except Refused as reason:
            return str(reason)
        return "accepted"

    allowed = {"MIT", "Apache-2.0", "BSD-3-Clause", "MPL-2.0", "Zlib", "Unicode-3.0",
               "Apache-2.0 WITH LLVM-exception"}

    def of(expression: str | None) -> set[str]:
        return set(applied(Component("c", "1", expression), allowed))

    expect("OR", of("MIT OR Apache-2.0"), {"Apache-2.0"})
    expect("old slash", of("MIT/Apache-2.0"), {"Apache-2.0"})
    expect("AND binds tighter", of("Zlib AND ISC OR MIT"), {"MIT"})
    expect("parentheses", of("(MIT OR Apache-2.0) AND Unicode-3.0"), {"Apache-2.0", "Unicode-3.0"})
    expect("WITH", of("Apache-2.0 WITH LLVM-exception"), {"Apache-2.0 WITH LLVM-exception"})
    expect("a permissive alternative is taken", of("MPL-2.0 OR Zlib"), {"Zlib"})
    expect("an alternative not allowed is not taken", of("GPL-3.0-only OR MIT"), {"MIT"})
    expect("no licence", refusal(lambda: of(None)), "declares no licence")
    for bad in ("GPL-3.0-or-later", "MIT AND GPL-2.0-only", "LicenseRef-x", "MIT OR", "(MIT", "MIT Zlib"):
        expect(f"refused: {bad}", refusal(lambda b=bad: of(b)) != "accepted", True)

    def crate(files: dict[str, str]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, text in files.items():
                info = tarfile.TarInfo(f"x-1.0.0/{path}")
                info.size = len(text.encode())
                archive.addfile(info, io.BytesIO(text.encode()))
        return buffer.getvalue()

    manifest = '[package]\nname = "x"\nlicense = "MIT"\nauthors = ["A B <a@b.c>"]\n'
    shipped = read_crate(crate({"Cargo.toml": manifest, "LICENSE-MIT": "text\r\n", "src/license.rs": "no",
                                "vendor/lib/COPYING": "inner"}), "x", "1.0.0")
    expect("texts at any depth, no code", shipped.texts, {"LICENSE-MIT": "text\n", "vendor/lib/COPYING": "inner\n"})
    bare = read_crate(crate({"Cargo.toml": manifest}), "x", "1.0.0")
    complete(bare, frozenset(["MIT"]))
    expect("standard MIT text names the authors", "package: A B\n" in next(iter(bare.texts.values())), True)
    expect("no text and no standard text",
           refusal(lambda: complete(Component("c", "1", "Zlib"), frozenset(["Zlib"]))) != "accepted", True)

    graph = [(Component("a", "1", "MPL-2.0"), frozenset(["MPL-2.0"])),
             (Component("b", "1", "MIT"), frozenset(["MIT"]))]
    expect("notices agree", check_notices(graph, "| `a` | MPL-2.0 | x |\n"), [])
    expect("a component is not listed", len(check_notices(graph, "")), 1)
    expect("a listed component is gone", len(check_notices([], "| `a` | MPL-2.0 | x |\n")), 1)

    release = 'licenses: "MIT AND Zlib"'
    expect("label agrees", check_label("MIT AND Zlib", {"MIT"}, release), [])
    expect("label leaves one out", len(check_label("MIT AND Zlib", {"ISC"}, release)), 1)
    expect("release.yml differs", len(check_label("MIT", {"MIT"}, release)), 1)

    if failures:
        print("gen-third-party-licenses self-test FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("gen-third-party-licenses: self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--cargo", action="append", default=[], metavar="MANIFEST:PACKAGE")
    parser.add_argument("--features", default="", help="cargo features the artifact is built with")
    parser.add_argument("--target", help="target triple; this host's if left out")
    parser.add_argument("--npm", action="append", default=[], metavar="DIR")
    parser.add_argument("--npm-also", action="append", default=[], metavar="PACKAGE")
    parser.add_argument("--notices", action="store_true", help=f"compare the graph with {NOTICES}")
    parser.add_argument("--label", action="append", default=[], metavar="DOCKERFILE")
    parser.add_argument("--title", default="Third-party licences")
    parser.add_argument("-o", "--output")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.cargo and not args.npm:
        parser.error("nothing to collect: give --cargo or --npm")
    try:
        return run(args)
    except Refused as reason:
        print(f"error: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
