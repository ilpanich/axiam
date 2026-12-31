#!/usr/bin/env python3
"""Refuse wiremock's own `MockServer` outside the wrapper's crate (#1129).

Dropping `wiremock::MockServer` inside a test's async runtime can block the
runtime, and the test then never ends. `axiam_test_support::MockServer` (feature
`wiremock`) drops it on a thread of its own; every test uses that one.

Reported in any Rust file under `crates/` but `crates/axiam-test-support/`:

* the path `wiremock::MockServer`;
* `MockServer` in a `use wiremock::{...}` group;
* a glob, `use wiremock::*`, which brings the type in unnamed.

Usage:
    scripts/check-mock-server-wrapper.py             # check this workspace
    scripts/check-mock-server-wrapper.py --self-test # run the gate's own fixtures

Exit status: 0 = clean, 1 = findings, 2 = the gate could not run.
"""

import os
import re
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRATES_DIR = os.path.join(REPO_ROOT, "crates")
EXEMPT = "axiam-test-support"

COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
PATH = re.compile(r"\bwiremock\s*::\s*(?:MockServer\b|\*)")
GROUP = re.compile(r"\bwiremock\s*::\s*\{")


def blank(match):
    """A comment's lines, kept, so that line numbers stay right."""
    return "\n" * match.group().count("\n")


def group_body(text, start):
    """The text of the brace group that opens just before `start`."""
    depth = 1
    for i in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start:i]
    return text[start:]


def findings(source):
    """Line numbers of `source` that name wiremock's `MockServer`."""
    text = COMMENT.sub(blank, source)
    hits = [m.start() for m in PATH.finditer(text)]
    for m in GROUP.finditer(text):
        body = group_body(text, m.end())
        # A `MockServer` or `*` that is an item of this group itself, not the
        # end of a longer path such as `matchers::*`.
        if re.search(r"(?:^|[{,])\s*(?:MockServer\b|\*)", body):
            hits.append(m.start())
    return sorted({text.count("\n", 0, i) + 1 for i in hits})


def check(crates_dir):
    found, seen = [], 0
    for root, dirs, files in os.walk(crates_dir):
        dirs[:] = sorted(d for d in dirs if d not in ("target", EXEMPT))
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as handle:
                lines = findings(handle.read())
            seen += 1
            found += [(os.path.relpath(path, REPO_ROOT), line) for line in lines]
    return found, seen


def self_test():
    cases = [
        ("use wiremock::MockServer;", [1]),
        ("let s = wiremock::MockServer::start().await;", [1]),
        ("fn f(s: &wiremock::MockServer) {}", [1]),
        ("use wiremock::{Mock, MockServer};", [1]),
        ("use wiremock::{\n    Mock,\n    MockServer,\n};", [1]),
        ("use wiremock::{matchers::{method, path}, MockServer};", [1]),
        ("use wiremock::MockServer as Vault;", [1]),
        ("use wiremock::*;", [1]),
        ("use wiremock::{*};", [1]),
        ("use axiam_test_support::MockServer;\nuse wiremock::{Mock, ResponseTemplate};", []),
        ("use wiremock::matchers::*;", []),
        ("use wiremock::{Mock, matchers::{method, path}};", []),
        ("// wiremock::MockServer\n/* use wiremock::*; */\nfn f() {}", []),
        ("/*\n*/\nuse wiremock::MockServer;", [3]),
    ]
    failed = [(src, want, findings(src)) for src, want in cases if findings(src) != want]
    for src, want, got in failed:
        print(f"self-test: {src!r}: want {want}, got {got}", file=sys.stderr)
    print(f"self-test: {len(cases) - len(failed)}/{len(cases)} passed")
    return 1 if failed else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    found, seen = check(CRATES_DIR)
    if seen == 0:
        print(f"no Rust files under {CRATES_DIR}", file=sys.stderr)
        return 2
    for path, line in found:
        print(f"{path}:{line}: use axiam_test_support::MockServer, not wiremock's")
    print(f"{seen} files, {len(found)} finding(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
