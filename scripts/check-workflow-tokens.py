#!/usr/bin/env python3
"""A job that can mint an identity compiles nothing.

``id-token: write`` lets every process of a job ask for the workflow's OIDC
token, and a publish step holds a registry token beside it. Compiling runs the
build scripts and procedural macros of every dependency, so such a job runs no
``cargo`` command that compiles: ``cargo publish`` only with ``--no-verify``,
the verification having run in a job without identity (release-opaque.yml,
job ``crate``).

Usage:
    scripts/check-workflow-tokens.py               # .github/workflows
    scripts/check-workflow-tokens.py --self-test
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPILES = re.compile(
    r"\bcargo\s+(?:\+\S+\s+)?(build|test|check|clippy|run|package|install|bench|doc|llvm-cov)\b"
)
PUBLISH = re.compile(r"\bcargo\s+(?:\+\S+\s+)?publish\b[^\n]*")


def jobs(text):
    """(name, body without comment lines) for every job of a workflow."""
    name, body, inside = None, [], False
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if re.match(r"^\S", line):
            inside = line.startswith("jobs:")
            continue
        start = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if inside and start:
            if name:
                yield name, "\n".join(body)
            name, body = start.group(1), []
        elif name:
            body.append(line)
    if name:
        yield name, "\n".join(body)


def findings(text):
    top = "\n".join(
        line for line in text.split("\njobs:", 1)[0].splitlines() if not line.lstrip().startswith("#")
    )
    everywhere = "id-token: write" in top or "write-all" in top
    for name, body in jobs(text):
        if not (everywhere or "id-token: write" in body or "write-all" in body):
            continue
        joined = body.replace("\\\n", " ")
        for match in COMPILES.finditer(joined):
            yield name, f"cargo {match.group(1)}"
        for match in PUBLISH.finditer(joined):
            if "--no-verify" not in match.group(0):
                yield name, "cargo publish without --no-verify"


def self_test():
    head = "on: push\njobs:\n  publish:\n    permissions:\n      id-token: write\n    steps:\n"
    cases = [
        (head + "      - run: cargo publish -p x\n", 1),
        (head + "      - run: cargo publish --locked --no-verify -p x\n", 0),
        (head + "      - run: |\n          cargo publish \\\n            -p x\n", 1),
        (head + "      - run: cargo +stable build --release\n", 1),
        (head + "      # cargo build is what this job must not do\n      - run: echo\n", 0),
        ("# id-token: write\non: push\njobs:\n  c:\n    steps:\n      - run: cargo test\n", 0),
        ("on: push\njobs:\n  crate:\n    steps:\n      - run: cargo package -p x\n", 0),
    ]
    failed = [text for text, want in cases if len(list(findings(text))) != want]
    for text in failed:
        print(f"FAIL:\n{text}")
    if not failed:
        print("check-workflow-tokens: self-test passed")
    return 1 if failed else 0


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    bad = 0
    for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
        for job, what in findings(path.read_text()):
            print(f"{path.name}: job `{job}` holds id-token: write and runs {what}")
            bad = 1
    if not bad:
        print("check-workflow-tokens: no job that holds id-token: write compiles")
    return bad


if __name__ == "__main__":
    sys.exit(main())
