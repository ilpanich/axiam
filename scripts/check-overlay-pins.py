#!/usr/bin/env python3
"""The Raspberry Pi overlay deploys the release and the base's datastore.

    kubectl kustomize infra/rpi5-k3s/overlay | scripts/check-overlay-pins.py [version]

Reads the rendered manifests. The AXIAM images must carry <version> (default:
the tag of k8s/server/deployment.yml), and SurrealDB the image of the base
StatefulSet: an overlay that pins its own falls behind without a sign.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = re.compile(r"^\s*(?:- )?image:\s*[\"']?([^\s\"']+)", re.MULTILINE)


def image_in(path: str, name: str) -> str:
    return next(i for i in IMAGE.findall((ROOT / path).read_text()) if name in i)


def offences(rendered: str, version: str, surrealdb: str) -> list[str]:
    images = IMAGE.findall(rendered)
    want = [f"ghcr.io/ilpanich/axiam/{n}:{version}" for n in ("server", "frontend")] + [surrealdb]
    found = [f"the render has no image {w}" for w in want if w not in images]
    found += [
        f"the render deploys {i}"
        for i in images
        if ("/axiam/" in i or "OWNER/" in i or "surrealdb/" in i) and i not in want
    ]
    return found


def main() -> int:
    server = image_in("k8s/server/deployment.yml", "/server:")
    version = sys.argv[1] if len(sys.argv) > 1 else server.rsplit(":", 1)[1]
    found = offences(sys.stdin.read(), version, image_in("k8s/surrealdb/statefulset.yml", "surrealdb/"))
    for message in found:
        print(f"infra/rpi5-k3s/overlay: {message}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
