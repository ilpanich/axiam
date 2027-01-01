#!/usr/bin/env python3
"""Two properties of the compose deployments.

No compose file mounts a whole TLS directory into a container:
`docker/.secrets/broker-tls` and `vault-tls` hold the CA keys next to the
certificates, so a container gets the single files it reads.

`just prod-up-security` trusts X-Forwarded-For from two pinned addresses, the
frontend's and the network gateway's, never from the whole network.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# `- <path>/broker-tls:<target>`, with or without a trailing slash.
DIRECTORY = re.compile(r"^\s*-\s+\S*\.secrets/(?:broker|vault)-tls/?:")
CA_KEY = re.compile(r"^\s*-\s+\S*\.secrets/(?:broker|vault)-tls/ca(?:-key\.pem|\.key):")


def offences(text: str) -> list[int]:
    return [
        number
        for number, line in enumerate(text.splitlines(), 1)
        if DIRECTORY.match(line) or CA_KEY.match(line)
    ]


def proxy_offences(justfile: str, compose: str) -> list[str]:
    line = re.search(r'export AXIAM_TRUSTED_PROXIES="\$\{AXIAM_TRUSTED_PROXIES:-(.*)\}"', justfile)
    if not line:
        return ["justfile: no AXIAM_TRUSTED_PROXIES default found"]
    found = []
    for name in ("AXIAM_FRONTEND_IP", "AXIAM_NETWORK_GATEWAY"):
        pinned = re.search(r"\$\{" + name + r":-([0-9.]+)\}", compose)
        if not pinned:
            found.append(f"docker-compose.prod.yml: {name} pins no address")
        elif f"${{{name}:-{pinned.group(1)}}}/32" not in line.group(1):
            found.append(f"justfile: trusted proxies do not name {name} as one address")
    if re.sub(r"\$\{AXIAM_(?:FRONTEND_IP|NETWORK_GATEWAY):-[0-9.]+\}/32|,", "", line.group(1)):
        found.append(f"justfile: trusted proxies name more than the two: {line.group(1)}")
    return found


def main() -> int:
    if "--self-test" in sys.argv:
        bad = ["- ./.secrets/broker-tls:/etc/rabbitmq/tls:ro", "- ../docker/.secrets/vault-tls/:/tls",
               "- ./.secrets/broker-tls/ca.key:/ca.key:ro", "- ./.secrets/vault-tls/ca-key.pem:/k"]
        good = ["- ./.secrets/broker-tls/ca.pem:/etc/axiam/broker-tls/ca.pem:ro",
                "- ./.secrets/server-tls:/etc/axiam/server-tls:ro"]
        if any(not offences(x) for x in bad) or any(offences(x) for x in good):
            print("self-test FAILED", file=sys.stderr)
            return 1
        compose = "ipv4_address: ${AXIAM_FRONTEND_IP:-10.0.0.9}\ngateway: ${AXIAM_NETWORK_GATEWAY:-10.0.0.1}"
        pair = "${AXIAM_FRONTEND_IP:-10.0.0.9}/32,${AXIAM_NETWORK_GATEWAY:-10.0.0.1}/32"
        just = 'export AXIAM_TRUSTED_PROXIES="${{AXIAM_TRUSTED_PROXIES:-{}}}"'
        if proxy_offences(just.format(pair), compose) or not all(
            proxy_offences(just.format(x), compose) for x in ("10.0.0.0/24", pair + ",10.0.0.0/24")
        ):
            print("self-test FAILED (proxies)", file=sys.stderr)
            return 1
        print("self-test passed")
        return 0
    files = sorted(ROOT.glob("docker/*.yml")) + sorted(ROOT.glob("benchmarks/targets/*/*.yml"))
    found = [f"{f.relative_to(ROOT)}:{n}" for f in files for n in offences(f.read_text())]
    for place in found:
        print(f"{place}: mounts a TLS directory or a CA key; mount the single files", file=sys.stderr)
    proxies = proxy_offences(
        (ROOT / "justfile").read_text(), (ROOT / "docker/docker-compose.prod.yml").read_text()
    )
    for message in proxies:
        print(message, file=sys.stderr)
    return 1 if found or proxies else 0


if __name__ == "__main__":
    sys.exit(main())
