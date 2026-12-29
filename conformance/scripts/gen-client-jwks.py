#!/usr/bin/env python3
"""Mint one client keypair, ES256 or PS256, as a pair of JWK Sets.

Why this exists
---------------
The `private_key_jwt` FAPI 2.0 lane needs two things that are the SAME key seen
from opposite sides of the trust boundary:

  * AXIAM registers the **public** JWKS — that is the client's credential, and
    `axiam_oauth2::private_key_jwt` verifies an assertion against it.
  * The conformance suite is handed the **private** JWKS, because the suite is
    the client and has to sign the assertion.

`conformance-run` has always driven the private-key-jwt plan, and
`register-clients.sh` has never provisioned a client for it, so that third of
the FAPI lane could not run at all. Splitting the key generation into its own
script keeps the registrar readable and makes this half independently testable:
`gen-client-jwks.py --kid k | jq .public` is a thing you can look at.

Which algorithm
---------------
Both are in AXIAM's permitted profile (`axiam_oauth2::jose::PERMITTED_ALGORITHMS`
= PS256, ES256, EdDSA).

  * `PS256` for the `private_key_jwt` clients. The suite's
    `ensure-signed-client-assertion-with-RS256-fails` re-labels the client's own
    key RS256, so it needs an RSA key and SKIPS on any other. It says the skip is
    harmless only for a server that does not support PS256, and AXIAM's discovery
    document advertises PS256.
  * `ES256` (the default) for the mTLS lane's keys, which only satisfy the suite's
    setup check.

AXIAM's EdDSA support is pinned by unit tests in `private_key_jwt.rs`.

Output: one JSON object on stdout, `{"public": <jwks>, "private": <jwks>}`.
"""

import argparse
import base64
import json
import sys

from cryptography.hazmat.primitives.asymmetric import ec, rsa


def b64u(value: int, length: int) -> str:
    """Base64url, unpadded, fixed-width — RFC 7518 §6.2.1.2.

    The fixed width matters: a P-256 coordinate whose big-endian encoding
    happens to have a leading zero byte is still 32 bytes, and trimming it
    produces a JWK that some verifiers accept and others reject. Encoding from
    `int` without a length would trim it roughly one time in 256, which is
    exactly often enough to look like a flaky test.
    """
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode()


def ec_members() -> tuple[dict, dict]:
    """The public and private JWK members of a new P-256 key."""
    numbers = ec.generate_private_key(ec.SECP256R1()).private_numbers()
    pub = numbers.public_numbers
    return (
        {"kty": "EC", "crv": "P-256", "x": b64u(pub.x, 32), "y": b64u(pub.y, 32)},
        {"d": b64u(numbers.private_value, 32)},
    )


def rsa_members() -> tuple[dict, dict]:
    """The public and private JWK members of a new RSA-2048 key (RFC 7518 §6.3)."""
    numbers = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
    pub = numbers.public_numbers

    # RSA integers are minimal-length, unlike the fixed-width EC coordinates.
    def uint(value: int) -> str:
        return b64u(value, (value.bit_length() + 7) // 8)

    return (
        {"kty": "RSA", "n": uint(pub.n), "e": uint(pub.e)},
        {
            "d": uint(numbers.d),
            "p": uint(numbers.p),
            "q": uint(numbers.q),
            "dp": uint(numbers.dmp1),
            "dq": uint(numbers.dmq1),
            "qi": uint(numbers.iqmp),
        },
    )


MEMBERS = {"ES256": ec_members, "PS256": rsa_members}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kid", required=True, help="key id, carried in both sets")
    parser.add_argument("--alg", choices=sorted(MEMBERS), default="ES256",
                        help="signature algorithm the key declares (default: ES256)")
    args = parser.parse_args()

    # `alg` is not decoration here. AXIAM derives the verification algorithm
    # from the KEY, never from the assertion header (see jose.rs), and a key
    # that declares an algorithm outside the profile is refused rather than
    # reinterpreted. The suite reads it too, to decide which modules apply.
    public, secret = MEMBERS[args.alg]()
    public |= {"kid": args.kid, "alg": args.alg, "use": "sig"}
    private = public | secret

    json.dump({"public": {"keys": [public]}, "private": {"keys": [private]}}, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
