"""Tests for gen-client-jwks.py. Needs `cryptography`, as the script does."""

import base64
import json
import pathlib
import subprocess
import sys
import unittest

try:
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    rsa = None

SCRIPT = pathlib.Path(__file__).with_name("gen-client-jwks.py")


def mint(*args: str) -> tuple[dict, dict]:
    out = subprocess.run([sys.executable, str(SCRIPT), "--kid", "k1", *args],
                         check=True, capture_output=True, text=True).stdout
    sets = json.loads(out)
    return sets["public"]["keys"][0], sets["private"]["keys"][0]


def uint(value: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)), "big")


@unittest.skipIf(rsa is None, "cryptography is not installed")
class GenClientJwks(unittest.TestCase):
    def test_the_default_is_es256(self):
        public, private = mint()
        self.assertEqual((public["kty"], public["crv"], public["alg"]), ("EC", "P-256", "ES256"))
        self.assertEqual(set(private) - set(public), {"d"})

    def test_ps256_is_a_consistent_rsa_2048_key(self):
        public, private = mint("--alg", "PS256")
        self.assertEqual((public["kty"], public["alg"], public["kid"]), ("RSA", "PS256", "k1"))
        self.assertEqual(uint(public["n"]).bit_length(), 2048)
        n = {k: uint(private[k]) for k in ("n", "e", "d", "p", "q", "dp", "dq", "qi")}
        # `private_key()` refuses numbers that do not belong together.
        rsa.RSAPrivateNumbers(
            p=n["p"], q=n["q"], d=n["d"], dmp1=n["dp"], dmq1=n["dq"], iqmp=n["qi"],
            public_numbers=rsa.RSAPublicNumbers(e=n["e"], n=n["n"]),
        ).private_key()

    def test_the_public_set_carries_no_private_member(self):
        for alg in ("ES256", "PS256"):
            public, private = mint("--alg", alg)
            self.assertFalse(set(public) & {"d", "p", "q", "dp", "dq", "qi"}, alg)
            self.assertEqual(public, {k: private[k] for k in public})


if __name__ == "__main__":
    unittest.main()
