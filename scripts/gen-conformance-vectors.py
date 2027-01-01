#!/usr/bin/env python3
"""AXIAM conformance vectors (contract 1.77, CONTRACT 34.21). Standard library only.

Writes sdks/conformance-vectors.json. With --check, writes nothing, compares
the vectors with that file and exits 1 when they differ.

The keys are TEST KEYS. Their private halves were thrown away after the signatures
below were made, so a new signed case needs a key of its own in KEYS. This script
verifies every stored signature. Its arithmetic is for that purpose only: it is not
constant-time and no product code uses it.
"""
import base64, hashlib, hmac, json, pathlib, re, sys
from urllib.parse import parse_qs, urlsplit

COMMITTED = pathlib.Path(__file__).resolve().parent.parent / "sdks" / "conformance-vectors.json"

# TEST KEYS, public halves (RFC 7517).
KEYS = {
  "ed": {"kty": "OKP", "crv": "Ed25519", "x": "ZlWsTNw6rW4_fFzOOk-YV4KRbVxC1oBSd84BVvBAPFg"},
  "p384": {"kty": "EC", "crv": "P-384", "x": "b8qTdkFnYloT6UDXHLCCMoCEtTwVwANGpUZQuetjPiIBWNA_VeWW0w5mE_krMfJG", "y": "gLQTw8N1GhL5mr00tCmP5KPucMiTd_wYxR3a9LOsNVX8Y7sOWvXbS2WZ2pncibmD"},
  "p256": {"kty": "EC", "crv": "P-256", "x": "2dEyuDlxpYREDWpOcHybsBQpVaif8kWDwX-SVLoPGIc", "y": "4ClzFRDuegEpQIru48z2f83NdyUBezsk1FeD4a2l-WA"},
  "rsa": {"kty": "RSA", "n": 
      "qtWChIHKHFse5fZItLvyNNVfdISFuXt26lLUx8hXzWSF_th1M2J3uIJ5z9LRI6Cs7JpVT80Af1zni4flDCW-"
      "PaoZCXmxoQ96lhWfj2Orp5rwK24KqXNhpaOVsK_awAc07Ws6bltl9PNQKMWX9YYSv-YrOW02gdf-8JGKPzkYfXZ1S7-"
      "W56VmXpuprwwHDsjwFcVaxKadChMjw92srHaoj7XzjoHCVN1ZkPJ8BztXYqzXIbN8VooOTGl6yTAD-"
      "3iqV_o9jq2_szQrJjlEJyhFHVpJmDmv-16sBPpvbIpy7EKnfVNaYENlLBcohEmmWTkUi9zs3aCkdmYY3a9C6eHZYw", "e": "AQAB"},
}
# The signature of each signed case, by its name.
SIG = {
  "eddsa":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "es384":
    "uAk9Y8DJlpfMIOOwOVJ9tgmV9z_nLJzkNZvDj1l2gPhEt_X_I0gG8uPFI6XdfEUiZa_8mth3kBn87F3nlSXg0ivY1gcI2tP7"
    "t0VAudk2hURnTq7f-wBhK9azofSI9VJn",
  "eddsa_among_unknown_keys":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "es384_among_unknown_keys":
    "J842mMQCJlEFW4I9gAgSI1yYGkTMs4000KbwaIKh2PqD8EVl2pAZMWJaxOYOvBccDl8jPHOjBRde8bT8G2IdyYp3MdK4P7EE"
    "LXmHS9jiQXyYv8mKbTaCgv1Lu9_9tWAN",
  "eddsa_key_without_alg":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "es384_key_without_alg":
    "DZhuigP0Vnhoy3aQr-yJ0WfAgdSfTOk0ELlQJa9R6Mlnz2wyaG6sPA5kutSQyQ7uVymT6MMfLbrse3K6NRY2J5peuQk1Nc83"
    "vCfnWzCsvEtQJtOVpbccXE01BnTo3dq-",
  "header_es384_key_ed25519":
    "iw8mjRa-ieeJ0ZSvys9H3-T8vWTf2BIOF0IerFI9P8JC3p47KPjsxjlzjhl_iBnQxIIIhBm8SrqR_rstcR8yCw",
  "header_eddsa_key_p384":
    "sF7Z_871I2PI8jBUtL3OfnaNJ5NRmAzF_sDV-"
    "ipKSGypiONR-29KL0ftPoTgHwU6ABXiRgWzgbJ7XFVyJg5SJxZyGt8CmknNqYk68vUznwMgOg9jBk6fDIjjc_TZhq5U",
  "ed25519_key_says_es384":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "ed25519_key_says_es384_header_too":
    "iw8mjRa-ieeJ0ZSvys9H3-T8vWTf2BIOF0IerFI9P8JC3p47KPjsxjlzjhl_iBnQxIIIhBm8SrqR_rstcR8yCw",
  "ed25519_key_says_es256":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "p384_key_says_eddsa":
    "l4ARMWkqOgAxPm3mKxiAbHqPOdXriOqWWDY5gqjKb0tLoHQAfWWr7jAo0ZobyUV8te0e_SSVFm8LK0c9HN_46ziH0uK-"
    "n_wjTik-yes0eqjG3cz2neqg-FSU1m8QcdoX",
  "p384_key_says_es256":
    "A6o9x_Kj4jZD95gW7t4HQNbJCL9FyIVwAMX5L0_LYWS3gYh123QN84s7QSvqQuUwC6N_c9t5h4v6SRYSs5qdsND2VUOuUwPZ"
    "PD0jM9TA_tFcJFQiEPyXcpDqTczkYdkv",
  "key_alg_empty":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "key_alg_null":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "key_alg_number":
    "2tx47UhXXOjVsBm6wOtR3eUf5LDKWGglupUr3iAbXOB_cq4GFNpS03V1X6Di_z2t4X2UYdtTnIwx8iWNItbyw2Z24FhOdP5o"
    "ZPOgbdbSPy8VNbqH7-MAiWQ1_RM3xfR2",
  "es256":
    "55AAU0mZbsCfFRWIVe4oUEm-lCA_R6nJUYqpwLCLYwuDu2xZge2Vfwb9sZLmYWKg4TH3tmBb_nFZ0MjbBgHC5w",
  "p256_key_says_es384":
    "R1lJTNMD074R18l_Mg9k71KZO1fmL1ft3NxDPZShLN41kPoZvyMq0F0xB-ThYMkGlMxftn27Ox1Z-9gVdh0XXg",
  "p256_key_without_alg":
    "2c56dLLHUeowEPoQ1Gp8qTc3vIiN0RmkDDzr6mEjqbicK-Q99_EcvwuM6BvfS-WghJ821wfe3ZqxoRPBjAlIug",
  "es384_der_signature":
    "rOwgM0D8fn7ncQ0IT-0qBejh7X5RwbTKDhc7KBtWKI2wroRVXb2A4rt8FCWWDemm-"
    "q1ssRuriPC5NodakBccReWyqdtCB8FHujEEdmQkhakcLAFk02acWv7ULFrqSnBW",
  "es384_short_signature":
    "k-uhJqsLVv8DrpG-7B-"
    "yeFubpYVk2eQHzXhHoLTuCTp68IkIlqanl2SZWDbJBRJt0mfhA54uR5tWFFyP3KCmRoG8CgHqDH0SbR9Cc1b3HKkSpSkhTHZ"
    "O1lYi6hApatzw",
  "es384_zero_signature":
    "7QKUkNXHiajZGd31CQI4r-X78uHQ_UNbkn4O72yqniJD-fP2LzCNrZp_11NkHlBNjtHjBP_FDJVFZ-"
    "FObCkSuVd5qUgDlCqo9PUrccUGWwsiPqEY7EoWE-mAfVWrXq8v",
  "es384_point_off_curve":
    "oRUJnpQbKC5Lcx3d50QcqYNg8dBskkLRl8XuRjuSO-o45Ea2g5bUxp4bE5ExlNFJDmG1eC4_FSWtyI-"
    "28gS9TKW1ofNcKzV6FJ6tZSukVCzUS1guXVz7hoWxB1O8kOoi",
  "eddsa_bad_signature":
    "awnUxGhYbJULPwEw_NLBOqYZ8wFUULZRyUt7FzGQGaiwVOGY_cpnppyK_fwYbAYDosqBivi-XxC98iANVgC2AQ",
  "es384_bad_signature":
    "twifDBDvjNKDxhb0mz1Tx2D8aVFEJ1amR6o8OpAe4lPubndjUEln1xjFt_0-"
    "4Bt5hFd9elg2fqXhmkeHOFP2DL8o4tXPSZzmlbR6EWktP8i_bVrL4AUbPNppnB4Cvv3g",
  "eddsa_no_kid":
    "O92pCPaKiccaJ3yythrTsPwORtSSRpzSIjOSfKb8Vn4xoEugHq1N17kne9PqYXb6yCdJ9OjWrTpCLYDyhX_CBA",
  "es384_unknown_kid":
    "jvtz5iSU1ZzMLbJ451xfcNGtnOHKPBtS1msXcGSw6OEOPiEaDFmzGUiXNuIdhxO8h9DdJYnw-"
    "UAw7VcIIYGLwjUiUSiOwQWU3oEJgeI2UII-S9s67kxpV0OY7DMm2YTz",
  "id_token_eddsa":
    "A8CQbJ7aE6Sk6VXsU_NEWGNoTP34N0vX1pckaSnaQjnVInZgZbnzu_Y3NL8wXgqDBRD8BY_4YYJK1AeqoYVzCw",
  "id_token_es384":
    "MqgCRIyfJwquprGMtlrOL8Mz1s4_Y0ssyaZdVL-"
    "WHKa0x5_oA8vky99J3PPL3Jx5uHdogO8PY_PG5H081ZwR6Od4NcFvP55mFZJhwnjtgcDA2QE9cPWHfD3F4pLrIemc",
  "id_token_header_es384_key_ed25519":
    "nKDuL2gichEf2TrRMgi6Fi5xOg5GphiJ6p0a3hGDF7Xc2WTyG02I4JsT_9voJNKdo1LiR3FCYcIMRJ61_eJ5Ag",
  "logout_token_eddsa":
    "gPc-Mx0RO02ItzoeKarR3g_YaOcgpCfgZ5ysK-zIpoH0T_D2kxA2WIbWpT6m4FYIN92tRX7FLkhixmQW7TSVAA",
  "logout_token_es384":
    "uIqCTFbZNUVUJIxDr0UzNBalnDmmHnlZcGcCc1bdwPN7WWDz2oWbsxNDBskQFS97BdsVOZiZ9projktheMqnw5dHnJKGs_R6"
    "q8_ZUPvJ3W-lrVD65B8VIs3dgo1XephI",
  "logout_token_header_es384_key_ed25519":
    "MnrokzIAOqi-iAgzjwH0aD335m1K0PxRxAN1GF9vds8E8bncJDDT-Wq6VQO8w6ILRB2vuFOKq2-4wx_ARMerCg",
  "set_eddsa":
    "b3iGczSvnQVIUzpm-zKmcStmLeLR15nTiZ5HguHxkon30IO2QaZz97zmI_tq8vr_ouQHQa-mlFIDsd2YMWclBg",
  "set_es384":
    "ffFB-_DQvFdAQknkrw_Jxz1hOOpFRMfzh33-"
    "0tO3YOR0WZzqwNU7eVdRhWyrq4sfAGYu7hoIVYBw67WWwEMSYQsgMxDbHXb5roPARz6I8ivC0URHhfSisqyCvW06Oco-",
  "set_header_es384_key_ed25519":
    "EJHakvhXJUZLHBz06tgZF328nerXokg9yt6ohcdNRyW6xUc2WjC7rj5ECOFBR1nRo_myAVaPS42Ddx85Ga59BA",
  "proof_ps256":
    "CXme6KbZNx8LJ-o_bBpkWyUsmu2YchO7xN79UxjQMokVFO1sUTZuAJyxwULMcZble5uBpyOE5kcKP9BFF9uRpkpJrBHEqQRy"
    "KnExRGBK3y3yPZGlWowonAy30gRrG0XZ3JbfjbvhxnS0TgZYYzaQBVvviCbz6mKw8_E6lwiwnyynXGXfnNWNjCpMCtkPwav_"
    "aqUFKw-HCKEpn2qx1qzXkUonjIEHYY1ttXcGwH4XMEyYuAyhxNMKGUs42wdgyL07Y70l3fM-"
    "fFi0WD019eKmywvjs83fMmINKUv2FiQpkBqNuaZzNfnzcEu2PRVu85N3nVf97IQ-t9NtfRgZLCI1ug",
  "proof_es256":
    "AZmgyE69T3qnODALyeHoMoLxJuoqg0-eaaBm8NAuqqyFFGU-0tSQrMWm82KUMk4WmlkyQOTd-SvKMADupyouFw",
  "proof_eddsa":
    "lOmyhMiYEjmHI-nT0clzyIWS7feKXYVtP4OGyRN7qFO67VZ1iG93CFlelooKrc_DYp54UCmDxEZEMfDgTK2jCQ",
  "proof_es384":
    "ss0Kr4LNq1kd9BwFI7HiZSGKW7EENfpMEJJAiw0g3P-x-P4LK8gBPKl3R5bYIbgy2wuNU-"
    "3oTo0AStXuxYjsFrO8a4UoKvGYtcm5NLjY2SgYVpeGs7F-8cYZng1PLX0J",
  "proof_rs256":
    "OkhHQpDilMq_qfl3weoWleN8sp-7vLZUNgFPGnHCUgXNgBm87GjGRempTyToDpETSEIw6aEhBRT-"
    "2yPofVZPlLq2C6j33DVZalEFbTx13qX9FI3G--PhW08ffcAe4bHWWj6Qk_AQNbTEC0bb8nxJHin_hZwXez0T-0j4K-"
    "FpK_HQvv2YvK1HhB7is07TCwj6875DWkaaidZFvBVFFuOLoGxgUfI_4McYANpeXwt6TMPDcUZteJmDEZYLX7XX2H2L0hxD4E"
    "QgTRWmjsDBdQ8YHuI3pWBFWkDfYIbgh9TW5XUm3urpZjBGn0qjav6fHL6hV3rISie8yk29M_VtikOc5Q",
  "proof_es384_with_p256_key":
    "Tz25SYrWnRrWy7AgXIDYQAU8uzq-FRCF9muih5jApGheyE5uamYKl2Zq0DvqXuscXuyLnJvzOEHjGl3KDQ_3wg",
  "proof_es256_with_p384_key":
    "R7SIv-5OCG1FyGRFK1Lz7bEG-AoM8sB73lU-"
    "sqOh7dl4z0Y1r9HIdRXpPIRB3rEdmcTv7ftQw8EsJqdBN7do9BCVEpsijgnFw0VsIRkNxNDs_ZZAdBEYAJurc6x87Qhr",
  "proof_header_names_another_algorithm":
    "nprmQkKGw9rjC___97NqDiQ0xhYw70lqjKSEMGzl8dbSupUMOD1R55FjYcniDvslUYBQtlx0zKIQVaJCM5ZuCQ",
  "proof_jti_256_bytes":
    "T7zP5se8a3woeJNm5owYGsNuZchEZ-ydDhCIEh0vW2UvYl38Y8Gmg_aqwgKtFLuk3H6zrzdLTwDhoyRnlQ2uAA",
  "proof_jti_257_bytes":
    "98XqNhaesEPy0jnxtD3EhX9ornT_HLRXLp0vNv_CEGuNdoaYudMyI17aO2WfhIJRQBAvqf1aU6TZjR5C2cQYAw",
}

NOW = 1798761600  # 2027-01-01T00:00:00Z
TENANT = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"
ISS, CLIENT = "https://iam.example.test", "portal"
SUB, SID = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def dumps(o): return json.dumps(o, separators=(",", ":"), ensure_ascii=False).encode()
def num(s): return int.from_bytes(unb64(s), "big")

# --- signature checks -------------------------------------------------------------
CURVES = {  # p, b, n, G (a = -3), coordinate length, hash
  "P-256": (2**256 - 2**224 + 2**192 + 2**96 - 1,
    0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
    (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5), 32, "sha256"),
  "P-384": (2**384 - 2**128 - 2**96 + 2**32 - 1,
    0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
    (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    48, "sha384"),
}

def on_curve(jwk):
    p, b, *_ = CURVES[jwk["crv"]]
    x, y = num(jwk["x"]), num(jwk["y"])
    return (y * y - (x**3 - 3 * x + b)) % p == 0

def ec_ok(jwk, data, sig, digest=None):
    p, _, n, G, size, h = CURVES[jwk["crv"]]
    def add(P, Q):
        if P is None or Q is None: return P or Q
        if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
        m = (3 * P[0]**2 - 3) * pow(2 * P[1], -1, p) if P == Q else (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p)
        x = (m * m - P[0] - Q[0]) % p
        return x, (m * (P[0] - x) - P[1]) % p
    def mul(k, P):
        R = None
        while k: R, P, k = add(R, P) if k & 1 else R, add(P, P), k >> 1
        return R
    if len(sig) != 2 * size or not on_curve(jwk): return False
    r, s = int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big")
    if not (0 < r < n and 0 < s < n): return False
    d = hashlib.new(digest or h, data).digest()
    e = int.from_bytes(d, "big") >> max(0, 8 * len(d) - n.bit_length())
    w = pow(s, -1, n)
    R = add(mul(e * w % n, G), mul(r * w % n, (num(jwk["x"]), num(jwk["y"]))))
    return R is not None and R[0] % n == r

def ed_ok(jwk, data, sig):
    q, L = 2**255 - 19, 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, -1, q) % q
    def point(b):
        y = int.from_bytes(b, "little"); sign, y = y >> 255, y & (2**255 - 1)
        xx = (y * y - 1) * pow(d * y * y + 1, -1, q) % q
        x = pow(xx, (q + 3) // 8, q)
        if (x * x - xx) % q: x = x * pow(2, (q - 1) // 4, q) % q
        assert (x * x - xx) % q == 0
        return (q - x if x & 1 != sign else x), y
    def add(P, Q):
        t = d * P[0] * Q[0] * P[1] * Q[1] % q
        return ((P[0] * Q[1] + Q[0] * P[1]) * pow(1 + t, -1, q) % q,
                (P[1] * Q[1] + P[0] * Q[0]) * pow(1 - t, -1, q) % q)
    def mul(k, P):
        R = (0, 1)
        while k: R, P, k = add(R, P) if k & 1 else R, add(P, P), k >> 1
        return R
    if len(sig) != 64: return False
    A, s = unb64(jwk["x"]), int.from_bytes(sig[32:], "little")
    k = int.from_bytes(hashlib.sha512(sig[:32] + A + data).digest(), "little") % L
    B = (None, 4 * pow(5, -1, q) % q)
    return s < L and mul(s, point(B[1].to_bytes(32, "little"))) == add(point(sig[:32]), mul(k, point(A)))

def rsa_ok(jwk, data, sig, pss):
    n, h = num(jwk["n"]), hashlib.sha256(data).digest()
    size = (n.bit_length() + 7) // 8
    em = pow(int.from_bytes(sig, "big"), num(jwk["e"]), n).to_bytes(size, "big")
    if not pss:
        info = bytes.fromhex("3031300d060960864801650304020105000420") + h
        return em == b"\0\1" + b"\xff" * (size - 3 - len(info)) + b"\0" + info
    masked, H = em[:-33], em[-33:-1]
    mask = b"".join(hashlib.sha256(H + i.to_bytes(4, "big")).digest() for i in range(size // 32 + 1))
    db = bytes(a ^ b for a, b in zip(masked, mask)); db = bytes([db[0] & 0x7f]) + db[1:]
    return em[-1] == 0xbc and db[:-32] == b"\0" * (len(db) - 33) + b"\1" \
        and hashlib.sha256(b"\0" * 8 + h + db[-32:]).digest() == H

def verifies(jwk, alg, data, sig):
    """Whether `sig` is good under this key and algorithm, whatever the contract allows."""
    if alg == "EdDSA": return jwk["kty"] == "OKP" and ed_ok(jwk, data, sig)
    if alg in ("ES256", "ES384"):
        return jwk["kty"] == "EC" and ec_ok(jwk, data, sig, "sha" + alg[2:])
    return jwk["kty"] == "RSA" and rsa_ok(jwk, data, sig, alg == "PS256")

def jws(name, key, alg, header, claims, edit=None):
    """A compact JWS whose stored signature is checked here under `key` and `alg`."""
    data = (b64(dumps(header)) + "." + b64(dumps(claims))).encode()
    sig = unb64(SIG[name])
    assert verifies(KEYS[key], alg, data, sig), name
    if edit: sig = edit(sig)
    return data.decode() + "." + b64(sig)

# --- jws: CONTRACT 12.4 rule 1, 10.1 rule 1, 12.7.3, 32.7 ---------------------------
TYP = {"access_token": "at+jwt", "id_token": "JWT", "logout_token": "logout+jwt", "set": "secevent+jwt"}
BASE = {"iss": ISS, "iat": NOW - 60, "jti": "55555555-5555-4555-8555-555555555555"}
CLAIMS = {
  "access_token": {**BASE, "sub": SUB, "aud": "axiam:user", "tenant_id": TENANT, "sid": SID, "exp": NOW + 840},
  "id_token": {**BASE, "sub": SUB, "aud": CLIENT, "nonce": "n-1", "auth_time": NOW - 60, "exp": NOW + 840},
  "logout_token": {**BASE, "sub": SUB, "aud": CLIENT, "sid": SID, "exp": NOW + 60,
                   "events": {"http://schemas.openid.net/event/backchannel-logout": {}}},
  "set": {**BASE, "aud": "https://receiver.example.test", "txn": "t-1",
          "sub_id": {"format": "iss_sub", "iss": ISS, "sub": SUB},
          "events": {"https://schemas.openid.net/secevent/caep/event-type/session-revoked":
                     {"event_timestamp": NOW - 60}}},
}
LISTED = {("OKP", "Ed25519"): "EdDSA", ("EC", "P-384"): "ES384"}

def pub(key, **over):
    """The key as a JWKS carries it. alg=ABSENT leaves the member out."""
    jwk = {**KEYS[key], "kid": key, "use": "sig", "alg": {"ed": "EdDSA", "p384": "ES384", "p256": "ES256"}[key], **over}
    return {k: v for k, v in jwk.items() if v is not ABSENT}
ABSENT = object()
STRANGE = [{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "use": "sig", "pub": "AAAA"},
           {"kty": "EC", "crv": "P-521", "alg": "ES512", "kid": "p521", "use": "sig", "x": "AA", "y": "AA"},
           {"kty": "future", "kid": "new"}]
BOTH = [pub("ed"), pub("p384")]

def reference(c):  # the order of CONTRACT 12.4 rule 1 and 2
    head, body, sig = c["token"].split(".")
    h = json.loads(unb64(head))
    if h.get("alg") not in LISTED.values(): return "refuse"
    found = [k for k in c["jwks"]["keys"] if k.get("kid") == h.get("kid") is not None]
    if not found: return "refuse"
    jwk = found[0]
    implied = LISTED.get((jwk.get("kty"), jwk.get("crv")))
    if implied is None or jwk.get("alg", implied) != implied or h["alg"] != implied: return "refuse"
    return "accept" if verifies(jwk, implied, (head + "." + body).encode(), unb64(sig)) else "refuse"

def signed(name, expect, key, alg, jwks=None, header=None, kind="access_token", edit=None, why=None):
    head = {"alg": alg, "typ": TYP[kind], "kid": key, **(header or {})}
    head = {k: v for k, v in head.items() if v is not ABSENT}
    c = dict(name=name, kind=kind, token=jws(name, key, alg, head, CLAIMS[kind], edit),
             jwks={"keys": BOTH if jwks is None else jwks}, expect=expect)
    if why: c["why"] = why
    assert reference(c) == expect, name
    return c

def der(sig):
    def part(b):
        b = b.lstrip(b"\0"); b = b"\0" + b if b[0] & 0x80 else b
        return b"\2" + bytes([len(b)]) + b
    body = part(sig[:48]) + part(sig[48:])
    return b"\x30" + bytes([len(body)]) + body
flip = lambda s: s[:-1] + bytes([s[-1] ^ 1])
off = {**pub("p384"), "y": b64((num(KEYS["p384"]["y"]) ^ 1).to_bytes(48, "big"))}

jws_cases = [
  signed("eddsa", "accept", "ed", "EdDSA"),
  signed("es384", "accept", "p384", "ES384"),
  signed("eddsa_among_unknown_keys", "accept", "ed", "EdDSA", STRANGE + BOTH),
  signed("es384_among_unknown_keys", "accept", "p384", "ES384", STRANGE + BOTH),
  signed("eddsa_key_without_alg", "accept", "ed", "EdDSA", [pub("ed", alg=ABSENT)]),
  signed("es384_key_without_alg", "accept", "p384", "ES384", [pub("p384", alg=ABSENT)]),
  signed("header_es384_key_ed25519", "refuse", "ed", "EdDSA", header={"alg": "ES384"}, why="header and key differ"),
  signed("header_eddsa_key_p384", "refuse", "p384", "ES384", header={"alg": "EdDSA"}, why="header and key differ"),
  signed("ed25519_key_says_es384", "refuse", "ed", "EdDSA", [pub("ed", alg="ES384")], why="alg contradicts kty"),
  signed("ed25519_key_says_es384_header_too", "refuse", "ed", "EdDSA", [pub("ed", alg="ES384")],
         header={"alg": "ES384"}, why="alg contradicts kty"),
  signed("ed25519_key_says_es256", "refuse", "ed", "EdDSA", [pub("ed", alg="ES256")], why="alg contradicts kty"),
  signed("p384_key_says_eddsa", "refuse", "p384", "ES384", [pub("p384", alg="EdDSA")], why="alg contradicts kty"),
  signed("p384_key_says_es256", "refuse", "p384", "ES384", [pub("p384", alg="ES256")], why="alg contradicts crv"),
  signed("key_alg_empty", "refuse", "ed", "EdDSA", [pub("ed", alg="")], why="present and not listed"),
  signed("key_alg_null", "refuse", "ed", "EdDSA", [pub("ed", alg=None)], why="present and not listed"),
  signed("key_alg_number", "refuse", "p384", "ES384", [pub("p384", alg=7)], why="present and not listed"),
  signed("es256", "refuse", "p256", "ES256", BOTH + [pub("p256")], why="not listed, although the signature is good"),
  signed("p256_key_says_es384", "refuse", "p256", "ES384", BOTH + [pub("p256", alg="ES384")],
         why="ES384 is bound to P-384"),
  signed("p256_key_without_alg", "refuse", "p256", "ES384", BOTH + [pub("p256", alg=ABSENT)],
         why="this key type implies nothing"),
  signed("es384_der_signature", "refuse", "p384", "ES384", edit=der, why="not the 96 bytes r || s"),
  signed("es384_short_signature", "refuse", "p384", "ES384", edit=lambda s: s[:95], why="not 96 bytes"),
  signed("es384_zero_signature", "refuse", "p384", "ES384", edit=lambda s: bytes(96), why="r and s are zero"),
  signed("es384_point_off_curve", "refuse", "p384", "ES384", [off], why="the key is not a point of P-384"),
  signed("eddsa_bad_signature", "refuse", "ed", "EdDSA", edit=flip),
  signed("es384_bad_signature", "refuse", "p384", "ES384", edit=flip),
  signed("eddsa_no_kid", "refuse", "ed", "EdDSA", [pub("ed")], header={"kid": ABSENT}, why="no single-key fallback"),
  signed("es384_unknown_kid", "refuse", "p384", "ES384", header={"kid": "gone"}),
]
none = b64(dumps({"alg": "none", "typ": "at+jwt", "kid": "ed"})) + "." + b64(dumps(CLAIMS["access_token"]))
hs = (b64(dumps({"alg": "HS256", "typ": "at+jwt", "kid": "ed"})) + "." + b64(dumps(CLAIMS["access_token"])))
pq = (b64(dumps({"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "pq"})) + "." + b64(dumps(CLAIMS["access_token"])))
for name, token in [("alg_none", none + "."), ("ml_dsa_65_names_its_key", pq + ".AAAA"),
    ("hs256_with_public_key", hs + "." + b64(hmac.new(unb64(KEYS["ed"]["x"]), hs.encode(), hashlib.sha256).digest()))]:
    jws_cases.append(dict(name=name, kind="access_token", token=token, jwks={"keys": STRANGE + BOTH}, expect="refuse",
                          why="not listed; no JWKS fetch"))
    assert reference(jws_cases[-1]) == "refuse"
for kind in ("id_token", "logout_token", "set"):
    jws_cases += [signed(f"{kind}_eddsa", "accept", "ed", "EdDSA", kind=kind),
                  signed(f"{kind}_es384", "accept", "p384", "ES384", kind=kind),
                  signed(f"{kind}_header_es384_key_ed25519", "refuse", "ed", "EdDSA", header={"alg": "ES384"}, kind=kind,
                         why="header and key differ")]

# --- dpop_algorithms: 21.7.2 --------------------------------------------------------
ATH_TOKEN = "opaque-access-token"
METHOD, URL = "GET", "https://api.example.test/things"
DPOP = {("RSA", None): "PS256", ("EC", "P-256"): "ES256", ("EC", "P-384"): "ES384", ("OKP", "Ed25519"): "EdDSA"}
def thumb(jwk):
    members = {"OKP": ["crv", "kty", "x"], "EC": ["crv", "kty", "x", "y"], "RSA": ["e", "kty", "n"]}[jwk["kty"]]
    return b64(hashlib.sha256(dumps({m: jwk[m] for m in members})).digest())
def proof(name, expect, key, alg, header_alg=None, jti="p-1", why=None):
    jwk = KEYS[key]; head = {"typ": "dpop+jwt", "alg": header_alg or alg, "jwk": jwk}
    claims = {"jti": jti, "htm": METHOD, "htu": URL, "iat": NOW, "ath": b64(hashlib.sha256(ATH_TOKEN.encode()).digest())}
    ok = DPOP.get((jwk["kty"], jwk.get("crv"))) == head["alg"] and len(jti.encode()) <= 256
    assert ok == (expect == "accept"), name
    return dict(name=name, proof=jws(name, key, alg, head, claims), jkt=thumb(jwk), expect=expect, **({"why": why} if why else {}))
dpop_cases = [
  proof("proof_ps256", "accept", "rsa", "PS256"),
  proof("proof_es256", "accept", "p256", "ES256"),
  proof("proof_eddsa", "accept", "ed", "EdDSA"),
  proof("proof_es384", "accept", "p384", "ES384"),
  proof("proof_rs256", "refuse", "rsa", "RS256", why="not listed, although the signature is good"),
  proof("proof_es384_with_p256_key", "refuse", "p256", "ES384", why="ES384 is bound to P-384"),
  proof("proof_es256_with_p384_key", "refuse", "p384", "ES256", why="ES256 is bound to P-256"),
  proof("proof_header_names_another_algorithm", "refuse", "ed", "EdDSA", header_alg="ES384", why="header and key differ"),
  proof("proof_jti_256_bytes", "accept", "ed", "EdDSA", jti="j" * 256),
  proof("proof_jti_257_bytes", "refuse", "ed", "EdDSA", jti="j" * 257),
]

# --- url_policy: 6 ------------------------------------------------------------------
def url_ok(u):
    try: s = urlsplit(u); host, _ = s.hostname, s.port
    except ValueError: return False
    if not host or not re.fullmatch(r"[A-Za-z0-9.:_-]+", host): return False
    if s.scheme == "https": return True
    octets = host.split(".")
    loop = host in ("localhost", "::1") or (len(octets) == 4 and octets[0] == "127"
        and all(re.fullmatch("[0-9]{1,3}", o) and int(o) < 256 for o in octets))
    return s.scheme == "http" and loop
url_cases = [dict(url=u, expect="accept" if url_ok(u) else "refuse") for u in [
  "https://iam.example.test", "https://iam.example.test:8443/base", "HTTPS://IAM.EXAMPLE.TEST", "https://localhost:8443",
  "http://localhost", "http://localhost:8080/base", "http://LOCALHOST:8080", "http://127.0.0.1:8080", "http://127.0.0.1",
  "http://127.255.255.254:9000", "http://[::1]", "http://[::1]:8080",
  "http://iam.example.test", "http://iam.example.test:443", "HTTP://IAM.EXAMPLE.TEST", "http://localhost.example.test",
  "http://127.0.0.1.example.test", "http://localhost@iam.example.test", "http://127.0.0.1:80@iam.example.test",
  "http://notlocalhost", "http://0.0.0.0:8080", "http://[::]:8080", "http://128.0.0.1", "http://10.0.0.5",
  "http://192.168.1.10:8080", "http://169.254.169.254", "http://[fd00::1]", "ftp://iam.example.test", "ws://localhost:8080",
  "http://", "https://", "https:///base", "//iam.example.test", "http://[::1", "https://iam.example.test:port", ""]]
assert [c["expect"] for c in url_cases].count("accept") == 12
url_cases += [dict(url="iam.example.test:443", scheme_less=True, expect="refuse"),
              dict(url="iam.example.test", scheme_less=True, expect="refuse")]

# --- authz_limits: 11.2 rule 15 -----------------------------------------------------
name_cases = [dict(name=n, value=v, utf8_bytes=len(v.encode()), expect="accept" if len(v.encode()) <= 256 else "refuse")
  for n, v in [("ascii_256", "a" * 256), ("ascii_257", "a" * 257), ("two_byte_128", "\u00e9" * 128), ("two_byte_129", "\u00e9" * 129),
               ("four_byte_64", "\U0001f511" * 64), ("four_byte_65", "\U0001f511" * 65)]]
batch_cases = [dict(items=n, split_into=[100] * (n // 100) + ([n % 100] if n % 100 else []),
                    without_split="accept" if n <= 100 else "refuse") for n in (1, 100, 101, 200, 250)]

# --- manifest_grants: 27.6.1 item 5 -------------------------------------------------
PERM, ROLE = "66666666-6666-4666-8666-666666666666", "77777777-7777-4777-8777-777777777777"
SCOPES = {"read": "88888888-8888-4888-8888-888888888881", "write": "88888888-8888-4888-8888-888888888882"}
UNKNOWN_SCOPE = "88888888-8888-4888-8888-888888888889"
def grant(name, held, stated, plan, answers=(204, 204), outcome=None, needs=None):
    """held: (effect, scope ids) or None. stated: the manifest's members; an absent one is not stated."""
    ids = lambda keys: [SCOPES.get(k, k) for k in keys]
    want = (stated.get("effect", held[0] if held else "allow"), ids(stated.get("scopes", held[1] if held else [])))
    have = held and (held[0], ids(held[1]))
    got = "Create" if not held else "NoChange" if want[0] == have[0] and set(want[1]) == set(have[1]) else "Update"
    assert got == plan, name
    revoke = dict(method="DELETE", path=f"/api/v1/roles/{ROLE}/permissions/{PERM}")
    post = dict(method="POST", path=f"/api/v1/roles/{ROLE}/permissions",
                body=dict(permission_id=PERM, effect=want[0], scope_ids=sorted(set(want[1]))))
    reqs = {"Create": [post], "NoChange": [], "Update": [revoke, post]}[plan]
    out = []
    for r, status in zip(reqs, answers[-len(reqs):] if reqs else ()):
        out.append({**r, "answer": status})
        if status >= 300 and not (r is revoke and status == 404): break
    c = dict(name=name, held=dict(effect=have[0], scope_ids=have[1]) if held else None, stated=stated, plan=plan, requests=out,
             role_holds=outcome or ("held" if plan == "NoChange" else "stated"))
    return {**c, "needs": needs} if needs else c
grant_cases = [
  grant("same", ("allow", []), {"effect": "allow"}, "NoChange"),
  grant("effect_not_stated", ("deny", []), {}, "NoChange"),
  grant("allow_to_deny", ("allow", []), {"effect": "deny"}, "Update"),
  grant("deny_to_allow", ("deny", []), {"effect": "allow"}, "Update"),
  grant("effect_changes_scopes_are_kept", ("allow", ["read"]), {"effect": "deny"}, "Update"),
  grant("missing", None, {"effect": "deny"}, "Create"),
  grant("narrower", ("allow", ["read", "write"]), {"effect": "allow", "scopes": ["read"]}, "Update", needs="scopes"),
  grant("whole_resource_to_scope", ("allow", []), {"effect": "allow", "scopes": ["read"]}, "Update", needs="scopes"),
  grant("wider", ("allow", ["read"]), {"effect": "allow", "scopes": ["read", "write"]}, "Update", needs="scopes"),
  grant("scopes_change_effect_is_kept", ("deny", ["read"]), {"scopes": ["write"]}, "Update", needs="scopes"),
  grant("scopes_in_another_order", ("allow", ["write", "read"]), {"scopes": ["read", "write"]}, "NoChange", needs="scopes"),
  grant("unknown_scope_on_the_server", ("allow", ["read", UNKNOWN_SCOPE]), {"scopes": ["read"]}, "Update", needs="scopes"),
  grant("empty_list_is_stated", ("allow", ["read"]), {"scopes": []}, "Update", needs="an empty list that differs from none"),
  grant("revoke_answers_404", ("allow", []), {"effect": "deny"}, "Update", (404, 204)),
  grant("revoke_is_refused", ("deny", []), {"effect": "allow"}, "Update", (403, 204), "held"),
  grant("grant_fails_after_revoke", ("allow", []), {"effect": "deny"}, "Update", (204, 403), "neither"),
]

# --- reactor_events: 22.2, 22.3 -----------------------------------------------------
MASTER = bytes(range(32))
def hkdf(ikm, salt, info):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\1", hashlib.sha256).digest()
SUBKEY = hkdf(MASTER, b"axiam-amqp-hkdf-salt-v1", b"axiam-amqp-v1\x02" + bytes.fromhex(TENANT.replace("-", "")))
# The value of crates/axiam-amqp/tests/fixtures/reactor_v2_reference_vectors.json.
assert SUBKEY.hex() == "919e125ec83799c1e113a27707cac5008a2608d0557e00dfe1b3a316abed4b89"
ISSUED, NONCE = "2027-01-01T00:00:00Z", "aaaaaaaa-aaaa-4aaa-8aaa-%012x"
MAX_BYTES, MAX_DEPTH = 1_048_576, 128

def body(payload, n, tail=b',"hmac_signature":', event="grant.pre_assign", **over):
    f = dict(tenant_id=TENANT, event=event, correlation_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
             timeout_ms=500, key_version=2, nonce=NONCE % n, issued_at=ISSUED) | over
    return (b'{"tenant_id":"%s","event":"%s","correlation_id":"%s","payload":' % tuple(
                f[k].encode() for k in ("tenant_id", "event", "correlation_id")) + payload
            + b',"timeout_ms":%d,"key_version":%d,"nonce":"%s","issued_at":"%s"' % (
                f["timeout_ms"], f["key_version"], f["nonce"].encode(), f["issued_at"].encode()) + tail)
def seal(prefix, key=SUBKEY):  # what the server does: MAC with null, then the value in its place
    return prefix + b'"' + hmac.new(key, prefix + b"null}", hashlib.sha256).hexdigest().encode() + b'"}'

def depth(raw):
    level = top = 0; inside = escaped = False
    for c in raw:
        if inside:
            if escaped: escaped = False
            elif c == 0x5c: escaped = True
            elif c == 0x22: inside = False
        elif c == 0x22: inside = True
        elif c in b"{[": level += 1; top = max(top, level)
        elif c in b"}]": level -= 1
    return top
def judge(raw, seen):  # the order of 22.3
    if len(raw) > MAX_BYTES: return "size"
    if depth(raw) > MAX_DEPTH: return "depth"
    m = re.search(rb',"hmac_signature":"([0-9a-f]{64})"}\Z', raw)
    if not m: return "signature"
    want = hmac.new(SUBKEY, raw[:m.start(1) - 1] + b"null}", hashlib.sha256).hexdigest().encode()
    if not hmac.compare_digest(want, m[1]): return "signature"
    def once(pairs):
        if len(dict(pairs)) != len(pairs): raise ValueError
        return dict(pairs)
    try: e = json.loads(raw.decode("utf-8"), object_pairs_hook=once)
    except (ValueError, RecursionError): return "decode"
    if not isinstance(e.get("payload"), dict): return "decode"
    if e["key_version"] < 2: return "key_version"
    if e["tenant_id"] != TENANT: return "tenant"
    if e["issued_at"] != ISSUED: return "freshness"
    if e["nonce"] in seen: return "nonce"
    seen.add(e["nonce"])
    return None

def parts(raw):  # runs of one repeated byte are written once with a count
    out = []
    for m in re.finditer(rb"(.)\1{199,}|(?:(?!(.)\2{199,}).)+", raw, re.S):
        run = m[1] is not None
        out.append(dict(b64=base64.b64encode(m[1] if run else m[0]).decode(), repeat=len(m[0]) if run else 1))
    assert b"".join(base64.b64decode(p["b64"]) * p["repeat"] for p in out) == raw
    return out

PAY = b'{"grantee_kind":"role","role_id":"%s","effect":"allow"}' % ROLE.encode()
pad = lambda n, size: b'{"pad":"' + b"x" * (size - len(seal(body(b'{"pad":""}', n)))) + b'"}'
nest = lambda n: b'{"d":' + b"[" * (n - 2) + b"]" * (n - 2) + b"}"
genuine = seal(body(PAY, 1))
events = [  # name, body, the step that refuses it or None
  ("genuine", genuine, None),
  ("same_nonce_again", genuine, "nonce"),
  ("text_as_the_server_writes_it", seal(body(
      '{"a":"<b> & \\"q\\" \\\\ / \\n \\u0007 Zo\u00eb \u540d \U0001f511 \u2028","b":{"z":1,"a":2}}'.encode(), 2)), None),
  ("numbers_that_libraries_print_differently", seal(body(
      b'{"a":1.0,"b":1e21,"c":1e-7,"d":-0.0,"e":18446744073709551615,"f":0.1}', 3)), None),
  ("signature_member_inside_the_payload", seal(body(b'{"hmac_signature":"%s"}' % (b"0" * 64), 4)), None),
  ("unknown_grantee_kind", seal(body(b'{"grantee_kind":"future"}', 5)), None),
  ("brackets_in_a_string", seal(body(b'{"s":"' + b"[" * 300 + b'\\"{"}', 6)), None),
  ("at_the_size_limit", seal(body(pad(7, MAX_BYTES), 7)), None),
  ("above_the_size_limit", seal(body(pad(8, MAX_BYTES + 1), 8)), "size"),
  ("at_the_depth_limit", seal(body(nest(MAX_DEPTH), 9)), None),
  ("above_the_depth_limit", seal(body(nest(MAX_DEPTH + 1), 10)), "depth"),
  ("unsigned_deep_nesting", b"[" * 500_000, "depth"),
  ("empty", b"", "signature"),
  ("not_json", b"hello", "signature"),
  ("unsigned_invalid_utf8", b'{"payload":"\xff\xfe"}', "signature"),
  ("unsigned_lone_surrogate", b'{"payload":{"s":"\\ud800"},"hmac_signature":"%s"}' % (b"0" * 64), "signature"),
  ("unsigned_payload_number", b'{"payload":7}', "signature"),
  ("signature_absent", body(PAY, 11, b"}"), "signature"),
  ("signature_null", body(PAY, 12) + b"null}", "signature"),
  ("signature_number", body(PAY, 13) + b"7}", "signature"),
  ("signature_upper_case", re.sub(rb'[0-9a-f]{64}', lambda m: m[0].upper(), seal(body(PAY, 14))), "signature"),
  ("signature_of_another_key", seal(body(PAY, 15), b"k" * 32), "signature"),
  ("payload_changed", seal(body(PAY, 16)).replace(b'"allow"', b'"deny"'), "signature"),
  ("timeout_changed", seal(body(PAY, 17)).replace(b":500,", b":5000,"), "signature"),
  ("bytes_after_the_object", seal(body(PAY, 18)) + b"\n", "signature"),
  ("space_before_the_signature", seal(body(PAY, 19)).replace(b'"hmac_signature":"', b'"hmac_signature": "'), "signature"),
  ("signed_duplicate_name", seal(body(PAY, 20, b',"event":"login.post_auth","hmac_signature":')), "decode"),
  ("signed_invalid_utf8", seal(body(b'{"s":"\xff"}', 21)), "decode"),
  ("signed_broken_json", seal(body(b'{"s":}', 22)), "decode"),
  ("signed_payload_array", seal(body(b"[]", 23)), "decode"),
  ("signed_payload_null", seal(body(b"null", 24)), "decode"),
  ("signed_payload_string", seal(body(b'"text"', 25)), "decode"),
  ("key_version_1", seal(body(PAY, 26, key_version=1)), "key_version"),
  ("another_tenant", seal(body(PAY, 27, tenant_id=OTHER)), "tenant"),
  ("stale", seal(body(PAY, 28, issued_at="2026-12-31T23:54:59Z")), "freshness"),
  ("from_the_future", seal(body(PAY, 29, issued_at="2027-01-01T00:05:01Z")), "freshness"),
]
seen, reactor_cases = set(), []
for name, raw, step in events:
    assert judge(raw, seen) == step, (name, judge(raw, seen))
    c = dict(name=name, body_parts=parts(raw), expect="refuse" if step else "handle")
    reactor_cases.append({**c, "refused_at": step} if step else c)

# --- management_ids: 27.4 rule 2 ----------------------------------------------------
U = "9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c"
id_cases = [dict(value=v, expect="accept" if re.fullmatch(
    "[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", v) else "refuse") for v in [
  U, U.upper(), "00000000-0000-0000-0000-000000000000", "", " ", " " + U, U + " ", U + "\n", U + "\r\n", "\t" + U, U + "\u0000",
  "{" + U + "}", "urn:uuid:" + U, U.replace("-", ""), U[:-1], U + "0", U[:-1] + "g", U.replace("-", "_"), U + "/..", "../" + U,
  U + "?x=1", U + "%2F..", "..", "admin", "9f3c2b1a-0d4e4f5a-8b6c-7d8e9f0a1b2c0", "\uff19" + U[1:], "null"]]
assert [c["expect"] for c in id_cases].count("accept") == 3

# --- second_factor: 2 ---------------------------------------------------------------
def answer(name, status, body):
    hit = status == 403 and isinstance(body, dict) and body.get("error") == "step_up_required" and body.get("reason_code") == "second_factor"
    return dict(name=name, status=status, body=body, expect="SecondFactorRequired" if hit else {403: "AuthzError", 401: "AuthError", 400: "NetworkError"}[status])
m = "confirm with a second factor"
factor_cases = [
  answer("second_factor", 403, {"error": "step_up_required", "message": m, "reason_code": "second_factor"}),
  answer("second_factor_with_unknown_member", 403, {"error": "step_up_required", "message": m, "reason_code": "second_factor", "new": 1}),
  answer("step_up_without_reason", 403, {"error": "step_up_required", "message": "sign in again"}),
  answer("step_up_with_current_password", 403, {"error": "step_up_required", "message": "password", "reason_code": "current_password"}),
  answer("step_up_with_unknown_reason", 403, {"error": "step_up_required", "message": "other", "reason_code": "future"}),
  answer("step_up_unavailable", 403, {"error": "step_up_unavailable", "message": "no", "reason_code": "managed_by_provider"}),
  answer("denied", 403, {"error": "authorization_denied", "message": "no"}),
  answer("reason_without_error", 403, {"error": "authorization_denied", "message": "no", "reason_code": "second_factor"}),
  answer("reason_on_another_status", 401, {"error": "step_up_required", "message": "no", "reason_code": "second_factor"}),
  answer("body_is_an_array", 403, [1]),
]

# --- introspection: 12.1; possession: 10.3 rule 5 -----------------------------------
X5T, JKT = b64(hashlib.sha256(b"certificate").digest()), b64(hashlib.sha256(b"key").digest())
def intro(name, body):
    want = ("cnf", "aud", "permissions")
    return dict(name=name, body=body, present={k: body[k] for k in want if body.get(k) is not None},
                absent=[k for k in want if body.get(k) is None])
active = {"active": True, "sub": SUB, "client_id": CLIENT, "token_type": "Bearer", "exp": NOW + 840}
intro_cases = [
  intro("none_of_them", active),
  intro("null_is_absent", {**active, "cnf": None, "aud": None, "permissions": None}),
  intro("audience", {**active, "aud": "https://api.example.test"}),
  intro("certificate_bound", {**active, "cnf": {"x5t#S256": X5T}}),
  intro("key_bound", {**active, "token_type": "DPoP", "cnf": {"jkt": JKT}}),
  intro("empty_cnf_is_not_absent", {**active, "cnf": {}}),
  intro("permissions", {**active, "permissions": [{"resource_id": ROLE, "resource_scopes": ["read"], "exp": NOW + 300}]}),
  intro("empty_permissions_is_not_absent", {**active, "permissions": []}),
  intro("inactive", {"active": False}),
]
def possession(name, verdict, proofs):
    cnf = (verdict or {}).get("cnf")
    held = {"x5t#S256": proofs.get("x5t#S256"), "jkt": proofs.get("jkt")}
    ok = bool(verdict) and verdict["valid"] is True and (cnf is None or bool(cnf) and all(held.get(k) == v for k, v in cnf.items()))
    return dict(name=name, verdict=verdict, proofs=proofs, expect="accept" if ok else "refuse")
mine, others = {"x5t#S256": X5T, "jkt": JKT}, {"x5t#S256": JKT, "jkt": X5T}
possession_cases = [
  possession("valid_unbound", {"valid": True}, {}),
  possession("valid_unbound_with_proofs", {"valid": True}, mine),
  possession("valid_certificate_bound", {"valid": True, "cnf": {"x5t#S256": X5T}}, mine),
  possession("valid_key_bound", {"valid": True, "cnf": {"jkt": JKT}}, mine),
  possession("valid_both", {"valid": True, "cnf": mine}, mine),
  possession("valid_both_one_proof", {"valid": True, "cnf": mine}, {"jkt": JKT}),
  possession("valid_bound_no_proof", {"valid": True, "cnf": {"jkt": JKT}}, {}),
  possession("valid_bound_another_proof", {"valid": True, "cnf": {"jkt": JKT}}, others),
  possession("valid_empty_cnf", {"valid": True, "cnf": {}}, mine),
  possession("valid_unknown_method", {"valid": True, "cnf": {"future": "x"}}, mine),
  possession("invalid_unbound", {"valid": False}, {}),
  possession("invalid_unbound_with_proofs", {"valid": False}, mine),
  possession("invalid_bound_matching_proof", {"valid": False, "cnf": {"jkt": JKT}}, mine),
  possession("no_verdict", None, mine),
]

# --- revocation_feed: 10.4 ----------------------------------------------------------
digest = lambda s: b64(hashlib.sha256(s.encode()).digest())
HELD = "99999999-9999-4999-8999-999999999999"
def feed(name, status, doc):
    """The set held before holds HELD alone. `revoked` and `admitted` are judged after the fetch."""
    good = status == 200 and isinstance(doc, dict) and doc.get("alg") == "SHA-256" and isinstance(doc.get("revoked"), list)
    have = set(doc["revoked"]) if good else {digest(HELD)}
    sids = [SID, SID.replace("4", "a", 1), HELD]
    return dict(name=name, status=status, body=doc if isinstance(doc, str) else json.dumps(doc), set="replaced" if good else "kept",
                revoked=[s for s in sids if digest(s) in have], admitted=[s for s in sids if digest(s) not in have])
def doc(revoked, **over): return {"alg": "SHA-256", "issued_at": NOW, "ttl": 900, "revoked": revoked, **over}
feed_cases = [
  feed("lists_the_session", 200, doc([digest("x"), digest(SID)])),
  feed("empty_list", 200, doc([])),
  feed("unknown_member", 200, doc([digest(SID)], new=1)),
  feed("plain_sid_is_no_hash", 200, doc([SID])),
  feed("another_hash", 200, doc([digest(SID)], alg="SHA-512")),
  feed("no_alg", 200, {"revoked": [digest(SID)]}),
  feed("no_list", 200, {"alg": "SHA-256", "ttl": 900}),
  feed("list_is_a_string", 200, doc(digest(SID))),
  feed("not_json", 200, "<html>"),
  feed("array", 200, "[]"),
  feed("not_found", 404, ""),
  feed("server_error", 500, doc([digest(SID)])),
]

# --- guard_input: 11.2 rule 16; mailed_links: 25.4 ----------------------------------
def guard(name, where, raw):
    status, error = (400, "invalid_request") if where == "resource_id" else (401, "authentication_failed")
    return dict(name=name, where=where, value_b64=base64.b64encode(raw).decode(), status=status, error=error)
bad = b64(b'{"alg":"EdDSA","typ":"at+jwt","kid":"\xff\xfe"}').encode()
guard_cases = [guard(f"{n}_{w}", w, raw) for w in ("bearer_token", "session_cookie") for n, raw in [
    ("invalid_utf8", b"\xff\xfe\xfd"), ("invalid_utf8_in_the_header", bad + b".e30.AAAA"),
    ("invalid_utf8_in_the_claims", b64(b'{"alg":"EdDSA","typ":"at+jwt","kid":"ed"}').encode() + b"." + b64(b'{"sub":"\xff"}').encode() + b".AAAA"),
    ("lone_surrogate_in_the_header", b64(b'{"alg":"EdDSA","kid":"\\ud800"}').encode() + b".e30.AAAA"),
    ("deep_header", b64(b"[" * 2000).encode() + b".e30.AAAA"), ("dots_only", b"..")]]
guard_cases += [guard("invalid_utf8_resource_id", "resource_id", b"\xff\xfe"), guard("text_resource_id", "resource_id", b"admin")]

def link(name, url):
    s = urlsplit(url); q, f = parse_qs(s.query), parse_qs(s.fragment)
    return dict(name=name, url=url, tenant_id=q["tenant_id"][0], token=(f.get("token") or q.get("token"))[0])
link_cases = [
  link("fragment", f"https://iam.example.test/auth/reset-password?tenant_id={TENANT}#token=abc_DEF-123"),
  link("query_of_an_older_server", f"https://iam.example.test/auth/reset-password?tenant_id={TENANT}&token=abc_DEF-123"),
  link("fragment_wins", f"https://iam.example.test/auth/reset-password?tenant_id={TENANT}&token=old#token=new"),
]

groups = {
  "jws": dict(clause="12.4 rules 1 and 2, 10.1 rule 1, 12.7.3 rule 1, 32.7 steps 3 to 5", now=NOW, issuer=ISS,
              tenant_id=TENANT, audience=dict(access_token="axiam:user", id_token=CLIENT, logout_token=CLIENT,
              set="https://receiver.example.test"), nonce="n-1", cases=jws_cases),
  "dpop_algorithms": dict(clause="21.7.2 checks 2, 3 and 8", now=NOW, method=METHOD, url=URL, access_token=ATH_TOKEN, cases=dpop_cases),
  "url_policy": dict(clause="6, https only", cases=url_cases,
                     note="a scheme_less value is no URL; as a gRPC target it is refused or opened with TLS"),
  "authz_limits": dict(clause="11.2 rule 15", max_items=100, max_name_bytes=256, cases=name_cases, batches=batch_cases),
  "manifest_grants": dict(clause="27.6.1 item 5", role_id=ROLE, permission_id=PERM, scopes=SCOPES, cases=grant_cases,
                          note="compare scope_ids of a request as a set (omitted is empty, an omitted effect is allow); skip a case whose `needs` the SDK's manifest cannot express"),
  "reactor_events": dict(clause="22.2, 22.3", now=NOW, tenant_id=TENANT, master_key_hex=MASTER.hex(), subkey_hex=SUBKEY.hex(),
                         max_bytes=MAX_BYTES, max_depth=MAX_DEPTH, cases=reactor_cases,
                         note="in order, one nonce store; the body is the parts one after the other, each `repeat` times; refused_at is informative"),
  "management_ids": dict(clause="27.4 rule 2", cases=id_cases),
  "second_factor": dict(clause="2, 5.2 rule 4, 38.1 rule 20", cases=factor_cases, note="in every case the client keeps its sign-in"),
  "introspection": dict(clause="12.1", cases=intro_cases),
  "possession": dict(clause="10.3 rule 5", cases=possession_cases, note="a helper that takes a raw token runs the jws group too"),
  "revocation_feed": dict(clause="10.4 rule 3", held_sid=HELD, cases=feed_cases),
  "guard_input": dict(clause="11.2 rule 16", cases=guard_cases),
  "mailed_links": dict(clause="25.4 rule 4", cases=link_cases),
}
for g, v in groups.items():
    names = [c["name"] for c in v["cases"] if "name" in c]
    assert len(names) == len(set(names)), g
vectors = json.dumps({
  "contract": "1.77",
  "about": "Conformance vectors, CONTRACT 34.21. Written by scripts/gen-conformance-vectors.py; do not edit. "
           "The keys are for tests only: never trust them in a product.",
  "keys": KEYS, "groups": groups}, indent=1, ensure_ascii=True) + "\n"
total = sum(len(v["cases"]) + len(v.get("batches", [])) for v in groups.values())
if sys.argv[1:] == ["--check"]:
    if not COMMITTED.exists() or COMMITTED.read_text() != vectors:
        sys.exit(f"{COMMITTED.name} is not what this script computes: run it without --check, "
                 "or put back what was changed there")
    print(f"{COMMITTED.name}: {len(groups)} groups, {total} cases, in sync")
elif sys.argv[1:]:
    sys.exit("usage: gen-conformance-vectors.py [--check]")
else:
    COMMITTED.write_text(vectors)
    print(f"{COMMITTED.name}: {len(groups)} groups, {total} cases, written")
