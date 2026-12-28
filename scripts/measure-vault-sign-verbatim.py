#!/usr/bin/env python3
"""Measure what Vault's `sign-verbatim` puts into a leaf, called as
`crates/axiam-pki/src/vault_pki.rs` calls it (#957). Python stdlib + openssl.

    docker run -d --name vault-measure -e SKIP_SETCAP=true \
        -e VAULT_DEV_ROOT_TOKEN_ID="$TOKEN" -p 127.0.0.1:18200:8200 hashicorp/vault:1.20
    VAULT_TOKEN="$TOKEN" python3 scripts/measure-vault-sign-verbatim.py http://127.0.0.1:18200
    docker rm -f vault-measure

The mounts and the token policy are those of docs/pki/README.md. It needs a
fresh, disposable Vault: it enables mounts and rewrites their URL settings.
"""
import base64, hashlib, json, os, re, subprocess, sys, tempfile, urllib.request

ADDR, ROOT = sys.argv[1].rstrip("/"), os.environ["VAULT_TOKEN"]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
TMP = tempfile.mkdtemp()
# cert.rs LEAF_EXTENSION_ALLOW_LIST
ALLOW = {"2.5.29." + n for n in ("19", "15", "37", "17", "14", "35", "31", "46", "32")}
ALLOW.add("1.3.6.1.5.5.7.1.1")


def vault(path, body=None, token=ROOT, method=None):
    req = urllib.request.Request(f"{ADDR}/v1/{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Vault-Token": token})
    try:
        with OPENER.open(req, timeout=60) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode()[:300]}") from None
    return json.loads(raw) if raw else {}


def ssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def tlv(buf, pos=0):
    """(tag, content, end) of the DER element at `pos`."""
    tag, n, pos = buf[pos], buf[pos + 1], pos + 2
    if n & 0x80:
        k = n & 0x7F
        n, pos = int.from_bytes(buf[pos:pos + k], "big"), pos + k
    return tag, buf[pos:pos + n], pos + n


def kids(content):
    pos, out = 0, []
    while pos < len(content):
        tag, body, pos = tlv(content, pos)
        out.append((tag, body))
    return out


def oid(b):
    arcs, v = [], 0
    for byte in b:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(v)
            v = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(map(str, [first, arcs[0] - 40 * first, *arcs[1:]]))


def extensions(pem):
    """[(oid, critical, value)] in certificate order, duplicates included."""
    der = ssl("x509", "-outform", "DER", data=pem.encode())
    tbs = kids(tlv(der)[1])[0][1]
    wrapper = [body for tag, body in kids(tbs) if tag == 0xA3]
    out = []
    for _, ext in kids(tlv(wrapper[0])[1]) if wrapper else []:
        parts = kids(ext)
        out.append((oid(parts[0][1]), len(parts) == 3 and parts[1][1] != b"\0", parts[-1][1]))
    return out


def decoded(pem):
    """openssl's rendering of the extension block, one line per extension."""
    text = ssl("x509", "-noout", "-text", data=pem.encode()).decode()
    block = text.split("X509v3 extensions:\n")[1].split("    Signature Algorithm")[0]
    out = []
    for line in block.splitlines():
        if re.match(r"^ {12}\S", line):
            out.append(line.strip().rstrip(":") + " =")
        elif line.strip():
            out[-1] += " " + line.strip()
    return out


ALGS = {
    "ed25519": (["-algorithm", "ED25519"], "ed25519", 0),
    "rsa4096": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"], "rsa", 4096),
    "p384": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "ec", 384),
    "p521": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], "ec", 521),
}
KEYS = {}
for name, (args, _, _) in ALGS.items():
    KEYS[name] = os.path.join(TMP, name + ".key")
    ssl("genpkey", *args, "-out", KEYS[name])


def csr(alg, ext_lines=()):
    cnf = os.path.join(TMP, "req.cnf")
    with open(cnf, "w") as f:
        f.write("[req]\ndistinguished_name=dn\nprompt=no\n")
        if ext_lines:
            f.write("req_extensions=ext\n")
        f.write("[dn]\nCN=leaf.measure.test\n[ext]\n" + "\n".join(ext_lines) + "\n")
    return ssl("req", "-new", "-config", cnf, "-key", KEYS[alg]).decode()


def enc(tag, body):
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes(
        (n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def hand_csr(attributes):
    """A P-384 CSR with attributes openssl cannot express: [(oid bytes, [ext seq, ...])]."""
    der = ssl("req", "-outform", "DER", data=csr("p384").encode())
    info, algorithm, _ = kids(tlv(der)[1])
    version, subject, spki = kids(info[1])[:3]
    attrs = b"".join(enc(0x30, enc(6, o) + enc(0x31, b"".join(v))) for o, v in attributes)
    new_info = enc(0x30, enc(*version) + enc(*subject) + enc(*spki) + enc(0xA0, attrs))
    blob = os.path.join(TMP, "tbs")
    with open(blob, "wb") as f:
        f.write(new_info)
    sig = ssl("dgst", "-sha256", "-sign", KEYS["p384"], blob)
    out = enc(0x30, new_info + enc(*algorithm) + enc(3, b"\0" + sig))
    return ("-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(out).decode()
            + "-----END CERTIFICATE REQUEST-----\n")


# ---- setup: mounts, the documented minimal policy, one CA per algorithm ----
for mount, ttl in (("pki", "87600h"), ("pki_int", "43800h")):
    vault(f"sys/mounts/{mount}", {"type": "pki"})
    vault(f"sys/mounts/{mount}/tune", {"max_lease_ttl": ttl})
HERE = os.path.dirname(os.path.abspath(__file__))
doc = open(os.path.join(HERE, "..", "docs", "pki", "README.md")).read()
policy = re.search(r"A minimal policy:\n\n```hcl\n(path \"pki/root.*?)```", doc, re.S).group(1)
vault("sys/policies/acl/axiam-pki", {"policy": policy}, method="PUT")
AXIAM = vault("auth/token/create", {"policies": ["axiam-pki"]})["auth"]["client_token"]

ISSUERS = {}
for name, (_, key_type, bits) in ALGS.items():
    key = {"key_type": key_type, "key_bits": bits, "format": "pem"}
    root = vault("pki/root/generate/internal", {"common_name": f"root {name}", "ttl": "8760h",
                 "issuer_name": f"axiam-root-{name}", "key_name": f"axiam-root-{name}", **key},
                 AXIAM)["data"]
    made = vault("pki_int/intermediate/generate/internal",
                 {"common_name": f"int {name}", "key_name": f"axiam-int-{name}", **key}, AXIAM)["data"]
    signed = vault(f"pki/issuer/{root['issuer_id']}/sign-intermediate",
                   {"csr": made["csr"], "common_name": f"int {name}", "ttl": "4380h",
                    "format": "pem", "max_path_length": 0, "use_csr_values": False}, AXIAM)["data"]
    imported = vault("pki_int/intermediate/set-signed",
                     {"certificate": signed["certificate"]}, AXIAM)["data"]
    ISSUERS[name] = imported["imported_issuers"][0]

# LeafProfile::for_leaf + vault_key_usage / vault_ext_key_usage(_oids)
PROFILES = {"client": (["ClientAuth"], []), "server": (["ServerAuth"], []),
            "saml": ([], ["1.3.6.1.5.5.7.3.36"])}


def sign(ca, request, profile="client"):
    eku, eku_oids = PROFILES[profile]
    usage = ["DigitalSignature"]
    if ca == "rsa4096" and profile != "saml":
        usage.append("KeyEncipherment")
    return vault(f"pki_int/issuer/{ISSUERS[ca]}/sign-verbatim",
                 {"csr": request, "ttl": "86400s", "format": "pem", "key_usage": usage,
                  "ext_key_usage": eku, "ext_key_usage_oids": eku_oids,
                  "exclude_cn_from_sans": True}, AXIAM)


def report(label, ca, request, profile="client"):
    print(f"\n### {label}")
    try:
        answer = sign(ca, request, profile)
    except RuntimeError as e:
        print("  Vault refused:", e)
        return
    pem = answer["data"]["certificate"]
    for w in answer.get("warnings") or []:
        print("  warning:", w)
    exts = extensions(pem)
    for o, critical, value in exts:
        print(f"  {o:24} crit={int(critical)} fits={int(o in ALLOW)} {value.hex()[:80]}")
    for line in decoded(pem):
        print("    |", line[:230])
    outside = sorted({o for o, _, _ in exts} - ALLOW)
    is_ca = any(o == "2.5.29.19" and v.startswith(b"\x30") and b"\x01\x01\xff" in v
                for o, _, v in exts)
    repeated = sorted({o for o, _, _ in exts if [e[0] for e in exts].count(o) > 1})
    print(f"  => post-check: {'REFUSE' if outside or is_ca else 'accept'}"
          f" outside={outside} ca={is_ca} repeated={repeated}")


SID = "1.3.6.1.4.1.311.25.2"
CASES = {
    "CRLDP": ["crlDistributionPoints=URI:http://caller.example/crl"],
    "AIA": ["authorityInfoAccess=OCSP;URI:http://caller.example/ocsp,caIssuers;URI:http://caller.example/ca"],
    "certificatePolicies": ["certificatePolicies=1.3.6.1.4.1.99999.1"],
    "SAN": ["subjectAltName=DNS:caller.example"],
    "keyUsage": ["keyUsage=critical,keyCertSign,cRLSign"],
    "extendedKeyUsage": ["extendedKeyUsage=serverAuth,codeSigning"],
    "basicConstraints CA:TRUE": ["basicConstraints=critical,CA:TRUE,pathlen:3"],
    "SKI of own key (hash)": ["subjectKeyIdentifier=hash"],
    "SKI foreign": ["2.5.29.14=DER:04:14" + ":aa" * 20],
    "AKI foreign": ["2.5.29.35=DER:30:16:80:14" + ":bb" * 20],
    "freshestCRL": ["2.5.29.46=DER:30:0b:30:09:a0:07:a0:05:86:03:61:3a:62"],
    "nameConstraints": ["nameConstraints=critical,permitted;DNS:caller.example"],
    "AD SID private OID": [SID + "=ASN1:UTF8String:harmless"],
}


def run_matrix():
    for name in ALGS:
        for profile in PROFILES:
            san = ["subjectAltName=DNS:api.measure.test,IP:10.0.0.5"] if profile == "server" else []
            report(f"baseline key={name} profile={profile}", name, csr(name, san), profile)
    for label, lines in CASES.items():
        report("CSR " + label, "p384", csr("p384", lines))
    report("CSR all of the above", "p384",
           csr("p384", [ln for k, v in CASES.items() if k != "SKI of own key (hash)" for ln in v]))


print("Vault", vault("sys/health")["version"])
print("\n################ A: mounts as documented, no URL configuration")
run_matrix()

print("\n################ B: config/urls + cluster path on pki_int")
vault("pki_int/config/cluster", {"path": f"{ADDR}/v1/pki_int", "aia_path": f"{ADDR}/v1/pki_int"})
vault("pki_int/config/urls", {
    "enable_templating": True,
    "crl_distribution_points": "{{cluster_aia_path}}/issuer/{{issuer_id}}/crl/der",
    "issuing_certificates": "{{cluster_aia_path}}/issuer/{{issuer_id}}/der",
    "ocsp_servers": "{{cluster_path}}/ocsp"})
for name in ALGS:
    report(f"baseline key={name}, URLs configured", name, csr(name))
for label in ("CRLDP", "AIA", "certificatePolicies", "freshestCRL", "AKI foreign"):
    report(f"URLs configured + CSR {label}", "p384", csr("p384", CASES[label]))
# Vault before 1.19 ignores this field.
vault("pki_int/config/urls", {"delta_crl_distribution_points": "http://vault.measure.test/delta"})
report("delta CRL URL configured", "p384", csr("p384"))

print("\n################ C: attributes other than one plain extensionRequest")


def ext(dotted, value):
    arcs = [int(a) for a in dotted.split(".")]
    body = b""
    for a in [40 * arcs[0] + arcs[1], *arcs[2:]]:
        chunk = [a & 0x7F]
        while a := a >> 7:
            chunk.append(0x80 | (a & 0x7F))
        body += bytes(reversed(chunk))
    return enc(0x30, enc(6, body) + enc(4, value))


EXT_REQ = bytes.fromhex("2a864886f70d01090e")          # 1.2.840.113549.1.9.14
MS_REQ = bytes.fromhex("2b06010401823702010e")         # 1.3.6.1.4.1.311.2.1.14
marker = enc(0x30, ext(SID, enc(0x0C, b"harmless")))
bc = enc(0x30, ext("2.5.29.19", enc(0x30, b"")))
report("Microsoft extension-request attribute", "p384", hand_csr([(MS_REQ, [marker])]))
report("two extensionRequest attributes, OID in the second", "p384",
       hand_csr([(EXT_REQ, [bc]), (EXT_REQ, [marker])]))
report("one extensionRequest with two values, OID in the second", "p384",
       hand_csr([(EXT_REQ, [bc, marker])]))
