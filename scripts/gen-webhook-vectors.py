#!/usr/bin/env python3
"""AXIAM webhook signature vectors (contract 1.75, CONTRACT 13.1). Standard library only.

Writes sdks/webhook-signature-vectors.json. With --check, writes nothing, compares
the vectors with that file and exits 1 when they differ.
"""
import hashlib, hmac, json, pathlib, re, sys

COMMITTED = pathlib.Path(__file__).resolve().parent.parent / "sdks" / "webhook-signature-vectors.json"

NEW, OLD = "whsec_test_0123456789abcdef", "whsec_old_fedcba9876543210"
T = 1785700000
D, E = "0197f3a0-0000-7000-8000-000000000001", "user.created"
BODY = b'{"event":"user.created","id":"01JQ0000000000000000000000"}'

def v1(secret, t, body):
    return hmac.new(secret.encode(), str(t).encode() + b"." + body, hashlib.sha256).hexdigest()

def v2_input(t, delivery, event, body):
    return b"axiam-webhook-v2\n" + str(t).encode() + b"\n" + delivery.encode() + b"\n" + event.encode() + b"\n" + body

def v2(secret, t, delivery, event, body):
    return hmac.new(secret.encode(), v2_input(t, delivery, event, body), hashlib.sha512).hexdigest()

def header(secrets, t, delivery, event, body, versions=("v1", "v2")):
    parts = [f"t={t}"]
    if "v1" in versions: parts += [f"v1={v1(s, t, body)}" for s in secrets]
    if "v2" in versions: parts += [f"v2={v2(s, t, delivery, event, body)}" for s in secrets]
    return ",".join(parts)

def case(name, hdr, expect, delivery=D, event=E, body=BODY, secret=NEW, now=T, require_v2=False, signed_by=None):
    return dict(name=name, secret=secret, now=now, require_v2=require_v2, signature_header=hdr,
                delivery_header=delivery, event_header=event, body_hex=body.hex(),
                expect=expect, signed_by=signed_by)

mixed = header([NEW], T, D, E, BODY)
only1 = header([NEW], T, D, E, BODY, ("v1",))
only2 = header([NEW], T, D, E, BODY, ("v2",))
rot = header([NEW, OLD], T, D, E, BODY)
utf = '{"event":"user.updated","name":"Zoë 名"}'.encode()
good1, good2 = v1(NEW, T, BODY), v2(NEW, T, D, E, BODY)
D2 = "0197f3a0-0000-7000-8000-000000000002"
cases = [
  case("mixed", mixed, "accept", signed_by="v2"),
  case("v1_only_default", only1, "accept", signed_by="v1"),
  case("v1_only_require_v2", only1, "reject", require_v2=True),
  case("v2_only", only2, "accept", signed_by="v2"),
  case("v2_only_require_v2", only2, "accept", signed_by="v2", require_v2=True),
  case("rotation_receiver_new_secret", rot, "accept", signed_by="v2"),
  case("rotation_receiver_old_secret", rot, "accept", signed_by="v2", secret=OLD),
  case("empty_body", header([NEW], T, D, "ping", b""), "accept", event="ping", body=b"", signed_by="v2"),
  case("utf8_body", header([NEW], T, D, "user.updated", utf), "accept", event="user.updated", body=utf, signed_by="v2"),
  case("delivery_id_changed", mixed, "reject", delivery=D2),
  case("event_type_changed", mixed, "reject", event="user.deleted"),
  case("wrong_v2_good_v1", f"t={T},v1={good1},v2=" + "00" * 64, "reject"),
  case("boundary_shift", header([NEW], T, D, "a", b"b\nc"), "reject", event="a\nb", body=b"c"),
  case("mixed_headers_not_supplied", mixed, "accept", delivery=None, event=None, signed_by="v1"),
  case("mixed_headers_not_supplied_require_v2", mixed, "reject", delivery=None, event=None, require_v2=True),
  case("stale", mixed, "reject", now=T + 301),
  case("no_known_version", f"t={T},v3=" + "00" * 64, "reject"),
  case("future", mixed, "reject", now=T - 301),
  case("future_at_tolerance", mixed, "accept", now=T - 300, signed_by="v2"),
  case("stale_at_tolerance", mixed, "accept", now=T + 300, signed_by="v2"),
  case("empty_secret", header([""], T, D, E, BODY), "reject", secret=""),
  case("empty_secret_v1_only", header([""], T, D, E, BODY, ("v1",)), "reject", secret=""),
  case("delivery_id_only", mixed, "accept", event=None, signed_by="v1"),
  case("event_type_only", mixed, "accept", delivery=None, signed_by="v1"),
  case("delivery_id_only_require_v2", mixed, "reject", event=None, require_v2=True),
  case("event_type_only_require_v2", mixed, "reject", delivery=None, require_v2=True),
  case("v2_only_headers_not_supplied", only2, "reject", delivery=None, event=None),
  case("v2_only_empty_values", only2, "reject", delivery="", event=""),
  case("two_t", f"t={T}," + mixed, "reject"),
  case("no_t", mixed.partition(",")[2], "reject"),
  case("t_with_sign", header([NEW], f"+{T}", D, E, BODY), "reject"),
  case("t_out_of_range", header([NEW], 2**64 + T, D, E, BODY), "reject"),
  case("malformed_v2_good_v2", f"t={T},v2=zz,v2={good2}", "accept", signed_by="v2"),
  case("malformed_v1_good_v1", f"t={T},v1=,v1={good1[:-2]},v1={good1}", "accept", signed_by="v1"),
  case("malformed_v2_good_v1", f"t={T},v1={good1},v2=zz", "reject"),
  case("bare_v2_good_v1", f"t={T},v1={good1},v2", "reject"),
  case("bare_t_good_t", mixed + ",t", "reject"),
  case("unknown_and_empty_elements", f"scheme,,v3=00,{mixed},", "accept", signed_by="v2"),
  case("spaces_around", f" t = {T} , v1 = {good1} , v2 = {good2} ", "accept", signed_by="v2"),
  case("upper_case_hex", f"t={T},v2={good2.upper()}", "accept", signed_by="v2"),
]

def verify(c):  # reference verifier, CONTRACT 13.3
    ts, one, two = [], [], []
    for el in c["signature_header"].split(","):
        k, _, v = el.partition("="); k, v = k.strip(" \t"), v.strip(" \t")
        if k == "t": ts.append(v)
        elif k == "v1": one.append(v)
        elif k == "v2": two.append(v)
    if not c["secret"] or len(ts) != 1 or not re.fullmatch("[0-9]+", ts[0]): return None
    t, body = ts[0], bytes.fromhex(c["body_hex"])
    if int(t) >= 2**63: return None
    if abs(c["now"] - int(t)) > 300: return None
    d, e = c["delivery_header"], c["event_header"]
    def matches(want, values):  # a value that is not hex of the right length matches nothing
        want = bytes.fromhex(want)
        good = [bytes.fromhex(x) for x in values if re.fullmatch("[0-9A-Fa-f]{%d}" % (2 * len(want)), x)]
        return any([hmac.compare_digest(want, x) for x in good])
    ok = lambda s, n: s and len(s) <= n and all(0x21 <= ord(ch) <= 0x7e for ch in s)
    if two and d is not None and e is not None:
        if not ok(d, 128) or not ok(e, 255): return None
        want = v2(c["secret"], t, d, e, body)
        return "v2" if matches(want, two) else None
    if c["require_v2"] or not one: return None
    want = v1(c["secret"], t, body)
    return "v1" if matches(want, one) else None

for c in cases:
    got = verify(c)
    assert (got is not None) == (c["expect"] == "accept") and got == c["signed_by"], (c["name"], got)
assert v2_input(T, D, "a", b"b\nc") == v2_input(T, D, "a\nb", b"c")  # why control characters are refused
vectors = json.dumps({"contract": "1.75", "tolerance_secs": 300, "cases": cases}, indent=2, ensure_ascii=True) + "\n"
if sys.argv[1:] == ["--check"]:
    if COMMITTED.read_text() != vectors:
        sys.exit(f"{COMMITTED.name} is not what this script computes: run it without --check, "
                 "or put back what was changed there")
    print(f"{COMMITTED.name}: {len(cases)} cases, in sync")
elif sys.argv[1:]:
    sys.exit("usage: gen-webhook-vectors.py [--check]")
else:
    COMMITTED.write_text(vectors)
    print(f"{COMMITTED.name}: {len(cases)} cases, written")
