# FAPI 2.0 profile and mTLS client credentials

AXIAM can register an OAuth2 client under the **FAPI 2.0 Security Profile
(Final)** constraint bundle, authenticate clients with mutual TLS instead of a
shared secret, and issue **certificate-bound** access tokens that a stolen copy
cannot use.

All three are opt-in per client. **A deployment that changes nothing behaves
exactly as it did before.** Every field below defaults to what an AXIAM client
already was, and the tests that assert this are in
`crates/axiam-oauth2/src/fapi.rs` — the design's load-bearing property, not an
aspiration.

---

## The one switch

```jsonc
POST /api/v1/oauth2-clients
{
  "name": "payments-rp",
  "redirect_uris": ["https://rp.example/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid"],

  "profile": "fapi2",                                    // <- the switch
  "require_par": true,
  "token_endpoint_auth_method": "tls_client_auth",
  "tls_client_auth_san_dns": "payments-rp.example",
  "tls_client_certificate_bound_access_tokens": true
}
```

`profile: "fapi2"` is not a label. The server **refuses the registration**
unless it also carries `require_par`, a **strong** `token_endpoint_auth_method`,
and **some** sender-constraining — naming which one is missing:

```
400 a fapi2 client must set require_par: FAPI 2.0 §5.3.1.2 requires pushed
    authorization requests
```

That refusal is the point. A client satisfying eleven of twelve FAPI
constraints is not "mostly FAPI", it is a client with a hole — so the bundle
cannot be half-applied, and a reviewer can answer *"is this client
financial-grade?"* by reading one field.

Validation runs **before** the write on create, and against the **merged** row
on update. Flipping `profile` to `fapi2` on a client that has none of the rest
is a well-formed patch and a completely broken client; it is refused.

### What the switch turns on

| Constraint | Where it is enforced |
|---|---|
| PAR mandatory | `require_par` forced at registration; `/oauth2/authorize` refuses a direct request |
| PKCE mandatory, `S256` only | required of confidential clients too under this profile; `S256`-only is already global |
| Strong client authentication | registration requires an mTLS method **or** `private_key_jwt` |
| Sender-constrained tokens | registration requires certificate binding **or** DPoP |
| `response_type=code` only, no token in any URL | already global — no other response type exists in this server |
| Strict `redirect_uri` equality | already global — exact match, no prefixes, no wildcards |
| Authorization code single-use | already global, and guaranteed rather than intended: a guarded update inside a transaction plus a post-commit nonce read-back |
| EdDSA (or ES384, if the deployment has such a key), never `none` | already global — the signing key decides, at encode and decode |
| A rotated refresh token stays redeemable for 60 seconds | **`fapi2` only** — see [The refresh-rotation grace window](#the-refresh-rotation-grace-window) below |

Seven of those were already true for every AXIAM client. The profile adds the
first four, adds the refresh grace, and refuses to let the others be relaxed.

### Two onboarding paths, and how to choose

FAPI 2.0 asks two independent questions, and each has two acceptable answers.
**All four pairings are valid**; the profile does not require the two columns to
match.

| | mutual TLS | asymmetric JWT |
|---|---|---|
| **Client authentication** | `tls_client_auth`, `self_signed_tls_client_auth` | `private_key_jwt` |
| **Sender-constraining** | `tls_client_certificate_bound_access_tokens` | `dpop_bound_access_tokens` |

What the gate refuses is a client with strong authentication and
sender-constraining from **neither** — the shape a half-finished migration
produces.

**Choose mTLS when the client can reach an AXIAM mTLS listener directly.** It is
cheaper: possession is proved once by the TLS handshake and amortised over every
request on the connection, so binding costs one SHA-256 per token and nothing at
all per request. This is the IoT shape AXIAM is built for.

**Choose `private_key_jwt` + DPoP when it cannot.** A client behind a
TLS-terminating load balancer, an API gateway or a CDN cannot present a client
certificate to AXIAM — the connection AXIAM sees is the proxy's. Before this
path existed, such a client had no route to a FAPI registration here at all.

The cost is real and worth stating before you pick: **DPoP verifies an
asymmetric signature on every single request**, where mTLS binding verifies
none. If both are available to you, use mTLS.

---

## `private_key_jwt` client authentication (RFC 7523 §2.2)

The second client-authentication family. The client signs a short-lived JWT with
a private key whose public half AXIAM holds.

```jsonc
POST /api/v1/oauth2-clients
{
  "name": "payments-rp-behind-a-gateway",
  "redirect_uris": ["https://rp.example/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid"],

  "profile": "fapi2",
  "require_par": true,
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://rp.example/.well-known/jwks.json",   // or "jwks": "{...}"
  "dpop_bound_access_tokens": true
}
```

### The audience

A `fapi2` client's assertion names the issuer, as a single string. Any other
client may also name the token endpoint URL, or send an array. RFC 7523bis makes
the issuer the only audience;
`AXIAM__AUTH__PRIVATE_KEY_JWT_ISSUER_AUDIENCE_ONLY=true` holds every client to
that. Dynamic registration and client ID metadata documents refuse
`private_key_jwt` on a server with no usable issuer URL, which could accept no
assertion.

### Where the keys come from — exactly one source

RFC 7591 §2 permits `jwks` **or** `jwks_uri`, never both. Registering both is
refused, and so is registering neither:

```
400 private_key_jwt requires exactly one of jwks or jwks_uri (RFC 7591 §2);
    2 were registered
```

Two key sources are two answers to "which keys authenticate this client", and
the union of them is a credential nobody registered.

| Source | Use it when | What it costs you |
|---|---|---|
| `jwks` (inline) | the client's keys change rarely, or you want no outbound fetch at all | rotation is an admin API call |
| `jwks_uri` | the client publishes and rotates its own keys | AXIAM fetches the URL |

**`jwks_uri` is fetched through the same guard a federated IdP's JWKS is.** That
means a 1-hour TTL, 24-hour stale-while-revalidate if the client's endpoint is
down, a 512 KiB body cap, and — this is the one that surprises people — the
**SSRF guard refuses private and loopback addresses**. A `jwks_uri` pointing at
`http://10.0.0.5/jwks.json` or `https://localhost/...` will never be fetched,
and the client will never authenticate. Use `jwks` for an internal client, or
publish the key set somewhere publicly resolvable.

The URL must also be absolute `https`. A plaintext URL is refused at
registration, because AXIAM fetches it to obtain the keys that authenticate this
client and a rewritable credential is not a credential.

### What the client sends

```http
POST /oauth2/token?tenant_id=...
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&client_id=oa_...
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=eyJhbGciOiJFZERTQSJ9...
```

The assertion must carry `iss` = `sub` = the `client_id`, an `aud` naming this
server (either the issuer or the token-endpoint URL — both are accepted, because
OIDC Core §9 and RFC 7523 §3 disagree about which and refusing either would be
an interop failure with no security content), a future `exp` no more than an
hour out, and a **unique `jti`**.

### The rules that will bite you first

1. **`alg` comes from the registered key, not from the assertion header.** A
   header naming an algorithm the registered key does not use is refused, not
   reinterpreted. Permitted: `PS256`, `ES256`, `EdDSA`, `ES384`. **`RS256` is refused** —
   the profile excludes PKCS#1 v1.5 padding, and this is the single most common
   surprise when onboarding a client that worked against another server.
2. **A P-521 key is refused**, and ES384 (a P-384 key, accepted since 1.10.0)
   is not on FAPI 2.0's list. AXIAM accepts it from every client because NIST
   ends new ES256 and EdDSA signatures after 2027; for strict FAPI 2.0
   conformance, register a PS256, ES256 or EdDSA key. A key registered with a
   `use` other than `sig`, or with `key_ops` that lack `verify`, verifies
   nothing; a key with neither member is accepted.
3. **`jti` is single-use, permanently.** Not "within a window" — a `jti` that
   has authenticated once never authenticates again. A client that reuses one
   (some test harnesses do) will authenticate exactly once.
4. **A `kid` in the header selects, it does not hint.** If the assertion names a
   `kid`, only the key carrying it is tried.

### Rotation

Publish both keys in the `jwks`/`jwks_uri` during the overlap window; any
registered key may sign. This is the one place `jwks_uri` is genuinely easier
than inline: the client rotates without an admin API call.

---

## DPoP sender-constrained tokens (RFC 9449)

The second sender-constraining mechanism, for clients that cannot present a
certificate. Set `dpop_bound_access_tokens: true` and the client's tokens carry:

```json
"cnf": { "jkt": "<base64url-unpadded RFC 7638 thumbprint of the client's public key>" }
```

The token response says `"token_type": "DPoP"`, and the client must then send
**both** the token and a freshly signed proof on every request:

```http
GET /api/v1/whoami
Authorization: DPoP eyJhbGciOiJFZERTQSJ9...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6...
```

### What an operator needs to know

- **Ordinary clients are untouched.** A client without
  `dpop_bound_access_tokens` still gets `"token_type": "Bearer"` and is never
  asked for a proof. Turning DPoP on for one client changes nothing for any
  other.
- **Proofs are bound to the method and URI.** A proof minted for
  `POST /oauth2/token` cannot be used on `GET /api/v1/whoami`. The comparison
  strips query and fragment and normalises nothing else.
- **Proofs are fresh for 60 seconds, in both directions**, and single-use within
  that window at the token endpoint. A client with a badly skewed clock will
  fail every request; this is the first thing to check.
- **`dpop_require_nonce`** makes the first request of each window a challenge:
  AXIAM answers `400 use_dpop_nonce` with a `DPoP-Nonce` header, and the client
  retries with that value in the proof. It costs a round trip, so it is `false`
  by default. Turn it on when you want proofs to be unusable before the server
  has spoken.
- **Both constraints at once is a conjunction.** A client registered with both
  `tls_client_certificate_bound_access_tokens` and `dpop_bound_access_tokens`
  gets a `cnf` carrying both, and a resource server must satisfy **both**.

### What DPoP costs, honestly

DPoP verifies an **asymmetric signature on every request**. Certificate binding
verifies none — the handshake did it once for the whole connection. These are
different cost classes, not different constants.

`bench_dpop_binding` in `crates/axiam-auth/benches/auth_bench.rs` measures the
pieces, and `claude_dev/extra-B-track-features.md` §X5.1 publishes what has
actually been measured — deliberately without a percentage, for the same reason
the certificate-binding "~1%" headline was withdrawn. **If both mechanisms are
open to you, mTLS is the cheaper one.**

---

## mTLS client authentication (RFC 8705 §2)

Two methods. **The registration decides which credential authenticates, never
the request** — so a client registered for mTLS is authenticated by its
certificate even if it also posts a secret, and the two can never become an OR
that an attacker holding either could satisfy.

### `tls_client_auth` — a CA issued the certificate

Register **exactly one** expected identity (RFC 8705 §2.1.2 permits one; two are
refused rather than OR-ed):

| Field | Matched against |
|---|---|
| `tls_client_auth_subject_dn` | the certificate's subject DN, RFC 4514 string form, **exact** |
| `tls_client_auth_san_dns` | a `dNSName` SAN, case-insensitive (RFC 4343) |
| `tls_client_auth_san_uri` | a `uniformResourceIdentifier` SAN, exact |

Get the DN with the same tool the comparison assumes:

```bash
openssl x509 -in client.crt -noout -subject -nameopt rfc2253
```

The DN comparison is **exact** — no case folding, no attribute reordering, no
whitespace normalisation inside values. That is deliberate: normalising DN
comparison is where DN-matching CVEs live, and an exact match can only ever be
too *strict*, which fails an onboarding rather than authenticating a stranger.
Surrounding whitespace on the registered value is trimmed, because a DN pasted
from a terminal routinely carries a leading space and no two certificates differ
only by outer whitespace.

Two orders are accepted: the one `-nameopt rfc2253` prints (last attribute
first, joined by `,`) and the certificate's own (joined by `, `). A character
that separates attributes is written with a backslash, as `openssl` does
(`O=Acme\, Inc`). It may be left unescaped only where the value cannot be read as
further attributes: `O=Acme, Inc` matches, but a certificate whose single common
name is `gw,O=Partner` is never the one registered as `CN=gw,O=Partner`. A value
that is not text matches nothing; bind such a certificate by a SAN.

**Wildcards are not supported and never will be.** A `*.example.com` registered
here would authenticate every certificate that CA ever issued under that suffix
*as this client* — an authorization decision nobody should be able to make by
typing one character.

The deployment's mTLS listener must trust the issuing CA
(`AXIAM__SERVER__TLS__CLIENT_CA_PATH`). If it does not, the handshake fails
before AXIAM sees a request, so AXIAM's log shows nothing at all — check the
listener first when a client "cannot connect".

**The certificate must also be the client's organization's** (since 1.0.0,
R1W1-02). The listener trusts every organization's anchors at once, so a match
under *some* anchor does not say whose CA vouched for the DN. AXIAM therefore
accepts, for a `tls_client_auth` client:

- a certificate **AXIAM issued in the client's own tenant**; or
- any other certificate whose verified chain **ends at a CA the client's
  organization holds** — generated there, or imported there (a keyless import
  is enough; the anchor still reaches the listener by being flagged or by your
  own bundle) — and passes through no CA that only another organization, or
  another tenant's signing CA, holds.

A CA you trust only through your own `CLIENT_CA_PATH` bundle, and never imported
into the client's organization, no longer authenticates a `tls_client_auth`
client: import it there (`POST /api/v1/organizations/{org_id}/ca-certificates/import`
with its `public_cert_pem`). Refusals answer `invalid_client`, and the log line
names which rule refused. `self_signed_tls_client_auth` is unaffected.

### `self_signed_tls_client_auth` — the certificate is the credential

Register the certificate's **`x5t#S256` thumbprint**: base64url, unpadded,
SHA-256 over the DER encoding.

```bash
openssl x509 -in client.crt -outform der \
  | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

A well-formed value is exactly 43 characters. A padded value, standard base64
(`+`/`/`), or a hex digest is rejected **at registration** rather than silently
never matching — that typo is worth hearing about during onboarding, not six
weeks later as an unexplained `invalid_client`.

`self_signed_tls_client_auth_thumbprints` is a **list** so a rotation can
overlap: register the new thumbprint, roll the client, then remove the old one.

> RFC 8705 §2.2 registers self-signed certificates inside the client's
> `jwks`/`jwks_uri`. AXIAM registers the thumbprint instead — the comparison
> reduces to an equality check against a registered key either way, and a
> thumbprint is that check with no JWKS parser on the authentication path. The
> cost: you cannot rotate by having the client republish a `jwks_uri`; the new
> thumbprint must be registered.

### Every failure looks the same

`invalid_client`, with one uniform description, whatever went wrong — no
certificate presented, wrong certificate, client registered nothing. An
unauthenticated caller must not be able to learn any of those about a client id
they have not authenticated as.

**The specific reason is in the server log**, at `debug` for the ordinary cases
and `warn`/`error` for registrations that cannot work. That is where to look
when onboarding fails.

Note that the `X-Client-Certificate` proxy header — which the IoT device-auth
path can accept when TLS terminates upstream, and only when an operator has
explicitly set `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` — is **not** accepted
here, and there is no setting that enables it. A client credential must not be
assertable by anything that can set a header.

The same reasoning is why that device-auth setting now defaults to off: a
certificate is public data, so a header carrying one identifies whoever can set
the header rather than whoever holds the key. On the FAPI path that was never
allowed; on the device path it was allowed and is now opt-in. See
[Deployment § Client certificates through a proxy](../deployment/README.md#client-certificates-through-a-proxy).

---

## Telling clients where the mTLS host is (RFC 8705 §5)

A TLS listener decides whether to ask for a client certificate during the
handshake — before it has seen a byte of HTTP. "Request one on `/oauth2/token`
but not on `/oauth2/authorize`" is therefore not a thing one listener can do.
A deployment that wants a browser-facing authorization endpoint *and* a
certificate-authenticated token endpoint runs two listeners, which leaves the
client with a question the discovery document could not answer: it names one
`token_endpoint`, and an mTLS client needs the other one.

`mtls_endpoint_aliases` is that answer. Set:

```
AXIAM__AUTH__OAUTH2_MTLS_BASE_URL=https://mtls.iam.example.com
```

and `/.well-known/openid-configuration` gains:

```json
"mtls_endpoint_aliases": {
  "token_endpoint":                        "https://mtls.iam.example.com/oauth2/token",
  "userinfo_endpoint":                     "https://mtls.iam.example.com/oauth2/userinfo",
  "revocation_endpoint":                   "https://mtls.iam.example.com/oauth2/revoke",
  "introspection_endpoint":                "https://mtls.iam.example.com/oauth2/introspect",
  "device_authorization_endpoint":         "https://mtls.iam.example.com/oauth2/device_authorization",
  "pushed_authorization_request_endpoint": "https://mtls.iam.example.com/oauth2/par",
  "backchannel_authentication_endpoint":   "https://mtls.iam.example.com/oauth2/bc-authorize"
}
```

A conforming client doing mTLS then uses those in preference to the top-level
entries of the same name.

### Most deployments should leave this unset

The member is **absent** by default, and absence is correct for both
single-listener shapes:

- **`client_auth = optional`.** rustls requests a certificate and accepts a
  connection without one, so the conventional endpoints already serve both
  populations. This is what `scripts/e2e-mtls-native-check.sh` exercises and
  what most AXIAM deployments run.
- **`client_auth = required`.** Everything is already behind the handshake; an
  alias would name the URL the client is on.

Set it only when mTLS genuinely terminates somewhere else — typically a second
proxy hostname in front of the same server.

### Three things not to get wrong

- **Seven endpoints are aliased, and only seven** — every endpoint where the
  server authenticates the client or a certificate-bound token is presented,
  CIBA's `backchannel_authentication_endpoint` included since D-61 (a
  `tls_client_auth` FAPI-CIBA client authenticates there). `authorization_endpoint` and
  `end_session_endpoint` are front-channel — sending a browser to an mTLS host
  raises a native certificate-chooser dialog most users cannot answer — and
  `jwks_uri` is public key material that gains nothing from a handshake.
- **The `issuer` does not move.** It is an identifier, not an endpoint, and
  OIDC Core §2 requires it to match every token's `iss` exactly. A token minted
  at the alias `token_endpoint` still carries the issuer.
- **A malformed value fails the discovery request with `500`, loudly.** It does
  not fall back to publishing no aliases: that would send mTLS clients to the
  conventional endpoints, which is the exact outcome the setting exists to
  prevent, and a client cannot distinguish it from a deployment that has no
  mTLS host. The server log names the variable.

## Certificate-bound access tokens (RFC 8705 §3)

Set `tls_client_certificate_bound_access_tokens: true` and tokens issued to that
client carry:

```json
"cnf": { "x5t#S256": "<thumbprint of the certificate presented at the token endpoint>" }
```

This is **independent of the authentication method** — a client may authenticate
with a secret over an mTLS connection and still get bound tokens. The FAPI
profile forces it on; it is not the only thing that can.

Three behaviours worth knowing:

- **A client that requires binding and presents no certificate is refused**, not
  quietly given an unbound token. Silently downgrading would hand a bearer token
  to exactly the one request that arrived without a certificate.
- **Refresh re-derives the binding** from the certificate on *that* connection.
  It is never carried forward from the token being refreshed — otherwise a
  client that lost its certificate could keep renewing tokens bound to it, and a
  rotation performed to revoke access would not.
- **Token exchange (RFC 8693) does not inherit or invent a constraint.** The
  exchanging client is a different party from the subject.

### Your resource servers must actually check it

Issuing `cnf` buys **nothing** if resource servers ignore it. The claim is
exposed two ways:

- in the signed JWT, for local validation; and
- in the `POST /oauth2/introspect` response (RFC 8705 §3.3), for resource
  servers that introspect.

SDK contract §10.1 rule 9 (contract 1.15) makes the check mandatory in all
eleven SDKs. If you guard with hand-written middleware, implement this table:

| Token's `cnf` | Certificate on this connection | Do |
|---|---|---|
| absent | anything | **accept** |
| `x5t#S256` matching | that certificate | **accept** |
| `x5t#S256` not matching, or no certificate | — | **reject** |
| present, but no `x5t#S256` | anything | **reject** |

The last row is the one people get wrong. A `cnf` naming a method your validator
does not implement is an *unverifiable constraint*, not *no constraint* — read
the other way, a sender-constrained token silently becomes a bearer token the
day a newer server issues something your validator predates.

### What it costs

Measured (`cargo bench -p axiam-auth`, `bench_certificate_binding`):

| | |
|---|---:|
| extra work per bound token, at the mint | **~4.0 µs** |
| resource-server verification | **~0.07 µs** |

No per-request asymmetric cryptography: the certificate was verified once during
the TLS handshake, and issuance adds one SHA-256 plus about sixty bytes inside
the signature.

The **end-to-end** request-level cost has not been measured. Earlier planning
documents quoted "~1%"; that figure was a prediction, not a measurement, and it
is withdrawn until `benchmarks/`'s `bench-quick` has been run. Quote the
microsecond figures above, which are real — and note that they are criterion
micro-benchmarks of the mint in isolation, not a fraction of a request.

---

## Sender-constrained tokens on the gRPC surface

AXIAM's gRPC surface is the low-latency check plane for a service mesh, and it
is a resource server for AXIAM's own tokens — so it owes the same obligation the
REST surface does.

**Introspection carries the confirmation.** `TokenService.IntrospectToken` and
`ValidateToken` return `cnf` (with `x5t_s256` / `jkt`) and `token_type`, and
introspection additionally returns `scope`, `client_id`, `permissions` (a UMA
RPT's) and `ext_exchange_iss` (X4 cross-domain provenance). Until this landed,
gRPC introspection answered `active: true` for a bound token with **no way to
tell it was bound** — so a mesh resource server had no choice but to treat it as
a bearer token.

`valid: true` means the signature, expiry and tenant check out. It does **not**
mean the token may be used by whoever presented it: when `cnf` is present the
caller must prove possession against **its own** connection. AXIAM cannot do
that for them, because the proof is against the caller's connection and not the
one carrying the introspection call.

**AXIAM's own gRPC API enforces binding on inbound calls.** A certificate-bound
token is checked against the peer chain rustls verified for that connection.

**A DPoP-bound token is refused on gRPC, deliberately.** RFC 9449 binds a proof
to an HTTP method and URI (`htm`/`htu`), and a tonic interceptor runs before the
RPC path is bound to a request — it sees neither. Verifying a proof without them
would accept one captured from any other endpoint, which is worse than not
verifying at all, so the answer is the one rule 9 prescribes: **reject when you
cannot verify.**

The practical consequence for an operator: if you issue DPoP-bound tokens and
your services authorize through the mesh, terminate those tokens at the REST
surface, which has the method and URI. Certificate-bound tokens work on both.

---

## `client_secret_basic` — accepted, and not recommended

AXIAM accepts HTTP Basic client authentication (RFC 6749 §2.3.1): register a
client with `"token_endpoint_auth_method": "client_secret_basic"` and it
authenticates by putting `client_id:client_secret` in the `Authorization`
header instead of the form body. It is advertised in
`token_endpoint_auth_methods_supported`. It exists for third-party relying
parties — and for the OpenID Foundation's Basic OP certification plan, 37 of
whose 38 modules use it — that can speak nothing else.

**It is not the method to choose for a first-party integration.** The
credential is byte-for-byte the one `client_secret_post` uses; only the channel
differs, and the channel is the whole difference:

- Reverse proxies, load balancers, API gateways and APM agents log the
  `Authorization` header **by default**. Almost none of them log form bodies.
  Every hop between your client and AXIAM is a place a password-equivalent
  secret can come to rest in a log you did not know you were writing.
- AXIAM itself never logs it — the header value reaches no tracing span, and
  the type carrying the decoded credential redacts its own `Debug`
  (`crates/axiam-oauth2/src/client_secret_basic.rs`). That covers AXIAM and
  nothing in front of it.

So: prefer `client_secret_post` for a shared secret, and prefer one of the
strong methods above — `private_key_jwt` or either mTLS variant — for anything
that matters. If you do enable `client_secret_basic`, audit what your ingress
logs first. AXIAM's own SDKs never send a Basic header, whatever the client is
registered for (`sdks/CONTRACT.md` §5 rule 3).

**A FAPI 2.0 client cannot use it.** `client_secret_basic` is a shared secret,
so §5.3.1.1 refuses it exactly as it refuses `client_secret_post` — at
registration, with `WeakClientAuth`, and again at request time at every endpoint
that authenticates a client: the token endpoint (including token exchange and
the UMA ticket grant), PAR, introspection and revocation. A row edited in the
database to a shared-secret method is refused `invalid_client` at all of them,
after its credential authenticates.

**The registration decides, and only the registration.** A client registered
for `client_secret_post` that sends an `Authorization: Basic` header has it
ignored (and a `warn` logged); a client registered for `client_secret_basic`
that sends `client_secret` in the body is refused with `invalid_request`. There
is no configuration in which both channels work: that would be an OR over two
copies of the same credential, which is strictly weaker than either alone.

---

## The refresh-rotation grace window

**This is the one behaviour on this page that makes AXIAM *more* permissive on
`fapi2` than off it, and it is the reason it is confined to `fapi2`.**

FAPI 2.0 Security Profile §5.3.2.1-9 requires an authorization server that
rotates refresh tokens to keep accepting the previous one for a short period
after issuing its successor. It exists for one case: a client that never
received the rotation response. A dropped connection after the server committed
the write leaves that client holding a token the server has destroyed, with no
replacement and nothing to do but start a whole new authorization.

So for a client registered `profile: fapi2`, rotation **supersedes** rather than
revokes. The previous refresh token's expiry is brought forward to **60 seconds**
from the rotation, and inside that window presenting it again is answered `200`
and rotates again.

### What every other client does

The predecessor is **revoked** at rotation. A second presentation is answered:

```json
HTTP/1.1 400 Bad Request

{ "error": "invalid_grant",
  "error_description": "refresh token already consumed" }
```

That is what AXIAM has always done, and what it does again. Between 1.0.0-beta13
and 2026-09-12 the grace applied to every profile, which was a defect: the
profile that *requires* the window also sender-constrains every token, so
replaying a `fapi2` refresh token inside it needs the client's private key as
well as the token. On `standard` the refresh token *is* the credential, and the
same sixty seconds was a replay window the server could not tell from an honest
retry. See [`claude_dev/t254-refresh-grace-decision.md`](../../claude_dev/t254-refresh-grace-decision.md).

**The registration decides, never the request.** There is no header, parameter
or grant shape that buys a client a grace window, and turning on DPoP or
certificate binding without the profile does not buy one either. Sixty seconds
is not configurable: shortening it below the profile's floor would silently stop
conforming, and lengthening it would widen the window for every tenant at once.

### The replay marker

Whichever way it is answered, a refresh token presented **after** it has been
rotated is recorded. Nothing is silent, on either profile.

**In the audit log**, under its own action:

```
GET /api/v1/audit-logs?action=oauth2.refresh_token_replayed
```

Each row names the client, its profile, the session, and a `disposition` of
either `accepted_under_fapi_grace` or `refused`. It never carries the refresh
token or its digest.

**On the session**, as two counters an administrator can read directly:

```
GET /api/v1/users/{user_id}/sessions
```

| Field | Means |
|---|---|
| `refresh_replay_verdict` | `none`, `fapi_grace_retry`, or `refused` — derived, and a refusal outranks any number of accepted retries |
| `refresh_replay_grace_accepted` | replays served under the FAPI window. Only ever non-zero for a `fapi2` client |
| `refresh_replay_refused` | replays refused. Nothing a conformant client does |
| `refresh_replay_at` | when the last one arrived |

The admin UI shows the same thing on the **Sessions** action of any row in
*Users*: an amber "FAPI grace retry" badge or a red "Replay refused" one.

### How to read them

- **`fapi_grace_retry` on a `fapi2` client, occasionally.** The mechanism
  working. A client on a lossy link retried a rotation whose response it never
  saw. Worth watching if the rate climbs — that is a network problem, or a
  client that is not storing the new token before using it.
- **`refused`, on any profile.** A rotated refresh token was presented with no
  window to accept it in. Nothing a conformant client does. Either a client is
  reusing a token it should have replaced (a bug, and it will be failing every
  refresh), or a token has leaked and something else is using it. Check the
  audit rows for the client id, then revoke the family — a password reset or
  `POST /api/v1/auth/logout-all` does that.

Alert on `refused`. `fapi_grace_retry` is a rate to watch, not a page.

---

## RFC 9207 `iss` — on by default, for everybody

Every authorization response now carries an `iss` parameter naming the issuer,
on success **and on error**, for every client whatever its profile. Discovery
advertises `authorization_response_iss_parameter_supported: true`.

Nothing to configure. It defends against the **mix-up attack**, where a response
minted by one authorization server is delivered to a client that thinks it came
from another. It is unconditional because mix-up is precisely the attack a
client does not know it is under, and it is on the error redirect because one
variant of the attack works by injecting an error response.

**Your clients have to check it.** A client that ignores the parameter gains
nothing. If you talk to more than one issuer, compare `iss` against the one you
started the flow with, on both the success and the error callback.

---

## CIBA under the `fapi2` profile (FAPI-CIBA)

A `fapi2` client may hold the CIBA grant (`urn:openid:params:grant-type:ciba`)
on the terms the FAPI-CIBA profile sets (D-61). On top of everything this page
already requires of a `fapi2` client — PAR, `tls_client_auth`,
`self_signed_tls_client_auth` or `private_key_jwt`, and certificate- or
DPoP-bound tokens — its registration must name
`backchannel_authentication_request_signing_alg` (`PS256`, `ES256`, `EdDSA` or `ES384`),
with `jwks` or `jwks_uri` holding a key of that algorithm:

```json
{
  "profile": "fapi2",
  "require_par": true,
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://bank.example.com/.well-known/jwks.json",
  "dpop_bound_access_tokens": true,
  "grant_types": ["urn:openid:params:grant-type:ciba"],
  "backchannel_token_delivery_mode": "poll",
  "backchannel_authentication_request_signing_alg": "PS256"
}
```

Every request to `POST /oauth2/bc-authorize` from such a client is then a
signed `request` JWT (CIBA Core §7.1.1) and nothing else besides the client's
authentication: `iss` is the client id, `aud` the issuer, `exp`/`nbf`/`iat`/`jti`
present, at most sixty minutes between `nbf` and `exp`, and each `jti` used
once. A `fapi2` request must carry a `binding_message`, and a ping-mode client's
`client_notification_token` must be at least 22 characters. Push mode is not
offered. A `standard` client may register the same algorithm and is then held
to the same signed-request rules; it need not.

## Not implemented

`private_key_jwt` and DPoP used to be listed here. Both landed on 2026-08-14 and
have their own sections above. What remains out of scope:

- **FAPI Message Signing** (JARM, signed request objects, signed introspection
  responses). A separate optional OIDF certification; `response_mode=jwt` is not
  accepted.
- **Certificate-bound or DPoP-bound *refresh* tokens.** Only access tokens carry
  `cnf`. The refresh token is protected instead by being opaque, server-stored
  and single-use with rotation — and, inside the grace window above, by the
  client authentication the token request itself has to pass, which on this
  profile is mTLS or `private_key_jwt`.
- **Reuse detection inside the grace window** — revoking the whole family when a
  superseded token is presented after its successor has itself been used. The
  window is already gated behind the client's private key; a replay in it is
  marked and audited, not acted on automatically.
- **Sender-constrained token exchange.** An RFC 8693 exchange deliberately does
  not inherit or mint a `cnf`: the exchanging client is a different party from
  the subject, so copying the constraint would bind the new token to a key its
  holder does not have.
- **A stored, rotating DPoP nonce.** `dpop_require_nonce` issues a fresh nonce
  with each challenge; AXIAM does not currently keep a per-client nonce to
  compare a later proof against.

---

## See also

- [`claude_dev/fapi-conformance-runbook.md`](../../claude_dev/fapi-conformance-runbook.md) — running the OIDF conformance suite
- [`docs/security-profiles.md`](../security-profiles.md) — the TLS/mTLS listener profiles
- [`docs/pki/README.md`](../pki/README.md) — issuing certificates from an AXIAM organization CA
- `sdks/CONTRACT.md` §10.1 rule 9 and §21 — the relying-party obligations
