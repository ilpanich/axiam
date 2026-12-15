# Cloudflare's WAF in front of `id.axiam.tech`: what it would cost, and the recommendation

- **Date**: 2026-12-15, for the VM of [`axiam-tech-vm-runbook.md`](axiam-tech-vm-runbook.md).
- **Question**: can `id.axiam.tech` sit behind Cloudflare's WAF (free plan) without affecting
  mTLS or any other AXIAM feature?
- **Answer**: not as the deployment stands, because the WAF exists only on **proxied** records and
  a proxied `id.axiam.tech` breaks mTLS outright. It becomes possible with a hostname split and
  five other changes (§3). The cost is real: see §2, especially points 2.4 and 2.5.
  **Recommendation: keep `id.axiam.tech` DNS-only at least until the certification is done** (§4).

---

## 1. The constraint everything follows from

Cloudflare applies the WAF only to traffic it proxies, and it proxies a record **by hostname,
on every HTTPS port it handles: 443, 2053, 2083, 2087, 2096 and 8443**
([network ports](https://developers.cloudflare.com/fundamentals/reference/network-ports/)).
Turning the orange cloud on for `id.axiam.tech` therefore moves TLS termination for **both** the
front channel (443) and the mTLS back channel (8443) to Cloudflare's edge.

## 2. What a proxied `id.axiam.tech` changes

### 2.1 mTLS stops working: blocking

The client certificate is presented to Cloudflare, not to AXIAM. `tls_client_auth`,
`self_signed_tls_client_auth` and certificate-bound tokens (RFC 8705 `cnf.x5t#S256`) all need the
certificate in AXIAM's own handshake. There is no way around this inside Cloudflare's free plan:

- Cloudflare's own mTLS validates against a **Cloudflare-managed CA** on every plan. Validating
  against your own CA (the conformance CA, a tenant's CA) is **Enterprise only**
  ([BYO CA](https://developers.cloudflare.com/ssl/client-certificates/byo-ca/)).
- Even where Cloudflare forwards certificate details in a header, AXIAM deliberately refuses
  proxy-asserted client certificates for `tls_client_auth` (runbook §1.1). That refusal is a
  security property, and should not be relaxed for a CDN.

### 2.2 Rate limiting would key every client on Cloudflare's addresses: blocking until fixed

Today Caddy is the only appending proxy (`TRUSTED_HOPS=0`, runbook §1.4). Behind Cloudflare, the
peer Caddy sees is a Cloudflare edge, so AXIAM's login and token limits would be shared by
everybody behind the same edge. One abuser could then lock out legitimate users, and per-client
limits would lose their meaning. This is fixable (§3, point 4), but it must be done in the same
change.

### 2.3 Machine clients and Cloudflare's bot features: a trap on the free plan

- **Bot Fight Mode cannot be skipped by any rule on the free plan**
  ([interoperability](https://developers.cloudflare.com/waf/feature-interoperability)). Turned on,
  it challenges non-browser clients: the token, PAR and introspection endpoints on 443 (the
  `private_key_jwt` + DPoP plan never uses 8443), discovery and JWKS fetched by relying parties,
  SCIM provisioning, the SDKs, and the OIDF suite's own back-channel calls.
- "Under Attack" mode and any *challenge* action have the same effect on those paths.
- The free plan has the **Free Managed Ruleset** only, and **one** rate-limiting rule
  ([rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/)). That is
  modest protection compared with what AXIAM already enforces itself (per-route limits, lockout,
  Argon2id, OPAQUE).

### 2.4 "TLS managed on the AXIAM side" no longer holds for the public face

The certificate browsers and clients see becomes Cloudflare's own edge certificate. Uploading
your own edge certificate is a paid-plan feature. The CAA record must then also allow
Cloudflare's CAs. The Let's Encrypt leaf remains, but only on the Cloudflare → origin hop.

### 2.5 A third party decrypts identity traffic

Behind the orange cloud, Cloudflare sees in clear text:

- authorization codes, access, refresh and ID tokens;
- `userinfo` claims (personal data);
- SCIM payloads;
- the admin API.

Passwords are the exception: OPAQUE never sends them, which is worth saying. For an IAM this
has three consequences:

- **GDPR:** Cloudflare becomes a processor of personal data. That needs a DPA and, being a US
  provider, a transfer basis.
- **Certification:** the deployment description submitted with the certification (runbook §1.3)
  would need to name the intermediary.
- **The FOSDEM story:** "an open-source European IAM" would then run with its identity traffic
  decrypted by a US CDN.

None of these is a defect. Each one is a decision to take on purpose.

### 2.6 Smaller points

- **ACME.** For a proxied name, Let's Encrypt's HTTP-01 request travels through Cloudflare to
  Caddy's `:80`. That works as long as Cloudflare's "Always Use HTTPS" stays **off** (Caddy
  already redirects everything except the challenge path).
- **Caching.** Cloudflare does not cache JSON or HTML by default. A cache rule that **bypasses**
  the cache for the whole hostname removes any doubt about `/oauth2/*` responses.
- **DPoP.** `htu` is unaffected, because Cloudflare keeps the scheme, host and path.
- **WebAuthn.** The origin stays `https://id.axiam.tech`, so passkeys are unaffected.

## 3. If you want it anyway: the configuration that keeps AXIAM whole

1. **Move the mTLS back channel to its own DNS-only name**, `mtls.axiam.tech`:
   - set `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL=https://mtls.axiam.tech:8443`. RFC 8705
     `mtls_endpoint_aliases` may name another host;
   - add `-d mtls.axiam.tech` to the certificate;
   - re-register every mTLS client.

   Port 8443 keeps reaching AXIAM directly, so it gets **no** WAF. Those endpoints only serve
   clients that already hold a certificate.
2. **Proxy `id.axiam.tech` only.** Set SSL/TLS mode to **Full (strict)**, the minimum TLS version
   to **1.3**, and leave "Always Use HTTPS" **off** (§2.6).
3. **Lock the origin.** In the security group, accept 443 only from
   [Cloudflare's published ranges](https://www.cloudflare.com/ips/) (the provider's
   `cloudflare_ip_ranges` data source keeps the list current in Tofu). Keep 80 open to everyone,
   because the DNS-only `mtls` name still validates by HTTP-01 directly.

   Cloudflare's ranges are shared by every Cloudflare customer, so add **Authenticated Origin
   Pulls with a zone-level certificate of your own**. Caddy then requires that client certificate
   on the `id.axiam.tech` site, and nobody else's zone can reach your origin through Cloudflare.
4. **Fix the client address.**
   - Caddy: `servers { trusted_proxies static <Cloudflare ranges> }`, so it keeps Cloudflare's
     `X-Forwarded-For`.
   - AXIAM: `AXIAM__RATE_LIMIT__TRUSTED_HOPS=1`. `TRUSTED_PROXIES` stays the gateway alone, and
     8443 is still keyed on its real peer.
   - Re-run the keying test of runbook §10.3, including the forged-header case, before calling
     it done.
5. **Cloudflare features:**
   - **Bot Fight Mode off.**
   - No "Under Attack".
   - Free Managed Ruleset on, watched in its log before trusting it. SAML POSTs (large base64
     XML) and JWT-bearing requests are the usual false positives.
   - Challenge actions only on browser-only paths (`/login`, `/bootstrap`, the console), never on
     `/oauth2/*`, `/.well-known/*`, `/api/*`, `/scim/*`, `/saml/*`, `/uma2/*` or `/ssf/*`.
   - A cache-bypass rule for the hostname.
6. **During a certification window**, switch `id.axiam.tech` back to DNS-only, so the run
   certifies the deployment that was described and nothing between the suite and AXIAM alters
   the traffic.

Estimated work: one Tofu change (records, security group, the IP-ranges data source), a Caddyfile
change, two AXIAM settings, a client re-registration, and a full pass of runbook §10.

## 4. Recommendation

**Leave `id.axiam.tech` DNS-only for now**, for three reasons:

- **The certification.** It is the VM's first purpose. The certified deployment should be the one
  the evidence describes, and a WAF that challenges or rewrites one request in a long FAPI run
  costs a re-run.
- **The showcase.** It holds no real users. What it demonstrates is AXIAM's own defences and its
  small footprint, and a CDN in front blurs both messages.
- **The point of the project.** §2.5 is a choice that deserves its own decision, not a side
  effect of turning on a firewall.

**What is useful now, at no risk:**

- **DNSSEC.** Enable it in Cloudflare (free), then add the DS record at the registrar. For an
  identity provider, protecting the issuer's name against spoofing is worth more than a WAF.
- **Rely on what already guards the origin:** the security group, the loopback-only internal
  ports, and AXIAM's own rate limits.
- **Keep §3 as the prepared answer** if a real attack ever makes it worth the costs of §2.
  Cloudflare's network-level DDoS protection applies only to proxied names too, so §3 is also
  the path for that case.
