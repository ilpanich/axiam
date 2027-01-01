import type { DocPage } from "./types";
import { DOCS_VERIFIED_RELEASE } from "../version";

/**
 * The configuration reference.
 *
 * Kept as its own module because it is the longest single page in the docs and
 * the one most likely to be edited in isolation: it is a reference table, not
 * prose, and every row corresponds to a key the server actually reads.
 */
export const CONFIGURATION_PAGES: DocPage[] = [
  {
    slug: "configuration",
    section: "Operate",
    navLabel: "Configuration",
    title: "Configuration & environment variables",
    intro:
      "Every setting on the AXIAM server image is an environment variable. This is the reference: what each variable means, its default, and an example value.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "naming", text: "The naming convention" },
      {
        type: "p",
        text: "All configuration keys use a double underscore (`__`) after the `AXIAM` prefix — for example `AXIAM__DB__USERNAME`. The `__` separates both the prefix and the nested key levels (this is how the config layer distinguishes them). A single underscore (`AXIAM_DB__USERNAME`) is silently ignored and the in-code default wins, so double-check the doubling when a value doesn't take effect.",
      },
      {
        type: "warn",
        text: "Secrets (database password, JWT keys, the AES-256-GCM encryption keys, the peppers) must come from a secret manager or mounted secret — never bake real key material into an image, a compose file or git. Use a placeholder like `<set-in-secret-manager>` in any template, and never reuse a value across environments.",
      },
      { type: "h", id: "scope", text: "What this page covers" },
      {
        type: "p",
        text: "This is a **curated reference, not an exhaustive one.** It documents the settings a deployment normally has to make a decision about — connectivity, secrets, token and hashing policy, rate limits, caches and TLS. The keys it leaves out are transport and pool tuning, debug-build fallbacks, and switches for features that are not shipped yet: things with working defaults and no deployment-specific right answer.",
      },
      {
        type: "note",
        text: "The complete list is the configuration structs themselves, and it is worth knowing that they are the authority in two ways. Many keys never appear as a literal string in the source: the config layer derives `AXIAM__SERVER__HOST` from the `host` field of the server config struct, so grepping for the variable name finds nothing while the variable works perfectly. If a setting you need is not on this page, look for the field rather than for the key.",
      },
      {
        type: "note",
        text: "That scope is enforced rather than asserted. `scripts/check-config-key-coverage.py` compares every key literally present in the server against this page, and fails on one that is neither documented here nor carrying a written exemption saying why a deployment never needs to set it — so the gap between the two can be argued with, but it cannot quietly grow.",
      },
      { type: "h", id: "connectivity", text: "Connectivity & bind addresses" },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__DB__URL",
            "SurrealDB address as a bare host:port — not a URL scheme (the Ws engine resolves a scheme as a hostname and fails).",
            "surrealdb:8000",
          ],
          ["AXIAM__DB__NAMESPACE", "SurrealDB namespace.", "axiam"],
          ["AXIAM__DB__DATABASE", "SurrealDB database.", "axiam"],
          [
            "AXIAM__DB__ENGINE",
            "SDK protocol to SurrealDB: `http` (default) or `ws`. While the database is down, `http` fails each query immediately. `ws` reuses one connection per pooled handle, so a query costs less database CPU, and it re-sends its namespace and sign-in on reconnect. A query issued during an outage waits for the reconnect instead of failing. Opt-in; see `claude_dev/db-query-optimization.md` §8.4.",
            "http",
          ],
          [
            "AXIAM__DB__WS_REQUEST_DEADLINE_SECS",
            "With `AXIAM__DB__ENGINE=ws` only: the longest a REST request may run before it is answered `503` with `Retry-After` (default 60, above the 30 s SSF long poll). This bounds the wait during a database outage. gRPC is bounded by its listener's 30 s timeout. Ignored with `http`, which has `AXIAM__DB__HTTP_REQUEST_DEADLINE_SECS` (default 300, `0` for none).",
            "60",
          ],
          [
            "AXIAM__DB__RECORD_CACHE_TTL_SECS",
            "TTL of the tenant, OAuth2-client and user record caches that the token endpoints, UserInfo and session refresh read through (default 5; `0` disables them). Only positive answers are cached, and credential material is blanked in cached accounts. A write through the owning repository evicts the entry on that replica. On other replicas, a suspension, disablement or client change takes effect within the TTL.",
            "5",
          ],
          [
            "AXIAM__DB__RECORD_CACHE_MAX_ENTRIES",
            "Bound on the entries of each record cache (default 10000).",
            "10000",
          ],
          [
            "AXIAM__AMQP__ENABLED",
            "Whether the broker is used at all (default `true`). `false` selects the minimal, broker-less profile: nothing connects to RabbitMQ, neither `AXIAM__AMQP__URL` nor the AMQP signing key is required, webhooks, SSF push, outbound SCIM, CIBA ping and transactional mail run on in-process queues (lost on restart), and Reactors, asynchronous authorization over AMQP, external audit ingestion and cross-replica cache invalidation are unavailable. The profile is single-instance by definition: the server refuses to boot beside another live instance, with the decision-cache broadcast switched on, or with an enabled Reactor registration in the datastore.",
            "false",
          ],
          [
            "AXIAM__AMQP__URL",
            "RabbitMQ connection string, assembled from the broker credentials at the deployment layer. Must be amqps:// — AMQP is TLS-only and every other scheme is refused at startup. It embeds the broker password inline, which is why `AmqpConfig`'s `Debug` prints the host and never the userinfo. Also resolvable through the secret provider as `amqp_url`; this variable stays as a permanent fallback, and a non-`env` deployment that still supplies it here gets one `WARN` at boot.",
            "amqps://user:pass@rabbitmq:5671",
          ],
          [
            "AXIAM__AMQP__TLS__CA_CERT_PATH",
            "CA bundle for the broker's certificate. rustls compiles its roots in, so an in-cluster broker issued by a private CA is unverifiable without this — and that is the common case rather than the exception.",
            "/etc/axiam/amqp/ca.pem",
          ],
          [
            "AXIAM__AMQP__TLS__CLIENT_CERT_PATH",
            "Client certificate chain for mutual TLS toward the broker. Optional.",
            "/etc/axiam/amqp/client.pem",
          ],
          [
            "AXIAM__AMQP__TLS__CLIENT_KEY_PATH",
            "Its private key. Required together with the certificate — setting one without the other is refused at startup rather than connecting without the mutual half.",
            "/etc/axiam/amqp/client.key",
          ],
          [
            "AXIAM__AMQP__INTERNAL_QUEUES__REQUIRE_SIGNATURE",
            "Whether the server-internal queues — transactional mail, webhooks, SSF push, outbound SCIM and CIBA ping, and their retry queues — refuse a message without the signed envelope AXIAM now puts on them (default `true`). Set `false` for **one** rolling-upgrade deployment only, or to replay a pre-upgrade dead-lettered message — and only where no other principal can publish on AXIAM's broker vhost at all (RabbitMQ authorizes a publish against the exchange, not the queue, so a per-queue ACL cannot stop one; otherwise drain), because while it is `false` anyone who can publish to the default exchange can inject unsigned messages, exactly as before the envelope existed: unsigned, old-shape messages are then accepted (each logged as a warning), while everything is still signed on publish and an envelope that fails to verify is refused either way. Remove it once no old replica is left and the retry queues have turned over. See the [deployment guide](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#the-server-internal-queues-are-signed-too-sa-14).",
            "false",
          ],
          [
            "AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS",
            "How long a signed message may wait in the server-internal queues (mail, webhooks, SSF push, outbound SCIM, CIBA ping, and their retry queues) before it is refused as stale, and how long its nonce is kept against replay (default `86400`, 24 hours). These are durable work queues, so a consumer outage or a backlog must not cost queued mail: the default covers the longest retry schedule (a one-hour backoff ceiling, plus head-of-line waiting in a retry queue), the mail consumer's in-process backoff and a day-long consumer outage. A future-dated message is still refused beyond the 5-minute replay skew; a value below that skew is raised to it. See the [deployment guide](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#the-server-internal-queues-are-signed-too-sa-14).",
            "86400",
          ],
          [
            "AXIAM__AMQP__AUTHZ_REPLY_QUEUES",
            "The named queues that an authorization request over AMQP may ask its answer on through `reply_to`, beside exclusive queues the broker named (`amq.gen-…`) and RabbitMQ direct reply-to, which are always answered (default empty). Names separated by commas, each exact or a prefix of at least four characters ending in `*`. An entry that reaches names beginning `axiam.` or `amq.`, or is malformed, stops the server at start. A request that names any other queue is decided, and answered on the shared `axiam.authz.response` queue, where the answer is dropped after 60 seconds, once no older unread answer without an expiration waits before it.",
            "billing.authz-replies,orders.replies.*",
          ],
          [
            "AXIAM__SERVER__HOST",
            "REST bind address (default 127.0.0.1). Set 0.0.0.0 in a container.",
            "0.0.0.0",
          ],
          ["AXIAM__SERVER__PORT", "REST bind port (default 8090).", "8090"],
          [
            "AXIAM__GRPC__HOST",
            "gRPC bind address (default 127.0.0.1, loopback-only). Set 0.0.0.0 to serve in-cluster — but never port-forward it to the internet: publish gRPC through the same edge as REST, path-matched and as a service allowlist, or not at all. See [Production hardening](#/docs/hardening#grpc).",
            "0.0.0.0",
          ],
          ["AXIAM__GRPC__PORT", "gRPC bind port (default 50051).", "50051"],
          [
            "AXIAM__GRPC_TLS_CERT_PATH",
            "PEM certificate for the gRPC listener. **Both this and the key must be set or gRPC serves plaintext** — acceptable in a mesh that provides its own transport security, and not otherwise. Note the **single** underscore after the prefix: these two are read with `std::env::var` rather than through the layered config, so the nested spelling `AXIAM__GRPC__TLS_CERT_PATH` is silently ignored and leaves you with a plaintext listener and no error.",
            "/etc/axiam/grpc/server.pem",
          ],
          [
            "AXIAM__GRPC_TLS_KEY_PATH",
            "Its private key. Set together with the certificate; the server logs a warning at startup whenever TLS is off.",
            "/etc/axiam/grpc/server.key",
          ],
          [
            "AXIAM__GRPC_TLS_CLIENT_AUTH",
            "Client-certificate policy on the gRPC listener: `off` (default — nothing is requested, as before), `optional` (verify a certificate when one is presented) or `required` (refuse the handshake without one). A verified certificate is what a certificate-bound device token is matched against, so under `off` such a token is refused on gRPC. Flat spelling, like the two above. Any other value, a verifying mode without `AXIAM__GRPC_TLS_CLIENT_CA_PATH`, or either client-auth variable on a plaintext listener **refuses to boot**.",
            "required",
          ],
          [
            "AXIAM__GRPC_TLS_CLIENT_CA_PATH",
            "PEM bundle the gRPC listener verifies client certificates against. Required unless the policy is `off`, and refused when it is. Point it at the REST listener's trust-anchor bundle and flagging a CA reloads both listeners without a restart; with no CA flagged that listener starts and, under `required`, refuses every client. An empty or unreadable bundle of your own refuses to boot, and on a reload keeps the previous anchors.",
            "/etc/axiam/tls/client-ca-bundle.pem",
          ],
          [
            "AXIAM__GRPC__STRICT_REVOCATION",
            "Check session revocation on every gRPC request rather than trusting the access token's lifetime (default `false`). With it off, a revoked session keeps passing gRPC until the token expires. Turn it **on** for a listener published through the edge, and pay for the extra lookup with the session-validation cache — pointed at the same repository instance the REST path uses, or the cache the REST invalidation hooks reach is not the one being read.",
            "true",
          ],
          [
            "AXIAM__GRPC__GRPC_AUTHZ_PER_SEC",
            "Max gRPC authz requests per second per IP (default 100).",
            "100",
          ],
          [
            "AXIAM__AUTH__SSO_SPA_ORIGINS",
            "Extra browser origins a federated sign-in may return the browser to, separated by commas (a TOML array in `config/default.toml`). Empty (the default) means the issuer's own origin only, which is right whenever the admin UI is served from the same origin as the API. Set it when the SPA is on a different host: every federated sign-in — SAML, Apple, OIDC and plain OAuth2 — is refused with a 400 for any other origin. On SAML and Apple this is the only check there is, because the identity provider never sees the SPA redirect URI; on OIDC and OAuth2 the provider's own registered-redirect comparison sits behind it as a second layer. Compared as scheme + host + port, so a different port needs its own entry.",
            "https://app.acme.dev",
          ],
          [
            "AXIAM__SERVER__CORS_ALLOWED_ORIGINS",
            "Allowed CORS origins, separated by commas (a TOML array in `config/default.toml`); empty disables cross-origin requests (restrictive default). A listed `https` origin (or `http` on the loopback) is trusted with its users' sessions: its pages may send the session cookies and read `X-CSRF-Token`, so list only origins you control. `*` stops the server from starting and `null` is ignored. The supported topologies serve the admin UI and the API from one origin, so this stays empty in both.",
            "https://admin.acme.dev",
          ],
          [
            "AXIAM__AUTH__PRIVATE_KEY_JWT_ISSUER_AUDIENCE_ONLY",
            "Accept a `private_key_jwt` client assertion only when its `aud` is the issuer, as a string (RFC 7523bis). Default `false`: the token endpoint URL and an array are accepted too, except for `fapi2` clients. Turn it on once every client names the issuer.",
            "true",
          ],
          [
            "AXIAM__AUTH__REQUIRE_NATIVE_LINK_STATE",
            "Refuse `POST /api/v1/users/me/federation-links/native` without a `state`. Default `false`, for apps written before `/native/start` existed; without a `state` neither the age of the provider sign-in nor the attempt is checked.",
            "true",
          ],
          [
            "AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT",
            "Accept an `X-Client-Certificate` header as device identity when the connection has no TLS-verified client certificate. **Off by default, and it should stay off unless a proxy you operate terminates mTLS and overwrites that header on every request.** A certificate is public data and the header path cannot prove possession of the private key, so wherever anything but that proxy can reach the listener, anyone holding a copy of an enrolled device's certificate authenticates as that device. Native mTLS is unaffected — a certificate rustls verified on the connection is always preferred and this setting is not consulted.",
            "false",
          ],
          [
            "RUST_LOG",
            "Log verbosity / filter. Keep it narrow in production — no internal module exposure.",
            "info",
          ],
        ],
      },
      { type: "h", id: "secrets", text: "Secrets & encryption keys" },
      {
        type: "p",
        text: "These are required for a real deployment. Generate the 32-byte hex keys with `openssl rand -hex 32` and the Ed25519 JWT keypair with `openssl genpkey -algorithm ed25519`.",
      },
      {
        type: "p",
        text: "**Every secret is** `AXIAM__AUTH__<KEY>`. Secrets are fetched through the secret provider, which addresses them by a logical name (`pki_encryption_key`); the default `env` provider resolves that name to `AXIAM__AUTH__` plus the name uppercased. The three exceptions are the credentials that shipped under another spelling and keep it: `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL`. Nothing else has a second accepted name — a variable outside this rule is read by nothing, so the value is set, the feature stays off, and the fault looks like the feature. Releases before 1.0.0-beta17 documented four of these keys under a `AXIAM__PKI__`, `AXIAM__EMAIL_`, `AXIAM__GDPR_` or `AXIAM__FEDERATION_` spelling that was never read; the server now logs a `WARN` naming both if it finds one set.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__DB__USERNAME",
            "SurrealDB username. Also resolvable through the secret provider as `db_username` — on a Vault or `file` deployment put it there and leave this unset, and the Vault token becomes the only credential the container spec carries. This variable stays as a permanent fallback (`env` is a supported provider kind); what a non-`env` deployment gets, if the value arrives here anyway, is one `WARN` at boot naming it.",
            "axiam",
          ],
          [
            "AXIAM__DB__PASSWORD",
            "SurrealDB password — read-write access to every tenant's data. Also resolvable through the secret provider as `db_password`; see the note on the username above. Never rendered by `DbConfig`'s `Debug`, so it cannot reach a log line or a panic message that prints a configuration.",
            "<set-in-secret-manager>",
          ],
          [
            "AXIAM__AUTH__JWT_PRIVATE_KEY_PEM",
            "JWT signing private key (PEM): Ed25519 (EdDSA, the default) or P-384 (ES384).",
            "-----BEGIN PRIVATE KEY----- …",
          ],
          [
            "AXIAM__AUTH__JWT_PUBLIC_KEY_PEM",
            "JWT verification public key (PEM), paired with the private key.",
            "-----BEGIN PUBLIC KEY----- …",
          ],
          [
            "AXIAM__AUTH__JWT_SECOND_PRIVATE_KEY_PEM",
            "Optional: a second signing key (PEM) of the other algorithm. It signs the ID and logout tokens of the clients that registered its algorithm as `id_token_signed_response_alg` (field `jwt_second_private_key_pem`). See [Signing with ES384](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#signing-with-es384).",
            "unset",
          ],
          [
            "AXIAM__AUTH__JWT_SECOND_PUBLIC_KEY_PEM",
            "Optional: the public key of the second pair (field `jwt_second_public_key_pem`). Both or neither.",
            "unset",
          ],
          [
            "AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM",
            "Optional, only during a signing-key rollover: public keys (PEM, one or more) that are published and accepted and do not sign yet (field `jwt_next_public_keys_pem` in Vault or a mounted Secret). See [Rotating the JWT signing key](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#rotating-the-jwt-signing-key).",
            "unset",
          ],
          [
            "AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM",
            "Optional, only during a rollover: public keys (PEM, one or more) that no longer sign and still verify (field `jwt_previous_public_keys_pem`).",
            "unset",
          ],
          [
            "AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL",
            "Optional, RFC 3339. After this moment the previous keys are neither accepted nor published. Not a secret.",
            "2030-01-31T12:00:00Z",
          ],
          [
            "AXIAM__AUTH__AUDIT_SIGNING_KEY_PEM",
            "Optional. P-384 private key (PEM) that signs the audit log; without it the log is not signed. In Vault, `just vault-seed` makes it (field `audit_signing_key_pem`). See [Audit logging](#/docs/audit).",
            "unset",
          ],
          [
            "AXIAM__AUTH__AUDIT_PREVIOUS_PUBLIC_KEYS_PEM",
            "Optional, after that key was replaced: the public keys (PEM) that verify what it signed (field `audit_previous_public_keys_pem`).",
            "unset",
          ],
          [
            "AXIAM__AUTH__MFA_ENCRYPTION_KEY",
            "AES-256-GCM key (32-byte hex) encrypting TOTP MFA secrets at rest.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__PKI_ENCRYPTION_KEY",
            "AES-256-GCM key (hex) encrypting CA signing keys (and webhook secrets) at rest.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY",
            "AES-256-GCM key (hex) encrypting SAML/OIDC federation client secrets at rest.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__EMAIL_ENCRYPTION_KEY",
            "AES-256-GCM key (hex) encrypting email/SMTP secrets; also gates the email-config admin endpoints.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY",
            "Optional. AES-256-GCM key (hex) encrypting each tenant's LDAP / Active Directory bind secret at rest; without it the directory feature is unavailable and saving a directory configuration is refused.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__AT_REST_FORMAT",
            "The form new encrypted database values are written in: `compat_1_8` (readable by 1.8), `envelope` (names its key and is bound to its row) or `envelope_only` (also refuses the old form). All read the new form. Unset: `envelope_only` for a database that 1.10 or later created, `compat_1_8` for an older one. Switch only once every replica runs 1.9. See [Encryption at rest](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#encryption-at-rest-the-new-format-and-its-keys).",
            "unset",
          ],
          [
            "AXIAM__AUTH__MFA_ENCRYPTION_KEY_PREVIOUS",
            "Optional, only while the key is being changed: the other key of the two (32-byte hex). Empty means unset. The order of the steps matters: see [Changing an encryption key](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#changing-an-encryption-key).",
            "unset",
          ],
          [
            "AXIAM__AUTH__PKI_ENCRYPTION_KEY_PREVIOUS",
            "The same for `AXIAM__AUTH__PKI_ENCRYPTION_KEY`.",
            "unset",
          ],
          [
            "AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY_PREVIOUS",
            "The same for `AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY`.",
            "unset",
          ],
          [
            "AXIAM__AUTH__EMAIL_ENCRYPTION_KEY_PREVIOUS",
            "The same for `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY`.",
            "unset",
          ],
          [
            "AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY_PREVIOUS",
            "The same for `AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY`.",
            "unset",
          ],
          [
            "AXIAM__AUTH__OPAQUE_SETUP_KEY_PREVIOUS",
            "The same for `AXIAM__AUTH__OPAQUE_SETUP_KEY`.",
            "unset",
          ],
          [
            "AXIAM__AUTH__OPAQUE_SESSION_KEY_PREVIOUS",
            "The same for `AXIAM__AUTH__OPAQUE_SESSION_KEY`.",
            "unset",
          ],
          [
            "AXIAM__AUTH__SAML_PAIRWISE_KEY",
            "Optional; must never change once set. HMAC-SHA256 key (hex) deriving the pairwise persistent SAML NameID each service provider sees. Without it, sign-on to a persistent-NameID service provider is refused; rotating or losing it gives every user a new account at every such service provider.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER",
            "HMAC-SHA256 pepper (hex) pseudonymizing audit-log actor identities on GDPR erasure.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__PEPPER",
            "Pepper (string), the secret input of Argon2id password hashing; it also keys client and service-account secrets. **Replacing it without `AXIAM__AUTH__PEPPER_PREVIOUS` invalidates every stored password hash and client secret.** See [Rotating the pepper](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#-rotating-axiam__auth__pepper).",
            "<random string>",
          ],
          [
            "AXIAM__AUTH__PEPPER_PREVIOUS",
            "Second pepper that passwords and client secrets still verify under, for the duration of a rotation (field `auth_pepper_previous` in Vault or a mounted Secret). Each is rewritten under the current pepper when its owner next signs in. Every password check costs twice as much while it is set: unset it afterwards.",
            "<random string>",
          ],
          [
            "AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT",
            "`true` keeps storing password hashes in the form that 1.7 and earlier read. Without it, anyone who signs in with a password or sets one on 1.8 is locked out after a return to 1.7, password reset included. Set it before the first 1.8 replica starts and unset it once going back is ruled out. The server refuses to start with it and `AXIAM__AUTH__PEPPER_PREVIOUS` together. See [Going back to 1.7](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#going-back-to-17-password-hashes).",
            "false",
          ],
          [
            "AXIAM__AUTH__AUTH_PEPPER",
            "The same pepper, under the name the `env` secret provider reads (field `auth_pepper`). If both are set the provider's value wins; the boot log names which one supplied it. Prefer `AXIAM__AUTH__PEPPER`.",
            "<random string>",
          ],
        ],
      },
      { type: "h", id: "provider", text: "Where secrets come from" },
      {
        type: "p",
        text: "The keys above do not have to be environment variables. `AXIAM__AUTH__SECRET_PROVIDER` selects where the server fetches them at startup, and the field names it looks for are the lowercase forms — `jwt_private_key_pem`, `opaque_setup_key`, `pki_encryption_key`, `auth_pepper` and the rest. Since `1.0.0-beta14` that also covers `db_username`, `db_password` and `amqp_url`, so on a Vault or `file` deployment the token or the mount is the only credential the container spec carries. See [Secrets & HashiCorp Vault](#/docs/secrets) for the full story.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__AUTH__SECRET_PROVIDER",
            "`env` (default), `file`, or `vault`. An unknown value is **refused at startup** rather than falling back — a typo that silently reverted to `env` presents as an unexplained outage.",
            "vault",
          ],
          [
            "AXIAM__AUTH__SECRET_DIR",
            "Required with `file`. Directory of one file per secret, named after the field — the shape a Kubernetes or Docker secret volume already has.",
            "/etc/axiam/secrets",
          ],
          [
            "AXIAM__AUTH__VAULT_ADDR",
            "Required with `vault`. Base address of the Vault server. Must be TLS in production — the token is a bearer credential for the setup key.",
            "https://vault.internal:8200",
          ],
          [
            "AXIAM__AUTH__VAULT_TOKEN",
            "Required with `vault`. A token with read access to the mount and path below, and nothing else.",
            "<set-in-secret-manager>",
          ],
          [
            "AXIAM__AUTH__VAULT_MOUNT",
            "KV v2 mount point (default `secret`).",
            "secret",
          ],
          [
            "AXIAM__AUTH__VAULT_PATH",
            "Path within the mount holding AXIAM's keys as fields (default `axiam`).",
            "axiam",
          ],
          [
            "AXIAM__AUTH__VAULT_CA_CERT_PATH",
            "Trust anchor for a Vault fronted by a private CA. rustls compiles its roots in, so a Vault certificate issued by an internal PKI — cert-manager, or the repository's own dev certificates — is otherwise unverifiable and the server fails at startup with a bare transport error. A bundle that parses to **no certificates** — empty, truncated, or DER where PEM was expected — fails startup naming the file, rather than silently falling back to the public trust store, which would leave the deployment trusting a set of roots it never chose.",
            "/etc/axiam/vault/ca.pem",
          ],
        ],
      },
      { type: "h", id: "opaque-keys", text: "OPAQUE" },
      {
        type: "p",
        text: "Both are required whenever any organization or tenant has `opaque_mode` other than `disabled`. They are split by what rotating them costs — see [OPAQUE](#/docs/opaque).",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__AUTH__OPAQUE_SETUP_KEY",
            "AES-256-GCM key (32-byte hex) encrypting each tenant's OPRF seed and AKE keypair at rest. **Back this up** — losing it means a password reset for every user in every tenant.",
            "<64 hex chars>",
          ],
          [
            "AXIAM__AUTH__OPAQUE_SESSION_KEY",
            "AES-256-GCM key (32-byte hex) sealing in-flight exchange state (a 120-second window). Cheap to rotate; deliberately separate from the setup key.",
            "<64 hex chars>",
          ],
        ],
      },
      { type: "h", id: "oauth2", text: "OAuth2 & OIDC" },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__AUTH__OAUTH2_ISSUER_URL",
            "Public issuer URL for OIDC discovery. Must be an origin, not a path (path-based issuers are rejected).",
            "https://iam.acme.dev",
          ],
          [
            "AXIAM__AUTH__JWT_ISSUER",
            "The `iss` claim AXIAM signs into its tokens when `AXIAM__AUTH__OAUTH2_ISSUER_URL` is unset — a bare identifier rather than a URL, which is enough to sign tokens and not enough to publish a conformant discovery document. Set the issuer URL on any deployment a third party talks to; the certificate revocation list distribution point falls back to it as well.",
            "axiam",
          ],
          [
            "AXIAM__AUTH__OAUTH2_MTLS_BASE_URL",
            "Base URL of the listener that performs the mutual-TLS handshake, when that is a different host from the issuer. Publishes RFC 8705 §5 `mtls_endpoint_aliases` in the discovery document. Leave unset on a single-listener deployment — including one running `client_auth = optional`, where the conventional endpoints already serve both populations. Seven aliases are published — the six back-channel endpoints and CIBA's `bc-authorize` — and the front channel is never among them. A value that cannot be parsed **fails discovery with a** `500` — deliberately unlike the default-tenant row below: an unusable alias would send a client's certificate to a host that authenticates nothing, so the document is refused rather than served without it.",
            "https://mtls.iam.acme.dev",
          ],
          [
            "AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID",
            "Tenant that the bare discovery document describes when the caller names none. Every client-authenticating OAuth2 endpoint takes a required `tenant_id`, so a relying party that reads the document and uses the URLs verbatim is otherwise refused. Set it on a single-tenant deployment — the shape an OP is certified as. Leave unset when one issuer serves many tenants: it only changes what the document publishes, never how an endpoint behaves, and a request arriving without `tenant_id` is still refused. A value that does not parse as a UUID is **ignored and reported once at boot**, naming the variable and describing the value's shape but never the value — a fat-fingered UUID must not `500` for every relying party, and a setting that quietly does nothing is worse than one that says so.",
            "0b5f4d2e-6c31-4a8e-9f77-2d1c8a4b6e90",
          ],
          [
            "AXIAM__AUTH__TENANT_ISSUER_PATHS",
            "Serve a second, query-free issuer identifier per tenant: `{root}/t/{tenant_id}`. Default `false`. RFC 8414 §2 forbids a query component in an issuer, so the deployment-wide issuer plus `?tenant_id=` cannot be published as one tenant's issuer — which is what an MCP server needs to put in the `authorization_servers` of its RFC 9728 metadata, and what an MCP client turns into a discovery URL. With it set, discovery is served at all three conventional forms (RFC 8414 §3.1 insertion at both well-known paths, and the OpenID Connect Discovery §4 append), each returning the identical document whose endpoints carry no `tenant_id`; an Actix scope re-bases the existing OAuth2 endpoints without duplicating a handler; and the `iss` of the access token, the ID token, the RFC 9207 response parameter and the logout token is the tenant issuer. One JWKS signs every issuer, so a token's tenant is checked twice — its `iss` must agree with its `tenant_id` claim, and both must be the tenant the path named. The path is derived, never configured: the root issuer must be a bare URL and the server refuses to start with this set and no root issuer. With it off nothing is mounted and the `?tenant_id=` documents are byte-identical. Turn it on when one deployment fronts MCP servers for more than one tenant; a single-tenant deployment wants `AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID` instead. A deployment of more than one tenant also needs it for the [Shared Signals transmitter](#/docs/ssf#enable): without it SSF is inactive for every tenant, so that tenants never share an issuer.",
            "true",
          ],
          [
            "AXIAM__AUTH__REVOCATION_FEED_ENABLED",
            "Publish `GET /oauth2/revocations` — the hashed ids of sessions revoked within the last access-token lifetime, so an SDK route guard that polls it rejects a revoked session within one poll interval instead of within one token lifetime. Default `false`, and with it off the route is not mounted and no row is written. The document carries base64url SHA-256 hashes and nothing else: never a session id, a subject or a tenant. It is a narrowing of a residual window and never a control — a guard that cannot fetch it behaves exactly as it does without it, and the token itself still decides. Turn it on where sign-out has to take effect faster than fifteen minutes and routing every authorization decision through gRPC introspection is too expensive.",
            "true",
          ],
          [
            "AXIAM__OAUTH2__JWKS_CACHE_MAX_AGE_SECS",
            "Cache-Control max-age on the JWKS endpoint, in seconds.",
            "300",
          ],
          [
            "AXIAM__OAUTH2__CIMD_ALLOW_HTTP",
            "Operator switch for plaintext client ID metadata documents. Default `false`: they are fetched over `https` only, whatever a tenant's stored `cimd.allow_http` says, and a settings write turning it on is refused. Set `true` on a development deployment only: with both on, the first hop may also resolve to a private or loopback address (cloud metadata endpoints stay refused).",
            "false",
          ],
          [
            "AXIAM__AUTH__ALLOW_MISSING_AUD_AS_USER",
            "Compatibility switch — treat a token with no audience claim as a user token. Default `false`: such a token is refused with a `401`. Enabled only by `true`, `1` or `yes` (any case); `false`, `0`, `no`, `off` and also `on` leave it off. Like every `AXIAM__*` boolean, any other value — empty, padded with whitespace, a typo — stops the server at startup with a configuration error.",
            "false",
          ],
          [
            "AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP",
            "Refuse an access token whose JOSE header is not `typ: at+jwt`. Default `true`. With the default, every access token minted by a release before the one that introduced it (`typ: JWT`) is refused, so every signed-in user signs in again, or refreshes, within one access-token lifetime (15 minutes by default). Set `false` (or `0`, `no`, `off`) for one rolling upgrade only, while old and new replicas serve together, then set it back. Any other value stops the server at startup. See the [deployment guide](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#access-token-type-typ-atjwt-and-upgrading).",
            "true",
          ],
        ],
      },
      { type: "h", id: "hashing", text: "Argon2id hash concurrency" },
      {
        type: "p",
        text: "Each in-flight Argon2id operation allocates a ~19 MiB arena, so unbounded concurrency is a memory-DoS vector. A process-wide semaphore caps peak concurrent arenas and sheds excess load with a 503 rather than queueing unboundedly. The cost parameters themselves are never weakened for throughput.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__AUTH__MAX_CONCURRENT_HASHES",
            "Max concurrent Argon2id hash/verify ops. 0 (default) = auto → min(CPU cores, 4). Peak crypto RSS ≈ this × 19 MiB.",
            "0",
          ],
          [
            "AXIAM__AUTH__HASH_ACQUIRE_TIMEOUT_SECS",
            "Seconds a request waits for a hash permit before returning a 503 backpressure error (default 5).",
            "5",
          ],
        ],
      },
      { type: "h", id: "authz-cache", text: "Authorization decision cache" },
      {
        type: "p",
        text: "A per-tenant cache that skips the SurrealDB round-trips of a repeated check. On by default since v1.4 (5 s TTL); it changes performance only, never the decision returned. Every access-narrowing mutation invalidates the affected entries immediately, so no revocation can leave a stale allow — the TTL is only a bounded-staleness backstop.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__AUTHZ__DECISION_CACHE_ENABLED",
            "Master switch (default true since v1.4). Across replicas a revocation can take up to the TTL unless the RabbitMQ broadcast is enabled.",
            "true",
          ],
          [
            "AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS",
            "Cached-decision TTL, and the upper bound on revocation latency if an invalidation is ever missed (default 5).",
            "5",
          ],
          [
            "AXIAM__AUTHZ__DECISION_CACHE_MAX_ENTRIES",
            "Max cached decisions per tenant before FIFO eviction (default 10000).",
            "10000",
          ],
        ],
      },
      { type: "h", id: "rate-limit", text: "Rate limiting" },
      {
        type: "p",
        text: "Every auth/OAuth2 endpoint is rate-limited per-key, per-minute. Defaults are shown; `/auth/login` always keys per-IP regardless of the key mode.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__RATE_LIMIT__PROFILE",
            "Posture preset moving the machine-traffic family coherently: internet (default) | gateway | mesh. The human endpoints — login, register, password-reset, MFA — stay strict per-IP under every preset.",
            "internet",
          ],
          ["AXIAM__RATE_LIMIT__LOGIN_PER_MIN", "Max /auth/login per minute per key.", "10"],
          ["AXIAM__RATE_LIMIT__REGISTER_PER_MIN", "Max register requests per minute. Also /api/v1/admin/bootstrap, per address.", "5"],
          ["AXIAM__RATE_LIMIT__TOKEN_PER_MIN", "Max /oauth2/token per minute.", "120"],
          [
            "AXIAM__RATE_LIMIT__PASSWORD_RESET_PER_MIN",
            "Max password-reset requests per minute. Also verify-email, resend-verification and reset/confirm, each in its own bucket.",
            "3",
          ],
          ["AXIAM__RATE_LIMIT__MFA_PER_MIN", "Max MFA enroll/confirm/verify per minute.", "5"],
          [
            "AXIAM__RATE_LIMIT__WEBAUTHN_PER_MIN",
            "Max WebAuthn ceremony requests per minute, applied to each of the eight `/auth/webauthn/*` routes independently.",
            "10",
          ],
          [
            "AXIAM__RATE_LIMIT__INTROSPECT_PER_MIN",
            "Max /oauth2/introspect per minute. Also /oauth2/userinfo, per address.",
            "600",
          ],
          ["AXIAM__RATE_LIMIT__REVOKE_PER_MIN", "Max /oauth2/revoke per minute.", "60"],
          [
            "AXIAM__RATE_LIMIT__TOKEN_EXCHANGE_PER_MIN",
            "Max RFC 8693 token exchanges per minute.",
            "120",
          ],
          ["AXIAM__RATE_LIMIT__PAR_PER_MIN", "Max /oauth2/par per minute.", "120"],
          [
            "AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_MIN",
            "Max CIBA backchannel authentication requests (POST /oauth2/bc-authorize) per minute, in its own bucket \u2014 never the token endpoint's, because each accepted request stores a pending request and may send a person a sign-in prompt. Keyed like /oauth2/token (AXIAM__RATE_LIMIT__KEY applies), with a second per-client bucket of the same size after authentication. In the machine family, so a profile preset scales it (gateway 600, mesh 6000). The CIBA grant's token requests are counted by AXIAM__RATE_LIMIT__TOKEN_PER_MIN and by each request's own polling interval, and a user is sent at most three notifications a minute whatever the clients asking.",
            "60",
          ],
          [
            "AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT",
            "Max CIBA backchannel authentication requests one client may have admitted for one hint (a login_hint, an address whatever its letter case, or an id_token_hint's subject) in any ten-minute stretch \u2014 the longest a request may live, so also the most open requests one client can hold for one person. Not a per-minute rate. A call past it is refused 429 slow_down before the hint is looked up, whoever it names; a refused call is not counted. Shared by every replica through the rate-limit table (set them alike); no profile preset moves it. Raise it only for a conformance or SDK integration run, which drives many flows for one test user from one client (docs/conformance/README.md). Must be at least 1.",
            "3",
          ],
          [
            "AXIAM__RATE_LIMIT__DCR_PER_MIN",
            "Max RFC 7591 dynamic client registrations per minute, per IP. The smallest limit here, because it is the only unauthenticated write endpoint: every accepted request allocates a client row against the tenant's dcr_max_clients. Sized for one person registering one MCP client once, with room for a retry \u2014 not for throughput. Never client-keyed, since obtaining a client identity is what the call is for.",
            "5",
          ],
          [
            "AXIAM__RATE_LIMIT__DIRECTORY_ADMIN_PER_MIN",
            "Max writes per minute, per IP, to the tenant directory (LDAP / Active Directory) management API: PUT, PATCH and DELETE on /api/v1/tenants/{tenant_id}/directory and POST .../directory/links. Each write resolves a tenant-chosen host name, and linking opens directory connections, so the limit bounds how fast an administrator \u2014 or a stolen administrator token \u2014 can use the routes as a resolver. One bucket per route (the three configuration methods share one, linking has its own); reads are not limited. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__SAML_ADMIN_PER_MIN",
            "Max writes per minute, per IP, to the SAML service-provider registry API under /api/v1/tenants/{tenant_id}/saml: create, update and delete a service provider, parse-sp-metadata, and issue, promote and retire the IdP signing credential. Issuing generates an RSA-4096 key and parsing metadata makes an outbound request, so the limit bounds how fast an administrator \u2014 or a stolen administrator token \u2014 can burn CPU or use the server to reach an external host. One bucket per route; reads are not limited. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__SSF_PER_MIN",
            "Max requests per minute, per IP, to each route of the Shared Signals Framework receiver surface: the stream management API (/ssf/v1/stream, /ssf/v1/status, /ssf/v1/verify, /ssf/v1/poll/{stream_id}) and both /.well-known/ssf-configuration forms. One bucket per route, checked before the receiver's token; each stream also enforces its own 60-second min_verification_interval. Never moved by a profile preset.",
            "60",
          ],
          [
            "AXIAM__RATE_LIMIT__SSF_ADMIN_PER_MIN",
            "Max writes per minute, per IP, to the SSF stream registry API under /api/v1/tenants/{tenant_id}/ssf/streams: create, update and delete a stream. Each write can repoint where a tenant's security events, and the push credential, are sent. One bucket per route; reads are not limited. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__SCIM_TARGET_ADMIN_PER_MIN",
            "Max writes per minute, per IP, to the outbound SCIM target registry API under /api/v1/scim-targets: create, update, delete and reconcile now. Each write can repoint where a tenant's user directory, and the target's credential, are sent. One bucket per route; reads are not limited. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__NETWORK_ADMIN_PER_MIN",
            "Max writes per minute, per IP, to the network-segment management API: create, replace and delete a segment under /api/v1/network/segments, a segment's reply profile under /api/v1/network/profiles, and PUT /api/v1/network/policy, the tenant's Session-Timeout cap. A segment write decides which VLAN a device is placed on and a profile write shapes what the placement gives. One bucket per route; reads are not limited. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__NETWORK_DECIDE_PER_MIN",
            "Max requests per minute to POST /api/v1/network/decide, the RADIUS placement decision a FreeRADIUS server asks for once per EAP-TLS authentication, per authenticated caller (the token's sub, a service account whose token is bound to its own certificate), not per address. Six thousand is a site's power-restore storm. A per-address backstop of ten times this covers tokens that do not authenticate. 6000 under every profile preset.",
            "6000",
          ],
          [
            "AXIAM__RATE_LIMIT__CIBA_APPROVAL_PER_MIN",
            "Max requests per minute, per IP, to each CIBA approval route under /api/v1/ciba/requests: read a pending request, approve it, refuse it. One bucket per route, so reads cannot starve decisions. Human-driven, behind a session and a CSRF token; a request id that is not the caller's own answers 404. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__CRL_PER_MIN",
            "Max requests per minute, per IP, to GET /pki/v1/{org_id}/ca/{ca_id}/crl, each issuing CA's certificate revocation list. Unauthenticated, because a relying party fetches the list before it can validate anything; it does so once per nextUpdate and revalidates with If-None-Match between. The list is signed once and cached, so an admitted request costs a database read, not a signature. Never moved by a profile preset.",
            "60",
          ],
          [
            "AXIAM__RATE_LIMIT__EMAIL_TEST_PER_MIN",
            "Max requests per minute, per IP, to each of POST /api/v1/organizations/{org_id}/email-config/test and POST /api/v1/tenants/{tenant_id}/email-config/test, the email delivery self-test. Each call connects to the effective email provider and mails the caller, so the bucket bounds how fast an administrator, or a stolen administrator token, can use it to resolve names and time connections. One bucket per route. Never moved by a profile preset.",
            "10",
          ],
          [
            "AXIAM__RATE_LIMIT__END_SESSION_PER_MIN",
            "Max /oauth2/end_session per minute — and the same browser-endpoint preset for /oauth2/authorize (both the bare and the per-tenant mount) and the SAML identity provider's browser endpoints (sign-on, metadata, single logout /slo and the logout trigger), each in a bucket of its own so a flood on one cannot spend another's allowance. Per IP; raise it where many people start sign-ins from one address. Never moved by a profile preset.",
            "30",
          ],
          [
            "AXIAM__RATE_LIMIT__DEVICE_AUTHORIZATION_PER_MIN",
            "Max device-grant starts per minute. Sized as a state-allocation guard rather than from capacity — each call reserves a user code — and never moved by a preset.",
            "12",
          ],
          [
            "AXIAM__RATE_LIMIT__DEVICE_VERIFY_PER_MIN",
            "Max device-code verifications per minute. Human-driven, so sized for a person at a keyboard; never moved by a preset.",
            "10",
          ],
          [
            "AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN",
            "Max device mTLS logins (POST /api/v1/auth/device) per minute, per IP. The route carried no limiter at all before 1.0.0-beta17, although a TLS handshake bearing a client certificate is the most expensive thing an unauthenticated caller can ask of the server. Sized from the honest traffic rather than from capacity: a device re-authenticates once per access-token lifetime (900s by default), so 60/min holds a fleet of nine hundred devices on one address. In the machine family, so a profile preset scales it \u2014 which is the answer for a fleet behind a single NAT.",
            "60",
          ],
          [
            "AXIAM__RATE_LIMIT__UMA_PERM_PER_MIN",
            "Max UMA permission-ticket requests per minute.",
            "120",
          ],
          [
            "AXIAM__RATE_LIMIT__UMA_TICKET_PER_MIN",
            "Max UMA ticket redemptions per minute.",
            "120",
          ],
          [
            "AXIAM__RATE_LIMIT__AUTHZ_CHECK_PER_MIN",
            "Max authz-check requests per minute.",
            "1800",
          ],
          [
            "AXIAM__RATE_LIMIT__TRUSTED_HOPS",
            "Trusted reverse-proxy entries to skip from the right of X-Forwarded-For. Set it to **the number of proxies in front of the server minus one** — a proxy appends the address it received *from*, so the nearest proxy is the socket peer and never appears in the header. One proxy (the shipped Compose and Kubernetes topologies both have exactly one) therefore wants `0`, two want `1`, three want `2`. Setting it to the proxy count instead makes the header unusable and keys every client in the world to the proxy's own address — one global bucket, `/auth/login` included.",
            "0",
          ],
          [
            "AXIAM__RATE_LIMIT__TRUSTED_PROXIES",
            "The proxies whose X-Forwarded-For is read at all: CIDR blocks or addresses, comma-separated (default empty). With a list, a request whose transport peer is inside it is keyed under `TRUSTED_HOPS` as before, and every other request is keyed on its peer, whatever header it wrote — so a client that reaches the listener with no proxy in front can no longer choose its own bucket. `none` (case-insensitive, the whole value) means no proxy is in front: no peer's header is read, every request is keyed on its peer on both listeners, and there is no boot `WARN`; mixed with CIDR blocks it stops the boot. Empty, every peer's header is read, as before 1.1.1; with native TLS on, the server then logs one `WARN` at boot. A value that does not parse stops the boot. Both listeners read it. Audit rows follow the same rule: their `ip_address` is the address the limiters key on, and a request row's `forwarded_for_claimed` keeps the leftmost `X-Forwarded-For` entry as the caller wrote it when that differs.",
            "10.42.0.0/16",
          ],
          [
            "AXIAM__RATE_LIMIT__KEY",
            "Bucket-key mode for token/introspect/revoke: ip | client_id | ip_client_id. An address is an IPv4 address or an IPv6 /64; under the client_id modes one address gets at most ten times the route's limit.",
            "ip",
          ],
          [
            "AXIAM__RATE_LIMIT__SHARED",
            "Enables (on) or disables (off) the cross-replica write-behind shared counter. off is a single-replica escape hatch — the per-replica in-memory governor becomes the sole limiter.",
            "on",
          ],
          [
            "AXIAM__RATE_LIMIT__SHARED_SYNC_MS",
            "Write-behind flush interval (ms) for the shared counter, clamped 50-60000. Scales the cross-replica overshoot bound.",
            "1000",
          ],
        ],
      },
      {
        type: "note",
        text: "The shared counter behind AXIAM__RATE_LIMIT__SHARED no longer performs a synchronous datastore write on the request path (write-behind design): it decides in-memory and flushes one coalesced write per bucket per AXIAM__RATE_LIMIT__SHARED_SYNC_MS. Cross-replica enforcement is therefore eventual, not synchronous — worst-case overshoot beyond the configured limit is bounded by roughly (replicas - 1) x arrival_rate_per_replica x sync_interval, and is zero on a single replica. The per-replica in-memory governor is unchanged and still caps overshoot independently. See the Deployment Guide's rate-limiting section for the full bound, the store-outage semantics (a store outage is now detected by the background flusher rather than the request, so limit=0 plus an unreachable store denies rather than allows), and the observability log lines.",
      },
      { type: "h", id: "sizing", text: "Suggested settings by deployment (benchmark-derived)" },
      {
        type: "p",
        text: "The shipped defaults are tuned for one thing: blunting single-source abuse on a small internet-facing deployment. The benchmark's production-posture run showed exactly that — and also that those defaults are far too strict for machine-to-machine topologies, where many clients share one source IP behind a NAT or gateway. The recommendations below derive directly from the run-4 measurements (median-of-3, 2-CPU-per-container envelope) in `benchmarks/PUBLIC_BENCH_ANALYSIS.md` §7.",
      },
      {
        type: "warn",
        text: "The throughput figures below come from benchmark runs 7 and 8 (AXIAM 1.4.0, SurrealDB 4.0.1, a 16-vCPU AMD EPYC Genoa cloud VM, 2026-12); the rate-limit posture guidance from the earlier production-posture passes. They are good starting points, not guarantees — validate against your own traffic, and re-check this section as the benchmark improves.",
      },
      { type: "h", id: "sizing-throughput", text: "What a given envelope sustains" },
      {
        type: "p",
        text: "Measured per-path throughput (plaintext, median of three), useful for sizing both hardware and limits. Token issuance and introspection with the shipped caches come from run 8, which raised the benchmark's own rate limit after run 7 hit it; everything else from run 7, on the same machine. Doubling server and database cores roughly doubles the database-bound paths; with the caches on, token issuance and introspection are bound by the server's CPU and gain 35–65%. Logins scale with server CPU at fixed Argon2id cost; refresh is bound by database writes, which no cache helps.",
      },
      {
        type: "table",
        headers: ["Envelope (server / DB), caches", "Token issuance", "Introspection", "Authz checks REST / gRPC", "Userinfo REST / gRPC", "Logins"],
        rows: [
          ["2 / 2 cores, shipped caches", "25,308/s", "17,594/s", "8,266 / 7,769/s", "8,365 / 7,704/s", "57/s"],
          ["2 / 2 cores, caches off", "2,545/s", "2,458/s", "1,353 / 1,633/s", "4,007 / 4,220/s", "56/s"],
          ["4 / 4 cores, shipped caches", "34,181/s", "28,817/s", "15,098 / 13,568/s", "14,863 / 14,141/s", "109/s"],
          ["4 / 4 cores, caches off", "4,938/s", "4,973/s", "2,583 / 3,301/s", "7,373 / 8,551/s", "105/s"],
        ],
      },
      {
        type: "p",
        text: "Since 1.4.0 the decision, session-validation and record caches ship on (5 s TTL); the benchmark's workload hits them hard, so real traffic with many distinct subjects and resources lands between the two rows. Size for the caches-off rows and treat the caches as headroom; a deployment that turns them off for strict cross-replica revocation gets exactly those rows.",
      },
      { type: "h", id: "sizing-knobs", text: "Recommended values per scenario" },
      {
        type: "table",
        headers: ["Variable", "Default", "Small internet-facing", "M2M / microservices / IoT", "Large multi-tenant"],
        rows: [
          [
            "AXIAM__RATE_LIMIT__PROFILE",
            "internet",
            "internet",
            "gateway — one variable moves the whole machine-traffic family coherently (key mode + token/introspect/revoke/authz), leaving the human endpoints untouched",
            "mesh",
          ],
          [
            "AXIAM__RATE_LIMIT__KEY",
            "ip",
            "ip",
            "client_id (or ip_client_id) — per-IP buckets collide behind NAT/gateways — see the security caveat below",
            "ip_client_id",
          ],
          [
            "AXIAM__RATE_LIMIT__TOKEN_PER_MIN",
            "120",
            "keep 120",
            "per-client peak RPS × 60 × 2 (2 server and 2 database cores issue about 150,000/min with caches off, about 1,500,000/min with the shipped caches)",
            "budget per tenant SLA",
          ],
          [
            "AXIAM__RATE_LIMIT__INTROSPECT_PER_MIN",
            "600",
            "keep 600",
            "10–20× your token limit (resource servers introspect per request)",
            "same rule",
          ],
          [
            "AXIAM__RATE_LIMIT__AUTHZ_CHECK_PER_MIN",
            "1800",
            "keep 1800",
            "6,000–60,000 per client — checks are cheap reads; the pre-revision 300/min starved any real service",
            "size to the cache-ON ceiling",
          ],
          [
            "AXIAM__RATE_LIMIT__LOGIN_PER_MIN",
            "10 (always per-IP)",
            "keep 10",
            "60+ if users arrive through a shared NAT/proxy",
            "60+, front with a WAF",
          ],
          [
            "AXIAM__AUTHZ__DECISION_CACHE_ENABLED",
            "true (since v1.4)",
            "true",
            "true — measured 13× on gRPC checks at a favourable keyspace, ~+32% at a realistic one",
            "true",
          ],
          [
            "AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS",
            "5",
            "5",
            "5 (raise only if a ≤TTL revocation delay is acceptable)",
            "5",
          ],
          [
            "AXIAM__AUTHZ__BATCH_STRATEGY",
            "coalesced",
            "default",
            "default — `coalesced` measured 8,259 batch ops/s = 41,295 checks/s at 2 cores with the shipped caches, 5× single checks (658 ops/s = 3,290 checks/s, 2.4×, with the caches off; benchmark run 7)",
            "default",
          ],
          [
            "AXIAM__DB__POOL_SIZE",
            "1",
            "1",
            "1 — no measured benefit; leave it alone",
            "1",
          ],
          [
            "AXIAM__AUTH__MAX_CONCURRENT_HASHES",
            "0 = auto (min(cores, 4))",
            "auto",
            "auto",
            "≈ physical cores reserved for auth; each concurrent hash holds a ~19 MiB arena",
          ],
          [
            "Database CPU allocation",
            "—",
            "DB ≥ server cores",
            "DB ≥ server cores if authz/userinfo-heavy (those paths scale with DB CPU; tokens don't)",
            "2× server cores for read-heavy workloads",
          ],
        ],
      },
      {
        type: "note",
        text: "`AXIAM__DB__POOL_SIZE` is a connection-pool sizing knob only; do not raise it expecting a throughput win. An early benchmark pass reported a one-off +7% on token issuance at `pool_size=4`, but that comparison was never confirmed on a settled measurement, and follow-up testing (`claude_dev/db-pool-design.md` §11) found no throughput difference between `pool_size=1` and `pool_size=8` under load. Leave it at the default `1` unless you have your own measured evidence for your deployment; `pool_size>1` still gives you independent per-connection session renewal, which is a robustness property worth having on its own, just not a speed one.",
      },
      {
        type: "warn",
        text: "Security caveat on `client_id` keying — read before changing the key mode. The `client_id` a request is bucketed by is read from the request body before the client credential is verified (that is what the OAuth2 spec puts there), so an attacker who simply varies the `client_id` string gets a fresh bucket each time and is effectively unlimited on the token, revoke and introspect endpoints. `client_id` keying is a fairness control between well-behaved clients, not an abuse control. `ip` is the only mode whose key an attacker cannot mint at will, which is why it stays the shipped default. Use `client_id`/`ip_client_id` only where something else already authenticates callers at the edge — mTLS, an API gateway, a WAF, or an IP allow-list — which is exactly the topology the M2M column assumes.",
      },
      {
        type: "note",
        text: "Two rules of thumb the data supports: if your traffic is authorization-check-heavy, spend hardware on the database first (those paths gained 75–79% from a second pair of DB cores), then try the decision cache and measure its logged hit rate — it is transformative on gRPC checks and marginal on REST ones; if it's token-heavy, the limits — not the hardware — are what you'll hit first, so raise TOKEN_PER_MIN from your real per-client peak and — if and only if you have edge authentication per the caveat above — switch the key mode. The genuinely internet-exposed endpoints (login, register, password-reset, MFA) stay strict per-IP in every configuration, including under the gateway and mesh profiles.",
      },
      { type: "h", id: "prod-profiles", text: "Production profiles: high performance or high security" },
      {
        type: "p",
        text: "Two recipes start the production Compose stack with a coherent set of settings for one goal each: `just prod-up-performance` and `just prod-up-security`. Both keep everything `just prod-up` guarantees — Vault as the secret provider with a scoped server token, TLS 1.3 minimum on every listener (broker, Vault, and the server's own when it terminates TLS), Argon2id at OWASP's parameters, EdDSA access tokens, single-use rotating refresh tokens — and differ in what they trade. The settings live in `docker/profiles/prod-performance.env` and `prod-security.env`; the same keys go into a Kubernetes ConfigMap unchanged.",
      },
      {
        type: "table",
        headers: ["Setting", "High performance", "High security"],
        rows: [
          ["Decision, session-validation and record caches", "on, 5 s — another replica sees a revocation within 5 s", "off — a revocation is refused on the next request on every replica"],
          ["`AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED`", "true — cross-replica invalidation over the broker", "— (no cache)"],
          ["`AXIAM__GRPC__STRICT_REVOCATION`", "false (default)", "true — gRPC checks the session per request"],
          ["`AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS`", "900 (default)", "300"],
          ["Server REST and gRPC listeners", "plaintext on the loopback, behind the edge", "TLS 1.3 in the server process (Ed25519 private CA generated by `scripts/gen-server-tls.sh`, or your own); the frontend verifies it"],
          ["`AXIAM__DB__ENGINE`", "http (`ws` commented: +20–40% on reads, opt-in until its reconnect record)", "http"],
          ["`AXIAM__RATE_LIMIT__PROFILE`", "internet", "internet"],
          ["Measured at 2 + 2 cores", "tokens ~25,000/s, authz 7,000–8,300/s, userinfo 7,300–8,400/s", "tokens ~2,300–2,500/s, authz 1,200–1,350/s, userinfo 3,500–4,000/s"],
        ],
      },
      {
        type: "p",
        text: "Put a TLS edge in front of either profile, require TLS 1.3, and offer the hybrid post-quantum key exchange X25519MLKEM768 (ML-KEM-768, FIPS 203, with X25519) against \"harvest now, decrypt later\": Caddy 2.10+ offers it by default (`tls { protocols tls1.3; curves x25519mlkem768 x25519 }` pins it), and nginx with OpenSSL 3.5+ takes `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. Clients without it fall back to X25519.",
      },
      {
        type: "warn",
        text: "AXIAM's own TLS endpoints support X25519MLKEM768 too, and SecP256r1MLKEM768 and SecP384r1MLKEM1024 for peers limited to the NIST curves: the REST and gRPC listeners (device mTLS included) and the clients to Vault, the broker, identity providers, LDAP and SMTP use rustls with the `aws-lc-rs` provider. The listeners pick a post-quantum group whenever the client lists one, so the shipped frontend's nginx (OpenSSL 3.5) pins `X25519MLKEM768:X25519:prime256v1` towards the server, which makes the frontend-to-server hop of the high-security profile post-quantum; keep that hop on the host or a private network all the same. Post-quantum covers key exchange only: certificates and their signatures, Ed25519 access tokens and the X.509 PKI remain classical. Per-tenant policy the recipes cannot set — required MFA, a WebAuthn attestation policy, OPAQUE, device mTLS — completes the high-security posture; see docs/deployment/README.md, \"Production profiles\".",
      },
      { type: "h", id: "mds", text: "WebAuthn attestation metadata (FIDO MDS3)" },
      {
        type: "p",
        text: "Attestation policy checks an authenticator model against the FIDO Alliance's metadata service. Ingestion is **off by default** — `false` means zero outbound calls, no background job, and an admin-triggered refresh that refuses to run — so a deployment that does not verify attestation carries no dependency on the FIDO Alliance at all.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          ["AXIAM__PKI__MDS_ENABLED", "Master switch. Default `false`.", "true"],
          [
            "AXIAM__PKI__MDS_BLOB_URL",
            "Fetch source (default `https://mds3.fidoalliance.org/`).",
            "https://mds3.fidoalliance.org/",
          ],
          [
            "AXIAM__PKI__MDS_BLOB_PATH",
            "Local BLOB file for an air-gapped deployment. When set it wins over the URL and no network fetch happens at all.",
            "/etc/axiam/mds/blob.jwt",
          ],
          [
            "AXIAM__PKI__MDS_REFRESH_INTERVAL_SECS",
            "Background refresh interval; default 604800 (weekly). `0` disables the background job while leaving the admin-triggered refresh working.",
            "604800",
          ],
          [
            "AXIAM__PKI__MDS_LEAF_DNS",
            "Expected DNS SAN on the BLOB's leaf signing certificate (default `mds.fidoalliance.org`). Configurable so a legitimate FIDO hostname change is an operations action rather than a code release.",
            "mds.fidoalliance.org",
          ],
          [
            "AXIAM__PKI__MDS_MAX_STALE_DAYS",
            "Refuse **attested** registration once the ingested BLOB is this many days past its own `nextUpdate`. Default `0`, which disables the check.",
            "30",
          ],
        ],
      },
      {
        type: "note",
        text: "The staleness bound is opt-in rather than defaulted, and that is a deliberate trade rather than an oversight. Ingestion never hard-fails on staleness — a transient outage at the FIDO Alliance must not brick WebAuthn registration for everyone — and the cost of that choice is a window in which an authenticator model revoked since the last successful refresh still passes policy, because the revocation is in a BLOB this deployment has not seen. The right bound is a property of the deployment: a high-assurance tenant may want days, while an air-gapped one with no automatic refresh path would be taken offline by anything short of months. Silently inventing a number would pick for you.",
      },
      {
        type: "p",
        text: "The bound applies to attestation only. A ceremony that requests no attestation consults no metadata, so stale metadata cannot have misled it.",
      },
      { type: "h", id: "system-common-names", text: "Common names Kubernetes reserves" },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__PKI__ALLOW_SYSTEM_COMMON_NAMES",
            "Whether a certificate's common name may start with `system:`. Default `false`: Kubernetes reads the common name as the user name and gives these names rights of their own, so AXIAM refuses to issue them. Set it only to issue a cluster's own certificates.",
            "true",
          ],
        ],
      },
      { type: "h", id: "crl", text: "Certificate revocation lists" },
      {
        type: "p",
        text: "Each issuing CA whose key AXIAM holds publishes a signed RFC 5280 certificate revocation list at `GET /pki/v1/{org_id}/ca/{ca_id}/crl`, unauthenticated and rate-limited (`AXIAM__RATE_LIMIT__CRL_PER_MIN`), and every certificate AXIAM signs names that list in a CRL distribution point. Two variables shape it; the PKI guide covers the rest.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__PKI__CRL_NEXT_UPDATE_SECS",
            "Seconds from a list's `thisUpdate` to its `nextUpdate` — how long a relying party may keep a copy, and so how late it can learn of a revocation. Default `86400` (a day); 300 to 604800 accepted, anything else stops startup.",
            "3600",
          ],
          [
            "AXIAM__PKI__CRL_BASE_URL",
            "The absolute `http` or `https` base written into the CRL distribution point of every certificate AXIAM signs. Defaults to the issuer URL; with neither an absolute URL the extension is omitted and the server warns at startup. A value that is not one stops startup.",
            "http://crl.iam.example.com",
          ],
        ],
      },
      { type: "h", id: "ca-key-custody", text: "CA signing key custody" },
      {
        type: "p",
        text: "An organization's CA signing key is the one private key AXIAM persists. By default it is AES-256-GCM ciphertext in the CA record, sealed under `AXIAM__AUTH__PKI_ENCRYPTION_KEY` — a real control with a bound worth stating: the key and the thing that opens it are in the same blast radius, and nothing anywhere records a read. Pointing the variables below at a HashiCorp Vault moves it somewhere access is a policy that can be scoped and revoked, every read is audited by something that is not AXIAM, and a database dump on its own is inert.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__PKI__VAULT_ADDR",
            "Vault base address. Setting this and the token turns Vault custody on.",
            "https://vault.internal:8200",
          ],
          [
            "AXIAM__PKI__VAULT_TOKEN",
            "A token with `create`/`read`/`update` on `<mount>/data/<prefix>/*` and `delete` on `<mount>/metadata/<prefix>/*`.",
            "hvs.…",
          ],
          [
            "AXIAM__PKI__VAULT_MOUNT",
            "KV v2 mount point. Default `secret`, Vault's own default.",
            "secret",
          ],
          [
            "AXIAM__PKI__VAULT_PREFIX",
            "Path prefix under the mount. One secret per CA is written beneath it, at `<prefix>/<org_id>/<ca_id>`. Default `axiam/ca-keys`.",
            "axiam/ca-keys",
          ],
          [
            "AXIAM__PKI__VAULT_CA_CERT_PATH",
            "Trust anchor for Vault's listener certificate. Required whenever that certificate comes from an internal PKI: the HTTP client is built with rustls, whose roots are compiled in, so there is no `SSL_CERT_FILE` to fall back on. An unreadable file is a startup failure, never a silent fallback to the built-in roots.",
            "/etc/ssl/certs/vault-ca.pem",
          ],
          [
            "AXIAM__PKI__VAULT_PKI_ROOT_MOUNT",
            "`vault_pki` custody only: the PKI mount holding the roots AXIAM generates. Default `pki`, Vault's own convention. The operator enables and tunes the mount; AXIAM never calls `sys/mounts`.",
            "pki",
          ],
          [
            "AXIAM__PKI__VAULT_PKI_INT_MOUNT",
            "`vault_pki` custody only: the PKI mount holding the signing intermediates, and the issuer every leaf is signed by. Default `pki_int`.",
            "pki_int",
          ],
          [
            "AXIAM__PKI__CA_KEY_STORE",
            "Which custodian **new** CAs are created with: `database`, `vault` or `vault_pki`. An address and a token together already imply `vault`; `vault_pki` must be named explicitly. Naming a custodian that is not configured is a startup failure rather than a fallback.",
            "vault_pki",
          ],
        ],
      },
      {
        type: "note",
        text: "**No** `AXIAM__PKI__VAULT_*` **pair means \"the Vault you already configured\".** A deployment that has set up Vault as its secret provider inherits it for CA custody rather than silently falling back to sealed database rows — the PKI-specific pair is an override, not the switch that turns Vault custody on. The startup line reports `vault_inherited` so an operator who never set `AXIAM__PKI__VAULT_ADDR` can see *why* their CA keys are in Vault, and so the reverse — a deployment expecting Vault and getting the database — is a line in the log rather than a discovery months later. Naming `database` explicitly beside a reachable Vault is legal and is warned about at startup: the two differ by whether one database dump is enough.",
      },
      {
        type: "note",
        text: "Custody is recorded per CA, not read from this configuration, and that is the point: a deployment that adopts Vault does not thereby move the CAs it already has. Those records still say `database`, their keys are still sealed into them, and the signing path asks the record rather than the environment — so `AXIAM__AUTH__PKI_ENCRYPTION_KEY` stays required for as long as any such CA exists. What this configuration decides is the custodian for CAs created from now on; moving an existing one is `POST /api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody`, which copies the key to the new custodian and only then releases it from the old, so the CA is never left without it.",
      },
      {
        type: "p",
        text: "One secret per CA rather than one secret with a field per CA, because Vault policy paths are the unit of access control: “read this organization's CAs and not that one's” is a path glob, and would be unwritable if every key shared one secret. Revocation deletes the *metadata* path — a KV v2 delete on the data path soft-deletes the latest version and leaves it readable by version number, which for a signing key is not deletion.",
      },
      {
        type: "warn",
        text: "`vault` is custody, not a key that never leaves the custodian. Vault holds the key and audits access to it; the key still reaches AXIAM's memory to sign with. For the stronger property, set `AXIAM__PKI__CA_KEY_STORE=vault_pki`.",
      },
      { type: "h", id: "ca-key-custody-pki", text: "Keys Vault generates and never releases (`vault_pki`)" },
      {
        type: "p",
        text: "Under `vault_pki` custody the key is generated inside Vault's PKI secrets engine, which exposes no API that exports it, and Vault performs the signature. The private key of such a CA has never existed in the AXIAM process: a memory dump, a malicious build or an operator with a shell yields certificates that Vault's audit log records, and no key. The arrangement follows HashiCorp's own PKI walkthrough — a root at one mount generates a key and certificate, an intermediate at a second mount generates a key and a CSR, the root signs it with `max_path_length=0`, and every leaf thereafter goes to the intermediate's `sign-verbatim`.",
      },
      {
        type: "p",
        text: "Both ways in are supported. Generating a CA has Vault create the root and the intermediate, and the response carries **no** `private_key_pem` because there is none — keep the `chain_pem` it returns instead, since Vault hands over a generated root's certificate exactly once and nothing outside Vault can validate a chain without it. Importing a CA with a `private_key_pem` sends the key and certificate to Vault as one bundle; the key passes through AXIAM's memory on the way, because AXIAM is what received the request, but it is never stored here.",
      },
      {
        type: "p",
        text: "Revoking a leaf of a `vault_pki` CA revokes it in Vault too (`POST <int_mount>/revoke` with its serial, so the token's policy needs `update` on `pki_int/revoke`), because Vault, not AXIAM, signs that CA's revocation list — AXIAM's CRL route answers `404` for it. AXIAM's revocation stands whatever Vault answers; a refusal or an unreachable Vault is audited as `certificate.vault_revocation_pending` and retried by the cleanup job's `vault_revocation` sweep until Vault accepts. Relying parties fetch Vault's per-issuer list, `/v1/pki_int/issuer/<issuer_id>/crl/der`, which Vault names in its leaves once `pki_int/config/urls` sets the distribution point.",
      },
      {
        type: "note",
        text: "Tune the mounts. A PKI mount's `max_lease_ttl` defaults to 30 days and Vault silently caps a longer request to it rather than failing, so an untuned mount turns a ten-year root into a month-long one. AXIAM records the certificate that came back rather than the one it asked for, and logs Vault's warning — neither is a substitute for `vault secrets tune -max-lease-ttl=87600h pki`.",
      },
      { type: "h", id: "directory-connector", text: "LDAP / Active Directory connector" },
      {
        type: "p",
        text: "A tenant administrator chooses the directory a tenant signs in through, so the connector holds every directory host to a deployment rule before it opens a socket. The host is resolved and **every** address must pass: loopback, link-local (including the cloud metadata service at `169.254.169.254`), unspecified, multicast and special-purpose addresses are always refused, as is any address of this host on AXIAM's own REST or gRPC port; a private address (RFC 1918, CGNAT `100.64.0.0/10`, IPv6 unique-local) only inside a network listed below. The connection is then pinned to the vetted address, with the certificate still checked against the URL's host name, and the check runs again at every connection, so a name re-pointed after it was saved is caught. An IPv6-literal URL is refused, because no certificate can be checked against it.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS",
            "Comma-separated CIDR blocks (or single addresses) a tenant's directory may resolve into. Unset — the default — admits no private address, so only a directory on a public address works. Corporate directories live on private networks, so most deployments that offer the directory feature set this: list the networks the domain controllers or LDAP servers are in, and **not** the network AXIAM's own pods or services are in. Inside a listed network any tenant administrator can aim the connector at any host and port, though nothing beyond a TLS handshake reaches a host that cannot present a certificate chaining to that tenant's anchors. A metadata endpoint inside a private range (`fd00:ec2::254`, `100.100.100.200`) stays refused whatever the list says. An entry that is not a valid block is ignored and logged at error, so a typo admits nothing.",
            "10.20.0.0/16,fd12:3456::/48",
          ],
          [
            "AXIAM__DIRECTORY__MAX_MESSAGE_BYTES",
            "Largest LDAP message accepted from a directory, in bytes; clamped to 64 KiB … 16 MiB, default 2 MiB. A longer declared length — or a malformed or too deeply nested message — ends the connection before anything is buffered, so a hostile directory cannot make the shared connector hold unbounded memory or crash its parser. Raise it only if an ordinary answer is refused (the log line says so); one entry of an Active Directory `memberOf` read is a few hundred kilobytes.",
            "2097152",
          ],
        ],
      },
      { type: "h", id: "email-provider-addresses", text: "Email provider addresses" },
      {
        type: "p",
        text: "An organization or tenant administrator chooses the email provider, so AXIAM holds it to a deployment rule when a configuration is saved and again at every send. An SMTP host gets the directory connector's address guard: resolved once, loopback, link-local (the cloud metadata service), unspecified, multicast and special-purpose addresses and AXIAM's own ports on its own host always refused, a private address only inside a network listed below, and the connection pinned to the vetted address with the relay's certificate still checked against the configured host name. A provider's `api_url` (SendGrid, Postmark, Resend, Brevo) goes through the outbound SSRF guard: `https`, public addresses only unless the host is named in `AXIAM__PKI__SSRF_ALLOWED_HOSTS`, and never a redirect, since the API key is a credential.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS",
            "Comma-separated CIDR blocks (or single addresses) an SMTP provider may resolve into. Unset — the default — admits no private address, so only a relay on a public address works. A deployment whose relay is on a private network (an in-cluster Postfix, a relay in the same VPC) must list that network, or every send to it fails; a relay on `localhost` is refused whatever the list says. List the relay's network and **not** the one AXIAM's own pods or services are in. Separate from the directory's list on purpose. A metadata endpoint inside a private range stays refused whatever the list says, and an entry that is not a valid block is ignored and logged at error.",
            "10.30.0.0/24",
          ],
        ],
      },
      { type: "h", id: "deployment-operators", text: "Deployment operators" },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__DEPLOYMENT_OPERATORS",
            "User IDs, separated by commas, that may create an organization. They come on top of the account created at bootstrap, which the server remembers if the bootstrap ran on 1.8 or later; a deployment that was set up earlier has to list one. No API, role or permission makes anyone an operator, and the account still needs `organizations:create` in the scope of its own organization and has to be signed in to AXIAM itself: a token issued to an application is refused. The server refuses to start on an entry that is not a UUID, and logs a warning for an ID no usable account has. Read once at start. Unset by default.",
            "0190b7a2-6f4e-7c1d-9a3b-5e8f2d4c6b7a",
          ],
        ],
      },
      { type: "h", id: "outbound-tls", text: "Outgoing TLS connections" },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Default"],
        rows: [
          [
            "AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX",
            "`true` makes AXIAM's own outgoing TLS connections (HTTPS, the broker, LDAP, SMTP, the datastore) offer the key-exchange group SecP384r1MLKEM1024 first, then X25519MLKEM768. A preference, never a requirement: a peer that lacks it gets another group. The REST and gRPC listeners do not change with it, because there the client's order decides among the post-quantum groups. A value that is not a boolean stops the start.",
            "false",
          ],
        ],
      },
      { type: "h", id: "audit-retention", text: "Audit retention" },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__AUDIT_RETENTION_DAYS",
            "How long audit entries are kept. A background sweep prunes anything older, through the audit table's only deletion path — deployment-wide, reachable from no HTTP handler. `0` disables pruning and restores unbounded growth, which is an explicit opt-out for deployments that archive out of band rather than something you fall into. Default `730`, chosen longer than most regimes ask because discarding evidence early is irreversible where keeping it is a storage cost.",
            "365",
          ],
          [
            "AXIAM__AUDIT__MINIMISE",
            "Whether to reduce what is collected into the audit log before the append. With it on, a client address is truncated to its /24 (IPv4) or /48 (IPv6) prefix and a user-agent string is reduced to a coarse family; an address that does not parse is dropped rather than written through, because a value that cannot be parsed cannot be shown to have been minimised. Structured metadata that producers write for accountability — the client and disposition on a refresh-token replay, the names of released claims, a federated subject — is never touched: dropping it would weaken the controls that depend on it. Default `false`. Deployment-wide and deliberately not per tenant, because audit is an accountability control the deployment relies on including against a tenant administrator. Both states are logged at startup.",
            "true",
          ],
        ],
      },
      { type: "h", id: "tls", text: "Direct TLS termination (opt-in)" },
      {
        type: "p",
        text: "By default the server binds plaintext and a proxy/ingress terminates TLS 1.3 in front of it. To terminate TLS inside the server process instead, set the following — the listener then binds with rustls restricted to TLS 1.3 only. When enabled, both paths are mandatory and the server fails fast at startup on a missing, unreadable or mismatched cert/key (it never falls back to plaintext).",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          [
            "AXIAM__SERVER__TLS__ENABLED",
            "Enable in-process TLS 1.3 (default false).",
            "true",
          ],
          [
            "AXIAM__SERVER__TLS__CERT_PATH",
            "Path to the PEM certificate chain (leaf first).",
            "/etc/axiam/tls/tls.crt",
          ],
          [
            "AXIAM__SERVER__TLS__KEY_PATH",
            "Path to the PEM private key (PKCS#8, PKCS#1 or SEC1).",
            "/etc/axiam/tls/tls.key",
          ],
          [
            "AXIAM__SERVER__TLS__RELOAD_INTERVAL_SECS",
            "How often to re-read the certificate and key and pick up a renewal, in seconds. `0` disables polling; `SIGHUP` reloads immediately either way and is what an ACME deploy hook should send. The poll exists because the signal is the part that silently does not happen — a hook nobody wired up, or a runtime that does not forward signals — and a Let's Encrypt certificate renewed at day 60 stops being accepted on day 90. A reload that finds an unreadable or mismatched pair leaves the previous certificate serving and retries.",
            "3600",
          ],
          [
            "AXIAM__SERVER__TLS__CLIENT_AUTH",
            "Native client-certificate policy: `off` (default), `optional`, `required`, or `optional_self_signed`. `optional` is what a listener serving both browser traffic and mTLS devices wants. `optional_self_signed` additionally admits a certificate that chains to nothing — what the OAuth2 `self_signed_tls_client_auth` method needs — and admits **only** that: the trust level a certificate earned travels with it, so a self-asserted certificate can authenticate an OAuth2 client whose thumbprint an administrator registered, and is refused outright for device identity and for `tls_client_auth`. Under the other three values every byte of behaviour is unchanged.",
            "optional",
          ],
          [
            "AXIAM__SERVER__TLS__CLIENT_CA_PATH",
            "PEM bundle used to verify client certificates. Required when `client_auth` is `optional` or `required`; ignored when `off`.",
            "/etc/axiam/tls/client-ca.pem",
          ],
          [
            "AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH",
            "Where the server writes the client-CA bundle assembled from the organization CAs an operator flagged as mTLS trust anchors. Defaults to `client-ca-bundle.pem` beside the other TLS material, and must be writable. The listeners take the flagged CAs from the database, so they do not depend on this file.",
            "/etc/axiam/tls/client-ca-bundle.pem",
          ],
          [
            "AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS",
            "How often each replica re-reads from the database which CAs are flagged as mTLS trust anchors, in seconds. A change made on another replica normally arrives at once over AMQP; this read bounds how long an un-flagged or revoked CA stays trusted when that message is lost or there is no broker. Kept within 5 to 3600; it cannot be turned off.",
            "60",
          ],
        ],
      },
      {
        type: "note",
        text: "The certificate is resolved per TLS handshake from a slot the server can replace while it is listening, so a renewal takes effect on the next connection with no restart and no dropped request. Certificate renewal is the reason the reload exists: rustls otherwise binds the certificate for the process's life.",
      },
      {
        type: "p",
        text: "The container healthcheck, `axiam-server healthcheck`, follows the listener: it probes `https` when `AXIAM__SERVER__TLS__ENABLED` is true *and* a certificate path is set, `http` otherwise, on `AXIAM__SERVER__PORT`. Since `1.0.0-beta17` it verifies a TLS listener rather than failing against it, and two variables adjust it — **note the single underscore**: both are read straight from the environment, not through the configuration layer.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning", "Example"],
        rows: [
          ["AXIAM_HEALTHCHECK_URL", "Probe this URL instead of the derived default `https://127.0.0.1:<port>/health`. Wins outright — use it when the certificate names a DNS host rather than covering `127.0.0.1`.", "https://iam.acme.dev:8090/health"],
          ["AXIAM_HEALTHCHECK_CA_FILE", "PEM bundle added as trust anchors for the probe. Unset, the probe trusts the server's own `AXIAM__SERVER__TLS__CERT_PATH` chain — enough for a self-signed certificate or a `fullchain.pem`, not for a CA-issued leaf stored without its issuer.", "/etc/axiam/tls/ca.pem"],
        ],
      },
      {
        type: "note",
        text: "There is no switch that skips verification, deliberately: a probe that accepted any certificate would report healthy for anything listening on the port. See the deployment guide's *Container healthcheck* section.",
      },
      {
        type: "note",
        text: "The AMQP URL is assembled from the broker's own `RABBITMQ_DEFAULT_USER` / `RABBITMQ_DEFAULT_PASS` into `AXIAM__AMQP__URL` at the deployment layer. See Docker & Kubernetes for how the shipped compose file and manifests wire these together.",
      },
    ],
  },

];
