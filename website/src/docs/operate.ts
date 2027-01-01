import type { DocPage } from "./types";
import { DOCS_VERIFIED_RELEASE } from "../version";

const GH_BLOB = "https://github.com/ilpanich/axiam/blob/main";

/**
 * "Operate" — running AXIAM rather than integrating with it.
 *
 * The hardening page is the one to keep as a checklist rather than prose: it is
 * meant to be worked through before a deployment carries real traffic, and a
 * checklist is checkable in a way an essay is not.
 */
export const OPERATE_PAGES: DocPage[] = [
  {
    slug: "deploy",
    section: "Operate",
    navLabel: "Docker & Kubernetes",
    title: "Docker & Kubernetes",
    intro:
      "Package AXIAM as a container and run it on Kubernetes with the shipped manifests.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "docker", text: "Docker" },
      {
        type: "p",
        text: "`docker/` holds the Dockerfiles and the compose configurations. `docker-compose.dev.yml` runs only SurrealDB and RabbitMQ, for developing against a natively-run server. `docker-compose.prod.yml` runs the whole stack — server, admin console, database, broker and Vault — and is documented in the file itself as **not** intended for real production use. `docker-compose.minimal.yml` runs SurrealDB and the server alone, with no broker — a deliberately narrower deployment with real limits, described under [Minimal profile (no broker)](#/docs/deploy#minimal).",
      },
      {
        type: "code",
        code: "just dev-up        # SurrealDB + RabbitMQ only\njust prod-up       # the whole stack, including the Vault ceremony\njust prod-down     # stop, keep volumes\njust prod-clean    # stop and remove volumes\njust minimal-up    # SurrealDB + server, no broker (single instance)\njust minimal-down  # stop, keep volumes",
      },
      {
        type: "p",
        text: "`docker-compose.prod.yml` refuses to start without the database and broker credentials and the JWT keypair present in the environment — it uses Compose's fail-fast variable syntax rather than silently defaulting. Secret material lives in a gitignored `docker/.secrets/` directory, never in the compose file.",
      },
      { type: "h", id: "k8s", text: "Kubernetes" },
      {
        type: "p",
        text: "The manifests under `k8s/` are assembled by a kustomization and deploy `axiam-server`, the admin console, SurrealDB, RabbitMQ and Vault, together with the NetworkPolicies that keep them talking only to each other.",
      },
      {
        type: "code",
        caption: "apply",
        code: "kubectl apply -k k8s/\nkubectl -n axiam get pods\nkubectl -n axiam logs deploy/axiam-server",
      },
      { type: "h", id: "ports", text: "What is exposed, and what is not" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Port", "Service", "Exposure"],
        rows: [
          ["8090", "REST API", "Through the Ingress, TLS-terminated."],
          ["8080", "Admin console", "Through the Ingress, TLS-terminated."],
          [
            "50051",
            "gRPC",
            "**Loopback / ClusterIP by default.** Publish it only through the edge on 443, path-matched and as an allowlist of services — never as a port-forward. See [Production hardening](#/docs/hardening#grpc).",
          ],
          ["5671", "AMQP", "In-cluster only, TLS-only (`amqps://`)."],
          ["8200", "Vault", "In-cluster only, TLS."],
        ],
      },
      { type: "h", id: "probes", text: "Probes" },
      {
        type: "p",
        text: "Point the liveness probe at `/health` and the readiness probe at `/ready`. The distinction matters: `/health` answers 200 whenever the process is up, while `/ready` checks database connectivity and answers 503 when it cannot reach SurrealDB — so a database blip takes replicas out of the load-balancer rotation instead of restarting them in a loop.",
      },
      { type: "h", id: "scaling", text: "Scaling" },
      {
        type: "p",
        text: "In the full profile `axiam-server` is stateless — every piece of durable state is in SurrealDB — so replicas scale horizontally behind an ordinary load balancer with no session affinity required.",
      },
      {
        type: "warn",
        text: "**This does not hold in the minimal profile.** With `AXIAM__AMQP__ENABLED=false` there is no broker to carry a decision-cache invalidation from one replica to another, so a second instance would serve stale authorization decisions. The minimal profile is **single-instance by definition** and refuses to run beside another one — see [Minimal profile (no broker)](#/docs/deploy#minimal). Everything in the rest of this section is about the full profile.",
      },
      {
        type: "warn",
        text: "One caveat when scaling out: the cross-replica shared rate-limit counter is **write-behind**, so enforcement across replicas is eventual rather than synchronous. Worst-case overshoot beyond a configured limit is roughly `(replicas − 1) × arrival_rate_per_replica × sync_interval`, and is zero on a single replica. The per-replica in-memory governor still caps overshoot independently.",
      },
      {
        type: "p",
        text: "**Rolling deployments are safe.** Starting a second process against the same SurrealDB used to take the first from healthy to a `401` on every query within seconds, with no recovery short of a restart — which is precisely what a rolling deployment does to every pod it has not replaced yet. Booting no longer redefines the datastore root user unless its token duration actually needs raising, so a new replica does not invalidate the tokens the running ones hold; and a replica that *is* logged out now recognises it and reconnects on its own rather than serving errors until somebody restarts it.",
      },
      { type: "h", id: "minimal", text: "Minimal profile (no broker)" },
      {
        type: "p",
        text: "`AXIAM__AMQP__ENABLED=false` (default `true`) runs AXIAM with **SurrealDB only**: no RabbitMQ, no `AXIAM__AMQP__URL`, no AMQP signing key. It is for a single node, an edge site or a small deployment where a broker is more infrastructure than the workload justifies. Webhooks, SSF push, outbound SCIM, CIBA ping and transactional mail keep working, on in-process queues.",
      },
      {
        type: "warn",
        text: "**Run exactly one instance.** AXIAM does not trust a replica count to say so: the profile holds a singleton lease row in SurrealDB (30 s TTL, renewed every 10 s), a boot that finds another live instance waits up to 45 s and then refuses, and an instance that loses its lease stops in order and exits non-zero. On Kubernetes that is `replicas: 1` with `strategy: Recreate`.",
      },
      {
        type: "code",
        caption: "run it",
        code: "just minimal-up                       # SurrealDB + axiam-server\ncurl -s http://localhost:8090/health  # {\"status\":\"ok\",\"profile\":\"minimal\",\"unavailable\":[...]}",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Not available", "What happens instead"],
        rows: [
          ["Reactors", "Enabling a registration answers `409` naming the profile (gRPC: `FAILED_PRECONDITION`); boot refuses a datastore that already has an enabled one."],
          ["Asynchronous authorization over AMQP", "The consumer is not started. REST and gRPC checks are unaffected."],
          ["External audit ingestion over AMQP", "Not started. AXIAM's own audit events never rode AMQP and are unchanged."],
          ["Cross-replica decision-cache invalidation", "There is no second replica to tell; boot refuses the decision-cache broadcast being switched on."],
        ],
      },
      {
        type: "p",
        text: "A minimal-profile server **reads no AMQP queue**: whatever a broker holds on `axiam.authz.request` or `axiam.audit.events`, AXIAM never consumes it. A service that publishes there is confirmed by its broker while nothing reads the message, so **a broker confirm never means AXIAM recorded an event** (or decided a request) — it says only that the broker accepted it. Use REST or gRPC against a minimal-profile server; an AMQP client belongs to a full-profile deployment.",
      },
      { type: "h", id: "minimal-restart", text: "What a restart costs" },
      {
        type: "p",
        text: "There is no durable queue and no dead-letter queue. A webhook, SSF, outbound SCIM or CIBA-ping delivery that is queued or sleeping for a retry when the process stops is **lost**; at an orderly stop, and when a full queue refuses an enqueue, it leaves a terminal `<kind>.delivery_abandoned` audit row with a fixed reason (a SCIM reconciliation waits for room instead, links and pending erasures first; a bulk run that is refused — at a closed queue, its deadline, or a provisioning fan-out on a full queue — records what it held back as one more row, with `refused_count`) (after a `SIGKILL` it leaves at most a `<kind>.delivery_attempt` row). `delivery_abandoned` is deliberately not `delivery_failed`, so a restart mails nobody through the `scim_delivery_failed` notification; a delivery that exhausts its attempts leaves a `<kind>.delivery_failed` row, which is the whole record, so alert on it. A queued GDPR export notice cannot be re-sent (the download token exists only in that mail), so the subject requests a new export. If a lost webhook is not acceptable, run the full profile.",
      },
      {
        type: "list",
        items: [
          "**Stopping.** An orderly stop (`SIGTERM`, or a lost lease) writes the audit rows still queued, for up to 5 s (3 s after a lost lease), before the process exits; `SIGKILL` and an out-of-memory kill do not. Give the container a termination grace period of at least 40 s: a `SIGTERM` stop budgets 20 s for requests in flight, 5 s for gRPC, 1 s for the minimal profile's lease release, 2 s for the in-process outbound queues, 5 s for the audit queue and 5 s for the cleanup task, 38 s in all, and the 40 s leaves a 2 s margin. A stop after a lost lease is shorter on purpose (5 + 2 + 1 + 3 + 2 = 13 s, inside the lease's 15 s), so a request still running 5 s after the loss is cut. The Compose files and the Kubernetes manifest set the 40 s, but both platforms' defaults (10 s, 30 s) are too short; the deployment guide's *Stopping, and the grace period* lists what a stop can cut.",
          "**Audit dead-letter file.** An audit row the datastore refuses (the GDPR export, erasure and erasure-request records, `tenants.deleted`, and request-audit rows that are dropped or fail to append) is appended, one JSON line each (the entry, when the event happened and why the row is here), to `AXIAM__GDPR_AUDIT_DLQ_FILE`. Both Compose files put it on a **named volume**; the Kubernetes manifests on an `emptyDir`, which a container restart keeps and a pod deletion does not. `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES` bounds it (192 MiB by default, at least 1 MiB; anything else fails the boot): past nine tenths of it request-audit rows are refused and counted as not recoverable, and the last tenth is kept for the GDPR records. Keep it below the volume's limit: Kubernetes enforces an `emptyDir` `sizeLimit` by evicting the pod, which deletes the file. The request path and forwarded address a line carries are cut to 512 and 64 bytes. The `axiam.audit.dlq` log event is the second sink for the GDPR records. An operator replays the file into the trail by hand: `docs/deployment/README.md` has the recipe.",
          "**External audit producers.** Stop or re-point every service that publishes to `axiam.audit.events` before switching: nothing consumes it and a broker left running confirms the publish anyway.",
        ],
      },
      { type: "h", id: "minimal-choose", text: "Choosing it, and moving to the full profile" },
      {
        type: "p",
        text: "Choose the minimal profile for one node that can tolerate losing queued deliveries on a restart and needs none of Reactors, AMQP authorization or AMQP audit ingestion. Choose the full profile for more than one instance, for Reactors, or when a webhook must survive a restart. Moving up means starting a broker, setting `AXIAM__AMQP__ENABLED=true` with the broker URL, CA and signing key, and only then adding replicas; the deployment guide has the order and the checks for moving either way.",
      },
      { type: "h", id: "minimal-footprint", text: "What it saves: the resting footprint" },
      {
        type: "p",
        text: "Measured on 2026-10-05 and published with its method. **At rest, not under load**, on a freshly migrated empty datastore, as the median resident set over a 120 s window that starts a minute after `/ready` first answers `200`:",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Stack", "axiam-server", "SurrealDB", "RabbitMQ", "Whole stack"],
        rows: [
          ["**Minimal** (no broker)", "120.7 MiB", "86.6 MiB", "—", "**207.3 MiB**"],
          ["Full (with RabbitMQ)", "130.3 MiB", "86.0 MiB", "114.6 MiB", "**330.9 MiB**"],
        ],
      },
      {
        type: "note",
        text: "Dropping the broker saves about 124 MiB (37 %). Read the figures with their method: the server ran as the **native release binary** (jemalloc, as the image is built), not as a container, next to SurrealDB (2 CPU / 1 GiB) and RabbitMQ (1 CPU / 512 MiB) containers; the figure is resident-set size, which counts file-backed pages that a container's cgroup accounting largely does not (the anonymous part is 113.5 MiB for the minimal stack and 185.0 MiB for the full one), so it is **not** comparable cell for cell with the under-load, container-averaged whole-stack figures in the benchmark analysis. SurrealDB's share depends on the size of the datastore. Raw samples and the script are in `benchmarks/resting-footprint/`.",
      },
      {
        type: "links",
        links: [
          {
            label: "Deployment guide — Minimal profile (no broker)",
            href: `${GH_BLOB}/docs/deployment/README.md#minimal-profile-no-broker`,
            note: "The boot refusals, the `/health` fields, the dead-letter file, the tests skipped by profile and the migration steps.",
          },
          {
            label: "docker-compose.minimal.yml",
            href: `${GH_BLOB}/docker/docker-compose.minimal.yml`,
            note: "One SurrealDB, one server, the dead-letter file on a named volume.",
          },
        ],
      },
      { type: "h", id: "tls", text: "TLS" },
      {
        type: "p",
        text: "By default the server binds plaintext and expects an ingress or proxy to terminate TLS 1.3 in front of it. To terminate inside the process instead, set `AXIAM__SERVER__TLS__ENABLED` with a certificate and key path; the listener then binds with rustls restricted to TLS 1.3 only, and fails fast at startup on a missing, unreadable or mismatched pair rather than falling back to plaintext.",
      },
      {
        type: "p",
        text: "The two are not alternatives. The supported topology keeps an edge proxy on the public port routing by path — the SPA at `/`, and `/api`, `/oauth2` and `/.well-known` to the server — and has that proxy speak **TLS to the server** rather than cleartext, so no password, bearer token or session cookie crosses the internal network in the clear. That is the same path split the shipped Kubernetes ingress has always used, and collapsing to one proxy hop is what makes the default `AXIAM__RATE_LIMIT__TRUSTED_HOPS` of `0` correct.",
      },
      {
        type: "note",
        text: "`/health`, `/ready` and `/health/jobs` are served at the server root rather than under `/api`, so a path-routing edge lands them on the SPA route and they are **deliberately not published**. The probes that need them — the Docker healthcheck, the Kubernetes liveness and readiness probes, your monitoring — reach the server directly on the internal network, which is where a health probe belongs.",
      },
      { type: "h", id: "trusted-hops", text: "Deriving `TRUSTED_HOPS`" },
      {
        type: "p",
        text: "A proxy appends **the address it received the request from**, not its own — `proxy_add_x_forwarded_for` in nginx, the same in Caddy and ingress-nginx — so the nearest proxy never appears in the header the server reads; it is the socket peer. The rule that follows is one subtraction:",
      },
      {
        type: "code",
        caption: "the rule",
        code: "AXIAM__RATE_LIMIT__TRUSTED_HOPS = (reverse proxies between client and server) − 1\n\n# equivalently: the number of *proxy* addresses in the X-Forwarded-For\n# header the server actually receives",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Proxies in front", "Header the server sees", "Correct value"],
        rows: [
          ["0 — direct", "*(absent)* → the connection peer", "`0`"],
          ["1 — Caddy, or ingress-nginx, → server", "`<client>`", "`0` (the default)"],
          ["2 — Caddy → nginx → server", "`<client>, <caddy>`", "`1`"],
          ["3 — cloud LB → ingress → mesh → server", "`<client>, <lb>, <ingress>`", "`2`"],
        ],
      },
      {
        type: "warn",
        text: "Setting it one too high is the failure this rule exists to prevent, and it is the value older documentation advised: behind a single proxy, `1` makes the extractor fall back to the peer address — the proxy — collapsing every client on the internet into one rate-limit bucket. That includes `/auth/login`, which is keyed per IP precisely so an attacker cannot lock a victim out. Too low collapses them the same way. A client that spoofs `X-Forwarded-For` is inert at the correct value, because the proxy appends the real peer to the right of whatever the client sent.",
      },
      {
        type: "note",
        text: "**You do not have to infer whether you got it right.** At startup the server states the topology it expects — the hop count, the rule and the number of proxies it implies — and when a header is present but discarded it warns once and increments `axiam_rate_limit_xff_discarded_total{protocol=\"rest\"|\"grpc\"}`. A non-zero counter is not automatically a fault: a client sending its own `X-Forwarded-For` to a server that correctly ignores it lands there too. It **is** a fault when the counter tracks total request volume, because that means every client is keying on the proxy's address and the deployment shares one bucket.",
      },
      {
        type: "p",
        text: "**Renewal takes no restart.** rustls resolves the certificate per handshake but reads nothing from disk, so a server would otherwise serve its boot certificate forever — which matters as soon as an ACME client is involved. The server re-reads the pair on `SIGHUP` (send it from your deploy hook) and on an hourly poll, and swaps it into a slot rustls consults per handshake. A reload that finds a half-written or mismatched pair keeps the previous certificate serving and retries.",
      },
      {
        type: "warn",
        text: "`AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` is **off** by default and should stay off unless a proxy you operate performs the mTLS handshake itself and overwrites `X-Client-Certificate` on every request. A certificate is public data and the header path cannot prove possession of the private key, so wherever anything else can reach the listener, a copy of an enrolled device's certificate authenticates as that device. Native mTLS — a certificate rustls verified on the connection — is unaffected and always wins.",
      },
      { type: "h", id: "healthcheck", text: "The container healthcheck, against a TLS listener" },
      {
        type: "p",
        text: "The production image is distroless and has no shell, so `docker-compose.prod.yml` probes it with the binary's own subcommand, `axiam-server healthcheck`: it requests `/health` and exits `0` on a 2xx, `1` otherwise. In `1.0.0-beta17` it can probe a TLS listener. **The scheme follows the listener** — `https` when `AXIAM__SERVER__TLS__ENABLED` is true *and* a certificate path is set, `http` otherwise — on `AXIAM__SERVER__PORT` (default `8090`). Both conditions, not the path alone, because the prod Compose file sets `AXIAM__SERVER__TLS__CERT_PATH` unconditionally and gates the listener on `ENABLED`. A proxy-terminated deployment needs no configuration at all, and a plaintext deployment on the default port probes exactly what it probed before.",
      },
      {
        type: "table",
        headers: ["Variable", "Meaning"],
        rows: [
          ["AXIAM_HEALTHCHECK_URL", "Probe this URL instead of the derived default. Wins outright."],
          ["AXIAM_HEALTHCHECK_CA_FILE", "PEM bundle whose certificates are added as trust anchors for the probe."],
        ],
      },
      {
        type: "note",
        text: "**Note the single underscore.** Both are read with `std::env::var` rather than through the configuration layer, so they are `AXIAM_HEALTHCHECK_*`, not `AXIAM__HEALTHCHECK__*`.",
      },
      {
        type: "list",
        items: [
          "**With no CA file, an https self-probe trusts the server's own certificate chain** — the `AXIAM__SERVER__TLS__CERT_PATH` file — because a process verifying the certificate it is itself serving gains no trust it does not already have. A self-signed server certificate works as its own anchor, and so does a `fullchain.pem` that holds the issuer. A file holding a CA-issued leaf **alone** does not, because the issuer is then anchored nowhere: set `AXIAM_HEALTHCHECK_CA_FILE` to the issuing CA.",
          "**The certificate has to cover the address probed.** The derived default is `https://127.0.0.1:<port>/health`, so the certificate needs an IP SAN for `127.0.0.1`. If it carries a DNS name instead, point the probe at that name with `AXIAM_HEALTHCHECK_URL` and make the name resolve inside the container.",
          "**There is no switch that skips verification, deliberately.** A probe that accepted any certificate would report healthy for anything listening on the port, which is worse than no probe. If the probe cannot verify the listener it is not healthy, and the reason goes to stderr, where `docker inspect` and `kubectl describe` surface it.",
        ],
      },
      {
        type: "note",
        text: "The Kubernetes manifests do not use this subcommand: `k8s/server/deployment.yml` uses `httpGet` probes with `scheme: HTTPS`, which the kubelet performs from outside the container without verifying the certificate.",
      },
      { type: "h", id: "console-backend", text: "The console resolves its backend per request" },
      {
        type: "p",
        text: "In `1.0.0-beta17` the console's nginx looks up the host in `AXIAM_BACKEND_ORIGIN` when a request needs it, not once at startup, and reuses an answer for at most 30 seconds. So the console starts whether or not `axiam-server` exists yet — `/api`, `/oauth2/` and `/.well-known` answer `502` until it does, then `200`, with no restart — and a backend recreated on a new address is picked up within the same 30 seconds. Through `1.0.0-beta16` a console started ahead of its backend exited at once with `host not found in upstream`, and one whose backend was recreated answered `502` until it was restarted too.",
      },
      {
        type: "p",
        text: "The DNS server nginx asks is `AXIAM_BACKEND_RESOLVER`. Left unset — which is right on Docker and on Kubernetes — an entrypoint hook, `docker/console-backend-resolver.envsh`, reads it from the `nameserver` lines of the container's `/etc/resolv.conf`: Docker's embedded DNS at `127.0.0.11`, the cluster DNS Service on Kubernetes. Set it when neither is what you want, for example a node-local DNS cache.",
      },
      {
        type: "warn",
        text: "**The host must resolve exactly as written**, because nginx's resolver does not apply `resolv.conf`'s `search` domains. A bare service name such as `axiam-server` works under Compose; on Kubernetes, write the fully qualified Service name — `http://axiam-server.axiam.svc.cluster.local:8090` — or every proxied request answers `502` and the error log records `could not be resolved`. The origin is `scheme://host:port` and nothing else: no path and no trailing slash. An `https` origin is still verified against `AXIAM_BACKEND_SNI`, never against whatever address the lookup returned.",
      },
      { type: "h", id: "sizing-guides", text: "Sizing, measured" },
      {
        type: "p",
        text: "Two deployment guides in the repository answer the questions this page raises and does not settle — both are derived from benchmark runs and query plans rather than from estimates.",
      },
      {
        type: "links",
        links: [
          {
            label: "Sizing your rate limits",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/deployment/rate-limit-sizing.md",
            note: "Which of the three postures fits your topology, what the presets are worth, and the measured envelope behind them.",
          },
          {
            label: "The authorization read path",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/deployment/authz-read-path.md",
            note: "What one uncached check costs in database round-trips, and which cache removes which one.",
          },
        ],
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["You are", "Rate-limit posture", "Why"],
        rows: [
          [
            "A small internet-facing deployment where humans log in from many addresses",
            "the shipped defaults",
            "Sized to stop single-source credential stuffing and token probing.",
          ],
          [
            "A machine-to-machine, microservice or IoT fleet arriving through a shared NAT or egress gateway",
            "`gateway`",
            "Many distinct OAuth2 clients share one source address, so per-IP buckets collide and the fleet throttles itself.",
          ],
          [
            "Reachable only on a private network or service mesh",
            "`mesh`",
            "Ceilings become runaway-loop guards; abuse control belongs at the network edge.",
          ],
        ],
      },
      {
        type: "note",
        text: "Presets are opt-in — setting no profile keeps the shipped defaults byte for byte — and **no profile ever changes the human endpoints**. Login, registration, password reset and MFA stay strict and per-IP in every posture, because a service-mesh capacity decision must not silently widen the surface an attacker actually attacks.",
      },
      {
        type: "p",
        text: "On the read path, the thing worth knowing before tuning: an uncached authorization check is a short sequence of *sequential* database round-trips, and the REST surface carries one the gRPC surface does not — a session-revocation lookup, because the gRPC interceptor validates the token signature and stops. Enabling only the decision cache therefore helps gRPC considerably more than REST; the session-validation cache is what closes the gap.",
      },
      {
        type: "warn",
        text: "Both caches are on by default since `1.4.0`, at a 5-second TTL, and both are process-local, so both carry the same multi-replica caveat: a revocation handled by one replica is not seen by the others until their entries expire (the decision cache's broadcast closes that for decisions). Keep them at the same TTL — a deployment that has accepted a five-second decision-staleness window gains nothing from a zero-second session-staleness window, and the reverse leaves the looser of the two setting your actual revocation latency.",
      },
      {
        type: "warn",
        text: "Treat these manifests as a solid starting point, not as your cluster's policy, and work through [Production hardening](#/docs/hardening) before anything real depends on them.",
      },
      {
        type: "cards",
        cards: [
          {
            title: "Troubleshooting →",
            body: "The failures a first deployment actually hits, and what each message means.",
            to: "docs",
            doc: "troubleshooting",
          },
          {
            title: "Health & observability →",
            body: "The probes to wire up, and the scheduled-job liveness endpoint to alert on.",
            to: "docs",
            doc: "observability",
          },
        ],
      },
    ],
  },

  {
    slug: "secrets",
    section: "Operate",
    navLabel: "Secrets & Vault",
    title: "Secrets & HashiCorp Vault",
    intro:
      "AXIAM holds ten long-lived secrets, plus the datastore and broker credentials. Two of them are the difference between \"an attacker read your database\" and \"an attacker owns your identity provider\".",
    blocks: [
      { type: "h", id: "what", text: "The secrets" },
      {
        type: "table",
        headers: ["Field", "Shape", "What losing it costs"],
        rows: [
          [
            "opaque_setup_key",
            "32-byte hex",
            "**A password reset for every user in every tenant.** It encrypts each tenant's OPRF seed; without it no OPAQUE record can be opened.",
          ],
          [
            "jwt_private_key_pem",
            "Ed25519 PEM",
            "**Total compromise.** Whoever holds it can mint a token for any principal in any tenant.",
          ],
          [
            "pki_encryption_key",
            "32-byte hex",
            "**CA compromise.** It encrypts CA private keys at rest; a leak lets an attacker issue certificates every mTLS client trusts.",
          ],
          [
            "auth_pepper",
            "text",
            "Every stored password hash and client secret stops verifying if it is replaced without `auth_pepper_previous`; a leak makes offline attack on stolen hashes cheaper.",
          ],
          [
            "opaque_session_key",
            "32-byte hex",
            "In-flight OPAQUE exchanges (120 s) are invalidated. Cheap to rotate — deliberately separate from the setup key.",
          ],
          ["mfa_encryption_key", "32-byte hex", "Stored TOTP secrets become undecryptable."],
          ["federation_encryption_key", "32-byte hex", "Stored IdP client secrets become undecryptable."],
          ["email_encryption_key", "32-byte hex", "Stored email addresses become undecryptable."],
          [
            "gdpr_pseudonym_pepper",
            "32-byte hex",
            "Existing audit pseudonyms stop linking to new ones; the audit trail breaks.",
          ],
          [
            "amqp_signing_key",
            "32-byte hex",
            "AMQP message signing is mandatory and has no unsigned path, so a release build **refuses to start** without it — unless the broker is off (`AXIAM__AMQP__ENABLED=false`, the minimal profile), which needs no signing key. Rotating it needs producers and consumers moved together.",
          ],
          [
            "jwt_public_key_pem",
            "Ed25519 or P-384 PEM",
            "Not secret, but a mismatched pair is a confusing outage.",
          ],
        ],
      },
      {
        type: "p",
        text: "The signing key can be replaced without signing anyone out: publish the new public key as `jwt_next_public_keys_pem`, then switch the pair and keep the old public key as `jwt_previous_public_keys_pem` until its tokens have expired. A leaked key is different: it is enough to take over accounts, so it is switched without the last part, every session and refresh token is ended in the datastore, and what was done since the leak is reviewed. Follow [Rotating the JWT signing key](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#rotating-the-jwt-signing-key).",
      },
      {
        type: "p",
        text: "AXIAM signs with EdDSA unless you give it a P-384 pair, which signs with ES384. A second pair of the other algorithm can sign at the same time, for the clients that registered it. The order of steps for changing the algorithm without a refused token is in [Signing with ES384](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#signing-with-es384).",
      },
      {
        type: "p",
        text: "An encryption key can be changed without losing what it sealed: keep the old one as `<name>_previous` and re-encrypt with `axiam-server rekey`. This needs the new at-rest format, which 1.9 reads and writes only once `AXIAM__AUTH__AT_REST_FORMAT` says so, after every replica runs 1.9. Backups taken before still need the old key. Follow [Encryption at rest](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#encryption-at-rest-the-new-format-and-its-keys).",
      },
      { type: "h", id: "providers", text: "Three providers" },
      {
        type: "p",
        text: "`AXIAM__AUTH__SECRET_PROVIDER` selects where the server fetches these at startup. An unknown value is **refused at startup** rather than falling back to `env`, because a typo that silently reverted a deployment to reading unset environment variables presents as \"OPAQUE stopped working\" with nothing in the logs explaining why.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Provider", "Reads from", "Use it for"],
        rows: [
          [
            "`env` (default)",
            "Environment variables — `AXIAM__AUTH__JWT_PRIVATE_KEY_PEM` and friends.",
            "Local development. Fine for a workstation, poor for anything that has a `kubectl describe pod`.",
          ],
          [
            "`file`",
            "One file per secret in `AXIAM__AUTH__SECRET_DIR`, named after the field.",
            "Kubernetes and Docker secret volumes — the shape those already produce, with no Vault to run.",
          ],
          [
            "`vault`",
            "A KV v2 secret at `<mount>/<path>` whose fields are named after the list above.",
            "Production. Rotation, audit, and a leak surface that is not \"anything that can read the pod spec\".",
          ],
        ],
      },
      {
        type: "note",
        text: "AXIAM's actual requirement is small: a KV v2 secret whose fields carry those names. It does not care who runs Vault, whether it is HA, or how it is unsealed. If your organization already runs one, point `AXIAM__AUTH__VAULT_ADDR` at it, apply the shipped policy, and skip the rest.",
      },
      {
        type: "p",
        text: "**Under the env provider, every secret has one spelling:** `AXIAM__AUTH__<KEY>`. The provider addresses a secret by its field name above and, under the default `env` provider, resolves that name to `AXIAM__AUTH__` plus the name uppercased — so the CA encryption key is `AXIAM__AUTH__PKI_ENCRYPTION_KEY`. There are exactly three exceptions, the credentials that already shipped under another spelling and keep it: `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL`.",
      },
      {
        type: "warn",
        text: "**Earlier documentation named four secret variables that are read by nothing**: the PKI, email and federation encryption keys and the GDPR pseudonym pepper, each spelled without the `AUTH` segment — the PKI key with `PKI` as a section of its own — never reached the server. The effect was silent — the key was set, the feature that needed it stayed off, and the fault looked like the feature. The variables read are `AXIAM__AUTH__PKI_ENCRYPTION_KEY`, `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY`, `AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER` and `AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY`, and the legacy spellings are **not** accepted as aliases. Since `1.0.0-beta17` a deployment that still sets a legacy spelling gets a `WARN` at startup naming both spellings — only when the variable AXIAM does read is absent, so a migration that sets both is silent.",
      },
      { type: "h", id: "credentials", text: "The datastore and broker credentials" },
      {
        type: "p",
        text: "Three more fields, and they behave differently enough to be worth their own table. Until `1.0.0-beta13` these were the one class of secret that **had** to be in the container spec whatever provider you configured: they were read by the configuration loader before any provider existed, so a deployment that put every key in Vault still had its datastore password in the pod spec. Since `1.0.0-beta14` they come through the provider, in the same round trip as everything above — and the Vault token, or the `file` provider's mount, becomes the only credential your manifest has to carry.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Field", "Shape", "Environment fallback"],
        rows: [
          ["`db_username`", "text", "`AXIAM__DB__USERNAME`"],
          ["`db_password`", "text", "`AXIAM__DB__PASSWORD`"],
          ["`amqp_url`", "`amqps://user:pass@host:5671/vhost`", "`AXIAM__AMQP__URL`"],
        ],
      },
      {
        type: "list",
        items: [
          "**The environment variables stay, permanently.** `env` is a supported provider kind — a single-node deployment, the dev Compose file and the E2E stack all use it deliberately — so deprecating the variables would deprecate the provider that reads them.",
          "**One** `WARN`, **in one case only.** Configure a *non-*`env` provider and have a value still arrive from the environment, and the server logs one `WARN` at boot naming the variable. That is the case where you believe something untrue; under `env` there is nothing to warn about.",
          "**They are never minted.** `just vault-seed` mints every *key* above that is missing, and these three it only carries forward from your environment when you supply them. A 256-bit key is meaningful only to AXIAM, so inventing one for an empty slot is what seeding is for; a datastore password has to match what SurrealDB was configured with, and inventing one gives you a Vault that looks configured and a server that cannot connect. An existing value in Vault always wins over one in your shell, so re-running the seeder with a stale variable cannot silently undo a rotation.",
          "**The Vault policy needed no change.** `docker/vault/axiam-policy.hcl` already grants `read` on the KV path, and the three fields live in that same entry — the policy is path-based, not field-based. Worth stating, because *add the new secrets to the policy* is the reasonable first assumption and following it means editing a file that did not need editing.",
        ],
      },
      {
        type: "note",
        text: "`just vault-status` reports their presence too, and an absence is not the failure an absent `jwt_private_key_pem` is — the server falls back to the environment and says so.",
      },
      { type: "h", id: "vault-ca", text: "The Vault CA bundle is validated, not assumed" },
      {
        type: "p",
        text: "A `AXIAM__AUTH__VAULT_CA_CERT_PATH` bundle that is empty, truncated, or DER where PEM was expected parses to **no certificates**. AXIAM refuses to start and names the file, rather than silently falling back to the public trust store — which would leave the deployment verifying its Vault against a set of roots it never chose, and looking configured while being less protected than before the file was added.",
      },
      { type: "h", id: "honesty", text: "What Vault does and does not defend against" },
      {
        type: "warn",
        text: "**Vault does not defend against a compromised application server.** It defends against the ways keys actually leak — a config file committed to git, an over-shared CI variable, a `kubectl describe pod`, a backup of an orchestrator's etcd. An attacker with code execution on the server can read whatever the server can read, and the server must be able to read these.",
      },
      {
        type: "p",
        text: "The construction that *would* defend against that is envelope encryption against a Transit-style API, where the plaintext key never leaves the KMS — at the cost of a network round trip per seal and open. The `SecretProvider` trait is the place to add it, and doing so requires no change to any authentication code.",
      },
      {
        type: "links",
        links: [
          {
            label: "When a cryptographic algorithm breaks",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/security/algorithm-break.md",
            note: "The incident runbook: what each algorithm protects, what you can do by configuration, and what needs a new release.",
          },
          {
            label: "Cryptographic bill of materials (CBOM)",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md#software-bill-of-materials-sbom-and-cbom",
            note: "Since 1.9.0 each release publishes `axiam.cbom.cdx.json` (CycloneDX 1.6): the algorithms the server uses, for what, and the crates behind them.",
          },
        ],
      },
      { type: "h", id: "local", text: "Local development" },
      {
        type: "code",
        code: "just dev-up       # SurrealDB + RabbitMQ. No Vault; provider stays `env`.\njust vault-up     # adds a dev-mode Vault and seeds every secret into it\njust vault-status # which secrets Vault holds — presence only, never values",
      },
      {
        type: "p",
        text: "Dev-mode Vault is in-memory, starts unsealed, listens on plain HTTP and uses a fixed root token. Every one of those is wrong for production — which is exactly the point: it removes the unseal ceremony from an edit-compile-run loop.",
      },
      { type: "h", id: "production", text: "Production: what cannot be automated" },
      {
        type: "p",
        text: "The manifests under `k8s/vault/` deploy a single-node Vault with **Raft** storage — production-*shaped*, not production-*ready*, the gap being auto-unseal. Most teams should run HashiCorp's Helm chart with Raft and three to five replicas, or use an existing Vault. Either way these steps are what AXIAM needs, and none of them is safe to automate.",
      },
      {
        type: "note",
        text: "Both shipped Vault deployments use Raft. The Compose stack hands the Raft volume over in a one-shot `vault-data-perms` init container rather than running Vault as `root`: the image runs as the unprivileged `vault` user and does not contain `/vault/data`, so Docker creates that path owned by `root` on first mount and Vault cannot write its bolt file there. It is the Compose equivalent of the `fsGroup: 1000` the StatefulSet relies on. A stack that predates Raft is left intact rather than pointed at silently — see §4.1 of the deployment guide for the two ways forward.",
      },
      {
        type: "steps",
        steps: [
          {
            title: "Give Vault's listener TLS",
            body: "The token AXIAM presents on every fetch is a bearer credential for the setup key. Over plaintext, anything on the pod network can take it.",
          },
          {
            title: "Initialise — once, and never again",
            body: "The output is printed once and cannot be recovered. It contains five unseal key shares and a root token. Give each share to a **different person** — three of five must cooperate to unseal, which is the whole point of the scheme. Do not put all five in one password manager, and do not store them with the root token.",
            code: "kubectl exec -n axiam vault-0 -- vault operator init \\\n    -key-shares=5 -key-threshold=3 -format=json",
          },
          {
            title: "Configure auto-unseal before you go live",
            body: "Without it, every restart — a node drain, an upgrade, an OOM kill — leaves Vault sealed and AXIAM unable to start until three people are woken up. This is the single most important production step, and the one most often deferred. AXIAM cannot do it for you — every Vault OSS seal type needs a cloud KMS, a second Vault or an Enterprise licence — but `just vault-status` now reads `sys/seal-status` and says which one you are running: any auto-unseal reads `OK`, Shamir says plainly that it is not production, a Vault sealed right now gets its own line, and a check that could not reach Vault reports `unknown` rather than `OK`. Pass `--strict` to `scripts/vault-status.py` and an unconfirmed auto-unseal becomes a non-zero exit, which is what makes it usable as a pre-go-live gate. `just vault-status` deliberately does **not** pass it, because the dev stack it also serves is Shamir by design.",
          },
          {
            title: "Create a narrowly scoped policy",
            body: "A leaked AXIAM token must not be a key to the rest of your Vault. Read on the startup secrets — the server reads them once at boot and never writes them — plus writes confined to the CA-key prefix, which is where organization CA signing keys are created at runtime. Omit the second half and the server boots, serves every request, and then refuses the first CA generation with a 403, which prints the missing stanza as HCL. The policy ships as one file, `docker/vault/axiam-policy.hcl`, quoted here and applied by `scripts/vault-policy.sh` — `just vault-policy` on the Compose stack. Vault evaluates policies per request, so applying it to a running deployment takes effect on the next call: no restart, no re-init, no re-seed, and nothing already stored is lost. `just vault-status` reports **missing** capabilities as well as ones the token should not have, so the gap is visible before it becomes a 403.",
            code: "vault policy write axiam docker/vault/axiam-policy.hcl\n\n# path \"secret/data/axiam\"                   { capabilities = [\"read\"] }\n# path \"secret/metadata/axiam\"               { capabilities = [\"read\"] }\n# path \"secret/data/axiam/ca-keys/*\"         { capabilities = [\"create\", \"read\", \"update\"] }\n# path \"secret/metadata/axiam/ca-keys/*\"     { capabilities = [\"delete\"] }",
          },
          {
            title: "Seed the secrets",
            body: "The seeding script **never regenerates a secret that already exists**, so re-running it after adding a key or after a restore is safe. It also refuses to write at all when it cannot read what is already there — a sealed Vault, a node that has been unsealed but has not yet taken leadership, a revoked token — because a refused read is not a statement that the Vault is empty, and treating it as one costs a password reset for every user. Both properties are tested against a Vault that misbehaves in each of those ways.",
            code: "scripts/vault-seed.sh",
          },
          {
            title: "Prefer Kubernetes auth over a static token",
            body: "A static token works and is what the manifests ship with, because something has to bootstrap the trust chain. It does not rotate and it sits in etcd. With the Kubernetes auth method the Secret disappears and the pod authenticates with its ServiceAccount token, which Kubernetes rotates.",
          },
          {
            title: "Revoke the root token",
            body: "Use it for the policy and seeding steps, then revoke it. Generate a new one with the root-generation ceremony on the rare occasions you need one.",
          },
        ],
      },
      {
        type: "note",
        text: `**A replaced key is usually not a lost one.** KV v2 keeps the last ten versions, so if every login starts answering \`500\` with \`AES-GCM decrypt: aead::Error\` on a deployment that worked yesterday, the key the datastore was sealed with is still in Vault. \`vault kv metadata get\` finds the version, and \`vault kv patch\` puts that one field back without disturbing anything that legitimately changed since — no password reset for anybody. §8.1 of the [deployment guide](${GH_BLOB}/docs/deployment/vault.md) walks it through.`,
      },
      {
        type: "note",
        text: "Only the *ciphertext* of the OPRF seeds lives in the database. Moving the seeds themselves to a file on the server volume would put them on the same side of the trust boundary as the key, break replicas, lose transactionality with the credential rows, and turn a lost volume into total tenant lockout.",
      },
    ],
  },

  {
    slug: "settings",
    section: "Operate",
    navLabel: "Settings & policies",
    title: "Settings & policies",
    intro:
      "Password, lockout, MFA, token, certificate, email and OPAQUE policy — set as an organization baseline, and tightened per tenant.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "shape", text: "Baseline and overrides" },
      {
        type: "p",
        text: "Policy is hierarchical. An **organization** holds the baseline; a **tenant** may override individual fields. An override of `null` means *inherit*, so a tenant only states what it wants to differ — and reading a tenant's effective settings returns every field fully resolved, with nothing left to work out by hand.",
      },
      {
        type: "warn",
        text: "Tenant overrides are **tighten-only**. A tenant can make its posture stricter than the organization baseline; it cannot make it looser. That is what keeps an organization-level security decision meaningful once tenants can edit their own configuration.",
      },
      {
        type: "api",
        endpoints: [
          { method: "GET", path: "/api/v1/organizations/{org_id}/settings", summary: "Read the organization baseline." },
          { method: "PUT", path: "/api/v1/organizations/{org_id}/settings", summary: "Set it." },
          { method: "GET", path: "/api/v1/settings", summary: "Read the calling tenant's fully-resolved settings." },
          { method: "PUT", path: "/api/v1/settings", summary: "Set the tenant's overrides." },
        ],
      },
      { type: "h", id: "password", text: "Password policy" },
      {
        type: "table",
        headers: ["Field", "Meaning"],
        rows: [
          ["min_length", "Minimum password length. Without enforced MFA, at least 15 applies to new passwords."],
          ["require_uppercase", "Require at least one uppercase character."],
          ["require_lowercase", "Require at least one lowercase character."],
          ["require_digits", "Require at least one digit."],
          ["require_symbols", "Require at least one symbol."],
          [
            "password_history_count",
            "How many previous passwords a new one is checked against, so a rotation cannot cycle back.",
          ],
          [
            "hibp_check_enabled",
            "Reject passwords appearing in known-breach corpora. Worth more than any three complexity rules combined.",
          ],
        ],
      },
      {
        type: "note",
        text: "If you are choosing where to spend policy strictness, spend it on `hibp_check_enabled` and length rather than on symbol classes. Composition rules push users toward predictable substitutions; breach-checking rejects the passwords attackers actually try.",
      },
      { type: "h", id: "lockout", text: "Lockout policy" },
      {
        type: "table",
        headers: ["Field", "Meaning"],
        rows: [
          ["max_failed_login_attempts", "Failures before the account locks."],
          ["lockout_duration_secs", "How long the first lock lasts."],
          ["lockout_backoff_multiplier", "Multiplier applied on each subsequent lock."],
          ["max_lockout_duration_secs", "Ceiling the backoff is clamped to."],
        ],
      },
      {
        type: "p",
        text: "These four are read by the code that actually locks accounts, resolved as the organization's effective settings — the organization baseline as tightened by the tenant — on every credential-checking path: REST login, OPAQUE login-start and the gRPC `ValidateCredentials` service. An account therefore cannot lock after a different number of failures depending on which transport was used. Where the settings cannot be resolved at all, the deployment default applies as a fail-safe floor, because a settings outage must not become an open brute-force window.",
      },
      {
        type: "note",
        text: "Worth checking if your deployment predates this: the four fields were stored, merged organization → tenant and returned by the settings API, but never read — every path metered against the process-wide deployment defaults, so lowering `max_failed_login_attempts` in the console changed nothing.",
      },
      { type: "h", id: "tokens", text: "Token & MFA policy" },
      {
        type: "table",
        headers: ["Field", "Meaning"],
        rows: [
          ["access_token_lifetime_secs", "Lifetime of new access tokens. Never above the deployment's `AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS` (default 900, 15 minutes), and at least 60 seconds."],
          ["refresh_token_lifetime_secs", "Lifetime of new refresh tokens and sessions. Never above the deployment's `AXIAM__AUTH__REFRESH_TOKEN_LIFETIME_SECS` (default 2592000, 30 days), and at least 60 seconds."],
          ["mfa_enforced", "Require a second factor for every user in scope."],
          ["mfa_challenge_lifetime_secs", "Time to complete an MFA or passkey challenge. Never above the deployment's `AXIAM__AUTH__MFA_CHALLENGE_LIFETIME_SECS` (default 300, 5 minutes), and at least 60 seconds."],
        ],
      },
      {
        type: "p",
        text: "An organization that has saved no settings gets the deployment's `AXIAM__AUTH__*` values for these lifetimes and for the email verification grace period. Once settings are saved (the first-run bootstrap saves them), the stored values apply, still never above the deployment's.",
      },
      { type: "h", id: "other", text: "Email, certificate, WebAuthn & OPAQUE policy" },
      {
        type: "table",
        headers: ["Field", "Meaning"],
        rows: [
          ["email_verification_required", "`true`: an unverified account is refused at password sign-in once the grace period (next row) has passed. `false`: it is not."],
          ["email_verification_grace_period_hours", "How long an unverified account can still sign in with a password, `0` means no grace. Never above the deployment's `AXIAM__AUTH__EMAIL_VERIFICATION_GRACE_PERIOD_HOURS` (default 24). It governs new password sign-ins only: a session already open keeps refreshing, and federated accounts, which stay unverified for life, are not held to it."],
          ["admin_notifications_enabled", "`false` stops all notification-rule mail of the tenant; `true` lets its notification rules decide what is mailed."],
          ["default_cert_validity_days", "Validity of a certificate whose request names no `validity_days`, held to the cap (next row)."],
          ["max_cert_validity_days", "The longest validity a certificate may be issued with. It only lowers the deployment's ceiling: the tenant's `max_certificate_validity_days` metadata key (365 days when unset, never more than 825), and 730 days for a SAML IdP credential. CA certificates are not covered."],
          ["webauthn_user_verification", "`discouraged` | `preferred` | `required` — whether a WebAuthn ceremony must prove user *verification* and not only presence. Default `preferred`, ordered `required` > `preferred` > `discouraged` for the tighten-only rule. See [Passkeys & WebAuthn](#/docs/passkeys#uv-policy)."],
          ["opaque_mode", "`disabled` | `optional` | `required` — see [OPAQUE](#/docs/opaque)."],
          ["opaque_suite", "RFC 9807 ciphersuite. Default `ristretto255_sha512`."],
          ["opaque_ksf", "Client key-stretching function. Default `argon2id`; `scrypt` is the alternative."],
          [
            "sensitive_scopes_enabled",
            "Whether the OIDC `address` and `phone` scopes may be released at all. An **organization** field, and the one field a tenant may only *disable* — the only such field in the settings surface, because the release of contact data is an organization-level lawful-basis decision a tenant can decline but not grant itself. See [the `address` and `phone` scopes](#/docs/oauth2).",
          ],
          [
            "saml_idp_enabled",
            "Whether the tenant answers as a SAML 2.0 identity provider at `/saml/v2/{tenant}/…`; off, every one of those routes answers the same empty `404`. Default `false`. An **organization** field a tenant may only *disable*, like `sensitive_scopes_enabled`, because issuing identity assertions on behalf of the organization's tenants is the organization's decision. It is a capability, not a grant: each service provider still has to be registered. See [AXIAM as a SAML identity provider](#/docs/saml-idp).",
          ],
          [
            "ssf_enabled",
            "Whether the tenant answers as a Shared Signals Framework transmitter: off, `/.well-known/ssf-configuration` answers an empty `404`, a receiver's stream API sees no stream and no event is produced. Default `false`. An **organization** field a tenant may only *disable*, like `saml_idp_enabled`. Registering streams does not depend on it. On a deployment of more than one tenant without per-tenant issuers SSF is inactive whatever it says, turning it on is refused with `400`, and a settings response carries the read-only `oidc.ssf_inactive_reason`. See [Shared Signals (SSF) transmitter](#/docs/ssf#enable).",
          ],
          [
            "default_locale",
            "The language the sign-in and consent pages are served in when the request expresses no preference. Refused for a tag the build does not ship — five locales are bundled, and a setting naming a sixth would render as a silent fall back to English rather than as the error it is.",
          ],
        ],
      },
      {
        type: "note",
        text: "The organization settings `PUT` replaces the whole row rather than merging into it, so send `webauthn_user_verification` explicitly on every write: omitting it silently relaxes an organization that had set `required`. The same applies to every other field on that endpoint.",
      },
      {
        type: "warn",
        text: "`opaque_mode: required` is the one setting that can lock every user out of a tenant. Nobody can be enrolled retroactively, so it is only safe once every user already has a registration record. Run `optional` until enrolment is complete.",
      },
      { type: "h", id: "client-registration", text: "Dynamic client registration & client ID metadata documents" },
      {
        type: "p",
        text: "In `1.0.0-beta16` the tenant's OIDC policy gained two families, both **off by default on every tenant** and both resolved through the same organization-baseline-plus-tenant-override chain as everything above. The first governs RFC 7591 dynamic client registration at `POST /oauth2/register`:",
      },
      {
        type: "table",
        headers: ["Field", "Meaning"],
        rows: [
          [
            "dynamic_registration",
            "`disabled` (default) | `initial_access_token` | `anonymous` — who may register a client: nobody, a caller presenting a single-use token an administrator minted, or anybody who can reach the endpoint. Tighten-only: a tenant may move `anonymous` → `initial_access_token` → `disabled`, never the other way.",
          ],
          [
            "dcr_allowed_scopes",
            "The scopes a self-registered client may ask for. Default empty, which means no scopes at all. May not contain `address` or `phone`.",
          ],
          [
            "dcr_allowed_redirect_hosts",
            "Hosts a self-registered `redirect_uri` may point at, as globs. The loopback hosts are always allowed.",
          ],
          [
            "external_client_allowed_resources",
            "The audiences (RFC 8707 `resource`) a self-registered client may address. It inherits this list verbatim and cannot choose its own, so a policy combining `anonymous` with an empty list is refused.",
          ],
          [
            "dcr_max_clients",
            "How many self-registered clients the tenant may hold. Default `20`; a tenant's value must be no larger than its organization's.",
          ],
          [
            "dcr_unused_client_ttl_days",
            "How long a self-registered client survives without being used. Default `30`; `0` disables the sweep. A tenant's window must be no longer than its organization's, and `0` counts as the longest of all.",
          ],
        ],
      },
      {
        type: "p",
        text: "The three lists are not ordered against the baseline: they name *this* tenant's MCP servers and callback hosts, and a tenant override replaces the organization's list whole rather than adding to it.",
      },
      {
        type: "p",
        text: "The second family is `cimd` — whether a `client_id` that is an HTTPS URL is resolved by fetching the metadata document it names. It is one posture of nine fields, stored, inherited and overridden **whole**: a tenant either accepts its organization's CIMD policy or states its own in full. `cimd.enabled` (default `false`) and `cimd.allow_http` are the two a tenant may not turn on when its organization has them off, and the organization's Settings tab is the only console surface that can turn either on.",
      },
      {
        type: "warn",
        text: "`cimd.trusted_client_id_domains` decides whose server AXIAM will make an outbound request to on an unauthenticated caller's word. Enabling CIMD with it empty is refused, and it **never** accepts `*` — nor a wildcard over a whole top-level domain (`*.com`, `*.io`), which is the same posture spelled longer. `*` stays valid in `cimd.trusted_redirect_domains`, which bounds where a document may point a browser and is not a fetch target.",
      },
      { type: "h", id: "server-cert-names", text: "Server certificate names" },
      {
        type: "p",
        text: "In `1.0.0-beta17` the certificate family gained `server_cert_allowed_names`, written in the organization baseline (`PUT /api/v1/organizations/{org_id}/settings`) and read back as `certificate.server_cert_allowed_names`. It fences the names a `Server` certificate may carry — DNS suffixes (`.lakeside.internal`, strictly below), exact hosts and IP prefixes — and it is **empty by default, and empty refuses every Server request**. See [Server certificates](#/docs/pki#server-certificates) for what the certificate is and how names match.",
      },
      {
        type: "p",
        text: "**A tenant may only narrow it.** A tenant override (`PUT /api/v1/settings`, same field) may remove an entry or narrow one — `.plant.lakeside.internal` under `.lakeside.internal`, `10.1.0.0/16` under `10.0.0.0/8` — and an entry no organization entry covers is refused with `400`. If the organization later shrinks its list, each tenant's effective list is the **intersection** of the two, computed on every read: a tenant never keeps a name the organization withdrew, and never gains one it had removed.",
      },
      {
        type: "note",
        text: "In the admin console the list is edited in three places: the organization's **Settings** tab (the baseline), a tenant's own **Settings** page (shown as the effective list the server reads back), and the tenant detail page's **Security Overrides** panel. In that panel the two states that look alike are not: *Override Server certificate names* unchecked means \"follow the organization\", and checked with no entries means \"this tenant issues none\".",
      },
      { type: "h", id: "mail-templates", text: "Mail templates" },
      {
        type: "p",
        text: "Since 1.9.0 an organization and a tenant can read, replace and reset each mail template, in the admin console or under `/api/v1/organizations/{org_id}/email-templates` and `/api/v1/tenants/{tenant_id}/email-templates` (`email_config:read`, `email_config:write`). A save is refused when it uses a placeholder its mail is not given, or drops or misplaces the link its mail needs. In a mail with a link, event handlers and links other than https, http and mailto are refused too; a template saved earlier is still sent.",
      },
      {
        type: "links",
        links: [
          {
            label: "Email delivery",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/admin/email-delivery.md",
            note: "How a mail configuration is resolved, how to test one before relying on it, and what each provider requires of the sender address.",
          },
          {
            label: "Dynamic client registration",
            href: `${GH_BLOB}/docs/admin/dynamic-client-registration.md`,
            note: "The three modes, every policy field and its ordering, the D3 audience interlock, and the ceiling, rate limit and sweeper that bound it.",
          },
          {
            label: "Client ID metadata documents",
            href: `${GH_BLOB}/docs/admin/client-id-metadata-documents.md`,
            note: "The nine `cimd` fields, the two interlocks that must be answered before it can be enabled, and the URL and document rules.",
          },
        ],
      },
    ],
  },

  {
    slug: "pki",
    section: "Operate",
    navLabel: "PKI & certificates",
    title: "PKI & certificates",
    intro:
      "Per-tenant X.509 issuance under an organization CA, for users, services and IoT devices — plus the OpenPGP keys that sign chosen audit entries on request.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "hierarchy", text: "Certificate hierarchy" },
      {
        type: "p",
        text: "An organization holds one or more **CA certificates**. Tenants issue leaf certificates beneath them — through the tenant's own signing CA; directly under an organization CA only a principal in the organization scope may (see [Which CA a caller may issue under](#issuing-ca)) — with P-384 (the default), P-521, RSA-4096 or Ed25519 keys from the platform CSPRNG. Private keys are **never stored server-side** — a leaf key is returned exactly once at issuance and cannot be recovered afterwards.",
      },
      {
        type: "p",
        text: "The hierarchy is no longer flat. A tenant can hold its own **signing CA**: a path-length-zero intermediate signed by an organization CA, which that tenant then names as `issuer_ca_id` when issuing. Revoking it revokes exactly one tenant's issuance rather than burning the estate-wide trust anchor, which is the whole point of having one. Revoking the organization CA, or its expiry, stops the signing CAs below it as well.",
      },
      {
        type: "code",
        caption: "the issuance chain",
        code: "Organization CA                       (the trust anchor, path length 1; may be flagged for mTLS)\n └── Tenant signing CA                (CA:TRUE, path length 0, per tenant; optional only for an organization-scope principal)\n      └── Leaf certificate           (user, service account or device)",
      },
      {
        type: "p",
        text: "A tenant signing CA can be generated by AXIAM, or minted from a CSR you bring. In the CSR case AXIAM keeps only the request's **subject**, and of that only what it can vouch for: the constraints — `CA:TRUE`, path length zero, certificate-signing key usage — are stated by AXIAM rather than taken from the request, and the CSR's self-signature is verified as proof that you hold the key you are asking it to certify.",
      },
      {
        type: "p",
        text: "A leaf certificate can be signed from a CSR too, for a key AXIAM never generates and never sees — one born in an HSM, an offline ceremony or a device's own secure element. Possession is proved rather than assumed: the request is accepted only if its own PKCS#10 self-signature verifies, and a malformed or unsigned CSR is refused with `400`. The common name and key algorithm are read off the CSR; its `O` and `OU` are certified only when they equal the organization's and the tenant's name, and a common name with `=` or, by default, one that starts with `system:` is refused. None of this is taken as separate request fields, so there is no second place that could disagree. The extension rule is stricter than the CA case: a leaf CSR asking for `subjectAltName`, `keyUsage`, or `extendedKeyUsage` is refused outright rather than silently overwritten, because Vault's `sign-verbatim` custody path honours those three extensions when a caller-supplied CSR carries them — a silent strip would keep the certificate identical to a generated one under in-process custody and different under Vault custody, for the same CSR. The key itself must be Ed25519 or RSA with a **measured** modulus of at least 4096 bits, every other requested extension is discarded, and a CSR asking to be a CA comes back a leaf. The response has no private-key field at all — it is a plain `Certificate` — because there is no key to return; do not expect the field to be present-but-null.",
      },
      {
        type: "warn",
        text: "Issuance **refuses a certificate that would outlive its issuer**, and quotes the validity it could grant instead of silently truncating what you asked for. A leaf that expires after its CA is a leaf that stops verifying at a moment nobody wrote down.",
      },
      {
        type: "api",
        endpoints: [
          { method: "GET", path: "/api/v1/organizations/{org_id}/ca-certificates", summary: "List the organization's CAs." },
          { method: "POST", path: "/api/v1/organizations/{org_id}/ca-certificates", summary: "Create one." },
          { method: "POST", path: "/api/v1/organizations/{org_id}/ca-certificates/import", summary: "Import an existing CA rather than generating one." },
          { method: "POST", path: "/api/v1/organizations/{org_id}/ca-certificates/{id}/revoke", summary: "Revoke a CA." },
          { method: "POST", path: "/api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody", summary: "Move the signing key between custodians, without re-issuing anything beneath it." },
          { method: "PUT", path: "/api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor", summary: "Enable or disable this CA as an mTLS trust anchor." },
          { method: "GET", path: "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas", summary: "List a tenant's signing CAs." },
          { method: "POST", path: "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas", summary: "Create one beneath an organization CA." },
          { method: "POST", path: "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr", summary: "Mint one from a CSR you supply." },
          { method: "GET", path: "/api/v1/certificates", summary: "List issued leaf certificates in the tenant." },
          { method: "POST", path: "/api/v1/certificates", summary: "Issue one. The private key is returned once." },
          { method: "POST", path: "/api/v1/certificates/sign-csr", summary: "Sign a CSR you bring; the response carries no private key. Permission `certificates:generate`, the same as generating one." },
          { method: "GET", path: "/api/v1/certificates/{id}", summary: "Read one." },
          { method: "POST", path: "/api/v1/certificates/{id}/revoke", summary: "Revoke it." },
        ],
      },
      {
        type: "warn",
        text: "Revoking a CA invalidates every certificate issued under it. That is the intended behaviour and it is not reversible — plan the blast radius before you do it, and prefer issuing under a fresh CA and migrating. This is the argument for tenant signing CAs: revoking one costs you a tenant, not an organization.",
      },
      {
        type: "note",
        text: `**A revocation reaches every place AXIAM authenticates by a certificate, and every relying party that fetches the list.** Device sign-in and the OAuth2 mTLS client methods (\`tls_client_auth\`, \`self_signed_tls_client_auth\`) refuse a certificate AXIAM issued and revoked on its next use. Each issuing CA publishes a signed certificate revocation list at \`/pki/v1/{org_id}/ca/{ca_id}/crl\`, named in every certificate AXIAM signs, so a relying party that validates AXIAM-issued certificates itself, such as a FreeRADIUS server or a VPN gateway, learns of a revocation at its next fetch, within the list's \`nextUpdate\` (a day by default). Not yet: the listeners' own TLS handshakes do not consult the list, there is no OCSP responder (both planned for 1.0.x). A CA whose key Vault's PKI engine holds publishes no list AXIAM signs: Vault publishes it, AXIAM forwards each revocation of its leaves to Vault (\`pki/revoke\` by serial, retried by the cleanup job's \`vault_revocation\` sweep until Vault accepts), and their relying parties read Vault's per-issuer list (T-470). AXIAM does not speak RADIUS either, so 802.1X is a recipe, not native: [802.1X with an AXIAM-issued Device certificate](${GH_BLOB}/docs/pki/freeradius.md) configures a FreeRADIUS server to admit devices on certificates AXIAM issues, trusting the tenant signing CA, reading its revocation list and keeping a placement table, and an end-to-end test drives it with \`eapol_test\` (accept, wrong CA, revoked after the list refresh). A revoked device keeps its port until the list reaches FreeRADIUS and its session ends; the guide states that bound. The real-time check the spike also described is not in 1.0.1 ([decision record](${GH_BLOB}/claude_dev/radius-eap-tls-spike-2026-10-06.md)).`,
      },
      {
        type: "note",
        text: "Every CA operation, and creating or deleting a tenant, requires an **organization-level principal** — a caller whose own record lives in the organization's reserved scope. Holding `ca_certificates:manage` from a tenant role is not enough, and those actions are no longer seeded into an ordinary tenant's roles. A tenant's *signing* CA is the deliberate middle case: organization-level, but allowed to an organization account whose reach covers that tenant. See [Organization-level principals](#/docs/organization-scope).",
      },
      { type: "h", id: "issuing-ca", text: "Which CA a caller may issue under" },
      {
        type: "p",
        text: "A signing CA row carries the tenant it signs for, and in `1.0.0-beta17` both leaf paths — `POST /api/v1/certificates` and `POST /api/v1/certificates/sign-csr` — read it. A tenant's signing CA issues for that tenant only. An `issuer_ca_id` outside the caller's reach answers `404`, not `403`: a CA you may not use is a CA you cannot see, and the refusal is made before the CA's own status and validity window are read, so it cannot be used to learn that some other tenant's CA exists, is revoked, or has expired.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Issuing CA", "Ordinary tenant principal", "Principal in the organization scope"],
        rows: [
          ["The signing CA of the tenant being acted on", "issues", "issues"],
          ["Another tenant's signing CA", "**404**", "**404**"],
          ["An organization-level CA (the trust anchor)", "**404**", "issues"],
          ["A CA of another organization", "**404**", "**404**"],
        ],
      },
      {
        type: "p",
        text: "\"The tenant being acted on\" is the caller's own tenant, or whichever tenant it named in `X-Axiam-Tenant` and was allowed to act on — so an organization administrator issuing under a particular tenant's signing CA names that tenant on the request, as for every other tenant-scoped call.",
      },
      {
        type: "warn",
        text: "**Upgrading.** Before `1.0.0-beta17` the issuing CA was scoped to the organization only: any principal holding `certificates:generate` could name any CA of the organization, including a sibling tenant's signing CA and the organization anchor above it. A deployment whose tenants were issuing leaves directly under the organization CA needs a signing CA per tenant (`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`) before its tenant administrators can issue again. Certificates already issued across the boundary are **not** revoked on upgrade — revocation is an operator's act. Find them by comparing each tenant's certificates' `issuer_ca_id` against that tenant's signing CAs, revoke what should not exist, and re-issue it under the right CA.",
      },
      { type: "h", id: "custody", text: "Where a CA signing key lives" },
      {
        type: "p",
        text: "Custody is recorded **per CA**, not per deployment, and there are three options: sealed with AES-256-GCM into a separate access-controlled table with the key held outside the datastore; held in HashiCorp Vault; or generated inside Vault's PKI engine and never exported at all.",
      },
      {
        type: "p",
        text: "A deployment that has configured Vault **inherits it** for CA custody rather than silently falling back to database rows — no PKI-specific `AXIAM__PKI__VAULT_*` pair means \"the Vault you already configured\", and the custody log line says `vault_inherited` so the choice is visible rather than assumed. Choosing database custody explicitly beside a working Vault is legal and is called out at startup, because it is more often a leftover than a decision.",
      },
      {
        type: "p",
        text: "An existing key can be moved between custodians with `migrate-custody` **without re-issuing anything beneath it**. The migration copies the key to the new custodian, records the change, and only then releases it from the old one — an order that can never leave a CA without its key, in either direction. One migration per CA runs at a time; a second one is answered `409`.",
      },
      {
        type: "note",
        text: "**RSA-4096 CA generation works under every custodian.** The PKI guide used to say that `POST .../ca-certificates` with `Rsa4096` fails and that Vault custody was the only way to generate one; neither was true, and the guide was corrected in `1.0.0-beta17`. The key is generated by the `rsa` crate and handed to rcgen as PKCS#8, and four tests pin generation and self-signature. The real trade-off is **time**: RSA-4096 key generation is a probabilistic prime search — seconds on a server CPU, tens of seconds with a wide variance on small ARM hardware — so a client timeout set for Ed25519 will fire. Under `vault_pki` custody Vault makes the key, so the prime search happens on the Vault host instead. P-384 is instantaneous and the default for a leaf; choose RSA-4096 when something in the fleet cannot verify it. Ed25519 stays selectable, with a warning, until 2027-12-31: NIST ends new signatures with it then.",
      },
      { type: "h", id: "mtls", text: "mTLS for devices and services" },
      {
        type: "p",
        text: "Certificate-based authentication gives machine identities the same tenant-scoped authorization as human users. A certificate is bound to a service account, and where AXIAM terminates TLS itself the handshake is verified **in-process**.",
      },
      {
        type: "p",
        text: "A fingerprint match is never enough on its own. Device authentication verifies the full chain, checks the issuing CA is Active and inside its validity window, and enforces the certificate's own validity and live revocation status on every device sign-in. On top of that, the chain must reach a CA an administrator has **enabled as an mTLS trust anchor**.",
      },
      {
        type: "p",
        text: "That last requirement is a walk, not a test of the immediate issuer: a tenant signing CA is deliberately an unflagged intermediate, so requiring the direct issuer to carry the flag would refuse every legitimately intermediate-issued certificate. The walk climbs `parent_ca_id` until it reaches a flagged anchor, requires every CA on the way to be Active and in date — an anchor reached through a revoked intermediate is not reached — and is depth-bounded, because `parent_ca_id` is data and data can describe a cycle.",
      },
      {
        type: "p",
        text: "**A self-asserted certificate is never a device identity, whatever policy the listener runs.** Setting `AXIAM__SERVER__TLS__CLIENT_AUTH=optional_self_signed` lets the handshake admit a certificate that chains to nothing, because the OAuth2 `self_signed_tls_client_auth` client method needs it — and the trust level the certificate earned travels with it to every consumer, so device authentication refuses such a certificate outright. Device identity is chaining to a flagged anchor, and nothing else.",
      },
      {
        type: "warn",
        text: "This holds on the **proxy-terminated** path exactly as on the native listener, and that is a tightening. Where AXIAM terminates TLS, rustls already enforced the flag because the client-CA bundle is built from precisely the flagged anchors; where a proxy terminates and passes the certificate on in a header, nothing consulted it, so every CA in the organization was as good as every other and un-flagging one changed nothing. A deployment authenticating devices that way with never-flagged CAs will start seeing refusals that name the reason. **Flag the CA.**",
      },
      {
        type: "note",
        text: "Since `1.0.0-beta08` that forwarded path is **opt-in and off**. `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` defaults to `false`, and the shipped edge configurations strip `X-Client-Certificate` on every route regardless — a certificate is public data, so a header cannot prove possession of the key. Devices that need real mTLS get a route the edge does not terminate. Turn the flag on only where a proxy **you run** performs the handshake and overwrites that header itself.",
      },
      {
        type: "table",
        headers: ["Variable", "Values", "Default", "Meaning"],
        rows: [
          ["AXIAM__SERVER__TLS__CLIENT_AUTH", "off | optional | required | optional_self_signed", "off", "Client-certificate policy. The fourth value additionally admits a chainless certificate, for the OAuth2 `self_signed_tls_client_auth` method — and only for that."],
          ["AXIAM__SERVER__TLS__CLIENT_CA_PATH", "PEM bundle path", "—", "Trust anchors for client certificates."],
          ["AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH", "path", "beside CERT_PATH", "Where the bundle assembled from organization CAs flagged as mTLS trust anchors is written, at startup and on every change. Must be writable."],
        ],
      },
      {
        type: "p",
        text: "The two settings above can also be filled in for you. Flagging an organization CA as an mTLS trust anchor (in the admin console, or `PUT /api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor`) exports that CA's public certificate to `CLIENT_CA_BUNDLE_PATH` and sets `CLIENT_AUTH=optional` — but only where you have not set them yourself, which is never overridden. Every replica follows, within a minute at the latest. Only the public certificate is copied; the signing key stays with its custodian.",
      },
      {
        type: "p",
        text: "**It applies without a restart.** rustls builds its root store once, when the listener is constructed, which is why this used to take effect only at the next boot — but what rustls consults per handshake is the *verifier*, and AXIAM installs a reloadable one that delegates to a swappable anchor set. Flagging a CA rebuilds the set from the database, swaps it in, and rewrites the bundle as the whole flagged set. So un-flagging or revoking a CA removes its anchor immediately, rather than leaving one that a restart would still trust. The other replicas follow: they are told over AMQP to read the database again, and each re-reads it every minute besides (`AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS`), which also covers a deployment without a broker.",
      },
      {
        type: "note",
        text: "Three properties of that reload are worth knowing. The verifier is installed even when `client_auth` is `off` and starts in exactly that posture, which is what lets a deployment that boots with no flagged CA reach the anchored state without a restart. A failed reload changes nothing — the replacement set is parsed and the verifier fully built before anything is swapped, so a malformed bundle leaves the previous one serving. And connections already established keep the verifier they handshook with, which is correct rather than a limitation: ending an already-authenticated session is what session revocation is for. TLS sessions are another matter: when a CA leaves the trust store, the sessions opened before can no longer be resumed, so every client is verified again on its next connection.",
      },
      {
        type: "p",
        text: "`optional` requests a certificate and verifies it if presented, while still accepting anonymous clients. `required` rejects the handshake outright without a verifying certificate. A misconfigured client-auth setup **fails fast at startup** rather than serving without verification.",
      },
      { type: "h", id: "iot", text: "Enrolling an IoT device, end to end" },
      {
        type: "p",
        text: "This is the shape AXIAM was built for on the device side: a device is issued a certificate at commissioning, presents it for mTLS, and is then authorized by the same RBAC engine as everything else. Five steps.",
      },
      {
        type: "steps",
        steps: [
          {
            title: "Have an organization CA",
            body: "CA certificates are organization-scoped and are the trust root every leaf in that organization chains to. Except under `vault_pki` custody, where the key never leaves Vault, the response carries the CA's signing private key **once** — AXIAM never persists the plaintext — so store it in your secret manager before you do anything else.",
            code: 'POST /api/v1/organizations/{org_id}/ca-certificates\n{\n  "subject": "Acme Corp Root CA",\n  "key_algorithm": "EcdsaP384",\n  "validity_days": 3650\n}',
          },
          {
            title: "Issue the device certificate",
            body: "Leaf certificates are tenant-scoped. Set `cert_type` to `Device`. The device login finds a certificate by its fingerprint whatever its type, and refuses a `Server` or a `SamlSigning` one. The private key comes back once and is never stored. `issuer_ca_id` is the tenant's own signing CA; naming the organization CA directly works only for a principal in the organization scope — see [Which CA a caller may issue under](#issuing-ca).",
            code: 'POST /api/v1/certificates\n{\n  "issuer_ca_id": "<ca-certificate-uuid>",\n  "subject": "sensor-0421.acme.dev",\n  "cert_type": "Device",\n  "key_algorithm": "EcdsaP384",\n  "validity_days": 365\n}',
          },
          {
            title: "Bind the certificate to a service account",
            body: "`POST /api/v1/service-accounts/{sa_id}/bind-certificate` with `{ \"certificate_id\": \"…\" }`, holding `certificates:bind`. **This step is required for devices too** — a certificate identifies a key, a service account is what AXIAM authorizes, and without the bind there is nothing for the authenticated connection to be. The certificate and the service account must be in the same tenant, and the certificate must be Active and unexpired: the bind refuses a revoked or expired one rather than leaving a service account that is configured for mTLS and cannot connect.",
          },
          {
            title: "Commission the device with the key pair",
            body: "Write the certificate and its private key into the device at manufacture or first provisioning. This is the only moment the private key exists outside the device, which is why the issuing response is the one call whose output you must capture.",
          },
          {
            title: "Let it connect over mTLS",
            body: "The device presents its client certificate on the TLS handshake. AXIAM verifies the chain, requires it to reach a CA flagged as an mTLS trust anchor, and resolves the service account the certificate was bound to in step 3. `POST /api/v1/auth/device` then answers with an access token bound to that certificate — see [below](#device-token).",
          },
        ],
      },
      {
        type: "note",
        text: "**Every certificate refusal at the device login is a 401.** `POST /api/v1/auth/device` answers it for unknown, untrusted, self-asserted and unbound certificates alike. The unbound case answered `403` until `1.0.0-beta17`; clients that mapped `403` on this endpoint to \"bound, but not permitted\" should map `401` and read the body. The route is also rate-limited per IP since `1.0.0-beta17` — it had no limiter before — by `AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN`, default `60`. That sits in the machine family, so `AXIAM__RATE_LIMIT__PROFILE` scales it to 300 (`gateway`) and 3 000 (`mesh`); a device re-authenticates once per access-token lifetime, so sixty a minute holds nine hundred devices on one address.",
      },
      {
        type: "note",
        text: "`subject` **is a common name, not a distinguished name.** Every AXIAM certificate has exactly one DN component, so `subject` carries that name directly — `Acme Corp Root CA`, `sensor-0421.acme.dev`. A single `CN=` prefix is understood and stripped, once, so a request written from an older example still produces the certificate it meant; anything else containing `=` is refused with `400`. The stored `subject` is the normalised value, so the row and the certificate always agree.",
      },
      {
        type: "warn",
        text: "**A device certificate must be bound, exactly like a service one.** This page, through `1.0.0-beta16`, documented the opposite — that a `Device` certificate needs no bind and that looking for a bind endpoint was looking for something that does not exist. It was wrong, and wrong in the expensive direction: the fleet is commissioned, the certificates verify, and every device is refused. `authenticate_device` resolves the bound service account and answers `401` when there is none.",
      },
      {
        type: "note",
        text: "A fingerprint match alone never authenticates a device. If the organization has no active CA certificate, the chain check has nothing to verify against and the attempt fails closed — which is the behaviour you want, and also the first thing to check when a correctly-commissioned device is refused.",
      },
      {
        type: "p",
        text: "Two limits worth knowing before you commission a fleet. A tenant can cap certificate lifetime through its `max_cert_validity_days` setting, and a request exceeding that cap is rejected rather than silently shortened. And where a device cannot show a browser to enrol a *user*, the [device authorization grant](#/docs/device-flow) covers the human-approval half — that is a different mechanism from this one, and the two are often confused.",
      },
      { type: "h", id: "device-token", text: "The token a device gets back is bound to its certificate" },
      {
        type: "p",
        text: "In `1.0.0-beta17` the access token `POST /api/v1/auth/device` answers with carries an RFC 8705 `cnf` claim, `x5t#S256` — the base64url SHA-256 of the certificate presented at login. The token is therefore **not** a bearer credential: AXIAM refuses it, on REST and on gRPC, on any connection that does not present the same certificate again, and contract §10.1 rule 9 makes the check mandatory in all eleven SDKs — a validator that does not understand `cnf` must refuse the token, never read it as unbound. A device proves possession of its private key to obtain this token; with the claim, a token read off the device's flash or lifted from a log is worth nothing without that key.",
      },
      {
        type: "list",
        items: [
          "**Where the claim is not made, and why.** A certificate that reached AXIAM through the `X-Client-Certificate` header — the trusted-proxy deployment `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` enables — gets a bearer device token, exactly as before. There the certificate is present at login and absent from every later request, because it never travels further than the proxy, so a bound token would be one AXIAM itself refused on first use. Moving that boundary is a deployment decision: terminate mTLS at AXIAM.",
          "**Over gRPC**, the check reads the certificate rustls verified for the connection, and the listener asks for one only when `AXIAM__GRPC_TLS_CLIENT_AUTH` is `optional` or `required`. Under the default, `off`, a certificate-bound token presented there has no evidence to match and is refused — the fail-closed direction. See [gRPC](#/docs/grpc).",
          "**Upgrading.** A token minted before this change carries no `cnf` and is accepted exactly as it always was, because the check is \"if `cnf` is present\". The migration lasts one access-token lifetime and costs nobody a refusal.",
        ],
      },
      { type: "h", id: "server-certificates", text: "Server certificates" },
      {
        type: "p",
        text: "A `Server` certificate is the one leaf a TLS **server** can present — it carries `subject_alt_names` and `extendedKeyUsage: serverAuth` — so a gateway, a broker or an internal web service can be anchored in the same organization root as everything else. Because every relying party that trusts that root trusts the certificate, the names it may carry are fenced by `server_cert_allowed_names` in the organization settings: DNS suffixes (`.lakeside.internal`, strictly below), exact hosts and IP prefixes. The SANs **and** the common name must all be admitted.",
      },
      {
        type: "warn",
        text: "**The list is empty by default, and empty refuses every Server request.** A tenant may remove or narrow entries but never add or widen one; if the organization later shrinks its list, each tenant keeps only the intersection. A `Server` certificate cannot be bound to a service account and cannot log in as a device.",
      },
      {
        type: "p",
        text: "In the admin console, the organization's **Settings** tab holds the baseline list, a tenant's own **Settings** page shows its effective list and narrows it, and the certificate dialogs offer `Server` with one row per DNS name or IP address. The console checks only that a row is filled in; whether a name is admitted is the server's answer, shown as it comes.",
      },
      {
        type: "note",
        text: "**Under Vault PKI custody, generate a Server certificate; do not sign a CSR for one.** Under a `vault_pki` CA a `Server` leaf from `POST /api/v1/certificates` is issued normally, because AXIAM puts the admitted names in the CSR it builds itself — Vault's `sign-verbatim` reads SANs from the CSR and ignores `alt_names` and `ip_sans`. A `Server` certificate from **your own** CSR (`sign-csr`) is refused under a `vault_pki` CA by design, for the same reason: the names would have to come from the CSR, which may not carry any. Use the generate path there, or a CA whose key AXIAM holds.",
      },
      {
        type: "table",
        headers: ["Type", "keyUsage", "extendedKeyUsage"],
        rows: [
          ["User, Service, Device", "digitalSignature (+ keyEncipherment for RSA)", "clientAuth"],
          ["Server", "digitalSignature (+ keyEncipherment for RSA)", "serverAuth"],
        ],
      },
      {
        type: "note",
        text: "Since `1.0.0-beta17` every leaf carries this usage profile, on both leaf paths and both custodians. It only narrows what a certificate may be used for; leaves issued earlier carry neither extension and keep working until they are rotated. The matching rules — case, trailing dots, punycode, wildcards, IPv4-mapped addresses — are in the PKI guide.",
      },
      { type: "h", id: "gnupg", text: "OpenPGP keys" },
      {
        type: "p",
        text: "PGP keys managed through the PKI layer do two things, both only when asked: sign the audit entries you name, and encrypt a payload you send to a key's recipient. The [automatic signatures over the audit log](#/docs/audit) use a key of the deployment instead, and a GDPR export job encrypts its file with AES-256-GCM under a server key, not with OpenPGP.",
      },
      {
        type: "api",
        endpoints: [
          { method: "GET", path: "/api/v1/pgp-keys", summary: "List the tenant's PGP keys." },
          { method: "POST", path: "/api/v1/pgp-keys", summary: "Create one." },
          { method: "POST", path: "/api/v1/pgp-keys/{id}/encrypt", summary: "Encrypt a payload to a key." },
          { method: "POST", path: "/api/v1/pgp-keys/{id}/revoke", summary: "Revoke it." },
          { method: "POST", path: "/api/v1/pgp-keys/sign-audit-batch", summary: "Sign the named audit entries with a PGP key; the result is not stored." },
        ],
      },
      {
        type: "links",
        links: [
          {
            label: "PKI guide — the normative reference",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/pki/README.md",
            note: "Tenant signing CAs and CSR constraints, Server certificates and the name fence, the usage profile, key custody and migration, the mTLS trust-anchor walkthrough, and how the anchor set reloads without a restart.",
          },
          {
            label: "802.1X with an AXIAM-issued Device certificate",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/pki/freeradius.md",
            note: "A FreeRADIUS recipe, not a native RADIUS front end: EAP-TLS over TLS 1.3 against the tenant signing CA, its revocation list (fetched by a checked script) and the lag it implies, RadSec where the NAS allows, and an eapol_test end-to-end. Since 1.1.0 its Live profile (called D4 in that release) asks AXIAM's decision route once per authentication, placing the device from its segment's reply profile and refusing a revoked or quarantined one at its next authentication.",
          },
          {
            label: "Vault deployment guide",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/deployment/vault.md",
            note: "Running Vault as the secret provider, including CA custody inside its PKI engine.",
          },
        ],
      },
      {
        type: "cards",
        cards: [
          {
            title: "Organization-level principals",
            body: "Why every CA operation needs a caller from the organization scope, and what a tenant signing CA changes about that.",
            to: "docs",
            doc: "organization-scope",
          },
          {
            title: "Secrets & the secret provider",
            body: "The ten long-lived secrets, the three providers, and what Vault does and does not defend against.",
            to: "docs",
            doc: "secrets",
          },
          {
            title: "802.1X & RADIUS",
            body: "Admit devices to switch ports, Wi-Fi and VPN gateways with an AXIAM-issued certificate, FreeRADIUS terminating RADIUS and AXIAM deciding the VLAN.",
            to: "docs",
            doc: "radius",
          },
        ],
      },
    ],
  },

  {
    slug: "radius",
    section: "Operate",
    navLabel: "802.1X & RADIUS",
    title: "802.1X & RADIUS network access",
    intro:
      "Admit devices to a switch port, an access point or a VPN gateway with a certificate AXIAM issued. FreeRADIUS terminates RADIUS and EAP-TLS; AXIAM is the certificate authority and, since 1.1.0, the place where the decision of which VLAN a device lands on is made.",
    verifiedRelease: "1.1.0",
    blocks: [
      { type: "h", id: "scope", text: "What AXIAM does, and does not" },
      {
        type: "warn",
        text: "**AXIAM does not speak RADIUS.** The G-11 spike declined a native RADIUS / RadSec listener (option A) and recorded the route documented here instead (option B): an operator-run **FreeRADIUS** in front, AXIAM's PKI behind it. The repository ships configuration files, a compose file that references the upstream FreeRADIUS image by digest, and an end-to-end test — nothing of FreeRADIUS itself, which is GPLv2.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["", ""],
        rows: [
          [
            "Is",
            "EAP-TLS only, TLS 1.3 only, for devices that hold a certificate the tenant's signing CA issued and that is bound to a service account. A device is admitted only if its certificate chains to that CA, is not revoked, **and** is placed — by a table on FreeRADIUS (the Static profile) or by AXIAM's decision (the Live profile).",
          ],
          [
            "Is not",
            "A password service. There is no PAP, CHAP, MS-CHAP or EAP-MD5 path, and AXIAM's Argon2id password store could not serve the last three anyway.",
          ],
          [
            "Is not",
            "Accounting, dynamic authorization (CoA, Disconnect-Request, RFC 5176) or a RADIUS proxy. Nothing in either profile can end a session a NAS has already admitted; `Session-Timeout` is the bound.",
          ],
          [
            "Is not",
            "A place a MAC address or a RADIUS `User-Name` reaches AXIAM. They stay in FreeRADIUS's own logs, which are personal data and yours to retain and erase.",
          ],
        ],
      },
      {
        type: "code",
        caption: "The shape",
        code: " device ──EAP-TLS──▶ NAS (switch, AP, VPN) ──RADIUS / RadSec──▶ FreeRADIUS\n   │ leaf, issued by AXIAM\n   ▼\n organization CA ──signs──▶ tenant signing CA ──signs──▶ Device certificate\n\n FreeRADIUS  trusts  the tenant signing CA (ca_file), and only that\n             reads   its CRL, fetched from AXIAM by your job\n             Static  keeps the placement table\n             Live    asks POST /api/v1/network/decide, over mutual TLS",
      },

      { type: "h", id: "profiles", text: "Two profiles: Static and Live" },
      {
        type: "p",
        text: "The recipe has two profiles that share the PKI half and differ in who decides placement. **Static** (`1.0.1`) is self-contained on FreeRADIUS: a placement table you generate and a revocation list you fetch. **Live** (`1.1.0`) replaces the table with a call to AXIAM once per authentication, so VLAN policy, quarantine and revocation are AXIAM's — at the price of making AXIAM a service the network depends on.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["", "Static — placement table", "Live — decision per authentication"],
        rows: [
          [
            "Who owns VLAN policy",
            "Whoever writes the placement table on FreeRADIUS",
            "AXIAM: network segments, reply profiles and `network:join` grants, with the audit trail",
          ],
          [
            "A revoked certificate stops",
            "When the revocation list reaches FreeRADIUS (the lag below), then at `Session-Timeout`",
            "At the **next authentication**; a device already connected keeps its port until `Session-Timeout`",
          ],
          [
            "A quarantine takes effect",
            "When someone edits the table, then at `Session-Timeout`",
            "At the next authentication; a connected device at `Session-Timeout`",
          ],
          [
            "FreeRADIUS needs AXIAM",
            "To fetch a file, now and then",
            "**For every authentication** — AXIAM unreachable means every new device refused",
          ],
          [
            "New on the AXIAM side",
            "Nothing",
            "One route, a service account for FreeRADIUS, a certificate for it",
          ],
        ],
      },

      { type: "h", id: "issue", text: "Issue and bind the devices" },
      {
        type: "p",
        text: "Both profiles start here, and every step is the ordinary PKI flow described in [PKI & certificates](#/docs/pki). CA operations need an [organization-level principal](#/docs/organization-scope); the leaf calls are a tenant administrator's.",
      },
      {
        type: "steps",
        steps: [
          {
            title: "A tenant signing CA for the devices FreeRADIUS serves",
            body: "Beneath an organization CA. A signing CA may not outlive its parent, so give it a shorter validity.",
            code: "curl -X POST https://axiam.example.com/api/v1/organizations/$ORG/tenants/$TENANT/signing-cas \\\n  -H \"Authorization: Bearer $ORG_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"parent_ca_id\":\"'$ROOT_CA'\",\"subject\":\"Plant A line 1 devices\",\"key_algorithm\":\"Ed25519\",\"validity_days\":364}'",
          },
          {
            title: "A Device certificate, short-lived",
            body: "`cert_type: Device` carries `clientAuth`, which an EAP-TLS peer certificate needs. A short `validity_days` is the one bound on a missed revocation that does not depend on a list being fresh. The private key is in this response and nowhere else.",
            code: "curl -X POST https://axiam.example.com/api/v1/certificates \\\n  -H \"Authorization: Bearer $TENANT_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"issuer_ca_id\":\"'$SIGNING_CA'\",\"subject\":\"press-07\",\"cert_type\":\"Device\",\n       \"key_algorithm\":\"Ed25519\",\"validity_days\":30}'",
          },
          {
            title: "Bind it to the service account that is the device",
            body: "FreeRADIUS never reads the binding. AXIAM does: it is what the Static profile's table is generated from, what the Live decision resolves the device to, and what lets a revocation end the device's AXIAM-side sign-in at once.",
            code: "curl -X POST https://axiam.example.com/api/v1/service-accounts/$SA/bind-certificate \\\n  -H \"Authorization: Bearer $TENANT_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"certificate_id\":\"'$CERT'\"}'",
          },
          {
            title: "Export the signing CA for FreeRADIUS's ca_file",
            body: "The **tenant signing CA's** certificate, and only that — not the organization CA above it.",
            code: "curl -s https://axiam.example.com/api/v1/organizations/$ORG/ca-certificates/$SIGNING_CA \\\n  -H \"Authorization: Bearer $TENANT_ADMIN_TOKEN\" | jq -r .public_cert_pem > ca.pem",
          },
        ],
      },
      {
        type: "note",
        text: "Ed25519 keys issued since `1.1.0` come back as PKCS#8 version 1 (the RFC 8410 seed-only form), which OpenSSL 3.0 — and so `wpa_supplicant` and `eapol_test` on current distributions — reads as it is. A key issued before `1.1.0` is in the longer RFC 5958 form that library refuses: re-issue the certificate rather than converting the key. Check that your supplicants' TLS library supports Ed25519 at all, or use RSA-4096.",
      },

      { type: "h", id: "trust-anchor", text: "One tenant per trust anchor" },
      {
        type: "p",
        text: "**The tenant boundary is the content of `ca_file`.** FreeRADIUS accepts a chain that ends at a CA it trusts directly, so trusting the tenant signing CA alone means a certificate from another tenant's signing CA — even one under the same organization root — leads to a CA this server does not hold and is refused. The end-to-end test issues two tenants' signing CAs under one root and checks exactly that, with the other tenant's device presenting its leaf, its leaf and signing CA, and its whole chain. A FreeRADIUS that serves two tenants needs two trust configurations (two servers, or two virtual servers on separate listeners), never two CAs in one file: with both in `ca_file`, a device of either tenant is admitted through any NAS the server answers.",
      },
      {
        type: "warn",
        text: "**A revoked signing CA is not noticed by FreeRADIUS.** With the signing CA as the anchor nothing above it is looked at, and the organization CA's list — the one that names it — is not loaded. When you revoke a signing CA, replace or remove `ca.pem` and **restart** FreeRADIUS. Replace the file atomically (write beside it, then `mv`): a reload that cannot read `ca.pem` logs `Error replacing X509 store` and **keeps the old store, which still trusts the CA you removed**. Alert on that line.",
      },

      { type: "h", id: "freeradius", text: "The FreeRADIUS settings that carry the security" },
      {
        type: "p",
        text: "The recipe is a handful of files mounted over the image's own (`docker/radius/raddb/`). They are short on purpose; these are the settings that carry a security decision, and each is a line of FreeRADIUS configuration, not something AXIAM enforces for you.",
      },
      {
        type: "list",
        items: [
          "**TLS 1.3 only** (`tls_min_version = \"1.3\"`, `tls_max_version = \"1.3\"`). A supplicant offering only TLS 1.2 is refused; many supplicants handle TLS 1.3 for EAP poorly, so try yours before rolling out, and treat lowering the floor as a deliberate downgrade for that fleet.",
          "**EAP-TLS only.** No `md5`, `peap`, `ttls` or `mschapv2` block, and `ignore_unknown_eap_types = no`, so another method gets an EAP-Failure instead of a negotiation. The only virtual server that answers the network accepts an `Access-Request` carrying an `EAP-Message` and rejects every other kind.",
          "**`check_crl = yes`.** A missing or expired list is a rejection of every device, not an admission of every device — fail closed, and the reason to monitor the fetch.",
          "**No TLS session cache** (`cache { enable = no }`). A resumed session skips the certificate check, so a revoked device could otherwise be admitted again from a ticket.",
          "**`require_message_authenticator = yes`** on every client **and** globally in `radiusd.conf` (the shipped default, `auto`, switches itself off for a client whose first packet lacks the attribute). This is the mitigation for Blast-RADIUS (CVE-2024-3596). The forgery is of the *response*, so **the NAS must do its half**: firmware with the CVE-2024-3596 fix that sends `Message-Authenticator` in every request and requires and verifies it in every Accept, Reject and Challenge. A NAS without such firmware is protected by nothing here — serve it over RadSec, or keep an on-path attacker off its segment.",
          "**A shared secret per NAS**, at least 128 bits from a CSPRNG (`openssl rand -base64 24`), read from the environment, never from a committed file. List each NAS by its own address, not a subnet; a request from an address that is not a `client` is dropped unanswered.",
        ],
      },

      { type: "h", id: "placement-table", text: "Static: the placement table" },
      {
        type: "p",
        text: "In the Static profile a valid certificate is not enough: the device must also be in a placement table on FreeRADIUS, which is where its VLAN comes from. **An unplaced device is rejected**, not dropped onto the NAS's default VLAN. Generate the table from AXIAM's own list — the tenant's `Active` `Device` certificates whose `bound_service_account_id` is set (`GET /api/v1/certificates`) — after every issue, bind, unbind, revoke or re-issue, or on a timer; write it atomically and `HUP` FreeRADIUS. The generator script is in the guide.",
      },
      {
        type: "warn",
        text: "**Key the table on the certificate's serial, never its common name.** FreeRADIUS's `files` module reads an entry named `DEFAULT` as matching every key, and a certificate's subject is chosen by whoever requests it: one bound certificate named `DEFAULT` would place every certificate the signing CA ever issued, bound or not. A serial is hex AXIAM assigns from 20 random octets, cannot spell `DEFAULT` or `NONE`, and is unique per issuer (the database refuses a second certificate under one issuer's serial).",
      },
      {
        type: "p",
        text: "Each entry carries only the attributes AXIAM's reply dictionary would produce: the three VLAN attributes of RFC 3580 (`Tunnel-Type:0 = VLAN`, `Tunnel-Medium-Type:0 = IEEE-802`, `Tunnel-Private-Group-Id:0 = \"20\"`), `Session-Timeout`, and `Termination-Action = RADIUS-Request` so the NAS re-authenticates the device when the session ends rather than disconnecting it. Never `Tunnel-Password` or an `MS-MPPE-*` attribute: FreeRADIUS adds the EAP-TLS keys itself.",
      },

      { type: "h", id: "revocation", text: "Revocation: the list, and the lag" },
      {
        type: "p",
        text: "AXIAM publishes each issuing CA's list at `GET /pki/v1/{org_id}/ca/{ca_id}/crl` — unauthenticated, signed by the CA, `nextUpdate` a day ahead by default (`AXIAM__PKI__CRL_NEXT_UPDATE_SECS`), and named in every certificate AXIAM signs as its CRL distribution point. FreeRADIUS reads lists from files, so a job has to bring it over. `docker/radius/fetch-crl.sh`, run every five minutes, installs a list only if the CA you trust signed it (checking OpenSSL's printed `verify OK`, not its exit status, which is `0` on a forged list), its CRL number is not lower than the installed one's, and the server said `200`; it installs atomically, holds a lock per URL, sends `If-None-Match`, and refuses a non-`https` URL unless told otherwise.",
      },
      {
        type: "p",
        text: "In the Static profile a revoked device keeps being admitted until AXIAM publishes the revocation (at once), your job fetches the list (the fetch interval — plus any shared cache's `max-age` on the path, up to half of `nextUpdate`, so fetch directly or through a cache told `no-cache`), FreeRADIUS reads it (`ca_path_reload_interval`, which FreeRADIUS raises to at least 300 seconds), and the device's current session ends (`Session-Timeout`). With the figures above and no cache, roughly an hour and ten minutes in the worst case. The levers are the three numbers, a shorter device `validity_days`, and the Live profile.",
      },
      {
        type: "warn",
        text: "**Alert on a non-zero exit status of the fetch job.** `fetch-crl.sh` exits `1` when it refuses a list or cannot fetch, and `3` when the installed list has less than a quarter of its lifetime left, after a `304`, a refusal or a run that finds another holding the lock. A fetch that stops is fail-closed: once the installed list passes its `nextUpdate`, FreeRADIUS refuses **every** device of the tenant. The Live profile keeps `check_crl = yes` as a second check, so the fetch job stays in the Live profile too unless you decide the decision is enough.",
      },

      { type: "h", id: "segments", text: "Live: network segments" },
      {
        type: "p",
        text: "In the Live profile a tenant administrator describes the network in AXIAM. A **segment** is a node of a reserved `/network` subtree of the resource tree, with a VLAN, a placement rank and an envelope; because segments are resources, ordinary RBAC, the hierarchy cascade and [deny-override](#/docs/deny) apply to them unchanged. The tree has a fixed two-branch shape:",
      },
      {
        type: "code",
        code: "/network                        network_root      (one per tenant, created on first use)\n├── /network/zones              network_branch\n│   └── /network/zones/hq       network_site      site_key = \"hq\"\n│       ├── …/hq/corp           network_segment   kind=access, vlan 10, rank 10\n│       └── …/hq/iot            network_segment   kind=access, vlan 20, rank 20\n└── /network/quarantine         network_branch\n    └── /network/quarantine/hq  network_site      site_key = \"hq\"\n        └── …/hq/q              network_segment   kind=quarantine, vlan 999",
      },
      {
        type: "list",
        items: [
          "**A site is a key, not a location.** VLAN 20 at headquarters is not VLAN 20 at a branch, so `vlan_id` (1–4094) and `rank` are unique per site. A single-site tenant uses the site key `default`. Site keys and segment names match `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`.",
          "**`kind` is `access` or `quarantine`, fixed for the segment's life**, and decides the branch it lives under. There is no move: to move a segment, create the new one and delete the old.",
          "**The envelope is `filter_ids`** — at most 32 `Filter-Id` names the segment's reply profile may choose from — written under a different permission from the profile itself, so the two duties can sit with two people.",
          "**The generic resource routes refuse the reserved types.** A broad `resources:*` administrator cannot create a segment, move one out from under a deny, or delete the quarantine branch; the `network:` permission namespace is reserved too, so a tenant cannot mint a look-alike action.",
        ],
      },

      { type: "h", id: "profiles-dictionary", text: "Live: reply profiles and the closed dictionary" },
      {
        type: "p",
        text: "A segment has at most one **reply profile**: the attributes an Access-Accept carries for a device placed there. It is a **typed record, not an attribute list** — there is no field in which a writer names an attribute type — validated against a named, versioned dictionary, `axiam-radius-reply/1`. **The VLAN is not a profile field**: the three tunnel attributes are derived from the segment's `vlan_id`, so the only ways to put a device on VLAN 99 are to write the profile of the segment that owns VLAN 99, or to give a profiled segment VLAN 99, and both need `network:grant` on that segment.",
      },
      {
        type: "table",
        headers: ["Attribute", "#", "Source", "Allowed values"],
        rows: [
          ["Tunnel-Type", "64", "the segment", "`VLAN` (13), tag 0"],
          ["Tunnel-Medium-Type", "65", "the segment", "`802` (6), tag 0"],
          ["Tunnel-Private-Group-Id", "81", "the segment's `vlan_id`", "decimal `1`–`4094`, no sign or leading zero, no tag octet on the wire"],
          ["Session-Timeout", "27", "`session_timeout_secs`", "300 up to the tenant cap; never 0"],
          ["Termination-Action", "29", "`termination_action`", "`radius_request` (the default) or `default`"],
          ["Idle-Timeout", "28", "`idle_timeout_secs`", "60 up to `session_timeout_secs`; optional"],
          ["Filter-Id", "11", "`filter_id`", "one of the segment's `filter_ids`; optional"],
          ["Service-Type", "6", "`service_type`", "`framed_user` or absent; optional"],
        ],
      },
      {
        type: "p",
        text: "**Excluded on purpose:** every vendor-specific attribute (`Cisco-AVPair`, `Aruba-User-Role` and the like, whose meaning is the NAS's and unbounded), the administrative `Service-Type` values (they grant a login to the NAS itself and are refused with `400`), `Reply-Message`, `Class`, `Tunnel-Password`, the `MS-MPPE-*` keys and every protocol-owned attribute. A new attribute enters the dictionary only as a reviewed code change with its own type and bound; no API adds one. Request bodies are closed — an unknown member is a `400` naming it.",
      },
      {
        type: "p",
        text: "**The tenant cap.** `network.session_timeout_max_secs` (`GET`/`PUT /api/v1/network/policy`; default 3600, settable 300 to 86 400) bounds every profile's `Session-Timeout`, and with `Termination-Action = RADIUS-Request` it is the bound on how long a quarantine or a revocation waits for a connected device. Lowering it never rewrites a profile: every read, and every decision, returns the effective value `min(stored, cap)` with `session_timeout_clamped: true`. Raising it is allowed and audited. A stored profile that no longer validates — edited behind the API, say — makes its segment no candidate and is audited once per window; it is never rendered.",
      },

      { type: "h", id: "placement", text: "Live: how a device is placed, and quarantined" },
      {
        type: "p",
        text: "A device's service account holds `network:join` on the segments it may be placed on. For each authentication AXIAM resolves the certificate to its bound, `Active` service account in the caller's tenant, then:",
      },
      {
        type: "steps",
        steps: [
          {
            title: "Candidates",
            body: "The site's enabled segments on which the account's `network:join` check is **allow** — one batch check, deny-override in force — and whose profile re-validates against its dictionary, its segment's envelope and the current cap.",
          },
          {
            title: "The lowest-ranked access candidate wins",
            body: "`rank` is unique per site, so the choice is deterministic and decided when the segments were written, not by query order.",
          },
          {
            title: "Quarantine only when no access candidate remains",
            body: "A `kind = quarantine` candidate is used only then; deny-override makes that the case for a quarantined device, so quarantine needs no precedence rule of its own.",
          },
          {
            title: "No candidate is a refusal",
            body: "There is no fallback segment: authenticated but unplaced is an Access-Reject, never a default VLAN.",
          },
        ],
      },
      {
        type: "p",
        text: "**Quarantine is a deny.** A role carrying `network:join` with `effect: \"deny\"`, assigned to the device at `/network/zones`, beats every allow below it — so an administrator who can grant joins somewhere in `zones` cannot release the device by granting more. A baseline allow of `network:join` at `/network/quarantine/<site>`, assigned at enrolment, decides whether a quarantined device lands on the quarantine VLAN or is refused. A deny at the `/network` root is the \"off the network\" switch. Release is the removal of the deny, which widens access and so needs `network:grant` at the node; the quarantined subject can never release itself.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Device's assignments", "On /network/zones/hq/iot", "On /network/quarantine/hq/q", "Placed on"],
        rows: [
          ["allow at `zones/hq/iot`; baseline", "allow", "allow", "`iot`"],
          ["the above + deny at `/network/zones`", "deny", "allow", "`q` (quarantine)"],
          ["the above + a new allow at `zones/hq/corp`", "deny (a child allow does not undo an inherited deny)", "allow", "`q` — adding allows cannot release a quarantine"],
          ["deny at `/network/zones`, no baseline", "deny", "no grant", "refused"],
          ["deny at `/network`", "deny", "deny", "refused"],
        ],
      },

      { type: "h", id: "write-gate", text: "Live: who may change network policy" },
      {
        type: "p",
        text: "Placement is conferred by a pair — the account's joins and its certificate binding — so a write to either edge, or to what a segment gives, is a grant. Every such write passes one server-side gate, evaluated at write time, uncached, with deny-override and the writer's own subject scope. The permissions live in the reserved `network:` namespace:",
      },
      {
        type: "table",
        headers: ["Permission", "Held by", "Meaning"],
        rows: [
          ["network:join", "each device's service account", "may be placed on this segment (cascades from site and branch)"],
          ["network:read", "administrators", "read segments, profiles and the cap"],
          ["network:segments_write", "network administrators", "the tree and each segment's envelope; the cap, at the `/network` root only"],
          ["network:profiles_write", "network administrators", "create, replace or delete a segment's reply profile"],
          ["network:grant", "network administrators", "confer `network:join` on a node: write a profile, move a profiled segment's placement, or assign or unassign a role carrying a `network:` grant"],
          ["network:decide", "FreeRADIUS's service account", "ask for decisions for a site"],
        ],
      },
      {
        type: "list",
        items: [
          "**A profile write needs `network:profiles_write` and `network:grant` on the segment**, every value inside its envelope and the cap, and for a quarantine segment `network:grant` on `/network/quarantine/<site>` as well. A profile delete asks the same, because no profile means no candidate and every device placed there moves.",
          "**A segment replace that changes `vlan_id`, `rank` or `enabled` of a profiled segment, or a delete of one, also needs `network:grant`** — those are the fields that move every device placed there. A change of `filter_ids` alone needs `network:segments_write` only, and one that would strand the profile's `Filter-Id` is a `409` naming the profile.",
          "**You delegate only what you hold.** Assigning a role carrying an allow or a deny of `network:join` at a node needs `network:grant` there; assigning a meta permission needs every one conferred; binding a certificate to an account that already holds joins needs `network:grant` at every such node.",
          "**No subject widens its own placement (H6)**, whatever it holds: it cannot assign itself a join, release its own quarantine, or bind a certificate to itself.",
          "**Network roles are never global, never assigned to a group** (group membership is written by SCIM and directory sync, and each would become a network grant), and a role carrying a `network:` deny is never assigned with `inherit: false`.",
          "**Every write is conditional** on the `version` the caller read (a profile write also on the segment's `segment_version`); a stale one is `409` with `reason_code: stale_version`. Writes are metered per address by `AXIAM__RATE_LIMIT__NETWORK_ADMIN_PER_MIN` (default 30), each write operation in its own bucket.",
          "**Every write and every refusal leaves one audit row** with the values before and after; a refusal is a `403` naming the missing permission and node. A tenant can add a four-eyes rule through the reactor veto hooks `network.pre_segment_write` and `network.pre_profile_write`.",
        ],
      },
      {
        type: "note",
        text: "The seeded `super-admin` role holds `network:read` and the meta permissions (never `network:join`), so a tenant can bootstrap its first network administrator; the seeded `admin` role holds none. The management API is for people: every one of its twelve operations answers a service-account token `401`. The admin console's **Network access** page (`network:read`) manages segments, profiles and the cap.",
      },
      {
        type: "api",
        endpoints: [
          { method: "GET", path: "/api/v1/network/segments", summary: "List the tenant's segments (`site`, `search`, paging)." },
          { method: "POST", path: "/api/v1/network/segments", summary: "Create a segment: `kind`, `site_key`, `name`, `vlan_id`, `rank` (access only), `filter_ids`, `enabled`." },
          { method: "GET", path: "/api/v1/network/segments/{id}", summary: "Read one segment." },
          { method: "PUT", path: "/api/v1/network/segments/{id}", summary: "Replace its `vlan_id`, `filter_ids`, `rank` and `enabled`, conditional on `version`." },
          { method: "DELETE", path: "/api/v1/network/segments/{id}?version=", summary: "Delete it, and its profile with it." },
          { method: "GET", path: "/api/v1/network/profiles", summary: "List reply profiles, as the effective (clamped) values." },
          { method: "POST", path: "/api/v1/network/profiles", summary: "Create a segment's profile: `segment_id`, `segment_version`, `profile`." },
          { method: "GET", path: "/api/v1/network/profiles/{segment_id}", summary: "Read a segment's profile." },
          { method: "PUT", path: "/api/v1/network/profiles/{segment_id}", summary: "Replace it, conditional on `version` and `segment_version`." },
          { method: "DELETE", path: "/api/v1/network/profiles/{segment_id}?version=", summary: "Delete it; the segment stays and is no longer a candidate." },
          { method: "GET", path: "/api/v1/network/policy", summary: "Read the tenant's `Session-Timeout` cap." },
          { method: "PUT", path: "/api/v1/network/policy", summary: "Replace the cap (300–86 400 s), conditional on `version`." },
          { method: "POST", path: "/api/v1/network/decide", summary: "The placement decision FreeRADIUS asks for — mTLS and a certificate-bound service-account token only; not SDK surface." },
        ],
      },
      {
        type: "codegroup",
        caption: "A site with one access VLAN and a quarantine VLAN",
        tabs: [
          {
            label: "curl",
            code: "# The access segment, and its profile.\ncurl -X POST https://axiam.example.com/api/v1/network/segments \\\n  -H \"Authorization: Bearer $NETWORK_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"kind\":\"access\",\"site_key\":\"hq\",\"name\":\"iot\",\"vlan_id\":20,\"rank\":20,\"filter_ids\":[\"iot-acl\"]}'\n\ncurl -X POST https://axiam.example.com/api/v1/network/profiles \\\n  -H \"Authorization: Bearer $NETWORK_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"segment_id\":\"'$IOT'\",\"segment_version\":1,\n       \"profile\":{\"session_timeout_secs\":900,\"idle_timeout_secs\":600,\"filter_id\":\"iot-acl\",\"service_type\":\"framed_user\"}}'\n\n# The quarantine segment, and its profile.\ncurl -X POST https://axiam.example.com/api/v1/network/segments \\\n  -H \"Authorization: Bearer $NETWORK_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"kind\":\"quarantine\",\"site_key\":\"hq\",\"name\":\"q\",\"vlan_id\":999}'\n\ncurl -X POST https://axiam.example.com/api/v1/network/profiles \\\n  -H \"Authorization: Bearer $NETWORK_ADMIN_TOKEN\" -H 'Content-Type: application/json' \\\n  -d '{\"segment_id\":\"'$Q'\",\"segment_version\":1,\"profile\":{\"session_timeout_secs\":300}}'",
          },
        ],
      },

      { type: "h", id: "decide", text: "Live: the decision route" },
      {
        type: "p",
        text: "For every EAP-TLS authentication FreeRADIUS's `rlm_rest` posts `POST /api/v1/network/decide` and copies the answer into the Access-Accept. What AXIAM needs from the caller is deliberately narrow:",
      },
      {
        type: "list",
        items: [
          "**The caller is FreeRADIUS's own service account** — one per FreeRADIUS server — holding a `Service` certificate from the same signing CA, bound to it. It logs in with `POST /api/v1/auth/device` over mutual TLS, with no secret, and gets a 15-minute access token bound to that certificate (RFC 8705 `cnf.x5t#S256`); the recipe caches it for half its lifetime. A plain bearer token, a person's token or an OAuth2 client's is `401` before the body is read, and a revoked FreeRADIUS certificate stops at its next request.",
          "**Mutual TLS must end at AXIAM's own listener.** The organization CA is flagged as an mTLS trust anchor and the listener asks for client certificates. A proxy, ingress or sidecar that terminates TLS and forwards the client certificate in a header cannot stand in: the token AXIAM issues behind it is not bound, and the route refuses every unbound token, so every device would be refused. A layer-4 pass-through is fine.",
          "**`network:decide` on both nodes of each site** the server serves, `/network/zones/<site>` and `/network/quarantine/<site>`. A credential for one site answers nothing about another: the route is a `403`, audited.",
          "**The site key comes from FreeRADIUS's own client configuration** (each `client`'s `shortname`), never from the RADIUS packet, so a NAS cannot ask about another site.",
          "**The body is closed**: `{\"site\": …, \"fingerprint\": …}` (the SHA-256 of the certificate EAP-TLS verified) or `{\"site\": …, \"certificate\": …}` (its DER, base64). There is no place for a `Calling-Station-Id` or a `User-Name`.",
        ],
      },
      {
        type: "code",
        caption: "The two answers. Everything else — 401, 403, 429, 5xx, a timeout — is a refusal too.",
        code: "{\"allow\":false}\n\n{\"allow\":true,\"reply\":{\"dictionary\":\"axiam-radius-reply/1\",\"attributes\":[\n  {\"name\":\"Tunnel-Type\",\"number\":64,\"value\":13,\"tag\":0},\n  {\"name\":\"Tunnel-Medium-Type\",\"number\":65,\"value\":6,\"tag\":0},\n  {\"name\":\"Tunnel-Private-Group-Id\",\"number\":81,\"value\":\"20\"},\n  {\"name\":\"Session-Timeout\",\"number\":27,\"value\":900},\n  {\"name\":\"Termination-Action\",\"number\":29,\"value\":1},\n  {\"name\":\"Idle-Timeout\",\"number\":28,\"value\":600},\n  {\"name\":\"Filter-Id\",\"number\":11,\"value\":\"iot-acl\"},\n  {\"name\":\"Service-Type\",\"number\":6,\"value\":2}]}}",
      },
      {
        type: "list",
        items: [
          "**A refusal carries no reason**, whatever it was — an unknown, revoked, expired, unbound or other tenant's certificate, an inactive account, no candidate segment. The reason is in the audit row (`network_decision.allowed` / `.denied`, one per decision, with the fingerprint, the site and the internal reason — never the certificate's subject).",
          "**FreeRADIUS never copies an attribute because AXIAM named it.** The shipped `check-eap-tls` looks for each dictionary attribute by name, number and shape and sets it itself; anything else in the body (`Reply-Message`, `Class`, `Tunnel-Password`, a vendor attribute) is never read, and a missing or malformed one is a refusal. The end-to-end test sends eighteen malformed answers and checks that each is refused.",
          "**There is no fallback placement and no cached decision.** AXIAM unreachable or slower than the 4-second timeout is a refusal. FreeRADIUS starts without AXIAM and refuses every device until it is back.",
          "**Limits.** The route is metered per authenticated caller, `AXIAM__RATE_LIMIT__NETWORK_DECIDE_PER_MIN` (6 000 a minute by default — a hundred authentications a second, a site's power-restore storm), with a backstop of ten times that per address for tokens that do not authenticate. Over it is a `429`, which the recipe turns into a refusal and the NAS retries. A FreeRADIUS server per site, each with its own account, keeps one site's storm out of another's bucket.",
        ],
      },
      {
        type: "warn",
        text: "**Expose AXIAM's native listener to the FreeRADIUS servers only.** AXIAM has one listener and it serves every route. Reached without an appending proxy in front, nothing appends to `X-Forwarded-For`, so every per-address limiter — `/auth/login`'s, `/auth/device`'s, `/oauth2/token`'s — keys on whatever a caller writes there. Let a firewall or network policy admit only the FreeRADIUS servers to it, and keep the HTTP ingress, with its appending proxy, for every other client. Since 1.1.1, `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` names the proxies whose header is honoured; every other peer is keyed on its own address ([#711](https://github.com/ilpanich/axiam/issues/711)).",
      },

      { type: "h", id: "radsec", text: "RadSec, where the NAS allows" },
      {
        type: "p",
        text: "On RADIUS over UDP the EAP-TLS session keys (`MS-MPPE-Send-Key` and `Recv-Key`, which hold the Wi-Fi key) travel obfuscated with MD5 and the shared secret: anyone who captures the traffic and learns or guesses the secret recovers them. Where the NAS supports RADIUS over TLS (RadSec, RFC 6614), use it, with TLS 1.3 and client certificates required. Three cautions: the end-to-end test does not exercise it (`eapol_test` speaks UDP only), so the guide's block is a starting point; the CA that verifies NAS certificates must **not** be the device signing CA, or every device certificate would be accepted as a NAS; and `secret = radsec` is fixed by the RFC and protects nothing — TLS is the only protection there.",
      },

      { type: "h", id: "yours", text: "What stays yours" },
      {
        type: "list",
        items: [
          "Per NAS: firmware with the Blast-RADIUS fix, a strong per-NAS secret, RadSec where it is offered.",
          "FreeRADIUS's own certificate for the Live profile: issue it short-lived, renew and restart before it ends, revoke it in AXIAM if the host is compromised. Its key is a file readable by the `freerad` user alone, and the helper's `/var/run/axiam-live` must be a `tmpfs`.",
          "AXIAM's availability, in the Live profile: run it as the service the network depends on.",
          "The fetch job and its exit-status alert, and atomic changes to `ca.pem` followed by a restart.",
          "Sessions: `Session-Timeout` is the only bound on a session already admitted. Configure CoA on FreeRADIUS and the NAS if you need one ended rather than waited out.",
          "FreeRADIUS's logs (`-X` prints every body, fingerprints included): treat them as personal data. Run production with `freeradius -f -l stdout`.",
          "Moving the pinned FreeRADIUS image digest is a decision: re-run both end-to-end tests.",
        ],
      },

      { type: "h", id: "tested", text: "What the end-to-end tests prove" },
      {
        type: "p",
        text: "`crates/axiam-server/tests/radius_e2e.rs` (CI job `radius-e2e.yml`) drives AXIAM's real routes and the pinned FreeRADIUS image with `eapol_test`. The Static test admits a bound device with the expected VLAN octets on the wire; refuses another tenant's and another organization's device however much of its chain it presents; shows a revoked device still admitted while FreeRADIUS holds the old list, then refused once the new one is read; refuses forged and older lists through `fetch-crl.sh` itself; refuses an unbound device although the table holds a certificate named `DEFAULT`; and refuses TLS 1.2, EAP-MD5 and a request without `Message-Authenticator`. The Live test places a device from its segment's profile, caches the token, refuses an unbound certificate, refuses a revoked device at the next authentication while FreeRADIUS still holds the old list, moves a quarantined device from VLAN 20 to VLAN 999, refuses a wrong site key with a `403` and AXIAM unreachable, and copies no attribute outside the dictionary. Not covered: RadSec, supplicants other than `eapol_test`, a NAS that proxies or retransmits, more than one site, and performance.",
      },

      { type: "h", id: "threats", text: "In the threat model" },
      {
        type: "p",
        text: "The [tenth diagram of the threat model](#/security/diagram/9) is this surface: 31 threats, of which the native listener's are recorded *not applicable* because it is not built. For the recipe, `Message-Authenticator` ([T-449](#/security/diagram/9/T-449)), EAP-TLS and TLS 1.3 only (T-456), one tenant's signing CA as the only anchor ([T-459](#/security/diagram/9/T-459)) and nothing of FreeRADIUS vendored (T-454) are mitigated. The decision route and the network write gate are mitigated with their tests (T-457, T-461, T-463, T-464, [T-468](#/security/diagram/9/T-468), [T-478](#/security/diagram/9/T-478) … T-480, T-482, T-485, T-487). Open, and in the Security section's open risk register: the MD5-obfuscated keys on plain UDP ([T-450](#/security/diagram/9/T-450)), a connected session lasting until `Session-Timeout` ([T-462](#/security/diagram/9/T-462)), AXIAM's availability being the network's ([T-486](#/security/diagram/9/T-486)), and one Low residual of the write gate (T-481; T-483 and T-484 are mitigated since 1.1.1).",
      },
      {
        type: "links",
        links: [
          {
            label: "802.1X with an AXIAM-issued Device certificate — the normative guide",
            href: `${GH_BLOB}/docs/pki/freeradius.md`,
            note: "Every file of both profiles, the placement-table generator, the CRL fetch script's checks, the Live `rlm_rest` mapping and its helper, RadSec, and the test matrices.",
          },
          {
            label: "docker/radius/",
            href: `${GH_BLOB}/docker/radius/README.md`,
            note: "The FreeRADIUS configuration, `fetch-crl.sh`, and how to run the end-to-end tests locally.",
          },
          {
            label: "SDK contract §36 — the network namespace",
            href: `${GH_BLOB}/sdks/CONTRACT.md#36-network-segments-reply-profiles-and-the-radius-decision-contract-162`,
            note: "The twelve management operations every SDK implements, their shapes, conflict codes and errors, and why the decision route is not SDK surface.",
          },
          {
            label: "Reply-profile design note",
            href: `${GH_BLOB}/claude_dev/radius-reply-profile-design.md`,
            note: "Why the dictionary is closed, the write gate's rules H1 … H6, quarantine by deny-override, and the residuals.",
          },
          {
            label: "RADIUS / EAP-TLS spike — decision record",
            href: `${GH_BLOB}/claude_dev/radius-eap-tls-spike-2026-10-06.md`,
            note: "Why AXIAM has no native RADIUS front end, and the condition under which that would be reopened.",
          },
        ],
      },
      {
        type: "cards",
        cards: [
          {
            title: "PKI & certificates",
            body: "Signing CAs, Device and Service certificates, binding, the mTLS trust anchors and the revocation lists this recipe consumes.",
            to: "docs",
            doc: "pki",
          },
          {
            title: "Deny rules",
            body: "The deny-override rule a quarantine rests on, with its precedence table.",
            to: "docs",
            doc: "deny",
          },
          {
            title: "Reactors",
            body: "The veto hooks that put a four-eyes rule on segment and profile writes.",
            to: "docs",
            doc: "reactors",
          },
        ],
      },
    ],
  },

  {
    slug: "audit",
    section: "Operate",
    navLabel: "Audit logging",
    title: "Audit logging",
    intro:
      "An append-only record of every privileged action, signed in batches where a signing key is configured.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "appendonly", text: "Append-only by design" },
      {
        type: "p",
        text: "No AXIAM API edits or deletes an audit record. The server itself rewrites one only to pseudonymise an erased user, and removes rows only in the retention sweep and in the purge of a deleted tenant. The table also carries SurrealDB permissions, but they do not bind the root sign-in the server uses: whoever holds the datastore credential can change or remove records.",
      },
      {
        type: "p",
        text: "Ingestion runs asynchronously — through an in-process queue for AXIAM's own events, and over AMQP for events other services publish — so that writing an audit record never slows down the operation being audited, and never fails it. Every authentication, authorization decision and administrative mutation across every tenant flows through the same pipeline.",
      },
      { type: "h", id: "signing", text: "Signed batches" },
      {
        type: "p",
        text: `With a P-384 key in \`audit_signing_key_pem\`, the server signs the audit log every few minutes, in batches that are chained per tenant. \`just vault-seed\` makes the key; without Vault you set it yourself. A verification then names each row that was changed, deleted or inserted with database access. An erasure and the retention sweep are not reported as tampering. \`axiam-server verify-audit\` checks the whole datastore, and a notification rule for \`audit_signing_failed\` tells you when signing has stopped ([details](${GH_BLOB}/docs/deployment/README.md#signed-audit-log)).`,
      },
      {
        type: "p",
        text: "**What the signatures do not prove:** anything about rows of the last minutes or from before the key was set; that the newest batches are still there; who acted and from where, because an erasure may change that; or anything against somebody who holds the signing key as well as the datastore.",
      },
      {
        type: "list",
        items: [
          "Keep a copy of the public key outside AXIAM, and of the log lines `audit batch signed`, which show when the newest batches were removed.",
          "Run `axiam-server verify-audit` on a schedule and alert on exit code 3.",
          "Ship the audit log (`GET /api/v1/audit-logs`) to a write-once store.",
        ],
      },
      { type: "h", id: "reading", text: "Reading it" },
      {
        type: "api",
        endpoints: [
          { method: "GET", path: "/api/v1/audit-logs", summary: "Query the tenant's audit trail." },
          { method: "GET", path: "/api/v1/audit-logs/system", summary: "System-level audit events of the caller's organization." },
          { method: "GET", path: "/api/v1/audit-logs/verify", summary: "Compare the tenant's audit trail with its signatures." },
          { method: "GET", path: "/api/v1/audit-logs/system/verify", summary: "The same for the organization's system-level events." },
        ],
      },
      {
        type: "note",
        text: "Reading audit logs is itself permission-guarded (`audit_logs:*`) and itself audited. An investigator's access to the trail is part of the trail.",
      },
      {
        type: "p",
        text: `An entry is in the log of the tenant the request was about. What an organization administrator does in a tenant is in that tenant's log and raises that tenant's notification rules; \`metadata.actor_tenant_id\` says where the administrator lives. Requests about its own account or the organization stay in the organization tenant's log ([details](${GH_BLOB}/docs/admin/organization-scope.md#what-an-organization-principals-own-account-does)).`,
      },
      {
        type: "p",
        text: `Notification rules are decided on the route the server matched: a refused credential at a sign-in route is \`login_failure\` (gRPC \`ValidateCredentials\` too), every role grant or group membership, over REST or SCIM, is \`role_assigned\`, and user and MFA factor changes raise their events ([which acts raise what](${GH_BLOB}/docs/admin/README.md#which-acts-raise-a-notification)).`,
      },
      {
        type: "p",
        text: `The system log is read per organization, by an organization-level principal only: it returns the entries whose recorded organization is the caller's, and an entry whose organization the server could not resolve — every entry written before that rule existed among them — is returned to nobody. Which entries record which organization is in the [admin guide](${GH_BLOB}/docs/admin/README.md#who-reads-the-system-audit-log).`,
      },
      { type: "h", id: "gdpr", text: "Audit and the right to erasure" },
      {
        type: "p",
        text: "An append-only log and a legal obligation to erase data are in obvious tension. AXIAM resolves it by **pseudonymising** the actor identity rather than deleting records: on erasure, the identity is replaced by an HMAC-SHA256 pseudonym derived under `AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER`. The trail's integrity survives; the link to a natural person does not.",
      },
      {
        type: "warn",
        text: "Changing `AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER` breaks the linkage between existing pseudonyms and new ones — the same person will appear as two different actors either side of the change. Treat it as permanent.",
      },
      { type: "h", id: "tenant-deletion", text: "Deleting a tenant" },
      {
        type: "p",
        text: "Deleting a tenant erases it, in two steps. **In the request** — which still requires a fresh export of the tenant's audit trail and still answers `204` — the tenant's sessions, OAuth2 refresh tokens, certificates and signing CAs are revoked and the tenant is marked deleted, so from that moment it is gone from every read, sign-in, token issuance and refresh, and its users' access tokens fail the per-request session check. **On the cleanup interval** (5 minutes by default) the `tenant_purge` sweep removes every row of every tenant-scoped table — accounts and credentials, sessions and grants, clients, configuration and the secrets it holds for other systems, roles, groups, consents and the audit entries the export holds (those written after it wait for the audit retention window) — in the order a GDPR user erasure uses, then the tenant record — keeping only a revoked certificate or CA, which its issuer's revocation list must keep naming, until eight days after it expires (the list's longest interval plus a day for clock skew) — and writes `tenants.purged` to the system audit log beside `tenants.deleted`, which stays.",
      },
      {
        type: "note",
        text: `A deleted tenant's slug stays taken (\`409\`) until the purge has run. After an upgrade from a version that removed only the tenant record, the sweep also purges the rows such deletions left behind — their audit entries excepted, which the retention window governs — on its first run and daily after. The step-by-step is in the [admin guide](${GH_BLOB}/docs/admin/README.md#what-the-deletion-does-and-when-the-data-is-gone).`,
      },
      { type: "h", id: "retention", text: "Retention" },
      {
        type: "p",
        text: "Retention is **bounded by default**: a background sweep prunes audit records older than 730 days. That default is deliberately longer than most compliance regimes ask of an access-control trail, because the failure modes are asymmetric — keeping records too long is a storage cost and a data-minimisation argument, while discarding them too early destroys the evidence an investigation runs on, irreversibly and silently.",
      },
      {
        type: "p",
        text: "Set `AXIAM__AUDIT_RETENTION_DAYS` to match your own lawful basis, or `0` to disable pruning entirely and keep the previous unbounded-growth behaviour. Either state is logged at startup, so the window a deployment is actually running is visible rather than assumed. Sizing the database for the volume your obligation requires, and archiving to cold storage, is still yours — pruning is a floor on growth, not an archive.",
      },
      {
        type: "note",
        text: "The sweep deletes through the audit table's **only** deletion path, which is deployment-wide and reachable from no HTTP handler. That is what keeps \"prune old records\" from becoming \"delete the evidence\": there is no request an administrator — or an attacker holding an administrator's credential — can make that removes audit rows.",
      },
      { type: "h", id: "minimisation", text: "Collection minimisation" },
      {
        type: "p",
        text: "Retention bounds **how long** records are kept. `AXIAM__AUDIT__MINIMISE` (default `false`) bounds **what is collected** in the first place — the side that was previously not configurable at all, and the only side an append-only table lets you decide. With it on, two fields are reduced immediately before the append, because after it there is no second chance by construction:",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Field", "Becomes", "Kept for"],
        rows: [
          ["`ip_address`", "the `/24` (IPv4) or `/48` (IPv6) prefix — `203.0.113.42` becomes `203.0.113.0/24`", "seeing a pattern, correlating a burst, answering *was this the office*"],
          ["`metadata.user_agent`, where a producer sets one", "a coarse family — `Firefox`, `Chrome`, `curl`, `other`", "the part an investigation reads"],
        ],
      },
      {
        type: "list",
        items: [
          "**An address that does not parse is dropped**, not written through: a value that cannot be parsed cannot be shown to have been minimised, and passing it would be a silent hole in the control. A `host:port` string is handled, so the common `realip_remote_addr` shape does not lose a field for no reason, and a v4-mapped v6 address is minimised as the v4 address it is.",
          "**The structured metadata producers write is deliberately untouched** — the client and disposition on a refresh-token replay, the names of released claims, the provider and external subject on a JIT provision. Dropping it would weaken three controls to narrow one, and none of it is request metadata. The request-audit middleware itself records only `http_status` and `authenticated`, pinned by a test rather than left to habit.",
          "**Erasure and export are unaffected.** The Art. 17 scrub clears `ip_address` outright, so a truncated value is erased by exactly the same statement as a whole one, and the Art. 15 export never reads the address — a data subject's inventory is identical either way.",
          "**Deployment-wide, and deliberately not per tenant.** Audit is an accountability control the deployment relies on *including against a tenant administrator*; a per-tenant switch would let a tenant weaken the evidence used to investigate that tenant.",
        ],
      },
      {
        type: "note",
        text: "Off by default, because turning it on reduces forensic precision and that is a lawful-basis judgement to make deliberately rather than inherit. **Both states are logged at startup**, exactly as retention is: an operator opening an incident needs to know, before they start reading rows, whether the addresses in them are whole.",
      },
    ],
  },

  {
    slug: "observability",
    section: "Operate",
    navLabel: "Health & observability",
    title: "Health & observability",
    intro:
      "Probes, structured logs, telemetry hooks and the audit trail — what AXIAM tells you about itself, and what it deliberately does not.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "probes", text: "Probes" },
      {
        type: "api",
        endpoints: [
          { method: "GET", path: "/health", summary: "Liveness. Always 200 while the process is up.", public: true },
          { method: "GET", path: "/ready", summary: "Readiness. 200 only when SurrealDB answers; 503 otherwise.", public: true },
        ],
      },
      {
        type: "p",
        text: "Wire these to the right probes and the difference matters operationally: a database blip should remove a replica from the load-balancer rotation, not restart it. Pointing liveness at `/ready` converts a transient dependency failure into a restart loop that makes the outage worse.",
      },
      {
        type: "note",
        text: "These three endpoints sit at the **server root**, not under `/api`, so a path-routing edge does not publish them — reach them from the internal network, which is where a probe and a monitoring scrape belong. Publishing them takes an explicit route the shipped configurations deliberately do not add. See [Docker & Kubernetes](#/docs/deploy#tls).",
      },
      { type: "h", id: "jobs", text: "Scheduled-job liveness" },
      {
        type: "p",
        text: "A background sweep that stops running is invisible. Nothing errors and nothing returns a 500 — the work simply stops happening, and for the two jobs where that matters most, GDPR erasure and certificate expiry, the first symptom can be a regulator's question months later. A failure was always logged, but a log line nobody greps for is not a control.",
      },
      {
        type: "api",
        endpoints: [
          {
            method: "GET",
            path: "/health/jobs",
            summary: "Last-known outcome of every registered sweep. Always 200.",
          },
        ],
      },
      {
        type: "code",
        caption: "a degraded response",
        code: '{\n  "status": "degraded",\n  "jobs": [\n    {\n      "name": "gdpr_purge",\n      "last_success_at": "2026-08-21T02:00:04Z",\n      "last_failure_at": "2026-08-23T02:00:01Z",\n      "last_error": "database_error",\n      "consecutive_failures": 3,\n      "stalled": true\n    },\n    {\n      "name": "audit_retention",\n      "last_success_at": "2026-08-23T02:00:07Z",\n      "last_failure_at": null,\n      "last_error": null,\n      "consecutive_failures": 0,\n      "stalled": false\n    }\n  ]\n}',
      },
      {
        type: "p",
        text: "Thirty-seven sweeps are registered, and a thirty-eighth when the revocation feed is enabled: `saml_assertion_replay`, `federation_login_state`, `sso_handoff_code`, `saml_authn_request`, `saml_sp_session`, `saml_logout_run`, `directory_sync`, `scim_reconcile`, `ssf_event_buffer`, `ssf_step_up`, `oauth2_login_hop` (the ten-minute record of a login hop that `prompt=login`, `prompt=consent`, `prompt=select_account` or `max_age=0` asked for), `webhook_previous_secret` (webhook secrets that were replaced, removed once their grace window has ended), `federation_link_step_up` and `federation_link_offer` (expired proofs and offers of provider linking), `password_reset_token`, `email_verification_token` and `email_change_notice` (used and expired mailed tokens and notices), `session_sweep` (expired sessions), `gdpr_export_retention` (export jobs that are over), `erased_consent_client_data` (address and user agent on the consents of erased accounts), `organization_delete_mark` (marks a crashed organization delete left), `ciba_request`, `oauth2_refresh_token` (refresh-token rows past their expiry plus the replay-detection retention), `rate_limit_bucket` (the shared rate-limit table: buckets no limiter can still read, those untouched for twenty-one minutes — twice the longest window in use, ten minutes, plus a minute of clock margin), `amqp_nonce_replay`, `federation_id_token_replay` (the native sign-in replay record: provider ID tokens already consumed, removed once past their `exp` plus two minutes, twice the clock leeway), `external_token_exchange_replay` (the external token exchange's record of spent subject tokens, for providers with `single_use` on, removed after the same time), `gdpr_purge`, `gdpr_export`, `audit_retention`, `dcr_unused_clients`, `cimd_unused_clients`, `dcr_registration_tokens`, `tenant_purge`, `certificate_retention` (which deletes the certificate rows of a live tenant more than eight days past their `notAfter`, once no revocation list names them), `vault_revocation` (which forwards to Vault the revocations of leaves of a `vault_pki` CA, and of tenant signing CAs its root signed, that Vault has not yet accepted, backing a refused one off from a minute to six hours; a pass fails when a revocation Vault refused has been refused fewer than twelve times, and not for a row waiting out its backoff or one already refused twelve times) and `vault_revocation_failing` (unhealthy while a revocation has been refused twelve times, about a day); `revocation_feed`, the prune of the revocation feed, is the optional one. Each appears in the snapshot from startup, before its first run — so a job that has never once succeeded is visible as such rather than simply absent.",
      },
      {
        type: "table",
        headers: ["Field", "What it tells you"],
        rows: [
          ["`stalled`", "The job has missed three consecutive expected runs. **This is the field to alert on.**"],
          ["`consecutive_failures`", "Failures since the last success; reset to zero on success."],
          ["`last_error`", "A fixed category for the last failure (`database_error`, `certificate_error`, `crypto_error`, `email_error`, `webhook_error`, `service_unavailable`, `internal_error`, or, for the directory sweep, one of its own tags such as `directory_unavailable`) and never the error text: this endpoint is unauthenticated. The details are in the server log, for whoever is now looking at this wondering what broke."],
          ["`last_success_at`", "When it last completed cleanly. `null` means never."],
        ],
      },
      {
        type: "p",
        text: "The same response carries `request_audit`, the count of request-audit rows this process lost since it started: `dropped` (the worker's 4 096-row queue was full when the request ended) and `failed` (the datastore refused the append), with `dead_lettered`, `not_recoverable`, `dead_letter_configured`, `dead_letter_full`, `last_loss_at` and `recent_loss`, and, apart from them, `outbound_abandoned_dropped`: in the minimal profile, the `<kind>.delivery_abandoned` rows of refused outbound enqueues that the audit queue shed because it was down to the quarter it keeps for request rows (they are not request rows, are not dead-lettered and do not turn `status` to `degraded`). `anonymous_dropped` counts, likewise apart, the anonymous `401` and `404` rows that record no decision: they have a queue of their own so that a flood of them costs no other row, and one that is dropped is neither dead-lettered nor a reason for `degraded`. A loss in the last fifteen minutes turns `status` to `degraded`; it clears itself once rows are being recorded again. A dead-letter file at its budget (`dead_letter_full`) is `degraded` too, until it is replayed and moved with the server stopped. When `AXIAM__GDPR_AUDIT_DLQ_FILE` is set the lost rows are appended to that file, in the form used for the GDPR records, and replayed by hand; when it is not, they are counted and logged only. An orderly stop drains the queue; a killed process can still lose the rows it held. The server logs the totals on the `axiam.audit.loss` target, at most once a minute.",
      },
      {
        type: "note",
        text: "`stalled` is computed server-side rather than left to the caller, because the sweep interval is configuration a dashboard does not have — and \"how long is too long\" is not a judgement worth re-deriving from timestamps in three places. The threshold is three missed intervals rather than one: a sweep that overruns, or a tick skipped under load, is normal and must not page anyone.",
      },
      {
        type: "warn",
        text: "The endpoint returns **200 even when degraded**, and that is deliberate. It is not a readiness gate: a stuck cleanup sweep is an operational problem, not a reason to pull a healthy server out of the load balancer and send its traffic to replicas running the same stuck code. Alert on `status` being `degraded`, or on a specific job's `stalled` — never wire this to a liveness probe.",
      },
      { type: "h", id: "ratelimit-signal", text: "Is the rate limiter keying on the right address?" },
      {
        type: "p",
        text: "A `TRUSTED_HOPS` that does not match your topology collapses every client into one rate-limit bucket, including on `/auth/login`. That used to be invisible. Two signals now make it checkable: at startup the server states the hop count it is using, the rule behind it and the number of proxies that implies; and when a header is present but discarded it logs one `WARN` — once per process, so it cannot flood — and increments `axiam_rate_limit_xff_discarded_total{protocol=\"rest\"|\"grpc\"}`.",
      },
      {
        type: "warn",
        text: "**Alert on the ratio, not the raw counter.** A non-zero value is not automatically a fault: a client sending its own `X-Forwarded-For` to a server that correctly ignores it lands here too. It **is** a fault when the counter tracks total request volume, because that means the header is discarded on every request and the whole deployment shares one bucket. The rule is proxies **minus one** — see [Deriving `TRUSTED_HOPS`](#/docs/deploy#trusted-hops).",
      },
      { type: "h", id: "logs", text: "Logs" },
      {
        type: "p",
        text: "`RUST_LOG` sets verbosity and filtering. Keep it narrow in production — `info` is the intended level, and raising it exposes internal module structure without telling you much you can act on.",
      },
      {
        type: "warn",
        text: "Two things are never in a log line, by construction: **plaintext credentials** and **token strings**. SDKs wrap secrets in redacting types, and error messages are explicitly forbidden from carrying tokens in messages, context fields or stack traces. If you find either in a log, that is a security bug worth reporting.",
      },
      {
        type: "p",
        text: "The rate limiter emits observability lines of its own — including whether the shared cross-replica counter is reachable — which is the signal to watch when limits appear not to be applying as configured.",
      },
      { type: "h", id: "telemetry", text: "Client-side telemetry hooks" },
      {
        type: "p",
        text: "Every SDK exposes telemetry hooks so a client can record request latency, retries, refresh attempts and authorization decisions into whatever tracing system it already uses. This is where per-request visibility lives — the hooks are in the client, where the span you want to attach to already exists.",
      },
      { type: "h", id: "metrics", text: "On metrics" },
      {
        type: "note",
        text: "AXIAM does not currently expose a Prometheus-style `/metrics` endpoint. Today the sources of operational truth are the probes, the structured logs, the audit trail and client-side telemetry. If you need scrape-based metrics now, derive them from log ingestion rather than expecting an endpoint that is not there.",
      },
      { type: "h", id: "audit-as-obs", text: "The audit trail is observability too" },
      {
        type: "p",
        text: "For questions about *who did what*, the audit log is the authoritative source and is queryable through the API — it is not merely a compliance artefact. Authorization decisions carry their reason (`no_grant` versus `denied_by_rule`), which is usually the fastest way to answer \"why was this refused?\" without reconstructing the role model by hand.",
      },
      { type: "h", id: "capacity", text: "Capacity signals" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Usually means"],
        rows: [
          [
            "503s on login under load",
            "The Argon2id concurrency semaphore is shedding. Raise `AXIAM__AUTH__MAX_CONCURRENT_HASHES` only if you have the memory — each permit holds a ~19 MiB arena.",
          ],
          [
            "429s from machine clients that share an egress IP",
            "Per-IP buckets colliding behind NAT. This is the `gateway` rate-limit profile's exact use case.",
          ],
          [
            "Authorization checks slow before anything else does",
            "Database CPU. Those paths scale with it — measured 75–79% from a second pair of DB cores — while token issuance does not.",
          ],
          [
            "`/ready` flapping",
            "SurrealDB connectivity, not the server. Check the database before restarting replicas.",
          ],
        ],
      },
      {
        type: "cards",
        cards: [
          {
            title: "The audit trail →",
            body: "Append-only, signed, and the first place to look when a decision needs explaining.",
            to: "docs",
            doc: "audit",
          },
          {
            title: "Troubleshooting →",
            body: "Symptom-first, for when a probe is telling you something and you cannot tell what.",
            to: "docs",
            doc: "troubleshooting",
          },
        ],
      },
    ],
  },

  {
    slug: "hardening",
    section: "Operate",
    navLabel: "Production hardening",
    title: "Production hardening checklist",
    intro:
      "Work through this before a deployment carries real identity traffic. Every item is something AXIAM leaves to you on purpose, because it cannot be decided from inside the process.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      {
        type: "p",
        text: "Each row is one check, the setting or action it turns on, and what goes wrong if you skip it. The last column is the point: an item whose consequence you cannot state is an item nobody will prioritise.",
      },
      { type: "h", id: "secrets", text: "Secrets" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Check", "Setting or action", "If you skip it"],
        rows: [
          [
            "Secrets come from a manager, not the environment",
            "`AXIAM__AUTH__SECRET_PROVIDER` = `vault` or `file`",
            "`env` is a development default. Key material ends up in a process listing, a compose file and a CI log.",
          ],
          [
            "The datastore and broker credentials come from the provider too",
            "Put `db_username`, `db_password` and `amqp_url` in the provider; leave `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL` blank",
            "Since `1.0.0-beta14` these are the last credentials that needed to be in the container spec — leaving them there keeps a datastore password in a pod spec, a crash dump and an orchestrator API, for a deployment that believed Vault held everything. A non-`env` provider that still receives one from the environment warns at boot.",
          ],
          [
            "OPAQUE setup key is backed up",
            "Back up `opaque_setup_key`",
            "Losing it is a forced password reset for every user in every tenant. There is no recovery path.",
          ],
          [
            "JWT key pair is backed up and actually a pair",
            "Back up `jwt_private_key_pem`; verify the public key matches",
            "A mismatch presents as a confusing outage — tokens are minted and then rejected — rather than as a clear error.",
          ],
          [
            "Vault auto-unseal is configured before go-live",
            "Vault auto-unseal — `just vault-status` names the seal type",
            "Any restart leaves AXIAM unable to start until enough keyholders are woken up. AXIAM cannot configure this for you (every Vault OSS seal needs a cloud KMS or a second Vault), but `vault-status` now reports Shamir plainly rather than letting a deployment believe it has auto-unseal.",
          ],
          [
            "Vault trust anchor is set if it uses a private CA",
            "`AXIAM__AUTH__VAULT_CA_CERT_PATH`",
            "rustls does not trust an internal PKI, and the server dies at startup with a bare transport error that names nothing.",
          ],
          [
            "Unseal shares are distributed and the root token revoked",
            "Split shares across people; revoke root after seeding",
            "One person holding every share is the failure mode the threshold exists to prevent.",
          ],
          [
            "No key material in git, images, manifests or CI variables",
            "Audit history, not just the working tree",
            "A rotated secret that is still in git history is still a leaked secret.",
          ],
        ],
      },
      { type: "h", id: "network", text: "Network & TLS" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Check", "Setting or action", "If you skip it"],
        rows: [
          [
            "TLS 1.3 on every external listener",
            "Terminate at the ingress, or `AXIAM__SERVER__TLS__ENABLED` in-process",
            "The default binds plaintext and assumes something in front of it terminates TLS. If nothing does, nothing warns you.",
          ],
          [
            "gRPC is loopback by default, and published only through the edge",
            "Keep 50051 off the Ingress unless you publish it as an allowlist on 443; since `1.0.0-beta17` the listener can also verify client certificates — `AXIAM__GRPC_TLS_CLIENT_AUTH`, `off` by default, `optional` or `required` with `AXIAM__GRPC_TLS_CLIENT_CA_PATH`",
            "A port forwarded straight at the listener lets a client key its own rate-limit bucket — see [Publishing gRPC](#grpc) below. The shipped manifests keep it on the ClusterIP service only. Under `off`, a certificate-bound device token is refused on gRPC, because there is no certificate to match it against; `required` refuses the handshake before any RPC runs. The certificate is a gate, not an identity: every call still needs a token.",
          ],
          [
            "Health endpoints are not routed at the edge",
            "Leave `/health`, `/ready` and `/health/jobs` off the public path map",
            "They sit at the server root rather than under `/api`, so publishing them takes an explicit route. Probes reach them on the internal network instead.",
          ],
          [
            "Forwarded headers are stripped at the edge",
            "Strip `X-Forwarded-For` and `X-Client-Certificate` at the proxy, and at the firewall on any route that reaches the server without one",
            "The shipped edge configurations strip both. `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` stays off unless a proxy **you run** performs the mTLS handshake: a certificate is public data, so a header cannot prove possession of the key.",
          ],
          [
            "AMQP uses amqps://",
            "`AXIAM__AMQP__URL`",
            "Nothing — this one cannot be skipped. Any other scheme is refused at startup, so a mistake here is a visible configuration error rather than a silent downgrade.",
          ],
          [
            "CORS names your actual admin origins",
            "`AXIAM__SERVER__CORS_ALLOWED_ORIGINS`",
            "Origins separated by commas. Empty disables cross-origin requests, which is the safe default — so the risk is over-broadening it, not forgetting it. A listed `https` origin gets credentialed access to its users' sessions.",
          ],
          [
            "Proxy hop count is accurate — and check the counter says so",
            "`AXIAM__RATE_LIMIT__TRUSTED_HOPS`; alert on `axiam_rate_limit_xff_discarded_total` tracking request volume",
            "Every client shares one apparent address, per-IP limits become meaningless, and one abusive caller throttles everybody. It is the number of proxies in front of the server **minus one** — a proxy appends the address it received from, so the nearest one is the socket peer and never appears in the header. One proxy means `0`, the default.",
          ],
        ],
      },
      { type: "h", id: "mtls-topology", text: "The mTLS listener, and a two-listener topology" },
      {
        type: "list",
        items: [
          "`AXIAM__SERVER__TLS__CLIENT_AUTH=optional_self_signed` **exists, and is opt-in.** Under the other three values — `off`, `optional`, `required` — every byte of listener behaviour is unchanged. It admits a certificate that chains to nothing, which the OAuth2 `self_signed_tls_client_auth` client method needs, and the trust level a certificate earned travels with it: device authentication and `tls_client_auth` both refuse a self-asserted one.",
          "**A separate mTLS host is the documented shape**, not a workaround. A TLS listener decides whether to request a client certificate during the handshake, before it has seen any HTTP, so *ask on* `/oauth2/token` *but not on* `/oauth2/authorize` is not something one listener can do. Run the front channel on the issuer and the back channel on an mTLS listener, and publish the second with `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL` — it appears as RFC 8705 §5 `mtls_endpoint_aliases`, which every AXIAM SDK prefers on an mTLS call and never synthesises for the front channel.",
          "**Audit what your ingress logs before registering a client for** `client_secret_basic`. AXIAM keeps the `Authorization` header out of its own logs and its SDKs never send one, but a proxy in front of it may log headers by default. See [FAPI 2.0 & mTLS](#/docs/fapi2).",
        ],
      },
      {
        type: "note",
        text: "A single-listener deployment running `client_auth = optional` serves both populations on the conventional endpoints and correctly publishes **no** aliases. Leave `OAUTH2_MTLS_BASE_URL` unset there: an absent member means *no separate host*, not *unsupported*.",
      },
      { type: "h", id: "grpc", text: "Publishing gRPC outside the mesh" },
      {
        type: "p",
        text: "The listener binds loopback in Compose and ClusterIP in Kubernetes, and that is now a **default rather than a prohibition**: every service on it is built behind the authenticating interceptor, derives its tenant and subject from verified claims rather than the request body, accrues lockout where it checks credentials, and registers no reflection and no health service, so it cannot be enumerated. What is left is an authenticated API with the same posture as REST.",
      },
      {
        type: "warn",
        text: "**Publish it through the edge on 443, path-matched, as an allowlist of services — or not at all. Never as a bare port-forward.** The gRPC rate-limit key mirrors the REST one: it reads `X-Forwarded-For` and falls back to the verified connection peer, which is sound only because a proxy appends the real peer to the right of whatever the client sent. Remove the proxy and the premise goes with it — a client that writes its own header mints a fresh bucket per call, and no value of `TRUSTED_HOPS` repairs it. Publishing through the same edge keeps the hop count one on both protocols, which matters because REST and gRPC read the same `TRUSTED_HOPS` variable and cannot be given different values.",
      },
      {
        type: "list",
        items: [
          "**Name the services you publish.** The edge publishes a path allowlist, so the service that verifies passwords and the reactor administration service stay unpublished unless an operator adds them.",
          "**Set** `AXIAM__GRPC__STRICT_REVOCATION=true` **for a public listener.** It defaults off, and with it off a revoked session keeps passing gRPC for up to the access token's lifetime. Pay for the extra lookup with the session-validation cache.",
          "**Point the gRPC TLS paths at the same leaf the REST listener uses.** There is no second certificate and there must not be: the listener terminates its own TLS and shares the REST listener's reloadable resolver, so one `SIGHUP` — or the hourly poll — renews both, and it pins TLS 1.3 exclusively. A deploy hook that restarts the container for the gRPC leaf is now redundant; deleting it saves the downtime.",
          "**Buckets are per source IP**, and gRPC has no client identity at the layer that keys them. That is unchanged from the in-mesh case but newly visible behind NAT — size with `AXIAM__GRPC__GRPC_*_PER_SEC` or the `gateway` profile.",
        ],
      },
      { type: "h", id: "identity", text: "Identity" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Check", "Setting or action", "If you skip it"],
        rows: [
          [
            "MFA enforced on administrative accounts",
            "Tenant MFA policy; prefer passkeys over TOTP where browsers allow",
            "The accounts that can grant every other permission are protected by a password alone.",
          ],
          [
            "A second super-admin exists",
            "Create one deliberately",
            "Bootstrap cannot be run again to rescue you from losing the first.",
          ],
          [
            "Bootstrap email restriction unset after bootstrap",
            "Unset `AXIAM_BOOTSTRAP_ADMIN_EMAIL`",
            "It is inert afterwards (the consumed setup token refuses every later call), so this is hygiene rather than exposure — leaving it implies a live restriction that is not there.",
          ],
          [
            "Password policy is set on the organization baseline",
            "`hibp_check_enabled`, plus a sensible `min_length`",
            "Known-breached passwords are accepted, and the strongest hash in the world does not help against a password already in a wordlist.",
          ],
          [
            "Seeded roles reviewed",
            "Audit who holds `super-admin`",
            "`super-admin` should have very few holders. Most administrators want `admin`; most humans want neither.",
          ],
          [
            "Machine access uses bound certificates",
            "Service accounts with certificates over shared secrets",
            "A shared secret is copyable, does not expire on its own, and leaves no evidence of which copy was used.",
          ],
          [
            "SCIM provisioning tokens treated as admin credentials",
            "Rotate and store like an admin password",
            "`scim:provision` can set any user's password in the tenant, including an administrator's. See [SCIM provisioning](#/docs/scim).",
          ],
        ],
      },
      { type: "h", id: "limits", text: "Rate limits & capacity" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Check", "Setting or action", "If you skip it"],
        rows: [
          [
            "Rate-limit posture matches the topology",
            "`AXIAM__RATE_LIMIT__PROFILE` — `internet`, `gateway` or `mesh`",
            "A NAT-fronted fleet throttles itself on per-IP buckets; a public deployment on mesh ceilings has effectively none.",
          ],
          [
            "Bucket key left at ip unless the edge authenticates",
            "`AXIAM__RATE_LIMIT__KEY`",
            "`client_id` is minted by the caller, which makes it a fairness control and not an abuse control.",
          ],
          [
            "The device mTLS login is sized for the fleet",
            "`AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN` — default `60` per IP; machine family, so `AXIAM__RATE_LIMIT__PROFILE` scales it",
            "Before `1.0.0-beta17` `POST /api/v1/auth/device` had no limiter at all, although a TLS handshake bearing a client certificate is the most expensive thing an unauthenticated caller can ask of the server. A device re-authenticates once per access-token lifetime, so sixty a minute holds nine hundred devices on one address; a fleet behind a single NAT should reach for the profile, which scales it to 300 (`gateway`) or 3 000 (`mesh`).",
          ],
          [
            "Capacity sized against the right bottleneck",
            "Database CPU for check-heavy traffic; limits for token-heavy traffic",
            "Tuning the wrong one moves no numbers and costs a maintenance window.",
          ],
          [
            "Caches measured, not assumed",
            "Enable, then read the logged hit rate",
            "The decision cache is transformative on gRPC checks and marginal on REST ones, because REST carries a session lookup gRPC does not.",
          ],
        ],
      },
      { type: "h", id: "storage-engine", text: "Run SurrealDB on a persistent storage engine" },
      {
        type: "p",
        text: "Use `surrealkv:` or `rocksdb:` — never `memory:`. This is a **correctness** requirement, not a durability preference, and it is the one item on this page a reader is most likely to skip because it looks like one.",
      },
      {
        type: "p",
        text: "AXIAM has three single-use credentials — UMA permission tickets, RFC 8628 device grants and RFC 9126 PAR `request_uri`s — and each is redeemed by a guarded `UPDATE` inside an explicit transaction, so a second concurrent redemption is a write-write conflict the engine must abort. Measured with `tools/surreal-race-probe`, `surrealkv` and `rocksdb` abort every one; the in-memory engine arbitrates at the same rate and then silently misses, admitting two winners in roughly 1% of contended rounds. A double redemption there yields two RPTs from one authorization decision, two token sets from one user approval, or a replayable authorization request.",
      },
      {
        type: "warn",
        text: "**The server cannot verify this for you.** SurrealDB exposes no datastore identity over the wire, so `axiam-server` logs a startup `WARN` that the engine could not be attested and the requirement lands on you. The shipped compose files and the Kubernetes StatefulSet already pin `surrealkv:`. A per-attempt redemption nonce, read back after the transaction commits, is a second layer that catches a missed conflict — so this is defence in depth rather than a single point of failure, but do not spend the second layer to save the first.",
      },
      { type: "h", id: "optins", text: "Two opt-ins to consider before go-live" },
      {
        type: "p",
        text: "Neither of these is a default, and neither is a check you pass or fail — each is a decision with a cost on both sides, worth taking deliberately rather than inheriting.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Opt-in", "Turn it on when", "What it costs"],
        rows: [
          [
            "The session revocation feed (`AXIAM__AUTH__REVOCATION_FEED_ENABLED`)",
            "Sign-out has to take effect faster than fifteen minutes, and routing every authorization decision through gRPC introspection is too expensive.",
            "One more public endpoint. Off means one fewer, and byte-identical behaviour. **Pair it with the SDK poller** — a feed nobody polls narrows nothing — and remember it is a narrowing and not a control. See [the feed](#/docs/oauth2) and [Client SDKs](#/docs/sdks).",
          ],
          [
            "Audit collection minimisation (`AXIAM__AUDIT__MINIMISE`)",
            "Your lawful basis does not support holding whole client addresses for the retention window.",
            "Forensic precision — a `/24` prefix and a user-agent family answer fewer questions than the whole values. It is a lawful-basis judgement, not a security improvement. See [Audit](#/docs/audit).",
          ],
        ],
      },
      { type: "h", id: "ops", text: "Operations" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Check", "Setting or action", "If you skip it"],
        rows: [
          [
            "Probes wired the right way round",
            "Liveness on `/health`, readiness on `/ready`",
            "Pointing liveness at `/ready` turns a database blip into a restart loop that makes the outage worse.",
          ],
          [
            "Scheduled jobs are alerted on",
            "Alert on `stalled` from `/health/jobs`",
            "A sweep that stops running raises nothing. For GDPR erasure the first symptom can be a regulator's question.",
          ],
          [
            "Logs survive the pod",
            "`RUST_LOG=info`, shipped off-host",
            "The audit trail persists; your diagnostic context does not.",
          ],
          [
            "Audit retention decided deliberately",
            "Set `AXIAM__AUDIT_RETENTION_DAYS` to your lawful basis",
            "The default prunes records older than 730 days whether or not that matches your obligation, and `0` lets the log grow without bound. See [Audit](#/docs/audit#retention).",
          ],
          [
            "Back-channel logout relying parties registered in advance",
            "Register before you need them",
            "An incident is the wrong time to discover that revoking an account does not sign it out anywhere else.",
          ],
          [
            "Reactor failure policy chosen explicitly",
            "Decide fail-open versus fail-closed per hook, and monitor it",
            "Fail-closed makes a reactor outage your outage; fail-open makes it a silently unenforced control. Not choosing picks one anyway.",
          ],
          [
            "Running a release that carries the current dependency set",
            "Track the published advisories against the release you deploy",
            "A published advisory reaches you only when you move. `1.0.0-beta14` images carry rustls 0.23.43 — RUSTSEC-2026-0285, TLS 1.3 handshake messages accepted across encryption-level boundaries, CVSS 5.3 — and `1.0.0-beta15` is the first release that does not.",
          ],
        ],
      },
      {
        type: "warn",
        text: "One item this checklist cannot give you: AXIAM's security posture is a self-assessment backed by tests and a threat model, not a certified third-party audit — no independent third-party audit has been performed. Weigh that against what the deployment is protecting.",
      },
      {
        type: "cards",
        cards: [
          {
            title: "The security model →",
            body: "Threat model, cryptography choices and the shared-responsibility boundary.",
            to: "security",
          },
          {
            title: "Configuration reference →",
            body: "Every variable, its default, and a worked example value.",
            to: "docs",
            doc: "configuration",
          },
        ],
      },
      {
        type: "links",
        links: [
          {
            label: "TLS & security profiles",
            href: "https://github.com/ilpanich/axiam/blob/main/docs/security-profiles.md",
            note: "The security-relevant decisions behind the native TLS listener, and how the benchmark profiles p0–p3 map onto them.",
          },
        ],
      },
    ],
  },

  {
    slug: "troubleshooting",
    section: "Operate",
    navLabel: "Troubleshooting",
    title: "Troubleshooting",
    intro:
      "The failures that come up most often, what they actually mean, and the fix.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "startup", text: "The server will not start" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "`AXIAM__AUTH__SECRET_PROVIDER=... is not a known provider`",
            "A typo in the provider name. AXIAM refuses rather than falling back to `env`.",
            "Use exactly `env`, `file` or `vault`.",
          ],
          [
            "`SECRET_PROVIDER=vault requires AXIAM__AUTH__VAULT_ADDR`",
            "The vault provider is selected but not fully configured.",
            "Set `AXIAM__AUTH__VAULT_ADDR` and `AXIAM__AUTH__VAULT_TOKEN`; `AXIAM__AUTH__VAULT_MOUNT` and `AXIAM__AUTH__VAULT_PATH` have defaults.",
          ],
          [
            "Startup aborts on the TLS listener",
            "Client authentication is enabled but the CA path is unset, unreadable, empty or malformed. A misconfigured mTLS server never starts serving.",
            "Fix `AXIAM__SERVER__TLS__CLIENT_CA_PATH`, or set `CLIENT_AUTH=off`.",
          ],
          [
            "AMQP refused at startup",
            "`AXIAM__AMQP__URL` does not use `amqps://`. AMQP is TLS-only.",
            "Use the `amqps://` scheme.",
          ],
          [
            "The OIDC issuer is rejected",
            "`AXIAM__AUTH__OAUTH2_ISSUER_URL` is a path, not an origin.",
            "Use an origin — `https://iam.acme.dev`, not `https://iam.acme.dev/acme`.",
          ],
          [
            "Vault is sealed after a restart",
            "No auto-unseal is configured.",
            "Configure auto-unseal. Until then, unseal manually with the key threshold.",
          ],
        ],
      },
      { type: "h", id: "healthcheck", text: "The container healthcheck fails against a TLS listener" },
      {
        type: "p",
        text: "Since `1.0.0-beta17`, `axiam-server healthcheck` probes `https` when the server terminates TLS itself, and it verifies the certificate — there is no switch that skips verification. The reason for a failure goes to stderr, where `docker inspect` and `kubectl describe` surface it. See [the container healthcheck](#/docs/deploy#healthcheck).",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "The probe cannot verify the listener on the derived default",
            "The derived default is `https://127.0.0.1:<port>/health`, and the server certificate does not cover `127.0.0.1`.",
            "Give the certificate an IP SAN for `127.0.0.1`, or point `AXIAM_HEALTHCHECK_URL` at the DNS name it does carry and make that name resolve inside the container.",
          ],
          [
            "The probe cannot build a chain to the server certificate",
            "No `AXIAM_HEALTHCHECK_CA_FILE` is set, so the probe trusts the `AXIAM__SERVER__TLS__CERT_PATH` file — and that file holds a CA-issued leaf without its issuer.",
            "Use a `fullchain.pem` that also holds the issuer, or set `AXIAM_HEALTHCHECK_CA_FILE` to the issuing CA.",
          ],
        ],
      },
      { type: "h", id: "oauth2-symptoms", text: "OAuth2 and OIDC" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "`401 \"session revoked or expired\"` at `/oauth2/userinfo`, seconds after issuance",
            "A token minted before `1.0.0-beta13`, when OAuth2 access tokens did not carry `sid`. UserInfo now resolves the session the token names, and a token that names none cannot be resolved.",
            "Re-issue the token. Tokens minted by a beta13-or-later server carry it.",
          ],
          [
            "`400 Query deserialize error: missing field tenant_id`",
            "Calling an endpoint at the URL a pre-beta13 discovery document published. The client-authenticating endpoints have always required `tenant_id`; the document did not carry it.",
            "Set `AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID`, or fetch the document as `?tenant_id=<uuid>`, or add the parameter at the client.",
          ],
          [
            "A self-signed mTLS client's handshake dies with no HTTP status",
            "The listener is not admitting chainless certificates, so the connection never becomes a request there is a status to answer with.",
            "Set `AXIAM__SERVER__TLS__CLIENT_AUTH=optional_self_signed`. It admits only that, and changes nothing under the other three values.",
          ],
        ],
      },
      { type: "h", id: "boot-lines", text: "Reading the posture out of the startup log" },
      {
        type: "p",
        text: "Four lines at boot say what is in force, so an operator does not have to infer it from a manifest. Two are warnings that something was configured and did not take; two are informational and printed either way, precisely so that *off* is as visible as *on*.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Line", "What it means", "What to do"],
        rows: [
          [
            "`WARN` naming `AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID`",
            "The value is not a UUID and is being ignored; discovery serves the tenant-less document. The line describes the value's *shape* and never the value, because a variable that is not proven to hold a tenant id is not proven to hold something safe to print.",
            "Fix the value, or unset it if you meant to serve many tenants from one issuer.",
          ],
          [
            "`WARN` — a credential \"was read from the environment; the configured secret provider has no entry for it\"",
            "A non-`env` provider is configured and `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` or `AXIAM__AMQP__URL` still arrived from the environment. The server used it: this is a warning, not a refusal.",
            "Move it into the provider, or leave it — but know that the pod spec still carries a credential you believed was in Vault.",
          ],
          [
            "`audit collection minimisation is ON` / `is OFF`",
            "Whether the client addresses in the rows you are about to read are whole.",
            "Nothing — read it before an investigation, not during one.",
          ],
          [
            "`session revocation feed is ON` / `is OFF`",
            "Whether `GET /oauth2/revocations` is mounted and revocation rows are being written.",
            "Nothing — but `ON` with no SDK polling the feed narrows nothing.",
          ],
        ],
      },
      { type: "h", id: "vault", text: "Vault will not come up" },
      {
        type: "p",
        text: "Vault is the production secret provider, and the failures below are the ones actually hit while getting the shipped production stack running — each one presents as something other than what it is.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "The server panics at startup with a bare transport error to Vault",
            "Vault's certificate is issued by an internal PKI. rustls compiles its roots in, so a private CA is not trusted and the failure surfaces as an unhelpful transport error rather than as a certificate problem.",
            "Point `AXIAM__AUTH__VAULT_CA_CERT_PATH` at the issuing CA.",
          ],
          [
            "Vault restart-loops on `error loading TLS cert`",
            "The listener key file is mode 0600 and unreadable to the uid the container runs as.",
            "Make the key readable by the container's user, not only by the host user that generated it.",
          ],
          [
            "Every run after a failed initialisation wedges",
            "An initialisation that failed mid-write left an empty state file behind, which later runs then treated as real.",
            "Drive initialisation from Vault's own `sys/init` status rather than from the presence of a state file, and validate before writing it.",
          ],
          [
            "Vault cannot be reached from the host to initialise or unseal it",
            "Its port is published on loopback only.",
            "Run the initialise, unseal and seed steps from the host, or publish the port where the tooling can reach it.",
          ],
          [
            "Vault restart-loops on `failed to open bolt file: /vault/data/vault.db: permission denied`",
            "The Raft volume is owned by `root` while Vault runs as the unprivileged `vault` user — the image does not contain `/vault/data`, so Docker creates it on first mount.",
            "The Compose stack fixes this with the one-shot `vault-data-perms` service; if you removed it or you mount the path from the host, `chown -R 100:1000` it. In Kubernetes this is `fsGroup: 1000` on the pod.",
          ],
          [
            "Every login answers `500` with `Cryptography error: AES-GCM decrypt: aead::Error`, on a deployment that worked yesterday",
            "A key in Vault no longer matches the one the datastore was sealed with — `opaque_setup_key` for OPAQUE logins, `mfa_encryption_key` at the TOTP step. Most often a seeder that rotated it. The data is fine; the key is wrong.",
            "The old key is almost certainly still there: KV v2 keeps the last ten versions. Find it with `vault kv metadata get`, put that one field back with `vault kv patch`, and restart — no password reset for anybody. §8.1 of the deployment guide walks it through.",
          ],
        ],
      },
      {
        type: "note",
        text: "A compose stack that will not start at all, with no service logs to read, is worth checking for shell-style interpolation that Compose does not implement: `${VAR:default}` is not valid Compose syntax, and a file using it fails before anything runs.",
      },
      { type: "h", id: "database", text: "Database" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "Data vanishes on restart",
            "SurrealDB is running its in-memory datastore. AXIAM requires a persistent engine.",
            "Use a persistent engine; the shipped compose files and the Kubernetes StatefulSet already do.",
          ],
          [
            "A startup WARN saying the storage engine could not be attested",
            "Expected, and not a misconfiguration. SurrealDB publishes no datastore identity over the wire, so the attestation cannot confirm the engine either way.",
            "Nothing. The hard guard exists and refuses a memory datastore as soon as a SurrealDB release exposes the engine name.",
          ],
        ],
      },
      { type: "h", id: "jobs-stopped", text: "Cleanup work has silently stopped" },
      {
        type: "p",
        text: "Erasure requests that never complete, certificates that never expire, replay tables that grow without bound — these share a cause and a check. A scheduled sweep that stops running raises nothing, so the symptom is always downstream and always late.",
      },
      {
        type: "code",
        code: "curl -s localhost:8090/health/jobs | jq '.status, .jobs[] | select(.stalled)'",
      },
      {
        type: "p",
        text: "See [scheduled-job liveness](#/docs/observability) for the response shape and what `stalled` means. If a job shows `consecutive_failures` climbing, `last_error` names the category of failure and the server log carries the details.",
      },
      { type: "h", id: "config", text: "A setting has no effect" },
      {
        type: "warn",
        text: "The most common cause by far: a **single underscore** after the prefix. `AXIAM_DB__USERNAME` is silently ignored and the in-code default wins; `AXIAM__DB__USERNAME` is read. The one exception is `AXIAM_BOOTSTRAP_ADMIN_EMAIL`, which is genuinely single-underscore because it is read directly rather than through the layered config.",
      },
      {
        type: "list",
        items: [
          "`AXIAM__DB__URL` takes a bare `host:port`, **not** a URL scheme. The engine resolves a scheme as a hostname and fails.",
          "A feature that needs a secret stays off although the key is set — the mail consumer refusing to spawn, the email-config endpoints answering `500`, webhook registration failing closed: check for a legacy spelling. The PKI, email and federation encryption keys and the GDPR pseudonym pepper were once documented without their `AUTH` segment, and those spellings are read by nothing; every secret is `AXIAM__AUTH__<KEY>` (so `AXIAM__AUTH__PKI_ENCRYPTION_KEY`), with exactly three exceptions — `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL`. Since `1.0.0-beta17` the server logs a `WARN` at startup naming both spellings when it finds a legacy one and the variable it reads is absent. See [Secrets](#/docs/secrets).",
          "Rate limits appearing not to apply across replicas: the shared counter is write-behind, so cross-replica enforcement is eventual. Check the limiter's own log lines.",
          "Limits applying to everyone at once: `AXIAM__RATE_LIMIT__TRUSTED_HOPS` does not match the hop count, so every client looks like the proxy's IP. Too high collapses the header the same way too low does — it is proxies minus one, and one proxy means 0.",
        ],
      },
      { type: "h", id: "auth-issues", text: "Authentication problems" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "`403` from bootstrap",
            "The gate is not satisfied — a missing, unknown or consumed setup token, or an email that does not match `AXIAM_BOOTSTRAP_ADMIN_EMAIL`. On an already-bootstrapped deployment this is the answer every later call gets.",
            `Every refusal carries the same reason, by design. Send the current first-boot token; if the variable is set on the *server* process, check the email matches it exactly. See [First-run admin bootstrap](${GH_BLOB}/docs/admin/README.md#first-run-admin-bootstrap).`,
          ],
          [
            "`409` from bootstrap",
            "A concurrent bootstrap request won the race. It is one-shot, enforced by a uniqueness invariant.",
            "Log in as the existing admin; create further tenants through the API.",
          ],
          [
            "The first-boot setup token is lost",
            "Only its SHA-256 hash is stored, so it cannot be printed back, and the first-boot mint does nothing once a token row exists.",
            `Run \`axiam-server setup-token --remint\`: it mints a fresh token and prints it to stdout and nowhere else. It refuses with exit code \`2\` on any deployment that has a user or a redeemed setup token, and a refused call changes nothing. See [I lost the setup token](${GH_BLOB}/docs/admin/README.md#i-lost-the-setup-token).`,
          ],
          [
            "Every OPAQUE login fails after a config change",
            "`opaque_setup_key` changed or is being read from a different provider, so tenant OPRF seeds cannot be decrypted.",
            "Restore the original key. Without it, every user needs a password reset.",
          ],
          [
            "OPAQUE login fails for everyone in one tenant",
            "`opaque_mode` was set to `required` before users enrolled. Nobody can be enrolled retroactively.",
            "Set it back to `optional`, let enrolment complete, then flip.",
          ],
          [
            "Tokens stop verifying after a restart",
            "The JWT keypair changed, or the private and public keys are not a pair.",
            "Restore the original keypair from your secret store.",
          ],
          [
            "Passkey registration buttons never appear",
            "The browser does not support WebAuthn, or the page is not on a secure origin.",
            "WebAuthn requires HTTPS (or localhost). Other sign-in methods are unaffected.",
          ],
          [
            "Passkeys are rejected after setting an attestation policy",
            "Platform authenticators commonly attest as `none` for privacy reasons.",
            "A strict attestation policy is a security-key-only policy in practice. Decide which you meant.",
          ],
        ],
      },
      { type: "h", id: "authz-issues", text: "Authorization problems" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "A user is denied despite holding an allowing role",
            "A **deny** grant applies — possibly inherited from an ancestor resource or through a group. Deny beats every allow.",
            "Find the deny and narrow it. Adding another allow will not help; that is the design.",
          ],
          [
            "Denied with `no_grant` rather than `denied_by_rule`",
            "Nothing granted the action at all — default deny, not an explicit refusal.",
            "Grant the permission, or check that the resource id and action name are what you think they are.",
          ],
          [
            "A scoped allow behaves as if it were not there",
            "A resource-level deny with no scopes is a wildcard and masks every scope for that action.",
            "Narrow the deny to the specific scopes you meant to exclude.",
          ],
          [
            "A revocation seems not to take effect",
            "Almost never the decision cache — access-narrowing mutations invalidate immediately. Check group membership and inherited roles first.",
            "Trace the role model; the TTL is a backstop, not the mechanism.",
          ],
        ],
      },
      { type: "h", id: "pki-issues", text: "Certificate problems" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Symptom", "Cause", "Fix"],
        rows: [
          [
            "A `Server` certificate from a CSR is refused with `400` under a `vault_pki` CA",
            "By design. Vault's `sign-verbatim` reads SANs from the CSR, so the names would have to come from the CSR, which may not carry any.",
            "Issue it with `POST /api/v1/certificates` — AXIAM builds that CSR itself with the admitted names — or under a CA whose key AXIAM holds.",
          ],
          [
            "Issuing under a CA that worked before the upgrade answers `404`",
            "Since `1.0.0-beta17` a signing CA issues only for the tenant it signs for, and an organization CA only for a principal in the organization scope. A CA outside the caller's reach is a `404`.",
            "Give the tenant a signing CA of its own and issue under it. See [Which CA a caller may issue under](#/docs/pki#issuing-ca).",
          ],
        ],
      },
      { type: "h", id: "build", text: "Build problems" },
      {
        type: "list",
        items: [
          "`libxml2` **headers missing** — the default `saml` feature links `libxml`. Build with `--no-default-features`, which is what CI's *Build (SAML off)* job does.",
          "**MSRV complaints from** `axiam-opaque` — it states its own floor (1.88) rather than inheriting the workspace's, because it is vendored into SDKs with lower MSRVs. That is deliberate.",
        ],
      },
      {
        type: "note",
        text: "Not covered here? The authorization decision reason, the audit trail and the limiter's log lines answer most \"why did that happen\" questions between them. For a suspected security issue, use the private advisory process rather than a public issue.",
      },
    ],
  },
];
