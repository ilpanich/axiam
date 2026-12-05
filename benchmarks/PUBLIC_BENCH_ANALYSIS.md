# AXIAM Benchmark Analysis — Eighth Draft (Runs 7–8: AXIAM 1.4.0, queries and caches)

> **Status: eighth benchmark draft.** Run 7 (2026-12-03/05) measures AXIAM
> **1.4.0** — fewer database round trips per request, read caches on by
> default, and the 1.4.0 fixes — against **the same competitor and SurrealDB
> images runs 6–6c measured, pinned by digest**: Keycloak 26.8.1, Zitadel
> v4.19.5, authentik 2026.8.5, PostgreSQL 16, SurrealDB 4.0.1. One script
> (`infra/bench-vm/scripts/run7.sh`) drove the whole 39-hour round unattended
> on a 16-vCPU AMD EPYC Genoa cloud VM booted from the run-6 snapshot: the run of
> record (four targets × three profiles, 2 CPUs per container, median of 3),
> and labelled passes at 4 CPUs, with AXIAM's caches off, on AXIAM's WebSocket
> datastore engine, with Zitadel's caches on, and on SurrealDB 3.3.5.
>
> The story: run 6 found AXIAM bound by SurrealDB on every data-touching cell
> and Keycloak ahead on introspection and REST userinfo. **1.4.0 takes the
> lead back on every read path** — authorization 16.8× run 6, token issuance
> and introspection past the benchmark's own rate limit (≥16,890 and
> ≥15,967 req/s, lower bounds) — while **Keycloak stays ahead on password login
> (1.67×) and on the OAuth2 refresh grant (1.96×)**, measured like for like for
> the first time. Within the run, caches off against caches on separates the
> query work from the caches; the caches carry the head-to-head.
>
> **Run 8 (2026-12-05, same VM, §0b)** closed run 7's open questions. With the
> harness's limit raised, AXIAM issues **25,308 tokens/s** and introspects
> **17,594/s** at 2 CPUs (34,181 and 28,817 at 4), every cell valid. Keycloak
> with **AXIAM's Argon2id parameters** logs in 46/s against AXIAM's 52 (94
> against 98 at 4 CPUs): the login gap was the hash parameters. **SurrealDB
> 4.0.2 changes nothing measurable** against a same-day 4.0.1 control.

**Reading rules for this whole document.**

1. **Run 7 is a different VM instance from run 6**, booted from the same
   snapshot onto faster hardware: sysbench 71,331 against 53,300 events/s, and
   the pinned competitor images moved +33% to +102% on the same cells. Any
   cross-run AXIAM delta carries the host; within-run comparisons are the
   clean ones (§2).
2. **Two AXIAM cells of run 7 are lower bounds.** The harness neutralized
   AXIAM's limiter at 1,000,000 requests/min (about 16,667/s); with its caches,
   1.4.0 issued and introspected tokens faster than that, the excess was
   answered 429, and those cells failed the validity gate (§3). Run 8 raised
   the limit to 100,000,000/min and measured them (§0b.1): 25,308 and
   17,594/s at 2/2.
3. **Every target runs its shipped read caches** in the head-to-head
   (`cache_profile` recorded in every cell): AXIAM's from 1.4.0, Keycloak's and
   authentik's as always, Zitadel's off as shipped. Labelled passes show AXIAM
   with its caches off and Zitadel with its caches on.
4. Labelled passes are never medianed with the run of record. Every number
   names its pass. The seventh draft (runs 6, 6b, 6c) is in this file's git
   history; Appendix B carries its results.

## 0. Setup at a glance

| | |
|---|---|
| Host | Infomaniak Public Cloud `a16-ram64-disk80-perf1`: **AMD EPYC Genoa, 16 vCPUs, 64 GiB**, local disk, Ubuntu 24.04, kernel 6.8 — a new instance booted from the run-6 snapshot |
| Qualification | sysbench three runs within **0.00%** (71,331 events/s); CPU steal **0.00%** under load; **0 of 13,933** steal samples above 5% during the round |
| Driver | `infra/bench-vm/scripts/run7.sh` (runbook §15): setup, preflight, gated dry runs, every pass, report and pack; restart-safe; harness checkout `origin/main @ 8be968042`, product source identical to `v1.4.0` |
| Load | k6 v2.3.0, 50 VUs closed-loop, 30 s warm-up + 120 s measure, median-of-3 |
| Caps | 2/2: every server 2 CPU / 2 048 MiB, every database 2 CPU / 1 024 MiB, RabbitMQ 1 CPU / 512 MiB, authentik's worker = server cap · 4/4: every server and database 4 CPU, memory unchanged |
| Targets | **AXIAM 1.4.0** (`ghcr.io/ilpanich/axiam/server:1.4.0` by digest) on **SurrealDB 4.0.1** (+ RabbitMQ 4, TLS) · **Keycloak 26.8.1** · **Zitadel v4.19.5** · **authentik 2026.8.5** — every non-AXIAM image at run 6's digest (`run7-pins.env`) |
| Caches | shipped (`caches=default`) unless the pass says otherwise; AXIAM 1.4.0 ships its decision, session-validation and tenant/client/user record caches on with a 5 s TTL |
| Scenarios | run 6's CORE twelve plus **`oauth2_refresh_grant`** — the OAuth2 refresh grant, like for like (AXIAM's first refresh token from the authorization-code flow with PKCE) |
| Passes | run of record (p0/p2/p3, 2/2) · AXIAM caches off 2/2 and 4/4 · all targets 4/4 · AXIAM WebSocket engine 2/2 · Zitadel caches on 2/2 · AXIAM on SurrealDB 3.3.5 2/2 and 4/4 · resting footprints · SDK pass |
| Validity | run of record **68/95** (invalid: authentik 12, Zitadel 9 — login, refresh, refresh grant — and AXIAM 6, token issuance and introspection at the harness rate limit) · caches off 12/12 + 12/12 · 4/4 24/34 · WS 11/12 · Zitadel caches on 5/8 · SurrealDB 3.3.5 4/12 + 4/12 |

**SurrealDB, the two upstream bugs** — both open during runs 6 to 7. Since then #7667 was closed upstream (2026-11-29) **without a linked fix**, SurrealDB 4.0.2 shipped (2026-12-04) with no change naming either issue, and #7716 is still open; run 8 measures 4.0.2 on the same VM (§13):
[surrealdb/surrealdb#7667](https://github.com/surrealdb/surrealdb/issues/7667)
(every write statement ~350 µs of CPU, 10–17× 3.3.5, unchanged in 4.0.1; on
AXIAM's request path) and
[surrealdb/surrealdb#7716](https://github.com/surrealdb/surrealdb/issues/7716)
(every CREATE firing a `DEFINE EVENT` re-plans the event body; AXIAM defines
no events, so it does not affect these measurements). Run 6c sized the 4.0.1
regression on AXIAM 1.3.1 at 13–38% of throughput (Appendix B); on 1.4.0 it
could not be re-measured (§5). **Run 8 measured SurrealDB 4.0.2: no
measurable change (§0b.3).**

## 0b. Run 8 (2026-12-05) — run 7's follow-ups, same VM

Run 8 (`infra/bench-vm/scripts/run8.sh`, runbook §16) re-used run 7's running
VM (re-qualified: sysbench 70,937.6 events/s, spread 0.11%, steal 0.00%) and
measured only what run 7 left open. All passes are p0 unless stated, median of
3, 10 s between cells; **every cell of run 8 is valid, 3 of 3 runs.**

**Read this first — the day moved.** Every AXIAM cell of run 8 sits 8–11%
below run 7 on the same host, JWKS included (55,220 → 49,113/s at 2/2), and
JWKS never touches the database. That is day-level drift of a shared-tenancy
VM, not a product or SurrealDB change. Run 8 therefore carries its own
same-day SurrealDB 4.0.1 control, and every comparison below is within run 8.

### 0b.1 Token issuance and introspection with the harness limit raised

The neutralized AXIAM limits are 100,000,000/min (run 7: 1,000,000, which both
cells reached). Shipped caches, AXIAM 1.4.0, SurrealDB 4.0.1:

| scenario | caps / pass | thr (req/s) | p95 (ms) | bottleneck |
|---|---|---|---|---|
| client credentials | 2/2 p0 | **25 308** | 2.7 | axiam-server (2.12 of 2 cores) |
| client credentials | 2/2 p2 TLS 1.3 | 21 091 | 3.0 | axiam-server |
| client credentials | 2/2 p3 mTLS | 15 731 | 3.8 | axiam-server |
| client credentials | 4/4 p0 | **34 181** | — | axiam-server |
| client credentials | 2/2 p0, WebSocket engine | 25 334 | — | axiam-server |
| introspection | 2/2 p0 | **17 594** | 3.1 | axiam-server (2.10 of 2 cores) |
| introspection | 2/2 p2 TLS 1.3 | 16 706 | 3.4 | axiam-server |
| introspection | 2/2 p3 mTLS | 16 484 | 3.5 | axiam-server |
| introspection | 4/4 p0 | **28 817** | — | axiam-server |
| introspection | 2/2 p0, WebSocket engine | 17 610 | — | axiam-server |

Against run 7's competitor figures (same VM, a different and — by the JWKS
drift — faster day): token issuance **32.6× Keycloak** (777) and 44× Zitadel
(577) at 2/2, 21.5× Keycloak (1,593) at 4/4; introspection **6.2× Keycloak**
(2,849) and 16× Zitadel (1,118) at 2/2, 5.3× Keycloak (5,452) at 4/4. These
replace run 7's lower bounds (≥16,890, ≥15,967). SurrealDB sits at 0.9 of its
2 cores: the database has left these paths, and the WebSocket engine adds
nothing to them.

### 0b.2 Password login at equal Argon2id parameters

Keycloak 26.8.1 (run 7's digest) started with
`--spi-password-hashing--argon2--memory=19456 --spi-password-hashing--argon2--iterations=2 --spi-password-hashing--argon2--parallelism=1`;
the seed read the bench user's stored credential back and refused a mismatch,
and every cell's `meta.json` records the parameters as `credential_hash`.
Login is the first cell after each Keycloak bring-up in both passes.

| caps | target · hash parameters | logins/s | p95 (ms) | whole-stack cpu·ms/login |
|---|---|---|---|---|
| 2/2 | Keycloak · shipped (m=7,168 KiB, t=5) | 65 | 858 | 31.8 |
| 2/2 | Keycloak · **AXIAM's (m=19,456 KiB, t=2)** | **46** | 1,180 | 44.4 |
| 2/2 | AXIAM 1.4.0 · m=19,456 KiB, t=2 (4.0.1 control / 4.0.2) | **52 / 52** | — | 47.9 |
| 4/4 | Keycloak · shipped | 129 | — | — |
| 4/4 | Keycloak · **AXIAM's** | **94** | — | 43.7 |
| 4/4 | AXIAM 1.4.0 (4.0.1 control / 4.0.2) | **98 / 99** | — | — |

**Reading.** Run 7's login gap (Keycloak 95 against AXIAM 57) was the hash
parameters. With AXIAM's parameters Keycloak does 46/s against AXIAM's 52 at
2/2 and 94 against 98 at 4/4, at comparable CPU per login. One limit
qualifies it: Keycloak's shipped-parameter login here (65/s) is well below run
7's 95, because in run 8 it is the first cell after a cold JVM start — in run
7 the first repeat of the same cell ran 22–29% below the later ones (2/2:
73.6 against 95.0/95.2). Warm, Keycloak at equal parameters would plausibly sit
level with AXIAM rather than behind it. Either way, the implementation is not
where the run-7 gap came from.

### 0b.3 SurrealDB 4.0.2 against 4.0.1 (AXIAM 1.4.0)

SurrealDB 4.0.2 (`sha256:78f3d9b702c9c5b4d8b3906d53b9936c641d20c6427a1414978deda5523f47a6`),
three passes, every cell valid. Run 7's figures are shown for orientation
only; the same-day 4.0.1 control is the comparison.

| cell (2/2, shipped caches) | run 7 · 4.0.1 | run 8 · 4.0.1 control | run 8 · 4.0.2 |
|---|---|---|---|
| password login | 57 | 52 | 52 |
| OAuth2 refresh grant | 413 | 375 | 351 |
| session refresh | 420 | 374 | 347 |
| userinfo REST | 8,365 | 7,690 | 7,323 |
| userinfo gRPC | 7,704 | — | 6,719 |
| authz check REST / gRPC | 8,266 / 7,769 | — | 7,080 / 6,780 |
| JWKS (no database) | 55,220 | — | 49,113 |

| 4.0.2 pass | authz check REST | userinfo REST | refresh grant | session refresh | login | introspection | client credentials |
|---|---|---|---|---|---|---|---|
| 2/2 caches off | 1,186 | 3,540 | 286 | 353 | 51 | 2,323 | 2,263 |
| 4/4 shipped | 14,087 | 13,656 | 729 | 755 | 99 | 29,269 | 34,403 |

**Reading.** Nothing moves beyond the day's noise: the write paths (refresh
grant, session refresh) stay where SurrealDB sits at its cap, and every cell
lands within a few percent of the same-day control or of run 7 less the 8–11%
day drift. `surrealdb/surrealdb#7667` (closed upstream without a linked fix)
is not fixed in 4.0.2 as far as AXIAM can measure. AXIAM keeps requiring 4.0
and supports 4.0.2.

### 0b.4 SurrealDB 3.3.5: the login failure, in isolation

The isolated diagnostic (`diag335`) ran password login alone against a fresh
3.3.5 server: **8,749 logins at 54.67/s, 0% failures**. Run 7's failure
(setup login 401, token mint 500, after other cells had run) did not
reproduce. It depends on state left by earlier cells and stays open; 3.3.5 is
unsupported, and the run-6c figures remain the only measurement of the 4.0
regression (on 1.3.1).

## 1. Headline results (p0-plaintext, median-of-3)

Per scenario: the run of record at 2/2 (all targets, shipped caches), AXIAM
with its caches off, AXIAM on the WebSocket engine and Zitadel with its caches
on (2/2), then 4/4 (all targets, shipped caches) and AXIAM caches off at 4/4.
`stack cores` is the whole-stack CPU used; `cpu·ms/req` whole-stack CPU per
request; `bottleneck` the container at ≥ 95% of its cap. Rows marked ✗ failed
the validity gate. TLS/mTLS are in §6, every profile and row in §10.

### Machine-to-machine token issuance (`oauth2_client_credentials`)

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 16 890 | 1.4 | 3.1 | 2.89 | 0.171 | axiam-server | ✗ 0/3 |
| 2/2 | shipped | keycloak | 777 | 88.0 | 101.0 | 2.17 | 2.786 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 577 | 79.7 | 105.3 | 3.84 | 6.666 | zitadel,zitadel-postgres | ✓ 3/3 |
| 2/2 | shipped | authentik | 6 | 5518.7 | 20402.6 | 3.85 | 671.436 | none | ✗ 0/3 |
| 2/2 | caches off | axiam | 2 545 | 9.1 | 61.8 | 2.68 | 1.054 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 16 654 | 1.5 | 3.3 | 3.02 | 0.181 | axiam-server | ✗ 0/3 |
| 2/2 | Zitadel caches on | zitadel | 606 | 75.2 | 101.3 | 3.68 | 6.076 | zitadel | ✓ 3/3 |
| 4/4 | shipped | axiam | 16 804 | 1.3 | 3.2 | 3.32 | 0.197 | none | ✗ 0/3 |
| 4/4 | shipped | keycloak | 1 593 | 9.6 | 82.7 | 4.32 | 2.715 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 877 | 52.0 | 63.2 | 6.71 | 7.650 | none | ✓ 3/3 |
| 4/4 | shipped | authentik | 7 | 5022.6 | 19044.3 | 4.18 | 639.649 | none | ✗ 0/3 |
| 4/4 | caches off | axiam | 4 938 | 8.9 | 14.2 | 5.69 | 1.153 | axiam-surrealdb | ✓ 3/3 |

AXIAM's shipped-cache cells sit at the harness's rate limit: 16,890 successful
tokens/s at 2/2 (16,804 at 4/4, 16,654 on the WebSocket engine) with 34% of
requests answered 429, so every pass that runs the shipped caches failed the
error gate here. Read them as **≥ 16,890/s — at least 21.7× Keycloak (777) and
29× Zitadel (577)**, at a 3.1 ms p95 against 101–105 ms. At 2/2 the AXIAM
server is the busiest container (2.0 cores): the database has left this path.
With every cache off, 1.4.0 issues 2,545/s (4,938 at 4/4), 3.3× Keycloak.
**Run 8 measured the shipped-cache cell with the limit raised: 25,308/s at a
2.7 ms p95 (34,181/s at 4/4), valid 3/3 — 32.6× run 7's Keycloak (§0b.1).**

### Token introspection (RFC 7662)

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 15 967 | 2.4 | 8.0 | 2.92 | 0.183 | axiam-server | ✗ 1/3 |
| 2/2 | shipped | keycloak | 2 849 | 3.6 | 81.0 | 2.53 | 0.887 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 1 118 | 38.4 | 58.6 | 3.85 | 3.444 | zitadel-postgres | ✓ 3/3 |
| 2/2 | shipped | authentik | 19 | 2582.5 | 3266.0 | 2.61 | 140.631 | authentik-postgres | ✗ 0/3 |
| 2/2 | caches off | axiam | 2 458 | 9.4 | 62.1 | 2.81 | 1.144 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 15 829 | 2.4 | 7.9 | 3.14 | 0.198 | axiam-server | ✓ 2/3 |
| 2/2 | Zitadel caches on | zitadel | 1 234 | 36.6 | 56.6 | 3.46 | 2.804 | zitadel | ✓ 3/3 |
| 4/4 | shipped | axiam | 16 770 | 1.4 | 3.2 | 3.87 | 0.231 | none | ✗ 0/3 |
| 4/4 | shipped | keycloak | 5 452 | 3.5 | 53.5 | 5.07 | 0.929 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 2 033 | 22.6 | 29.9 | 7.43 | 3.652 | none | ✓ 3/3 |
| 4/4 | shipped | authentik | 38 | 1231.0 | 1787.1 | 5.06 | 134.730 | authentik-postgres | ✓ 3/3 |
| 4/4 | caches off | axiam | 4 973 | 8.8 | 14.2 | 5.89 | 1.184 | axiam-surrealdb | ✓ 3/3 |

The cell Keycloak won in run 6 (1,940 against 1,582). With the shipped caches
AXIAM serves **≥ 15,967/s** at an 8 ms p95 (one of three runs valid; the others
crossed the 1% error gate on 429s) — at least **5.6× Keycloak** (2,849) and 14×
Zitadel. With the caches off, 1.4.0 introspects 2,458/s, still behind
Keycloak: on this endpoint the lead is the caches, on top of 1.4.0's merged
client/tenant/account read. **Run 8, limit raised: 17,594/s at a 3.1 ms p95
(28,817/s at 4/4), valid 3/3 — 6.2× run 7's Keycloak (§0b.1).**

### JWKS fetch (RFC 7517)

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 55 220 | 0.6 | 1.4 | 2.47 | 0.045 | none | ✓ 3/3 |
| 2/2 | shipped | keycloak | 9 700 | 1.2 | 4.9 | 2.03 | 0.209 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 2 696 | 6.6 | 70.4 | 2.88 | 1.069 | zitadel-postgres | ✓ 3/3 |
| 2/2 | shipped | authentik | 34 | 1370.0 | 1865.4 | 2.94 | 86.186 | authentik-postgres | ✓ 2/3 |
| 2/2 | caches off | axiam | 53 488 | 0.6 | 1.5 | 2.38 | 0.045 | none | ✓ 3/3 |
| 2/2 | WS engine | axiam | 48 239 | 0.7 | 1.6 | 2.41 | 0.050 | none | ✓ 3/3 |
| 2/2 | Zitadel caches on | zitadel | 8 517 | 4.5 | 9.7 | 2.83 | 0.332 | zitadel | ✓ 3/3 |
| 4/4 | shipped | axiam | 49 987 | 0.6 | 1.6 | 2.56 | 0.051 | none | ✓ 3/3 |
| 4/4 | shipped | keycloak | 17 863 | 1.3 | 3.2 | 4.08 | 0.228 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 4 913 | 6.6 | 34.2 | 6.23 | 1.269 | zitadel-postgres | ✓ 3/3 |
| 4/4 | shipped | authentik | 56 | 815.7 | 1237.7 | 4.77 | 85.572 | none | ✗ 0/3 |
| 4/4 | caches off | axiam | 54 457 | 0.6 | 1.5 | 2.55 | 0.047 | none | ✓ 3/3 |

The database-free cell: **55,220 req/s at a 1.4 ms p95, 5.7× Keycloak and 20×
Zitadel**, with the server at 1.4 of its 2 cores and k6 the limit (its 4/4 cell
is lower, not higher, for the same reason). authentik produced its first valid
cell of the series here (34/s, p95 1.9 s); with its object caches on, Zitadel
triples (2,696 → 8,517/s).

### OIDC userinfo — REST and gRPC

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 8 365 | 2.6 | 47.4 | 3.69 | 0.442 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | shipped | keycloak | 6 182 | 1.5 | 75.3 | 2.01 | 0.326 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 1 192 | 15.3 | 80.8 | 2.84 | 2.384 | zitadel-postgres | ✓ 3/3 |
| 2/2 | shipped | authentik | 26 | 1810.3 | 2248.9 | 3.13 | 119.974 | authentik-postgres | ✗ 0/3 |
| 2/2 | caches off | axiam | 4 007 | 5.6 | 56.1 | 3.31 | 0.827 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 10 395 | 2.8 | 5.0 | 3.84 | 0.369 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | Zitadel caches on | zitadel | 1 812 | 13.6 | 65.5 | 3.31 | 1.824 | zitadel-postgres | ✓ 3/3 |
| 4/4 | shipped | axiam | 14 863 | 2.8 | 4.6 | 7.08 | 0.476 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | shipped | keycloak | 12 658 | 1.5 | 4.7 | 4.06 | 0.321 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 2 235 | 14.6 | 48.9 | 6.19 | 2.768 | zitadel-postgres | ✓ 3/3 |
| 4/4 | shipped | authentik | 38 | 1253.2 | 1725.1 | 5.17 | 134.424 | none | ✓ 2/3 |
| 4/4 | caches off | axiam | 7 373 | 5.9 | 8.5 | 6.76 | 0.917 | axiam-surrealdb | ✓ 3/3 |

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 7 704 | 5.0 | 23.0 | 3.77 | 0.490 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | caches off | axiam | 4 220 | 6.0 | 52.0 | 3.19 | 0.755 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 10 755 | 4.0 | 6.0 | 4.16 | 0.386 | axiam-server,axiam-surrealdb | ✓ 3/3 |
| 4/4 | shipped | axiam | 14 141 | 3.0 | 5.0 | 7.07 | 0.500 | none | ✓ 3/3 |
| 4/4 | caches off | axiam | 8 551 | 5.0 | 7.0 | 7.21 | 0.844 | axiam-surrealdb | ✓ 3/3 |

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | zitadel | 247 | 200.0 | 203.0 | 1.42 | 5.742 | none | ✓ 3/3 |
| 2/2 | Zitadel caches on | zitadel | 244 | 200.0 | 228.0 | 1.21 | 4.967 | none | ✓ 3/3 |
| 4/4 | shipped | zitadel | 245 | 200.0 | 213.0 | 1.59 | 6.505 | none | ✓ 3/3 |

**AXIAM leads REST userinfo again — 8,365 against Keycloak's 6,182 (1.35×) and
Zitadel's 1,192** — where run 6 had Keycloak 2.7× ahead; at 4/4, 14,863 against
12,658. Keycloak keeps the lower p50 (1.5 against 2.6 ms), AXIAM the lower p95
(47 against 75 ms). With its caches off, AXIAM serves 4,007/s, behind
Keycloak; the WebSocket engine lifts the shipped figure to 10,395/s at a 5 ms
p95. gRPC userinfo: **7,704/s, 31× Zitadel's** gRPC userinfo, which holds its
fixed 200 ms p50 in every pass, caches on or off. Zitadel's userinfo token is
minted with client credentials in setup (`cc-token-setup`).

### Authorization decisions (AXIAM-only — no competitor equivalent)

Full RBAC evaluation against live data. Batch rows are operations/s; a batch is
five checks.

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 8 266 | 2.7 | 47.5 | 3.56 | 0.430 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | caches off | axiam | 1 353 | 18.2 | 72.6 | 2.72 | 2.011 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 10 142 | 2.9 | 5.6 | 3.95 | 0.389 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | shipped | axiam | 15 098 | 2.7 | 4.4 | 7.32 | 0.485 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | caches off | axiam | 2 583 | 17.2 | 25.3 | 5.78 | 2.238 | axiam-surrealdb | ✓ 3/3 |

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 7 769 | 5.0 | 21.0 | 3.99 | 0.514 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | caches off | axiam | 1 633 | 15.0 | 70.0 | 2.88 | 1.761 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 10 489 | 4.0 | 6.0 | 4.11 | 0.392 | axiam-server | ✓ 3/3 |
| 4/4 | shipped | axiam | 13 568 | 3.0 | 5.0 | 7.02 | 0.518 | none | ✓ 3/3 |
| 4/4 | caches off | axiam | 3 301 | 13.0 | 21.0 | 5.67 | 1.717 | axiam-surrealdb | ✓ 3/3 |

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 8 259 | 2.6 | 46.8 | 3.56 | 0.431 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | caches off | axiam | 658 | 82.5 | 95.6 | 2.59 | 3.941 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 9 921 | 3.0 | 5.8 | 4.03 | 0.407 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | shipped | axiam | 14 293 | 2.8 | 4.6 | 7.30 | 0.511 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | caches off | axiam | 1 321 | 34.8 | 45.2 | 5.35 | 4.053 | axiam-surrealdb | ✓ 3/3 |

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 7 527 | 5.0 | 20.0 | 3.84 | 0.511 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | caches off | axiam | 704 | 79.0 | 94.0 | 2.61 | 3.712 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 9 879 | 4.0 | 7.0 | 3.91 | 0.395 | axiam-server | ✓ 3/3 |
| 4/4 | shipped | axiam | 12 116 | 3.0 | 6.0 | 6.32 | 0.522 | none | ✓ 3/3 |
| 4/4 | caches off | axiam | 1 468 | 31.0 | 42.0 | 5.18 | 3.529 | axiam-surrealdb | ✓ 3/3 |

In checks/s at 2/2 with the shipped caches: **REST 8,266 single / 41,295
batched; gRPC 7,769 / 37,635** — at 4/4, 15,098 / 71,465 and 13,568 / 60,580.
Run 6 measured 492 / 2,425 and 645 / 3,100 on 1.3.0. With the caches off, the
one-round-trip query alone gives 1,353 and 1,633 single checks/s (2.7× and
2.5× run 6 on a host whose competitors moved 1.3–2.0×), and batching gains
less (658 ops/s = 3,290 checks/s, 2.4× singles) — plausibly because a single
check now makes in one round trip the reads the coalesced batch already
shared. The REST
p95 fell from 153 ms (run 6) to 47 ms, and to 5.6 ms on the WebSocket engine.

### OAuth2 refresh-token grant — like for like (new)

> Every target answers `grant_type=refresh_token` with the confidential bench
> client's credentials and rotates. Only the first refresh token is obtained
> differently, before measurement: AXIAM through the authorization-code flow
> with PKCE, Keycloak through its password grant. Zitadel and authentik issue
> no refresh token non-interactively (`fallback-op`, excluded).

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 413 | 105.0 | 170.6 | 2.54 | 6.134 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | shipped | keycloak | 810 | 86.3 | 101.2 | 2.05 | 2.529 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 2 | 4833.8 | 8079.5 | 2.05 | 1002.178 | zitadel | ✗ 0/3 |
| 2/2 | shipped | authentik | 3 | 8379.9 | 29888.2 | 4.27 | 1281.484 | authentik-postgres | ✗ 0/3 |
| 2/2 | caches off | axiam | 325 | 124.9 | 191.0 | 2.57 | 7.925 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 420 | 103.7 | 165.8 | 2.43 | 5.782 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | Zitadel caches on | zitadel | 2 | 4955.2 | 7636.3 | 2.04 | 1004.134 | zitadel | ✗ 0/3 |
| 4/4 | shipped | axiam | 756 | 56.5 | 79.8 | 4.85 | 6.420 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | shipped | keycloak | 1 614 | 8.3 | 85.3 | 4.07 | 2.523 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 4 | 2206.1 | 3532.8 | 4.08 | 957.836 | zitadel | ✗ 0/3 |
| 4/4 | shipped | authentik | 3 | 9440.8 | 36101.9 | 4.28 | 1604.224 | none | ✗ 0/3 |
| 4/4 | caches off | axiam | 661 | 68.6 | 88.3 | 4.88 | 7.386 | axiam-surrealdb | ✓ 3/3 |

**Keycloak serves 1.96× AXIAM** (810 against 413/s; 1,614 against 756 at 4/4),
at a lower p95 (101 against 171 ms). AXIAM's rotation consumes one row and
creates another: a write path no cache helps (caches off 325/s, shipped 413),
its server idles at 0.27 cores and SurrealDB is pegged — the statement cost
surrealdb/surrealdb#7667 inflates.

### Session/token refresh — published under the protocol-variant label

> ⚠️ **Comparability: protocol-variant.** AXIAM supports the OAuth2
> refresh-token grant (above), but this cell obtains user tokens through a
> password login, and AXIAM's token endpoint has no password (ROPC) grant. So
> AXIAM's cell measures **session-cookie refresh** (`POST /api/v1/auth/refresh`,
> CSRF double-submit, single-use rotation), while Keycloak's measures the
> **OAuth2 refresh-token grant**. Zitadel's and authentik's cells are fallback
> operations and are excluded.

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 420 | 103.4 | 171.1 | 2.38 | 5.671 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | shipped | keycloak | 828 | 84.7 | 100.7 | 2.05 | 2.469 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 2 | 4412.2 | 7478.1 | 2.05 | 1005.059 | zitadel | ✗ 0/3 |
| 2/2 | shipped | authentik | 3 | 9292.2 | 34551.0 | 3.89 | 1314.069 | none | ✗ 0/3 |
| 2/2 | caches off | axiam | 393 | 107.7 | 175.1 | 2.43 | 6.180 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | WS engine | axiam | 431 | 102.1 | 165.6 | 2.35 | 5.450 | axiam-surrealdb | ✓ 3/3 |
| 2/2 | Zitadel caches on | zitadel | 2 | 4670.9 | 7514.2 | 2.06 | 1005.882 | zitadel | ✗ 0/3 |
| 4/4 | shipped | axiam | 804 | 53.7 | 76.2 | 4.89 | 6.080 | axiam-surrealdb | ✓ 3/3 |
| 4/4 | shipped | keycloak | 1 654 | 8.2 | 84.6 | 4.09 | 2.470 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 4 | 1996.8 | 3621.8 | 4.09 | 961.622 | zitadel | ✗ 0/3 |
| 4/4 | shipped | authentik | 3 | 9086.2 | 36278.1 | 4.02 | 1299.266 | none | ✗ 0/3 |
| 4/4 | caches off | axiam | 792 | 56.2 | 75.6 | 4.94 | 6.239 | axiam-surrealdb | ✓ 3/3 |

AXIAM's session refresh and OAuth2 refresh grant cost the same (420 against
413/s): both are bound by SurrealDB writes. Keycloak leads both by about 2×.

### Password login (all targets hash for real)

AXIAM Argon2id (OWASP parameters), Keycloak Argon2id (its default), Zitadel
bcrypt (default cost), authentik its own hasher (protocol-variant cell).

The two Argon2id configurations are not the same:

| | memory | passes (t) | lanes (p) | output | where set |
|---|---|---|---|---|---|
| AXIAM 1.4.0 | 19,456 KiB | 2 | 1 | 32 B | `production_params()`, `crates/axiam-auth/src/password.rs` (fixed) |
| Keycloak 26.8.1 | 7,168 KiB | 5 | 1 | 32 B | `Argon2Parameters` defaults, `keycloak-crypto-default` (no realm policy set) |

OWASP's Password Storage Cheat Sheet lists both among five equivalent minimum
configurations ("an equal level of defense … a trade off between CPU and RAM
usage"). AXIAM's is the more memory-hard (2.7× the memory, 2.5× fewer passes,
about 9% more memory processed: 38,912 against 35,840 KiB × passes), **not the
more secure**. AXIAM also mixes in a server-side pepper (configured in the benchmark), a
negligible cost. Run 8 runs Keycloak with AXIAM's parameters (§13).

| caps | caches | target | thr (req/s) | p50 (ms) | p95 (ms) | stack cores | cpu·ms/req | bottleneck | valid |
|---|---|---|---|---|---|---|---|---|---|
| 2/2 | shipped | axiam | 57 | 872.9 | 906.7 | 2.50 | 44.046 | none | ✓ 3/3 |
| 2/2 | shipped | keycloak | 95 | 500.2 | 584.2 | 2.07 | 21.793 | keycloak | ✓ 3/3 |
| 2/2 | shipped | zitadel | 2 | 22105.8 | 25039.3 | 2.03 | 991.860 | zitadel | ✗ 0/3 |
| 2/2 | shipped | authentik | 1 | 29234.0 | 43466.4 | 3.89 | 2814.308 | none | ✗ 0/3 |
| 2/2 | caches off | axiam | 56 | 875.3 | 926.0 | 2.61 | 46.877 | none | ✓ 3/3 |
| 2/2 | WS engine | axiam | 54 | 911.9 | 967.0 | 2.65 | 49.393 | none | ✓ 3/3 |
| 2/2 | Zitadel caches on | zitadel | 2 | 22222.2 | 25902.4 | 2.04 | 1002.404 | zitadel | ✗ 0/3 |
| 4/4 | shipped | axiam | 109 | 445.5 | 477.8 | 4.73 | 43.562 | none | ✓ 3/3 |
| 4/4 | shipped | keycloak | 151 | 317.2 | 345.9 | 4.14 | 27.430 | keycloak | ✓ 3/3 |
| 4/4 | shipped | zitadel | 4 | 11367.2 | 12749.0 | 4.04 | 960.980 | zitadel | ✗ 0/3 |
| 4/4 | shipped | authentik | 2 | 20239.0 | 44595.8 | 4.21 | 2496.176 | none | ✗ 0/3 |
| 4/4 | caches off | axiam | 105 | 458.7 | 496.6 | 4.64 | 44.364 | none | ✓ 3/3 |

**Keycloak wins login this run**: 95 against 57/s at 2/2 (p95 584 against 907
ms), 151 against 109 at 4/4. Server-only, AXIAM spends 29.8 cpu·ms per login
against Keycloak's 21.1 (whole-stack 44.0 against 21.8), with its server at 1.7
of 2 cores and SurrealDB at 0.7: the hash, each product with its own Argon2id
parameters (table above), sets this cell, not the caches or the database.
**Run 8 gave Keycloak AXIAM's parameters (§0b.2): 46 against AXIAM's 52/s at
2/2, 94 against 98 at 4/4 — the gap was the parameters, not the
implementation** (with the caveat that Keycloak's login ran on a cold JVM
there). AXIAM's server
holds 64 MiB during the burst against Keycloak's 698. Zitadel (default bcrypt
cost) and authentik stay over the gate.

## 2. What changed since draft seven, and the host

| Change | Runs 6–6c | Run 7 | Effect |
|---|---|---|---|
| AXIAM | 1.3.0 / 1.3.1 | **1.4.0** | one round trip per uncached authorization check (was three); client, tenant and account read together on the token endpoints; REST userinfo's session and account read together; the audit worker writes batches of up to 64 rows and no longer sheds rows under load; decision, session-validation and record caches on by default (5 s); an opt-in WebSocket datastore engine |
| Host | instance created 2026-11-20 | new instance from the snapshot | sysbench 71,331 against 53,300 events/s (+34%); competitors +33% to +102% on the same cells (below) |
| Competitors, SurrealDB | pinned | **the same digests** | only AXIAM's image changed |
| Harness | — | `oauth2_refresh_grant` added; C# SDK bench on .NET 10; cache posture recorded per cell | §1, §11 |

**The host control** — the pinned competitor images, run 6 → run 7, p0, 2/2:
Keycloak client credentials 411 → 777 (+89%), introspection 1,940 → 2,849
(+47%), JWKS 5,529 → 9,700 (+75%), userinfo 3,862 → 6,182 (+60%), login 47 →
95 (+102%), refresh 435 → 828 (+90%); Zitadel client credentials 425 → 577
(+36%), introspection 827 → 1,118 (+35%), JWKS 2,031 → 2,696 (+33%), userinfo
859 → 1,192 (+39%); Zitadel's gRPC userinfo, a fixed 200 ms floor, did not
move. So a factor of about 1.3–2.0 on these cells is the host. AXIAM moved
16.8× on authorization checks, 5.9× on REST userinfo and ≥ 10× on token
issuance and introspection; the clean decomposition of that is within run 7
(§3).

## 3. Queries, caches, engine — what each one bought

Run 7 separates 1.4.0's three changes on AXIAM at 2/2, p0. *Caches off*
(`caches=strict`) is the query work alone; *shipped* adds the caches; *WS* adds
the opt-in WebSocket datastore engine. The 1.3.1 column is run 6b's control on
the previous instance (it carries the host).

| scenario | 1.3.1 (run 6b A) | 1.4.0 caches off | 1.4.0 shipped | 1.4.0 WS engine | caches: shipped ÷ off |
|---|---|---|---|---|---|
| client credentials | 1,448 | 2,545 | **≥ 16,890** | ≥ 16,654 | ≥ 6.6× |
| token introspection | 1,438 | 2,458 | **≥ 15,967** | 15,829 | ≥ 6.5× |
| userinfo REST | 1,320 | 4,007 | **8,365** | 10,395 | 2.09× |
| userinfo gRPC | 2,795 | 4,220 | **7,704** | 10,755 | 1.83× |
| authz check REST | 451 | 1,353 | **8,266** | 10,142 | 6.11× |
| authz check gRPC | 572 | 1,633 | **7,769** | 10,489 | 4.76× |
| authz batch REST (ops/s) | 445 | 658 | **8,259** | 9,921 | 12.6× |
| authz batch gRPC (ops/s) | 577 | 704 | **7,527** | 9,879 | 10.7× |
| OAuth2 refresh grant | — | 325 | **413** | 420 | 1.27× |
| session refresh | 305 | 393 | **420** | 431 | 1.07× |
| password login | 46 | 56 | **57** | 54 | 1.02× |
| JWKS | 41,523 | 53,488 | **55,220** | 48,239 | 1.03× |

1. **The query work alone** (1.3.1 → caches off) is 3.0× on REST
   authorization checks and REST userinfo, 2.9× on gRPC checks, 1.5× on gRPC
   userinfo and 1.7–1.8× on token issuance and introspection, on a host worth
   1.3–2.0× — so the code's own share is largest, roughly 1.5–2.3×, on the
   paths whose round trips 1.4.0 merged (authorization, REST userinfo). It does not, alone, overtake Keycloak on introspection (2,458 against
   2,849) or userinfo (4,007 against 6,182).
2. **The caches carry the head-to-head**: on the same host they multiply
   authorization checks 4.8–6.1× (batches 10.7–12.6×), userinfo 1.8–2.1×, and
   take token issuance and introspection past the harness's limit. They do
   little for refresh, login and the refresh grant — writes and hashing are not
   cached. With the caches, the AXIAM server works for its throughput (1.3–1.6
   of 2 cores on the read paths, 2.0 on token issuance, against 0.3–0.8 in run
   6), while SurrealDB stays near its cap on the uncached share of the work.
3. **The WebSocket engine adds 20–40% on reads** (userinfo +24%, gRPC userinfo
   +40%, authorization +20–35%) and cuts the REST p95 from about 47 ms to 5–6
   ms; on writes, login and JWKS it changes nothing measurable. It stays opt-in
   (`AXIAM__DB__ENGINE=ws`) until its reconnect behaviour has the HTTP engine's
   field record.
4. **The cost of the caches** is stated where they are quoted: a revoked
   session or a changed grant is seen at once on the replica that handles the
   write and within 5 s on the others. Deployments that need cross-replica
   revocation on the next request run the caches-off column.

**The harness ceiling.** AXIAM's limiter is "neutralized" in every benchmark
pass at 1,000,000 requests/min per endpoint, about 16,667/s. In every pass that
runs the shipped caches, token issuance and introspection served
14,000–16,950 successful requests/s and the excess was answered 429
(`bench_throttled` equals `bench_failed` in every such cell): those cells
measure the harness, not AXIAM. `benchmarks/targets/axiam/docker-compose.yml`
now defaults the neutralized REST limits to 100,000,000/min.

## 4. Twice the cores (4/4, all targets, shipped caches)

| scenario | AXIAM 2/2 → 4/4 | Keycloak 2/2 → 4/4 | Zitadel 2/2 → 4/4 |
|---|---|---|---|
| client credentials | ≥16,890 → ≥16,804 · harness limit | 777 → 1,593 · **2.05×** · server | 577 → 877 · **1.52×** · none ≥ 95% |
| token introspection | ≥15,967 → ≥16,770 · harness limit | 2,849 → 5,452 · **1.91×** · server | 1,118 → 2,033 · **1.82×** · none ≥ 95% |
| userinfo REST | 8,365 → 14,863 · **1.78×** · SurrealDB | 6,182 → 12,658 · **2.05×** · server | 1,192 → 2,235 · **1.88×** · PostgreSQL |
| userinfo gRPC | 7,704 → 14,141 · **1.84×** · none ≥ 95% | — | 247 → 245 · 0.99× · 200 ms floor |
| JWKS | 55,220 → 49,987 · load generator | 9,700 → 17,863 · **1.84×** · server | 2,696 → 4,913 · **1.82×** · PostgreSQL |
| password login | 57 → 109 · **1.91×** · none ≥ 95% (server 3.4) | 95 → 151 · **1.59×** · server | ✗ |
| OAuth2 refresh grant | 413 → 756 · **1.83×** · SurrealDB | 810 → 1,614 · **1.99×** · server | ✗ |
| session refresh | 420 → 804 · **1.91×** · SurrealDB | 828 → 1,654 · **2.00×** · server | ✗ |
| authz check REST / gRPC | 8,266 / 7,769 → 15,098 / 13,568 · **1.83× / 1.75×** | — | — |
| authz batch REST / gRPC (checks/s) | 41,295 / 37,635 → 71,465 / 60,580 · **1.73× / 1.61×** | — | — |

Every product scales close to 2× where it is CPU-bound (AXIAM 1.61–1.91×,
Keycloak 1.59–2.05×, Zitadel 1.52–1.88×); no head-to-head winner changes. At
4/4, AXIAM's authorization and userinfo cells run at a 4–5 ms p95.

## 5. SurrealDB: the regression, and 1.4.0 on 3.3.5

**On 1.3.1 (run 6c)** the 4.0.1 server cost AXIAM 13–38% of its throughput at
2 CPUs and 8–37% at 4 against a 3.3.5 server (Appendix B), with the largest
losses on read-heavy cells — reads, not only #7667's writes, got more
expensive on 4.0.

**On 1.4.0 (run 7)** the same unsupported pairing passed its short dry run
(every cell at 2 VUs) but **failed under load**: in every repeat, password
login answered errors on every request at 50 VUs (p50 3 s), and every cell
after it that needs a login could not mint one (`refresh session pool: minted
0/50 sessions`), so refresh, introspection, userinfo and gRPC userinfo
recorded nothing. Only the authorization and JWKS cells completed (§10.7,
§10.8). The archive does not record the status codes, so the cause is not
established; 1.4.0 requires SurrealDB 4.0, and the pairing is outside its
support. The 4.0.1 regression on 1.4.0 is therefore **unmeasured**. What run 7
does show is where it can still weigh: 1.4.0's caches take most database work
off the read paths, and the cells SurrealDB still caps are the write paths —
refresh rotation and the uncached share of authorization and userinfo.

Both upstream issues remain open; the database-bound cells will be re-measured
when a fixed SurrealDB release ships.

## 6. Security cost of TLS 1.3 and mutual TLS (run 7, vs p0, valid cells)

| target / scenario | Δ thr p2 (TLS 1.3) | Δ thr p3 (mTLS) |
|---|---|---|
| axiam / userinfo REST / gRPC | −2.4% / −0.6% | −3.1% / 0.0% |
| axiam / authz check REST / gRPC | +1.2% / −2.6% | −2.8% / −2.5% |
| axiam / authz batch REST / gRPC | −3.9% / +2.6% | −7.1% / −0.4% |
| axiam / OAuth2 refresh grant | −1.2% | 0.0% |
| axiam / session refresh | +1.2% | −6.9% |
| axiam / password login | +1.8% | +1.8% |
| axiam / jwks_fetch | **−12.1%** | **−12.5%** |
| axiam / client credentials, introspection | harness limit at every profile | harness limit |
| keycloak / jwks, introspection, userinfo | −13.1%, −5.3%, −2.3% | −10.3%, −6.5%, −4.9% |
| keycloak / client credentials, refresh grant, refresh, login | −0.4%, −3.5%, −4.2%, **−18.9%** | −1.8%, −1.2%, −6.5%, **−18.9%** |
| zitadel (valid cells) | −1.9% … −0.3% | −2.3% … +0.1% |

With the server now doing real work, native mTLS — client certificates
verified in-process, no sidecar — stays within 3.1% of plaintext on userinfo,
single authorization checks and the refresh grant; the REST batch loses 3.9% /
7.1% and session refresh 6.9% under mTLS. JWKS shows the cryptography itself
(−12%), as it does for Keycloak. Keycloak's login loses 18.9% under either
encrypted profile.

## 7. Resource usage (graph-ready)

Average RSS of the *server* container, MiB, run 7 run of record, p0, 2/2:

| scenario | AXIAM | Keycloak | Zitadel |
|---|---|---|---|
| jwks_fetch | **49** | 1 139 | 135 |
| userinfo | **52** | 865 | 127 |
| oauth2_refresh_grant | **51** | 796 | — |
| token_refresh | **51** | 866 | — |
| oauth2_password_login | **64** | 698 | — |
| authz check/batch (no competitor equivalent) | 52–53 | — | — |
| client credentials / introspection | (harness-limited cells, not tabled) | 737 / 830 | 131 / 132 |

Across the run of record AXIAM's server averaged **49–66 MiB**, Keycloak's
698–1,139 MiB, Zitadel's 127–136 MiB and authentik's 559–653 MiB, against the
same 2 GiB cap; at 4/4, AXIAM 85–120, Keycloak 923–1,171, Zitadel 131–136.
Whole stack under load (valid cells, all profiles): AXIAM 351–466 MiB, Keycloak
851–1,243, Zitadel 279–467, authentik 1,181–1,261.

Efficiency, run of record, p0, valid cells (AXIAM's token issuance and
introspection are harness-limited and carry no figure):

| scenario | metric | AXIAM | Keycloak | Zitadel |
|---|---|---|---|---|
| jwks_fetch | cpu·ms/req, whole stack / server | **0.045 / 0.026** | 0.209 / 0.208 | 1.069 / 0.311 |
| userinfo REST | cpu·ms/req, whole stack / server | 0.442 / **0.158** | **0.326** / 0.324 | 2.38 / 0.69 |
| OAuth2 refresh grant | cpu·ms/req, whole stack / server | 6.13 / **0.66** | **2.53** / 2.47 | — |
| password login | cpu·ms/req, whole stack / server | 44.0 / 29.8 | **21.8 / 21.1** | — |
| userinfo REST | req/s per GiB of stack | **20 831** | 6 222 | 2 659 |
| jwks_fetch | req/s per GiB of stack | **133 177** | 7 988 | 9 850 |

Whole-stack, Keycloak is cheaper per request on userinfo, the refresh grant
and login; server-only AXIAM is cheaper on userinfo (half) and the refresh
grant (a quarter) — what remains is SurrealDB work.

**At rest** (whole stack, freshly started, median):

| target | RSS, fresh (MiB) | cgroup working set, fresh (MiB) |
|---|---|---|
| AXIAM | **332** | 208 |
| Zitadel | 581 | **172** |
| Keycloak | 1 047 | 909 |
| authentik | 1 660 | 1 071 |

By resident set AXIAM's stack is the smallest at rest, by cgroup working set
Zitadel's (PostgreSQL's shared buffers count in its resident set).

## 8. Weaknesses and caveats (the honest section)

- **Keycloak leads password login (1.67×) and the OAuth2 refresh grant
  (1.96×)**, at both cap levels. The refresh grant is a SurrealDB write path the
  caches cannot help; login is set by the hash, at Argon2id parameters that
  differ from Keycloak's (more memory, fewer passes, OWASP-equivalent). At
  equal parameters run 8 measured the two about level (§0b.2), with Keycloak
  on a cold JVM.
- **Two AXIAM headline cells of run 7 are lower bounds** set by the harness
  (§3). Run 8 measured them with the limit raised (§0b.1), but against
  competitor figures from run 7 — same VM, a different day. Run 8's AXIAM
  cells ran 8–11% below run 7's, so those multiples are conservative.
- **The head-to-head runs AXIAM's caches**, which trade a 5 s cross-replica
  revocation window for the read-path gains; the caches-off figures are
  published beside them (§3), and Keycloak and authentik run their caches too.
- **A faster host.** Cross-run AXIAM deltas include it (§2).
- **SurrealDB 3.3.5 did not run 1.4.0 end to end** under load in run 7; run 8's
  isolated login diagnostic did not reproduce the failure (§0b.4); the 4.0.x
  regression on 1.4.0 is unmeasured (§5). **SurrealDB 4.0.2 measures the same
  as 4.0.1** (§0b.3).
- **Zitadel**: login invalid (default bcrypt cost), refresh and refresh grant
  fallback operations, userinfo via a client-credentials token, a fixed 200 ms
  gRPC userinfo floor, and a non-CPU limit on token issuance and introspection
  at 4/4. With its object caches on (labelled pass), JWKS 2,696 → 8,517/s,
  userinfo 1,192 → 1,812/s, introspection 1,118 → 1,234/s.
- **authentik**: first valid cells (JWKS 34/s at 2/2; introspection and
  userinfo 38/s at 4/4, p95s near 1.7–1.9 s); login, token and refresh remain
  invalid. No head-to-head statement is made.
- **Not re-verified**: the production rate-limit table (§9, run 5's), the
  minimal profile, the new-feature cells.
- **One cloud VM, shared tenancy**, qualified and steal-free; its vCPUs are SMT
  threads. AXIAM's JWKS saturates the load generator in every pass.

## 9. Production rate limits — carried from run 5, not re-measured

Runs 6 and 7 deferred the production-posture pass, so **nothing in this
section was measured on the cloud VM**. The table below is run 5's (laptop,
1.0.0-alpha24) and is kept because the failing rows are still open: they have
been neither confirmed fixed nor re-measured. The capacity column is run 5's.

**Margins against run 7's capacity.** The unit test
`revised_machine_defaults_stay_far_below_measured_capacity`
(`axiam-api-rest/src/config/rate_limit.rs`) requires every machine default to
sit at least 25× below measured capacity. Run 6 put the `authz_check` default
(1,800/min) only 16× below its 2-CPU capacity; run 7 restores the margin even
with every cache off — 1,353 REST checks/s ≈ 81,000/min, **45×** — and with the
shipped caches it is 8,266/s ≈ 496,000/min, 275×. Token issuance (caches off
2,545/s ≈ 153,000/min, 1,270× the 120/min default) and introspection (2,458/s ≈
147,000/min, 245× the 600/min default) stay far above it.

| endpoint | shipped default (`internet`, per-IP) | run-5 capacity (2c server / 2c DB) | flood enforcement in run 5 (admitted vs configured, ±10% bar) |
|---|---|---|---|
| `POST /api/v1/auth/login` | 10/min | ~69/s (Argon2id-bound) | ✅ PASS — 11/min |
| `POST /oauth2/token` | 120/min | ~2 804/s | ❌ FAIL — 135/min (+12%) |
| `POST /oauth2/introspect` | 600/min | ~4 504/s | ❌ FAIL — 889/min (+48%) |
| `POST /api/v1/authz/check` | 1 800/min | ~1 032/s | ❌ FAIL — 2 699/min (+50%) |
| gRPC authz | 100/s | ~1 268/s | ❌ FAIL — 181/min (~1/33) |
| gRPC identity | 500/s | ~12 307/s | ❌ FAIL — 1 504/min (~1/20) |
| `POST /oauth2/revoke` | 60/min | — | not covered by a scenario |
| gRPC admin / infra | 10/s / 100/s | — | not covered by a scenario |

Posture guidance is unchanged: `internet` (default), `gateway` or `mesh`;
human endpoints keep strict per-IP limits in every profile. The standing
caveat, verbatim: `client_id`-keyed modes are fairness controls between
authenticated well-behaved clients, not abuse controls — the client_id is
attacker-mintable before authentication — so use them only behind an edge
that authenticates callers. `ip` remains the only attacker-resistant key
and stays the default.


## 10. Full result matrix (graph-ready)

One row per (scenario, profile, target) and pass; `±` is the throughput spread
across the three repeats; `cpu` whole-stack cores; `mem` whole-stack MiB;
`bottleneck` the container at ≥ 95% of its cap. Rows failing a validity gate or
carrying a label say so and **must not be charted as an unqualified
head-to-head**. AXIAM's ✗ token-issuance and introspection rows in the
shipped-cache passes are harness-limited (§3): their throughput is a lower
bound, not a failure of AXIAM.

### 10.1 Run 7 — run of record: 2/2, shipped caches, all profiles

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 7527 | 2.5% | 5.0 | 20.0 | 29.0 | 3.84 | 338 | axiam-surrealdb | ✓ |
| authz_batch_grpc | p2 | axiam | 7722 | 3.9% | 5.0 | 19.0 | 28.0 | 3.88 | 434 | axiam-surrealdb | ✓ |
| authz_batch_grpc | p3 | axiam | 7498 | 3.6% | 5.0 | 20.0 | 29.0 | 3.90 | 374 | axiam-surrealdb | ✓ |
| authz_batch_rest | p0 | axiam | 8259 | 5.3% | 2.6 | 46.8 | 52.4 | 3.56 | 374 | axiam-surrealdb | ✓ |
| authz_batch_rest | p2 | axiam | 7933 | 5.3% | 2.8 | 47.0 | 52.2 | 3.76 | 385 | axiam-surrealdb | ✓ |
| authz_batch_rest | p3 | axiam | 7670 | 5.4% | 2.9 | 47.0 | 52.1 | 3.68 | 405 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 7769 | 2.2% | 5.0 | 21.0 | 31.0 | 3.99 | 436 | axiam-surrealdb | ✓ |
| authz_check_grpc | p2 | axiam | 7570 | 1.4% | 5.0 | 20.0 | 30.0 | 3.97 | 457 | axiam-surrealdb | ✓ |
| authz_check_grpc | p3 | axiam | 7571 | 2.3% | 5.0 | 20.0 | 29.0 | 3.89 | 472 | axiam-surrealdb | ✓ |
| authz_check_rest | p0 | axiam | 8266 | 1.6% | 2.7 | 47.5 | 52.5 | 3.56 | 412 | axiam-surrealdb | ✓ |
| authz_check_rest | p2 | axiam | 8367 | 0.7% | 2.6 | 46.4 | 52.2 | 3.67 | 400 | axiam-surrealdb | ✓ |
| authz_check_rest | p3 | axiam | 8032 | 2.0% | 2.8 | 47.0 | 52.3 | 3.56 | 403 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 55220 | 1.9% | 0.6 | 1.4 | 2.1 | 2.47 | 425 | none | ✓ |
| jwks_fetch | p0 | keycloak | 9700 | 2.3% | 1.2 | 4.9 | 72.1 | 2.03 | 1243 | keycloak | ✓ |
| jwks_fetch | p0 | zitadel | 2696 | 1.8% | 6.6 | 70.4 | 72.4 | 2.88 | 280 | zitadel-postgres | ✓ |
| jwks_fetch | p0 | authentik | 34 | 1.0% | 1370.0 | 1865.4 | 2082.6 | 2.94 | 1181 | authentik-postgres | ✓ |
| jwks_fetch | p2 | axiam | 48565 | 1.5% | 0.7 | 1.6 | 2.2 | 2.70 | 420 | none | ✓ |
| jwks_fetch | p2 | keycloak | 8431 | 2.7% | 1.4 | 63.6 | 72.0 | 2.03 | 1112 | keycloak | ✓ |
| jwks_fetch | p2 | zitadel | 2651 | 3.9% | 7.5 | 67.6 | 69.8 | 3.03 | 279 | zitadel-postgres | ✓ |
| jwks_fetch | p2 | authentik | 34 | 1.3% | 1383.6 | 1892.6 | 2123.4 | 2.89 | 1262 | authentik-postgres | ✓ |
| jwks_fetch | p3 | axiam | 48326 | 2.2% | 0.7 | 1.6 | 2.2 | 2.57 | 423 | none | ✓ |
| jwks_fetch | p3 | keycloak | 8703 | 2.3% | 1.4 | 56.8 | 71.9 | 2.03 | 996 | keycloak | ✓ |
| jwks_fetch | p3 | zitadel | 2635 | 0.6% | 7.5 | 67.5 | 69.7 | 3.00 | 281 | zitadel-postgres | ✓ |
| oauth2_client_credentials | p0 | axiam | 16890 | 1.4% | 1.4 | 3.1 | 4.2 | 2.89 | 422 | axiam-server | ✗ invalid |
| oauth2_client_credentials | p0 | keycloak | 777 | 3.2% | 88.0 | 101.0 | 185.4 | 2.17 | 879 | keycloak | ✓ |
| oauth2_client_credentials | p0 | zitadel | 577 | 4.6% | 79.7 | 105.3 | 119.0 | 3.84 | 386 | zitadel,zitadel-postgres | ✓ |
| oauth2_client_credentials | p0 | authentik | 6 | 13.9% | 5518.7 | 20402.6 | 29982.8 | 3.85 | 1270 | none | ✗ invalid |
| oauth2_client_credentials | p2 | axiam | 16474 | 0.9% | 1.3 | 2.5 | 3.3 | 2.94 | 427 | axiam-server | ✗ invalid |
| oauth2_client_credentials | p2 | keycloak | 774 | 6.8% | 88.1 | 100.8 | 183.5 | 2.16 | 1012 | keycloak | ✓ |
| oauth2_client_credentials | p2 | zitadel | 566 | 6.1% | 81.0 | 108.6 | 118.9 | 3.89 | 390 | zitadel,zitadel-postgres | ✓ |
| oauth2_client_credentials | p2 | authentik | 6 | 8.6% | 4987.3 | 20645.3 | 31132.9 | 3.79 | 1262 | none | ✗ invalid |
| oauth2_client_credentials | p3 | axiam | 16206 | 0.2% | 2.7 | 3.6 | 5.4 | 3.00 | 431 | axiam-server | ✗ invalid |
| oauth2_client_credentials | p3 | keycloak | 763 | 4.6% | 88.4 | 101.1 | 186.2 | 2.16 | 1064 | keycloak | ✓ |
| oauth2_client_credentials | p3 | zitadel | 571 | 3.5% | 80.0 | 107.9 | 118.6 | 3.89 | 386 | zitadel,zitadel-postgres | ✓ |
| oauth2_password_login | p0 | axiam | 57 | 3.4% | 872.9 | 906.7 | 921.7 | 2.50 | 404 | none | ✓ |
| oauth2_password_login | p0 | keycloak | 95 | 11.4% | 500.2 | 584.2 | 631.9 | 2.07 | 850 | keycloak | ✓ |
| oauth2_password_login | p0 | zitadel | 2 | 1.3% | 22105.8 | 25039.3 | 27045.7 | 2.03 | 444 | zitadel | ✗ invalid |
| oauth2_password_login | p0 | authentik | 1 | 14.4% | 29234.0 | 43466.4 | 46158.8 | 3.89 | 1262 | none | ✗ invalid, protocol-variant, protocol-variant |
| oauth2_password_login | p2 | axiam | 58 | 0.7% | 849.8 | 880.2 | 898.1 | 2.62 | 412 | none | ✓ |
| oauth2_password_login | p2 | keycloak | 77 | 7.6% | 614.4 | 706.8 | 774.8 | 2.07 | 876 | keycloak | ✓ |
| oauth2_password_login | p2 | zitadel | 2 | 1.0% | 22103.0 | 25183.6 | 26615.0 | 2.03 | 441 | zitadel | ✗ invalid |
| oauth2_password_login | p2 | authentik | 1 | 4.8% | 24865.5 | 42796.3 | 44497.9 | 3.92 | 1286 | none | ✗ invalid, protocol-variant, protocol-variant |
| oauth2_password_login | p3 | axiam | 58 | 5.9% | 848.4 | 872.2 | 885.0 | 2.51 | 459 | none | ✓ |
| oauth2_password_login | p3 | keycloak | 77 | 6.8% | 625.6 | 692.7 | 746.6 | 2.06 | 940 | keycloak | ✓ |
| oauth2_password_login | p3 | zitadel | 2 | 0.9% | 22288.5 | 25316.9 | 27308.6 | 2.03 | 451 | zitadel | ✗ invalid |
| oauth2_refresh_grant | p0 | axiam | 413 | 3.4% | 105.0 | 170.6 | 183.6 | 2.54 | 431 | axiam-surrealdb | ✓ |
| oauth2_refresh_grant | p0 | keycloak | 810 | 6.5% | 86.3 | 101.2 | 188.7 | 2.05 | 980 | keycloak | ✓ |
| oauth2_refresh_grant | p0 | zitadel | 2 | 0.6% | 4833.8 | 8079.5 | 8669.9 | 2.05 | 452 | zitadel | ✗ invalid, fallback-op, fallback-op |
| oauth2_refresh_grant | p0 | authentik | 3 | 10.6% | 8379.9 | 29888.2 | 44589.8 | 4.27 | 1312 | authentik-postgres | ✗ invalid, fallback-op, fallback-op |
| oauth2_refresh_grant | p2 | axiam | 408 | 2.1% | 106.0 | 171.9 | 184.4 | 2.37 | 418 | axiam-surrealdb | ✓ |
| oauth2_refresh_grant | p2 | keycloak | 782 | 8.9% | 87.9 | 101.5 | 188.8 | 2.05 | 983 | keycloak | ✓ |
| oauth2_refresh_grant | p2 | zitadel | 2 | 0.6% | 5397.9 | 7171.7 | 7608.5 | 2.04 | 449 | zitadel | ✗ invalid, fallback-op, fallback-op |
| oauth2_refresh_grant | p2 | authentik | 3 | 17.4% | 7810.1 | 31717.8 | 47725.5 | 4.22 | 1314 | authentik-postgres | ✗ invalid, fallback-op, fallback-op |
| oauth2_refresh_grant | p3 | axiam | 413 | 4.5% | 105.2 | 171.9 | 185.4 | 2.45 | 430 | axiam-surrealdb | ✓ |
| oauth2_refresh_grant | p3 | keycloak | 800 | 6.2% | 86.9 | 101.2 | 188.2 | 2.06 | 1041 | keycloak | ✓ |
| oauth2_refresh_grant | p3 | zitadel | 2 | 0.5% | 5090.6 | 7411.4 | 7799.2 | 2.04 | 456 | zitadel | ✗ invalid, fallback-op, fallback-op |
| token_introspection | p0 | axiam | 15967 | 0.0% | 2.4 | 8.0 | 8.3 | 2.92 | 437 | axiam-server | ✗ invalid |
| token_introspection | p0 | keycloak | 2849 | 1.5% | 3.6 | 81.0 | 84.3 | 2.53 | 1007 | keycloak | ✓ |
| token_introspection | p0 | zitadel | 1118 | 2.0% | 38.4 | 58.6 | 67.4 | 3.85 | 456 | zitadel-postgres | ✓ |
| token_introspection | p0 | authentik | 19 | 14.4% | 2582.5 | 3266.0 | 3517.4 | 2.61 | 1161 | authentik-postgres | ✗ invalid |
| token_introspection | p2 | axiam | 16492 | 0.7% | 2.3 | 3.1 | 4.8 | 2.94 | 436 | axiam-server | ✗ invalid |
| token_introspection | p2 | keycloak | 2697 | 1.7% | 3.8 | 81.1 | 84.6 | 2.52 | 1027 | keycloak | ✓ |
| token_introspection | p2 | zitadel | 1102 | 0.9% | 39.8 | 59.6 | 68.6 | 3.91 | 454 | zitadel,zitadel-postgres | ✓ |
| token_introspection | p2 | authentik | 19 | 16.5% | 2519.9 | 3168.7 | 3398.6 | 2.74 | 1223 | authentik-postgres | ✗ invalid |
| token_introspection | p3 | axiam | 16508 | 0.8% | 2.2 | 3.1 | 4.8 | 3.12 | 434 | axiam-server | ✗ invalid |
| token_introspection | p3 | keycloak | 2663 | 2.4% | 3.9 | 81.3 | 84.5 | 2.52 | 1055 | keycloak | ✓ |
| token_introspection | p3 | zitadel | 1107 | 2.3% | 39.4 | 59.5 | 67.8 | 3.90 | 462 | zitadel,zitadel-postgres | ✓ |
| token_refresh | p0 | axiam | 420 | 3.7% | 103.4 | 171.1 | 183.6 | 2.38 | 434 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| token_refresh | p0 | keycloak | 828 | 1.3% | 84.7 | 100.7 | 187.2 | 2.05 | 1046 | keycloak | ✓, protocol-variant, protocol-variant |
| token_refresh | p0 | zitadel | 2 | 0.7% | 4412.2 | 7478.1 | 8306.4 | 2.05 | 464 | zitadel | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| token_refresh | p0 | authentik | 3 | 12.6% | 9292.2 | 34551.0 | 47976.8 | 3.89 | 1256 | none | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| token_refresh | p2 | axiam | 425 | 1.6% | 102.5 | 169.0 | 181.3 | 2.44 | 441 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| token_refresh | p2 | keycloak | 793 | 2.2% | 87.2 | 101.3 | 187.6 | 2.05 | 1032 | keycloak | ✓, protocol-variant, protocol-variant |
| token_refresh | p2 | zitadel | 2 | 0.3% | 5105.0 | 7668.4 | 8487.5 | 2.04 | 457 | zitadel | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| token_refresh | p2 | authentik | 4 | 25.8% | 7418.9 | 26879.3 | 35383.0 | 4.04 | 1304 | authentik-postgres | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| token_refresh | p3 | axiam | 391 | 5.4% | 105.2 | 181.6 | 193.0 | 2.40 | 438 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| token_refresh | p3 | keycloak | 774 | 4.2% | 88.0 | 101.9 | 188.8 | 2.06 | 1067 | keycloak | ✓, protocol-variant, protocol-variant |
| token_refresh | p3 | zitadel | 2 | 1.1% | 4947.0 | 7396.5 | 7653.4 | 2.05 | 465 | zitadel | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| userinfo | p0 | axiam | 8365 | 2.5% | 2.6 | 47.4 | 56.0 | 3.69 | 411 | axiam-surrealdb | ✓ |
| userinfo | p0 | keycloak | 6182 | 1.8% | 1.5 | 75.3 | 79.7 | 2.01 | 1018 | keycloak | ✓ |
| userinfo | p0 | zitadel | 1192 | 2.1% | 15.3 | 80.8 | 82.9 | 2.84 | 458 | zitadel-postgres | ✓, cc-token-setup |
| userinfo | p0 | authentik | 26 | 2.8% | 1810.3 | 2248.9 | 2471.0 | 3.13 | 1180 | authentik-postgres | ✗ invalid |
| userinfo | p2 | axiam | 8167 | 4.1% | 2.7 | 48.2 | 52.8 | 3.70 | 433 | axiam-surrealdb | ✓ |
| userinfo | p2 | keycloak | 6037 | 3.1% | 1.6 | 75.3 | 79.7 | 2.01 | 1036 | keycloak | ✓ |
| userinfo | p2 | zitadel | 1188 | 0.4% | 16.4 | 79.6 | 81.9 | 2.94 | 454 | zitadel-postgres | ✓, cc-token-setup |
| userinfo | p2 | authentik | 27 | 2.3% | 1790.7 | 2233.2 | 2471.1 | 3.14 | 1236 | authentik-postgres | ✗ invalid |
| userinfo | p3 | axiam | 8103 | 2.6% | 2.7 | 48.0 | 52.8 | 3.53 | 427 | axiam-surrealdb | ✓ |
| userinfo | p3 | keycloak | 5878 | 2.7% | 1.6 | 75.6 | 80.1 | 2.02 | 1049 | keycloak | ✓ |
| userinfo | p3 | zitadel | 1193 | 2.3% | 16.0 | 80.0 | 82.3 | 2.92 | 463 | zitadel-postgres | ✓, cc-token-setup |
| userinfo_grpc | p0 | axiam | 7704 | 4.9% | 5.0 | 23.0 | 32.0 | 3.77 | 442 | axiam-surrealdb | ✓ |
| userinfo_grpc | p2 | axiam | 7655 | 0.8% | 5.0 | 22.0 | 32.0 | 4.01 | 460 | axiam-surrealdb | ✓ |
| userinfo_grpc | p3 | axiam | 7706 | 2.5% | 5.0 | 22.0 | 31.0 | 3.97 | 392 | axiam-surrealdb | ✓ |
| zitadel_userinfo_grpc | p0 | zitadel | 247 | 0.1% | 200.0 | 203.0 | 223.0 | 1.42 | 461 | none | ✓, cc-token-setup |
| zitadel_userinfo_grpc | p2 | zitadel | 246 | 2.0% | 200.0 | 203.0 | 227.0 | 1.36 | 459 | none | ✓, cc-token-setup |
| zitadel_userinfo_grpc | p3 | zitadel | 247 | 0.1% | 200.0 | 202.0 | 215.0 | 1.34 | 467 | none | ✓, cc-token-setup |

### 10.2 AXIAM caches off, 2/2, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 704 | 3.3% | 79.0 | 94.0 | 99.0 | 2.61 | 521 | axiam-surrealdb | ✓ |
| authz_batch_rest | p0 | axiam | 658 | 4.5% | 82.5 | 95.6 | 100.9 | 2.59 | 323 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 1633 | 5.1% | 15.0 | 70.0 | 74.0 | 2.88 | 356 | axiam-surrealdb | ✓ |
| authz_check_rest | p0 | axiam | 1353 | 1.1% | 18.2 | 72.6 | 77.1 | 2.72 | 436 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 53488 | 4.9% | 0.6 | 1.5 | 2.2 | 2.38 | 419 | none | ✓ |
| oauth2_client_credentials | p0 | axiam | 2545 | 2.4% | 9.1 | 61.8 | 65.9 | 2.68 | 401 | axiam-surrealdb | ✓ |
| oauth2_password_login | p0 | axiam | 56 | 1.4% | 875.3 | 926.0 | 947.2 | 2.61 | 441 | none | ✓ |
| oauth2_refresh_grant | p0 | axiam | 325 | 1.5% | 124.9 | 191.0 | 201.4 | 2.57 | 429 | axiam-surrealdb | ✓ |
| token_introspection | p0 | axiam | 2458 | 1.0% | 9.4 | 62.1 | 65.9 | 2.81 | 487 | axiam-surrealdb | ✓ |
| token_refresh | p0 | axiam | 393 | 2.3% | 107.7 | 175.1 | 186.5 | 2.43 | 438 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| userinfo | p0 | axiam | 4007 | 4.0% | 5.6 | 56.1 | 58.4 | 3.31 | 474 | axiam-surrealdb | ✓ |
| userinfo_grpc | p0 | axiam | 4220 | 2.8% | 6.0 | 52.0 | 56.0 | 3.19 | 501 | axiam-surrealdb | ✓ |

### 10.3 AXIAM WebSocket engine, 2/2, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 9879 | 1.6% | 4.0 | 7.0 | 8.0 | 3.91 | 510 | axiam-server | ✓ |
| authz_batch_rest | p0 | axiam | 9921 | 1.0% | 3.0 | 5.8 | 35.1 | 4.03 | 405 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 10489 | 1.3% | 4.0 | 6.0 | 7.0 | 4.11 | 301 | axiam-server | ✓ |
| authz_check_rest | p0 | axiam | 10142 | 0.5% | 2.9 | 5.6 | 35.6 | 3.95 | 416 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 48239 | 0.7% | 0.7 | 1.6 | 2.4 | 2.41 | 422 | none | ✓ |
| oauth2_client_credentials | p0 | axiam | 16654 | 0.6% | 1.5 | 3.3 | 4.5 | 3.02 | 422 | axiam-server | ✗ invalid |
| oauth2_password_login | p0 | axiam | 54 | 1.9% | 911.9 | 967.0 | 1008.6 | 2.65 | 346 | none | ✓ |
| oauth2_refresh_grant | p0 | axiam | 420 | 0.8% | 103.7 | 165.8 | 180.4 | 2.43 | 421 | axiam-surrealdb | ✓ |
| token_introspection | p0 | axiam | 15829 | 3.3% | 2.4 | 7.9 | 8.3 | 3.14 | 437 | axiam-server | ✓ |
| token_refresh | p0 | axiam | 431 | 1.6% | 102.1 | 165.6 | 178.3 | 2.35 | 438 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| userinfo | p0 | axiam | 10395 | 1.3% | 2.8 | 5.0 | 38.3 | 3.84 | 546 | axiam-surrealdb | ✓ |
| userinfo_grpc | p0 | axiam | 10755 | 1.6% | 4.0 | 6.0 | 7.0 | 4.16 | 507 | axiam-server,axiam-surrealdb | ✓ |

### 10.4 All targets, 4/4, shipped caches, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 12116 | 1.6% | 3.0 | 6.0 | 8.0 | 6.32 | 401 | none | ✓ |
| authz_batch_rest | p0 | axiam | 14293 | 2.7% | 2.8 | 4.6 | 5.9 | 7.30 | 433 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 13568 | 2.0% | 3.0 | 5.0 | 7.0 | 7.02 | 492 | none | ✓ |
| authz_check_rest | p0 | axiam | 15098 | 1.6% | 2.7 | 4.4 | 5.5 | 7.32 | 449 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 49987 | 6.8% | 0.6 | 1.6 | 2.4 | 2.56 | 462 | none | ✓, generator_saturated |
| jwks_fetch | p0 | keycloak | 17863 | 2.8% | 1.3 | 3.2 | 41.1 | 4.08 | 1269 | keycloak | ✓ |
| jwks_fetch | p0 | zitadel | 4913 | 1.1% | 6.6 | 34.2 | 39.1 | 6.23 | 291 | zitadel-postgres | ✓ |
| jwks_fetch | p0 | authentik | 56 | 4.6% | 815.7 | 1237.7 | 1449.1 | 4.77 | 1125 | none | ✗ invalid |
| oauth2_client_credentials | p0 | axiam | 16804 | 0.9% | 1.3 | 3.2 | 4.3 | 3.32 | 462 | none | ✗ invalid, generator_saturated |
| oauth2_client_credentials | p0 | keycloak | 1593 | 2.0% | 9.6 | 82.7 | 89.5 | 4.32 | 1138 | keycloak | ✓ |
| oauth2_client_credentials | p0 | zitadel | 877 | 2.8% | 52.0 | 63.2 | 98.7 | 6.71 | 449 | none | ✓ |
| oauth2_client_credentials | p0 | authentik | 7 | 17.2% | 5022.6 | 19044.3 | 28543.5 | 4.18 | 1275 | none | ✗ invalid |
| oauth2_password_login | p0 | axiam | 109 | 0.1% | 445.5 | 477.8 | 486.3 | 4.73 | 449 | none | ✓ |
| oauth2_password_login | p0 | keycloak | 151 | 12.4% | 317.2 | 345.9 | 366.0 | 4.14 | 1090 | keycloak | ✓ |
| oauth2_password_login | p0 | zitadel | 4 | 0.7% | 11367.2 | 12749.0 | 13526.7 | 4.04 | 531 | zitadel | ✗ invalid |
| oauth2_password_login | p0 | authentik | 2 | 5.4% | 20239.0 | 44595.8 | 45092.0 | 4.21 | 1229 | none | ✗ invalid, protocol-variant, protocol-variant |
| oauth2_refresh_grant | p0 | axiam | 756 | 3.8% | 56.5 | 79.8 | 252.8 | 4.85 | 483 | axiam-surrealdb | ✓ |
| oauth2_refresh_grant | p0 | keycloak | 1614 | 1.3% | 8.3 | 85.3 | 94.9 | 4.07 | 1313 | keycloak | ✓ |
| oauth2_refresh_grant | p0 | zitadel | 4 | 0.5% | 2206.1 | 3532.8 | 4045.9 | 4.08 | 529 | zitadel | ✗ invalid, fallback-op, fallback-op |
| oauth2_refresh_grant | p0 | authentik | 3 | 12.2% | 9440.8 | 36101.9 | 50979.9 | 4.28 | 1334 | none | ✗ invalid, fallback-op, fallback-op |
| token_introspection | p0 | axiam | 16770 | 1.2% | 1.4 | 3.2 | 4.3 | 3.87 | 469 | none | ✗ invalid, generator_saturated |
| token_introspection | p0 | keycloak | 5452 | 1.3% | 3.5 | 53.5 | 58.6 | 5.07 | 1310 | keycloak | ✓ |
| token_introspection | p0 | zitadel | 2033 | 1.1% | 22.6 | 29.9 | 32.4 | 7.43 | 531 | none | ✓ |
| token_introspection | p0 | authentik | 38 | 10.7% | 1231.0 | 1787.1 | 2030.3 | 5.06 | 1150 | authentik-postgres | ✓ |
| token_refresh | p0 | axiam | 804 | 3.0% | 53.7 | 76.2 | 90.3 | 4.89 | 488 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| token_refresh | p0 | keycloak | 1654 | 1.4% | 8.2 | 84.6 | 93.7 | 4.09 | 1319 | keycloak | ✓, protocol-variant, protocol-variant |
| token_refresh | p0 | zitadel | 4 | 0.4% | 1996.8 | 3621.8 | 4237.1 | 4.09 | 539 | zitadel | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| token_refresh | p0 | authentik | 3 | 41.3% | 9086.2 | 36278.1 | 49677.1 | 4.02 | 1311 | none | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| userinfo | p0 | axiam | 14863 | 4.7% | 2.8 | 4.6 | 5.8 | 7.08 | 486 | axiam-surrealdb | ✓ |
| userinfo | p0 | keycloak | 12658 | 0.7% | 1.5 | 4.7 | 53.5 | 4.06 | 1371 | keycloak | ✓ |
| userinfo | p0 | zitadel | 2235 | 3.6% | 14.6 | 48.9 | 51.6 | 6.19 | 533 | zitadel-postgres | ✓, cc-token-setup |
| userinfo | p0 | authentik | 38 | 6.7% | 1253.2 | 1725.1 | 1920.7 | 5.17 | 1170 | none | ✓ |
| userinfo_grpc | p0 | axiam | 14141 | 5.4% | 3.0 | 5.0 | 6.0 | 7.07 | 392 | none | ✓ |
| zitadel_userinfo_grpc | p0 | zitadel | 245 | 0.3% | 200.0 | 213.0 | 241.0 | 1.59 | 529 | none | ✓, cc-token-setup |

### 10.5 AXIAM caches off, 4/4, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 1468 | 2.3% | 31.0 | 42.0 | 46.0 | 5.18 | 385 | axiam-surrealdb | ✓ |
| authz_batch_rest | p0 | axiam | 1321 | 4.0% | 34.8 | 45.2 | 49.7 | 5.35 | 427 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 3301 | 3.1% | 13.0 | 21.0 | 24.0 | 5.67 | 474 | axiam-surrealdb | ✓ |
| authz_check_rest | p0 | axiam | 2583 | 3.3% | 17.2 | 25.3 | 29.1 | 5.78 | 412 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 54457 | 3.5% | 0.6 | 1.5 | 2.2 | 2.55 | 457 | none | ✓, generator_saturated |
| oauth2_client_credentials | p0 | axiam | 4938 | 1.5% | 8.9 | 14.2 | 16.8 | 5.69 | 452 | axiam-surrealdb | ✓ |
| oauth2_password_login | p0 | axiam | 105 | 1.9% | 458.7 | 496.6 | 505.1 | 4.64 | 526 | none | ✓ |
| oauth2_refresh_grant | p0 | axiam | 661 | 2.7% | 68.6 | 88.3 | 100.0 | 4.88 | 469 | axiam-surrealdb | ✓ |
| token_introspection | p0 | axiam | 4973 | 1.9% | 8.8 | 14.2 | 17.3 | 5.89 | 399 | axiam-surrealdb | ✓ |
| token_refresh | p0 | axiam | 792 | 0.3% | 56.2 | 75.6 | 89.0 | 4.94 | 479 | axiam-surrealdb | ✓, protocol-variant, protocol-variant |
| userinfo | p0 | axiam | 7373 | 2.4% | 5.9 | 8.5 | 10.1 | 6.76 | 469 | axiam-surrealdb | ✓ |
| userinfo_grpc | p0 | axiam | 8551 | 1.0% | 5.0 | 7.0 | 9.0 | 7.21 | 372 | axiam-surrealdb | ✓ |

### 10.6 Zitadel caches on, 2/2, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| jwks_fetch | p0 | zitadel | 8517 | 1.5% | 4.5 | 9.7 | 11.6 | 2.83 | 296 | zitadel | ✓ |
| oauth2_client_credentials | p0 | zitadel | 606 | 2.1% | 75.2 | 101.3 | 111.1 | 3.68 | 384 | zitadel | ✓ |
| oauth2_password_login | p0 | zitadel | 2 | 1.8% | 22222.2 | 25902.4 | 28142.1 | 2.04 | 460 | zitadel | ✗ invalid |
| oauth2_refresh_grant | p0 | zitadel | 2 | 0.2% | 4955.2 | 7636.3 | 8204.9 | 2.04 | 463 | zitadel | ✗ invalid, fallback-op, fallback-op |
| token_introspection | p0 | zitadel | 1234 | 1.2% | 36.6 | 56.6 | 64.4 | 3.46 | 477 | zitadel | ✓ |
| token_refresh | p0 | zitadel | 2 | 0.5% | 4670.9 | 7514.2 | 7946.4 | 2.06 | 477 | zitadel | ✗ invalid, fallback-op+protocol-variant, fallback-op |
| userinfo | p0 | zitadel | 1812 | 4.8% | 13.6 | 65.5 | 69.7 | 3.31 | 481 | zitadel-postgres | ✓, cc-token-setup |
| zitadel_userinfo_grpc | p0 | zitadel | 244 | 2.0% | 200.0 | 228.0 | 248.0 | 1.21 | 474 | none | ✓, cc-token-setup |

### 10.7 AXIAM 1.4.0 on SurrealDB 3.3.5 (unsupported, incomplete), 2/2, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 6211 | 0.0% | 5.0 | 31.0 | 39.0 | 3.68 | 226 | axiam-surrealdb | ✗ invalid |
| authz_batch_rest | p0 | axiam | 5916 | 1.2% | 3.7 | 52.1 | 55.9 | 3.77 | 280 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 5500 | 6.0% | 5.0 | 41.0 | 48.0 | 3.52 | 281 | axiam-surrealdb | ✓ |
| authz_check_rest | p0 | axiam | 5630 | 3.3% | 3.9 | 52.9 | 56.4 | 3.61 | 295 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 49806 | 2.5% | 0.6 | 1.6 | 2.3 | 2.34 | 399 | none | ✓ |
| oauth2_client_credentials | p0 | axiam | 4010 | 0.0% | 1.0 | 2.2 | 3.0 | 0.18 | 168 | none | ✗ invalid |
| oauth2_password_login | p0 | axiam | — | 0.9% | — | — | — | 0.26 | 168 | none | ✗ invalid |
| oauth2_refresh_grant | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.15 | 159 | none | ✗ invalid |
| token_introspection | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.24 | 162 | none | ✗ invalid |
| token_refresh | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.27 | 165 | none | ✗ invalid, protocol-variant, protocol-variant |
| userinfo | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.18 | 170 | none | ✗ invalid |
| userinfo_grpc | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.09 | 154 | none | ✗ invalid |

### 10.8 AXIAM 1.4.0 on SurrealDB 3.3.5 (unsupported, incomplete), 4/4, p0

| scenario | profile | target | thr (req/s) | ± | p50 (ms) | p95 (ms) | p99 (ms) | cpu | mem | bottleneck | valid / label |
|---|---|---|---|---|---|---|---|---|---|---|---|
| authz_batch_grpc | p0 | axiam | 10698 | 0.0% | 4.0 | 7.0 | 9.0 | 6.61 | 268 | none | ✗ invalid |
| authz_batch_rest | p0 | axiam | 10834 | 1.1% | 3.8 | 6.5 | 7.9 | 7.25 | 323 | axiam-surrealdb | ✓ |
| authz_check_grpc | p0 | axiam | 11068 | 6.0% | 4.0 | 6.0 | 8.0 | 7.26 | 282 | axiam-surrealdb | ✓ |
| authz_check_rest | p0 | axiam | 10898 | 1.4% | 3.8 | 6.6 | 8.0 | 7.27 | 335 | axiam-surrealdb | ✓ |
| jwks_fetch | p0 | axiam | 48225 | 2.0% | 0.6 | 1.7 | 2.4 | 2.57 | 488 | none | ✓, generator_saturated |
| oauth2_client_credentials | p0 | axiam | — | 32130.3% | — | — | — | 0.22 | 205 | none | ✗ invalid |
| oauth2_password_login | p0 | axiam | — | 1.3% | — | — | — | 0.17 | 194 | none | ✗ invalid |
| oauth2_refresh_grant | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.36 | 212 | none | ✗ invalid |
| token_introspection | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.23 | 199 | none | ✗ invalid |
| token_refresh | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.14 | 200 | none | ✗ invalid, protocol-variant, protocol-variant |
| userinfo | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.09 | 188 | none | ✗ invalid |
| userinfo_grpc | p0 | axiam | 0 | 0.0% | 0.0 | 0.0 | 0.0 | 0.21 | 192 | none | ✗ invalid |


## 11. SDK client benchmarks — median-of-3, with a matched wire baseline (run 7)

All eleven SDKs (1.3.1) ran the same four operations against AXIAM 1.4.0 with
its shipped caches (2/2, p0), three passes each, medianed, with a k6 wire
baseline at the same concurrency (authorization-check p95 **2.16 ms** at 16
VUs; run 6: 71 ms). Every SDK ran all three passes with zero errors.
Concurrency-16 SDKs:

| sdk | login p50 (ms) | refresh p50 (ms) | check p50 (ms) | check p95 (ms) | check thr (rps) | check p95 overhead vs wire (ms) |
|---|---|---|---|---|---|---|
| rust | 303.0 | 9.3 | 1.17 | 1.97 | **7 562** | (−0.19) |
| csharp | 303.2 | 11.0 | 1.26 | 2.35 | 7 378 | +0.18 |
| cpp | 301.3 | 9.6 | 1.20 | 1.98 | 6 746 | (−0.19) |
| java | 304.5 | 9.5 | 1.61 | 3.45 | 6 516 | +1.29 |
| kotlin | 304.6 | 8.9 | 1.50 | 3.37 | 5 985 | +1.21 |
| go | 305.0 | 9.0 | 1.76 | 3.51 | 5 275 | +1.35 |
| swift | 306.9 | 9.2 | 1.93 | 3.03 | 5 143 | +0.87 |
| typescript | 307.2 | 10.4 | 6.01 | 9.04 | 2 474 | +6.88 |
| python | 311.3 | 10.3 | 22.31 | 51.06 | 652 | +48.90 |

Serial harnesses (one worker by design; not comparable on throughput): **C**
check 0.67 / 0.90 ms, 1,439 rps; **PHP** 0.92 / 1.21 ms, 1,056 rps.

Client-side footprint (median of three passes):

| sdk | runtime | client CPU (s, whole bench) | peak RSS (MiB) |
|---|---|---|---|
| c *(serial)* | gcc 13, C11 | **2.0** | **10** |
| cpp | g++ 13, C++17 | 2.4 | 15 |
| go | go 1.27 | 4.6 | 34 |
| php *(serial)* | php 8.3 | 5.6 | 39 |
| swift | swift 6.4 | 6.4 | 54 |
| csharp | .NET 10 | 11.6 | 93 |
| typescript | node 22 | 11.6 | 161 |
| rust | rustc 1.99 | 17.9 | 23 |
| kotlin | JVM 21 | 18.4 | 695 |
| java | JVM 21 | 19.5 | 381 |
| python | python 3.12, uvloop | 48.3 | 83 |

- **Authorization checks are now sub-2 ms** from the fastest SDKs (Rust, C++,
  C#: 1.2 ms p50, 6,700–7,600 checks/s at 16 concurrent callers) — the server
  is no longer the floor on this operation.
- **Login and refresh are still server-bound**: 301–311 ms and 8.9–11 ms p50
  across the nine concurrent SDKs.
- **Overhead under 1.5 ms at p95** for seven of nine concurrent SDKs; Rust's
  and C++'s −0.19 ms are within noise and not claimed.
- **Python (+49 ms) and TypeScript (+6.9 ms) now show their own cost** against
  a 2 ms baseline: with the server out of the way, the SDK runtime is what a
  client sees. Both are on the list to profile.
- The C# bench now targets .NET 10 in the harness (no per-run retarget).

## 12. Why build AXIAM at all?

A fair question, and run 7 answers it with both columns visible: Keycloak is
mature, ubiquitous and faster at login and refresh; Zitadel is modern and
small at rest.

**1. Efficient where machine traffic lives — and now measured to be.** With
1.4.0's query work and caches, AXIAM leads every read path in the head-to-head:
token issuance by at least 21.7×, introspection by at least 5.6×, JWKS 5.7×,
REST userinfo 1.35×, from a 49–66 MiB server where Keycloak's holds 698–1,139
MiB. Server-only it spends half Keycloak's CPU per userinfo. The floor Rust
buys reaches the client now that the database is no longer the ceiling on
those paths.

**2. Nobody else treats the machine/IoT edge as the main stage.**
Hierarchy-aware RBAC decisions as a first-class hot path — 8,266 single and
41,295 batched checks/s at 2 CPUs, 71,465 batched at 4; a gRPC data plane at
31× Zitadel's gRPC userinfo; in-process mutual TLS within a few percent of
plaintext. If your workload is humans logging into web apps, Keycloak is faster
at login and refresh today. If it is services and devices asking "may I?" many
times a second, that is what AXIAM is shaped around.

**3. Security posture as defaults, with their price stated.** Argon2id, EdDSA
short-lived tokens, single-use rotating refresh tokens with reuse detection,
append-only audit (batched, and no longer shed under load), encrypted-at-rest
secrets and abuse rate limits ship on. 1.4.0's caches trade a 5 s
cross-replica revocation window for the read-path gains and say so; strict
mode is one setting away and published beside them.

**4. Deny-override RBAC and a real device flow.** An explicit deny beats every
allow at any depth of the resource hierarchy; the OAuth2 Device Authorization
Grant ships end to end.

**And the cons, in the same breath.** A fraction of Keycloak's protocol
surface, ecosystem and community; slower than Keycloak at password login and
about half its speed on the OAuth2 refresh grant; whole-stack CPU per userinfo
above Keycloak's; a stack that carries SurrealDB and RabbitMQ, larger than
Zitadel's by working set at rest; and a datastore a decade younger than
PostgreSQL, whose 4.0 regression on AXIAM's write paths is not yet shown
fixed in a release.

## 13. Summary and what happens next

**Strengths.** AXIAM 1.4.0 leads every read path against the same pinned
competitors: token issuance 25,308/s and introspection 17,594/s (run 8, limit
raised; 32.6× and 6.2× Keycloak), JWKS 55,220/s, REST userinfo 8,365/s, gRPC userinfo
7,704/s, authorization 8,266 single / 41,295 batched checks/s — at 2 CPUs per
container, from a 49–66 MiB server; the SDK fleet checks at 1–2 ms.

**Weaknesses, as plainly.** Keycloak is faster at the OAuth2 refresh grant
(1.96×) and, with its shipped hash parameters, at password login (1.67×) —
at AXIAM's parameters run 8 found the two about level; the
caches carry the read-path lead and trade a 5 s cross-replica revocation
window; SurrealDB 4.0.2 does not fix the write-path cost; SurrealDB 3.3.5 did
not run 1.4.0 end to end in run 7 (not reproduced in isolation), so the 4.0.x
regression on 1.4.0 is unmeasured; authentik and Zitadel still lack valid
cells on login and refresh.

**What is left to optimise**, ranked by runs 7–8's evidence:

1. **Refresh rotation** — a pure SurrealDB write path (server 0.27 cores,
   database pegged, no cache helps): fewer statements per rotation, and the
   #7667 fix if a release carries one (4.0.2 does not, run 8).
2. **Password login** — set by the hash. At equal Argon2id parameters AXIAM
   and Keycloak are about level (run 8), so the remaining lever is the
   parameter choice, not the code: OWASP lists m=7,168 KiB t=5 as equivalent
   to AXIAM's m=19,456 KiB t=2. Any change is a security decision, not a
   benchmark one, and is not proposed here.
3. **The WebSocket engine** — 20–40% more on reads and a 5 ms p95; it needs a
   reconnect record before it can become the default.
4. **The uncached share of reads** — SurrealDB is still at its cap on
   userinfo and authorization with the caches on: the cache-miss path and
   audit writes remain the database load.

**Run 8 — done (§0b).** Token issuance and introspection measured with the
limit raised; Keycloak login at AXIAM's Argon2id parameters; SurrealDB 4.0.2
beside a same-day 4.0.1 control (no change); the 3.3.5 login failure not
reproduced in isolation.

**Next round**: a full head-to-head on one day with the raised limit, so
token issuance and introspection compare like for like with every competitor;
Keycloak login at equal parameters after a JVM warm-up cell; the 3.3.5 failure
reproduced from run 7's cell order; then the write paths against Keycloak after
any rotation change, the deferred passes (production rate-limit table, minimal
profile, new-feature cells) and the Python and TypeScript SDK gaps.

**Harness change for the next round**: the inter-cell pause drops from 60 s
to 10 s on the VM (`run7.sh`; it existed to cool a laptop and to let caches
settle — 10 s still covers the 5 s cache TTL and the audit drain), saving
about 8 hours per full round. Runs before 7 used 60 s.

---

## Appendix A. Carried forward from draft six (run 5, laptop) — not re-measured


These results come from run 5 (1.0.0-alpha24, SurrealDB 3, Dell XPS 15)
and are kept because later sections rely on them. None was re-measured
on the cloud VM.

**The three run-5 investigations, closed.**

- *The TLS plateau was Nagle's algorithm.* With `TCP_NODELAY=false`, TLS
  token issuance sat at 1,172 req/s on a flat 42.8 / 44.1 ms p50/p95
  plateau; with it on (the shipped default since), 2,642 req/s against a
  2,757 plaintext control. An in-namespace `ss -ti` capture showed 18 of
  20 connections frozen behind one unacked segment, waiting out the
  peer's 40 ms delayed-ACK timer.
- *The REST/gRPC authorization asymmetry was the session-revocation
  read.* The 2×2 (decision cache × session-validation cache, checks/s):
  both off REST 1,013 / gRPC 1,248; decision cache on REST 5,597 / gRPC
  11,122; both on REST **11,647** / gRPC 11,172. Revocation with caches on
  (TTL 5 s): through the API a deny was served **262 ms** after the call;
  by out-of-band database deletion, stale allows stopped at 5.2 s, inside
  the TTL-plus-slack bound. Part of gRPC's speed is that it does not
  re-check session revocation per call (`strict_revocation=false` by
  default); token expiry (15 min max) is its revocation bound.
- *The database ceiling.* Two full-table scans on the authorization read
  path were removed (CI now fails on any regression to a table scan);
  capped checks went 753 → 1,010–1,032/s, and the 2 → 4 database-core
  delta narrowed to +75–79%, reframing the ceiling as database
  concurrency rather than per-query waste. Run 6b's doubling (§3) is
  consistent with it.

**Minimal-profile resting footprint (T23.8.3, 2026-10-05, sandbox, native
server binary, SurrealDB 3.2.5).** Minimal (server + SurrealDB) **207.3
MiB** RSS; full (+ RabbitMQ) **330.9 MiB**; the broker is about 124 MiB,
37% of the full stack, at rest. Method and raw samples in
[`benchmarks/resting-footprint/`](resting-footprint/2026-10-05/). Not
comparable cell for cell with §7's container figures.

## Appendix B. Runs 6, 6b and 6c (the seventh draft), condensed

The seventh draft is in this file's git history; these are the results later
sections cite. Runs 6–6c ran on a different VM instance (sysbench 53,300
events/s) with AXIAM 1.3.0 (run 6) and 1.3.1 (6b, 6c), caches off as shipped
then.

### B.1 Run 6 (2026-11-20/21) and run 6b (2026-11-21/22), p0, median of 3

| scenario | AXIAM 2/2 | Keycloak 2/2 | Zitadel 2/2 | AXIAM 4/4 (6b) | Keycloak 4/4 (6b) | Zitadel 4/4 (6b) |
|---|---|---|---|---|---|---|
| client credentials | 1 610 | 411 | 425 | 3 234 | 934 | 704 |
| token introspection | 1 582 | 1 940 | 827 | 3 272 | 3 952 | 1 522 |
| JWKS | 43 640 | 5 529 | 2 031 | (generator-bound) | 10 832 | 3 953 |
| userinfo REST | 1 411 | 3 862 | 859 | 2 963 | 7 807 | 1 677 |
| userinfo gRPC | 3 078 | — | 245 | 6 369 | — | 226 |
| authz check REST / gRPC | 492 / 645 | — | — | 1 007 / 1 320 | — | — |
| session refresh (protocol-variant) | 347 | 435 | ✗ | 707 | 943 | ✗ |
| password login | 49 | 47 | ✗ | 93 | 98 | ✗ |

Run 6's findings: AXIAM bound by SurrealDB on all 27 database-bound cells
while its server used 0.27–0.84 of 2 cores; Keycloak ahead on introspection and
REST userinfo; a shared 65–90 ms p95 band that run 6b showed to be CPU-quota
throttling; AXIAM 1.3.1 measured 5–12% below 1.3.0 at equal caps,
unexplained.

### B.2 Run 6c (2026-11-23/24): what the SurrealDB 4.0.1 server cost AXIAM 1.3.1

*Carried verbatim from the seventh draft; its section references (§3, §5.1, §10.4, §10.5) are to that draft.*

**One variable: the database server.** The same AXIAM 1.3.1 image, by
digest, ran the matrix (all three profiles) against a **SurrealDB 3.3.5**
server — the last release before 4.0 — at both cap levels, on the same
VM, on a freshly created database volume for every block (a 4.x volume
cannot be opened by 3.x). The dry runs passed at both caps and all 66
cells are valid. It is compared at p0-plaintext with run 6b's AXIAM 1.3.1
on 4.0.1 at equal caps.

> **Label on every run-6c number: SurrealDB 3.3.5 server, unsupported,
> benchmark-only.** AXIAM 1.3 requires 4.0. Its locked 4.0.0 client
> accepts a 3.x server (`SUPPORTED_VERSIONS = ">=3.0.0-alpha.1, <5.0.0"`),
> and the only SurrealQL change between the last 3.x commit and v1.3.1 is
> a bound `$cutoff` in the rate-limit sweep — but CI last ran these
> queries against 3.3.4, not 3.3.5, and never with a 4.0 client against a
> 3.x server. Passing dry runs show the benchmarked paths work, not that
> the product does. 3.3.5 also carries RUSTSEC-2026-0452 and
> RUSTSEC-2026-0454, which 4.0 fixed.

| scenario (p0) | 2/2: 4.0.1 → 3.3.5 · ratio · **4.0.1's cost** | 4/4: 4.0.1 → 3.3.5 · ratio · **4.0.1's cost** | SurrealDB cores per 1,000 req, 2/2 |
|---|---|---|---|
| client credentials | 1,448 → 1,970 · 1.36× · **26%** | 3,234 → 3,853 · 1.19× · **16%** | 1.40 → 1.04 (−26%) |
| token introspection | 1,438 → 1,661 · 1.16× · **13%** | 3,272 → 3,609 · 1.10× · **9%** | 1.41 → 1.23 (−13%) |
| userinfo REST | 1,320 → 2,081 · 1.58× · **37%** | 2,963 → 4,372 · 1.48× · **32%** | 1.54 → 0.98 (−36%) |
| userinfo gRPC | 2,795 → 4,026 · 1.44× · **31%** | 6,369 → 8,743 · 1.37× · **27%** | 0.73 → 0.51 (−30%) |
| refresh | 305 → 450 · 1.48× · **32%** | 707 → 771 · 1.09× · **8%** | 6.62 → 4.49 (−32%) |
| authz check REST | 451 → 714 · 1.58× · **37%** | 1,007 → 1,593 · 1.58× · **37%** | 4.48 → 2.84 (−37%) |
| authz check gRPC | 572 → 914 · 1.60× · **37%** | 1,320 → 1,955 · 1.48× · **32%** | 3.53 → 2.22 (−37%) |
| authz batch REST (ops/s) | 445 → 716 · 1.61× · **38%** | 974 → 1,556 · 1.60× · **37%** | 4.54 → 2.84 (−38%) |
| authz batch gRPC (ops/s) | 577 → 679 · 1.18× · **15%** | 1,229 → 1,540 · 1.25× · **20%** | 3.50 → 2.99 (−15%) |
| password login | 46 → 47 · 1.02× | 93 → 89 · 0.96× | 14.8 → 8.1 |
| JWKS (no database) | 41,523 → 40,430 · 0.97× | 43,232 → 41,737 · 0.97× | — |

"4.0.1's cost" is `1 − thr(4.0.1) ÷ thr(3.3.5)`: how much throughput the
4.0.1 server takes from AXIAM.

**How much the two bugs cost AXIAM, measured.** On the nine
database-bound cells the **SurrealDB 4.0.1 server costs AXIAM 13–38% of
its throughput at 2 CPUs (median 32%) and 8–37% at 4 CPUs (median
27%)**; on 3.3.5 the database needs 13–38% less CPU per request.
Attributed carefully:

- **#7716 contributes nothing**: AXIAM defines no events.
- **#7667 is the known candidate**, and the measurement is of the whole
  4.0.1 server against 3.3.5 — #7667 plus anything else that changed in
  4.0. The shape **does not follow #7667 alone**. #7667 describes a cost on
  write statements with reads almost unchanged, so the write-heavy cells
  (token issuance, refresh, login) should gain most on 3.3.5. At 4 CPUs
  they gain least — 4.0.1 costs token issuance, introspection and refresh
  **8–16%** — and the read-heavy authorization checks and userinfo gain
  most, **20–37%**. The gRPC cells settle which explanation holds: gRPC
  userinfo is **one read** per request and gRPC authorization **three
  reads**, with no session check and no audit row by default (§5.1) — no
  write at all — and 4.0.1 still costs them **15–37%** (single checks and userinfo 27–37%, batches 15–20%). **4.0.1's extra
  cost is not only on writes.** The REST cells also write one audit row
  per request (§5.1), which is #7667's territory, but the read cost alone
  is enough to explain most of the loss.
- **The bottleneck does not move.** SurrealDB stays at its cap in every
  database-bound cell except refresh at 4/4 (3.73 of 4 cores, server 0.68,
  bottleneck none). Each request simply costs the database less.
- **Login and JWKS do not depend on the server version** (within ±5% and
  ±3%), as predicted.
- **3.3.5 recovers part of the drop since run 5, not all of it** (§2), and
  even on 3.3.5 Keycloak would still lead introspection and REST userinfo
  at both cap levels.

**Our reading.** The run-6c figures are the ones that represent AXIAM's
own performance; the 4.0.1 figures carry the server regression on top.
We expect AXIAM to return to the 3.3.5 level once SurrealDB fixes its 4.0
regressions, and the database-bound cells will be re-measured on this VM
when a fixed release ships. Until then, the 4.0.1 figures are what a
supported deployment gets.

---
*Sources: run 7 (2026-12-03/05) on one Infomaniak Public Cloud
`a16-ram64-disk80-perf1` instance (AMD EPYC Genoa, 16 vCPUs, 64 GiB) booted from
the run-6 snapshot, driven by `infra/bench-vm/scripts/run7.sh` (runbook
`claude_dev/bench-vm-runbook.md` §15): the run of record (median-of-3 capped
matrix × p0/p2/p3 × four targets, 68/95 valid), and p0 passes — all targets at
4/4 (24/34), AXIAM caches off at 2/2 and 4/4 (12/12 each), AXIAM on the
WebSocket engine (11/12), Zitadel caches on (5/8), AXIAM on SurrealDB 3.3.5 at
2/2 and 4/4 (4/12 each); resting footprints of four stacks; an 11-SDK
median-of-3 pass with matched-VU wire baseline and client CPU/RSS telemetry;
per-cell k6 summaries, 1-second container and host telemetry, steal sampled
throughout (mean 0.00%), every image digest in every cell's metadata,
`cache_profile` in every cell; aggregated by `runner/report.py`. Images: AXIAM
1.4.0 (digest in `results/provenance/images.txt`); SurrealDB 4.0.1
(`sha256:408eb8e5…`) and, for the labelled pass, 3.3.5 (`sha256:3db515b8…`);
Keycloak 26.8.1, Zitadel v4.19.5, authentik 2026.8.5, PostgreSQL 16, RabbitMQ 4
at run 6's digests (`infra/bench-vm/scripts/run7-pins.env`). Runs 6–6c: the
seventh draft (git history) and Appendix B. Metric definitions:
[`docs/methodology.md`](docs/methodology.md).*
