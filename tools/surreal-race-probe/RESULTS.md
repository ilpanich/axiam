# surreal-race-probe — recorded results

Every measurement this project makes about whether SurrealDB serialises two
concurrent read-modify-writes on one row lives here, pinned to the versions it
was taken against.

It is pinned because the property is not a documented guarantee. SurrealDB says
nothing about write-write conflict detection, so a bump can change it in either
direction without a changelog entry — and AXIAM's single-use credentials
(ilpanich/axiam#302) depend on it. A number without its versions beside it is
not a measurement, it is a memory.

`.github/workflows/surreal-race-probe.yml` re-runs the surrealkv rows whenever
`Cargo.lock` moves `surrealdb`, `surrealdb-core` or `surrealkv`. **Whoever
lands that bump records the new numbers here**, as a new section — append, do
not overwrite. What the previous version did is the only thing that makes the
new number mean anything.

Correct behaviour is exactly one winner per round. Zero winners is also a
failure: a row consumed but claimable by nobody is a burned credential.

---

## surrealdb 4.1.5 / surrealdb-core 4.1.5 / surrealkv 1.4.0

**Taken:** 2026-12-29, for the Dependabot minor-patch update in PR #1139. It moved
`surrealdb` and `surrealdb-core` from 4.1.2 to 4.1.5; `surrealkv` is unchanged at 1.4.0.
**Host:** Linux x86_64, **4 cores** (a cloud sandbox VM), embedded engine, multi-threaded
tokio, release build, a fresh `PROBE_DIR` per run. **The host was not idle:** a compile at
the lowest CPU priority (`nice` 19, two jobs) ran beside both measurements.
**Probe commit:** the one that re-pinned this lockfile to `=4.1.5`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted | Wall time |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|-----------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 30 840 / 40 000 (77%)       | 39 s      |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  | 76 s      |

No unexpected errors in either run.

### What changed against 4.1.2

The property holds in both shapes. The `tx` abort rate is nine points lower (77.1% against
86.4%) and both runs took about a quarter longer. The compile beside them can explain both,
so neither figure says anything about the engine.

---

## surrealdb 4.1.2 / surrealdb-core 4.1.2 / surrealkv 1.4.0

**Taken:** 2026-12-22, for the Dependabot minor-patch update in PR #965. It moved
`surrealdb` and `surrealdb-core` from 4.1.0 to 4.1.2; `surrealkv` is unchanged at 1.4.0.
**Host:** Linux x86_64, **4 cores** (a cloud sandbox VM, not otherwise controlled for
load), embedded engine, multi-threaded tokio, release build, a fresh `PROBE_DIR` per run.
**Probe commit:** the one that re-pinned this lockfile to `=4.1.2`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted | Wall time |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|-----------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 34 573 / 40 000 (86%)       | 31 s      |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  | 60 s      |

No unexpected errors in either run.

### What changed against 4.0.2

Nothing measurable. The property holds in both shapes, and the `tx` abort rate (86.4%) is
within two points of the 4.0.2 figure (85.0%) on the same class of host, so the 4.0
contention regression recorded below is still present.

The comparison is with 4.0.2 because **4.1.0 was never measured**: the workspace moved to
`surrealdb` 4.1.0 and `surrealkv` 1.4.0 on 2026-12-10 without re-pinning this probe. This
section is therefore also the first measurement of `surrealkv` 1.4.0.

---

## surrealdb 4.0.2 / surrealdb-core 4.0.2 / surrealkv 1.3.0

**Taken:** 2026-12-08, for the Dependabot minor-patch update in PR #914. It moved
`surrealdb` and `surrealdb-core` from 4.0.1 to 4.0.2; `surrealkv` is unchanged at 1.3.0.
**Host:** Linux x86_64, **4 cores** (a cloud sandbox VM, not otherwise controlled for
load), embedded engine, multi-threaded tokio, release build, a fresh `PROBE_DIR` per run.
**Probe commit:** the one that re-pinned this lockfile to `=4.0.2`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted | Wall time |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|-----------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 33 981 / 40 000 (85%)       | 28 s      |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  | 52 s      |

No unexpected errors in either run.

### What changed against 4.0.1

Nothing measurable. The property holds in both shapes; the `tx` abort rate (85.0%) is
within a point of the 4.0.1 figure (86.3%) on the same class of host, so the patch release
neither fixes nor worsens the 4.0 contention regression recorded below.

---

## surrealdb 4.0.1 / surrealdb-core 4.0.1 / surrealkv 1.3.0

**Taken:** 2026-11-18, for the Dependabot minor-patch update in PR #871. It moved
`surrealdb` and `surrealdb-core` from 4.0.0 to 4.0.1; `surrealkv` is unchanged at 1.3.0.
**Host:** Linux x86_64, **4 cores** (a cloud sandbox VM, not otherwise controlled for
load), embedded engine, multi-threaded tokio, release build, a fresh `PROBE_DIR` per run.
**Probe commit:** the one that re-pinned this lockfile to `=4.0.1`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted | Wall time |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|-----------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 34 524 / 40 000 (86%)       | 31 s      |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  | 53 s      |

No unexpected errors in either run.

### What changed against 4.0.0

Nothing measurable. The property holds in both shapes, and the `tx` abort rate (86.3%)
sits on the 4.0.0 4-core figure (86.9–87.0%), so the patch release neither fixes nor
worsens the 4.0 contention regression recorded below. Wall times are not comparable to
the 4.0.0 rows: this host is a shared VM, not the idle machine those were taken on.

---

## surrealdb 4.0.0 / surrealdb-core 4.0.0 / surrealkv 1.3.0

**Taken:** 2026-11-07, for the SurrealDB 4 migration (branch `chore/surrealdb-4`). It
moved `surrealdb` and `surrealdb-core` from 3.3.5 to 4.0.0 and `surrealkv` from 0.21.4
to 1.3.0, a new on-disk format.
**Host:** Linux x86_64, **24 cores**, embedded engines, multi-threaded tokio, otherwise
idle. Each `surrealkv` run used its own fresh `PROBE_DIR`, as CI does.
**Probe commit:** the one that re-pinned this lockfile to `=4.0.0` and removed the
RocksDB engine, which SurrealDB 4 no longer has.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 33 094 / 40 000 (83%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |

`kv-mem` was not re-measured; it is not part of the CI gate. RocksDB is gone.

### What changed against 3.3.5

The property AXIAM depends on holds: zero double winners and zero burned rounds over
40 000 contended attempts in both shapes.

The `tx` abort rate rose, and a same-host comparison settles that it is the
engine. Both versions, the same 24-core host, three runs each, 5000 × 8, and the
4-core rows pinned with `taskset -c 0-3` (3.3.5 there reproduces the historical
36%, so those rows are comparable to the older sections):

| Host     | Engine | `tx` aborted          | `tx` time | `nonce` time |
|----------|--------|-----------------------|-----------|--------------|
| 24 cores | 3.3.5  | 75.2–75.3%            | 5–6 s     | 6 s          |
| 24 cores | 4.0.0  | 81.8–82.1%            | 14–15 s   | 30–31 s      |
| 4 cores  | 3.3.5  | 36.9–37.0%            | 5–6 s     | 6–7 s        |
| 4 cores  | 4.0.0  | 86.9–87.0%            | 10–11 s   | 25–26 s      |

Every run had exactly one winner per round and no unexpected error.

So 4.0 aborts far more often under contention (37% → 87% on 4 cores), and each
commit is slower: `nonce`, which never aborts, takes 4–5× as long. Disk sync is
not the cause: 3.3.5 also defaults to `sync=every`, and the in-memory engine and
`surrealkv` with `sync=never` show the same gap. The cost is CPU, about 350 µs
per write statement, 47% of it in `surrealdb_core::exec::ir`, the new query
compiler, which appears to rebuild the plan on every execution. Slower writes
keep each transaction open longer, so more racers overlap and more of them
abort. This is reported upstream as a SurrealDB 4.0 regression.

More aborts mean more retries, and more chances for a caller to misread an abort.
Two did: CIBA's and the device grant's `redeem` both answered "already used" when
a concurrent poll's `last_polled_at` write aborted them, refusing an approved
request nobody had used. Both now retry. The device grant's defect was latent on
3.3.5 too (5 of 6 runs of its new race test failed there), so it was not caused
by 4.0, only made more frequent by it.

---

## surrealdb 3.3.5 / surrealdb-core 3.3.5 / surrealkv 0.21.4

**Taken:** 2026-11-03, for the Dependabot update in PR #848. It moved `surrealdb` and
`surrealdb-core` from 3.3.4 to 3.3.5; `surrealkv` stayed at 0.21.4 and the in-memory
engine `surrealmx` was not touched.
**Host:** Linux x86_64, 4 vCPU, embedded engines, multi-threaded tokio, otherwise
idle. Each `surrealkv` run used its own fresh `PROBE_DIR`, as CI does.
**Probe commit:** the one that re-pinned this lockfile to `=3.3.5`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 14 531 / 40 000 (36%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |

`kv-mem` and `rocksdb` were not re-measured. Neither is part of the CI gate.

### What changed against 3.3.4

Nothing in the property AXIAM depends on. `surrealkv` still gives zero double
winners and zero burned rounds over 40 000 contended attempts in both shapes, and
its `tx` abort rate (36%, 14 531 against 14 548) is indistinguishable from the 3.3.4 run.

---

## surrealdb 3.3.4 / surrealdb-core 3.3.4 / surrealkv 0.21.4

**Taken:** 2026-10-14, for the Dependabot update in PR #662. It moved `surrealdb` and
`surrealdb-core` from 3.3.0 to 3.3.4; `surrealkv` stayed at 0.21.4 and the in-memory
engine `surrealmx` stayed at 0.27.0.
**Host:** Linux x86_64, 4 vCPU, embedded engines, multi-threaded tokio, otherwise
idle. Each `surrealkv` run used its own fresh `PROBE_DIR`, as CI does.
**Probe commit:** the one that re-pinned this lockfile to `=3.3.4`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 14 548 / 40 000 (36%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |
| `kv-mem`       | `tx`      | 1200 × 8, ×2    | **0** in each run     | 0                     | 3 376–3 483 / 9 600 (35–36%) |
| `kv-mem`       | `nonce`   | 1200 × 8        | **0**                 | 0                     | 0 / 9 600                   |

`rocksdb` was not re-measured. It is not part of the CI gate.

### What changed against 3.3.0

Nothing in the property AXIAM depends on. `surrealkv` still gives zero double
winners and zero burned rounds over 40 000 contended attempts in both shapes, and
its `tx` abort rate (36%) matches the 3.3.0 run on the same class of host.
`kv-mem` stayed clean in this smaller run as well; as in the 3.3.0 section, that is
an observation only, and `kv-mem` stays excluded and attested against.

---

## surrealdb 3.3.0 / surrealdb-core 3.3.0 / surrealkv 0.21.4

**Taken:** 2026-09-25, for the dependency update in PR #501. It moved `surrealdb` and
`surrealdb-core` from 3.2.4 to 3.3.0, and `surrealkv` stayed at 0.21.4. The same bump
moved the in-memory engine `surrealmx` from 0.22.0 to 0.27.0. That crate is what
`kv-mem` runs on, and the gate does not track it.
**Host:** Linux x86_64, 4 vCPU, embedded engines, multi-threaded tokio, otherwise
idle. Each `surrealkv` run used its own fresh `PROBE_DIR`, as CI does.
**Probe commit:** the one that re-pinned this lockfile to `=3.3.0`.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 14 534 / 40 000 (36%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |
| `kv-mem`       | `tx`      | 1200 × 8, ×4    | **0** in each run     | 0                     | 3 490–3 517 / 9 600 (36%)   |
| `kv-mem`       | `tx`      | 5000 × 8        | **0**                 | 0                     | 14 632 / 40 000 (37%)       |
| `kv-mem`       | `nonce`   | 1200 × 8, ×3    | **0** in each run     | 0                     | 0 / 9 600                   |
| `kv-mem`       | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |

`rocksdb` was not re-measured. It is not part of the CI gate.

### What changed against 3.2.4

For `surrealkv`, which is the engine AXIAM deploys and the one the gate measures,
nothing changed in the property AXIAM depends on. It still gives zero double winners
and zero burned rounds over 40 000 contended attempts in both shapes. Its `tx` abort
rate is 36%, down from 87% on the 12 vCPU host and 57% on the earlier 4 vCPU host.
The abort rate is the engine arbitrating, and it depends on how many racers overlap
in practice. So this number does not compare across hosts or releases. The zero in
the winners column is the measurement.

`kv-mem` did not leak in any of nine runs: 0 double winners over 78 400 contended
`tx` attempts in five runs and 68 800 `nonce` attempts in four. Every earlier section recorded leaks at
1200 × 8 (3 to 23 rounds for `tx`, 3 to 10 for `nonce`), so this is the first
measurement that reads differently. The likely cause is the `surrealmx` move from
0.22.0 to 0.27.0, but this probe cannot establish that, and a clean result does not
prove a guarantee. **Nothing downstream changes because of it.** `kv-mem` stays
excluded from deployments and from CI. The startup engine attestation still refuses
it unless the dev-only override is set. The README's canonical-falsifier note stays as
it is, because it describes the engine that the #302 decision was made on. If a later bump brings the leak back, this
section is the baseline for "it was clean on 3.3.0".

---

## surrealdb 3.2.4 / surrealdb-core 3.2.4 / surrealkv 0.21.4

**Taken:** 2026-09-18, for the dependency update in PR #481 (`8fc27c243`). It moved
the workspace's `surrealkv` from 0.21.3 to 0.21.4, and `surrealdb` / `surrealdb-core`
stayed at 3.2.4.
**Host:** Linux x86_64, 12 vCPU, embedded engines, multi-threaded tokio, otherwise
idle. Each `surrealkv` run used its own fresh `PROBE_DIR`, as CI does.
**Probe commit:** the one that re-pinned this lockfile.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 34 732 / 40 000 (87%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |
| `kv-mem`       | `tx`      | 1200 × 8        | **3**                 | 0                     | 8 115 / 9 600 (85%)         |
| `kv-mem`       | `nonce`   | 1200 × 8        | **10**                | 0                     | 0 / 9 600                   |

`rocksdb` was not re-measured. It is not part of the CI gate, and the bump does
not touch it.

### What changed against surrealkv 0.21.3

Nothing in the property AXIAM depends on. `surrealkv` is still at zero double
winners and zero burned rounds over 40 000 contended attempts in both shapes. Its
`tx` abort rate went from 57% to 87%. That reads as the host (12 vCPU against 4
for the 0.21.3 row), because more racers actually run in parallel and so collide
more often. It does not read as an engine change: the abort rate is the engine
*arbitrating*, and a higher rate on a wider host is the expected direction.
`kv-mem` still leaks in both shapes. `tx` gave 3 rounds in 1200, below the 12 and
23 recorded earlier. `nonce` gave 10, above the earlier 3 and 6. The two moving in
opposite directions is the same bounce at this sample size that the 3.2.3
comparison describes, and it is not a trend. `kv-mem` remains excluded from CI,
per the README's canonical-falsifier note.

---

## surrealdb 3.2.4 / surrealdb-core 3.2.4 / surrealkv 0.21.3

**Taken:** 2026-08-13, for X6 (the change that closed #302).
**Host:** Linux x86_64, 4 vCPU, embedded engines, multi-threaded tokio.
**Probe commit:** the one that added this file.

| Datastore      | Mechanism | Rounds × racers | Rounds with >1 winner | Rounds with 0 winners | Attempts the engine aborted |
|----------------|-----------|-----------------|-----------------------|-----------------------|-----------------------------|
| `kv-surrealkv` | `tx`      | 5000 × 8        | **0**                 | 0                     | 22 834 / 40 000 (57%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8        | **0**                 | 0                     | 0 / 40 000                  |
| `kv-mem`       | `tx`      | 1200 × 8        | **12**                | 0                     | 5 377 / 9 600 (56%)         |
| `kv-mem`       | `nonce`   | 1200 × 8        | **3**                 | 0                     | 0 / 9 600                   |
| `kv-rocksdb`   | `tx`      | 1200 × 8        | **0**                 | 0                     | 4 989 / 9 600 (52%) †       |
| `kv-rocksdb`   | `nonce`   | 1200 × 8        | **0**                 | 0                     | 0 / 9 600 †                 |

† The two rocksdb runs shared the host with a concurrent `cargo test`, unlike
the four rows above them. That does not weaken a zero — contention widens the
window the probe is looking for, so a clean run under load is stronger evidence,
not weaker — but it does explain the abort rate landing at 52% against 85% on
the unloaded 3.2.3 host. Read that cell as "the engine still arbitrates", not as
a rate to compare across sections. `rocksdb` is not part of the CI gate; AXIAM
deploys `surrealkv` in compose and in the k8s StatefulSet, and re-measuring
rocksdb costs a ~20 minute C++ build.

Read the abort column before the winners column. `kv-mem` is **not** failing to
arbitrate — it aborts contended attempts at 56%, essentially the rate
`surrealkv` manages at 57%. It arbitrates and then occasionally misses,
silently, with both callers receiving the pre-transition row and neither
receiving an error.

### What changed against 3.2.3

Nothing that matters, which is the useful finding. `surrealkv` is still at zero
double winners over 40 000 contended attempts in both shapes, and its abort rate
moved from 54% to 57% — noise on a differently-loaded host, not a behaviour
change. `rocksdb` is still at zero in both shapes. `kv-mem` still leaks in both
shapes: 12 rounds in 1200 for `tx` against 23 previously, and 3 against 6 for
`nonce`. Both `kv-mem` figures bounce substantially between runs at this sample
size, which is itself the point — a 1-in-100 defect is not something a single CI
run can be trusted to catch, and it is why `kv-mem` has no test in CI (see the
README's canonical-falsifier note).

The probe's `surrealdb` pin moved from `=3.2.3` to `=3.2.4` in the same change,
so that it measures what the workspace resolves. `scripts/check-probe-pin.sh`
now enforces that alignment; before X6 the two had already drifted apart and
nothing noticed.

---

## surrealdb 3.2.3 / surrealdb-core 3.2.4 / surrealkv 0.21.3

**Taken:** 2026-08, during the #302 re-investigation, before X6.
**Host:** Linux x86_64, embedded engines, multi-threaded tokio.

| Datastore      | Mechanism | Rounds × racers   | Rounds with >1 winner | Attempts the engine aborted |
|----------------|-----------|-------------------|-----------------------|-----------------------------|
| `kv-mem`       | `tx`      | 1200 × 8          | **23**                | 5 229 / 9 600 (54%)         |
| `kv-mem`       | `tx`      | 1200 × 8 (re-run) | **10**                | 5 219 / 9 600 (54%)         |
| `kv-mem`       | `nonce`   | 1200 × 8          | **6**                 | 0 / 9 600                   |
| `kv-surrealkv` | `tx`      | 5000 × 8          | 0                     | 21 613 / 40 000 (54%)       |
| `kv-surrealkv` | `nonce`   | 5000 × 8          | 0                     | 0 / 40 000                  |
| `kv-rocksdb`   | `tx`      | 1200 × 8          | 0                     | 8 154 / 9 600 (85%)         |
| `kv-rocksdb`   | `nonce`   | 1200 × 8          | 0                     | 0 / 9 600                   |

This is the run that found the defect engine-specific: the `kv-mem` numbers
behind #302 were being read as a property of SurrealDB, and they are a property
of the engine AXIAM's tests happened to open. It is why
`docker-compose.e2e.yml` stopped running `memory`, why the k8s StatefulSet names
`surrealkv:` explicitly, and why the serialisation tests in `axiam-db` open a
surrealkv datastore via `tests/common`.

---

## Earlier: the in-tree measurements behind #302

Before this probe existed, the numbers came from `axiam-db`'s own integration
tests running against `kv-mem` under `cargo-llvm-cov` on a saturated machine.
They are recorded in `SCHEMA_V31` and in #302, and they are per-attempt
wrong-outcome rates on the permission-ticket path rather than per-round winner
counts, so they do not line up column-for-column with the tables above:

| Mechanism                                 | Wrong outcomes |
|-------------------------------------------|----------------|
| v30: transaction + `WHERE consumed = false` | 1 / 320      |
| claim keyed on a record ID                  | 30 / 1200    |
| claim on a `UNIQUE` index, in a transaction | 3 / 320      |
| v31/v32: per-attempt nonce, write then read | 1 / 640      |

Two of the three obvious repairs were worse than the defect. #302 records why no
fifth query-layer mechanism was sought: none of them reaches zero, because none
of them can — the guarantee has to come from below the query layer. X6 took it
from the engine, and kept the nonce as the layer that does not depend on the
engine being right.
