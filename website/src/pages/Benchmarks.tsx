import type { ReactNode } from "react";
import type { BenchResourceRow, BenchScenario } from "../types";
import {
  BENCH_SCENARIOS,
  BENCH_AUTHZ,
  BENCH_EFFICIENCY,
  BENCH_MEMORY_AVG,
  BENCH_MEMORY_WORST,
  BENCH_MEMORY_CAP,
  BENCH_STACK_MEMORY,
  BENCH_CPU_PER_REQ,
  BENCH_RPS_PER_GIB,
  BENCH_TLS_COST,
  BENCH_SDK_LATENCY,
  BENCH_SDK_FOOTPRINT,
  BENCH_CAPS,
  BENCH_SURREAL,
  BENCH_RELEASE,
} from "../data";

/* ---- shared bits ------------------------------------------------------- */

const AXIAM_FILL = "linear-gradient(90deg,#00d4ff,#a855f7)";
const OTHER_FILL = "rgba(148,163,184,.4)";

/**
 * Categorical series colours for the three-target resource charts, in
 * `[AXIAM, Keycloak, Zitadel]` order. Fixed assignment — a target keeps its
 * colour in every chart, and the order is never cycled. The triple is
 * validated against the dark chart surface for the lightness band, chroma
 * floor, colour-vision-deficiency separation (worst adjacent pair ΔE 18.4)
 * and ≥ 3:1 contrast; every bar is also directly labelled, so identity is
 * never carried by colour alone.
 */
const TARGET_SERIES = [
  { label: "AXIAM", color: "#00a3bf" },
  { label: "Keycloak", color: "#c9761b" },
  { label: "Zitadel", color: "#8b5ce8" },
] as const;

function Pill({
  color,
  border,
  bg,
  children,
}: {
  color: string;
  border: string;
  bg?: string;
  children: ReactNode;
}) {
  return (
    <span
      className="ax-pill"
      style={{
        border: `1px solid ${border}`,
        background: bg,
        color,
        padding: "4px 12px",
        fontSize: 12,
      }}
    >
      {children}
    </span>
  );
}

function SectionTitle({ kicker, title }: { kicker: string; title: string }) {
  return (
    <div style={{ marginBottom: 18 }}>
      <div
        style={{
          fontSize: 12,
          textTransform: "uppercase",
          letterSpacing: ".14em",
          color: "#67e8f9",
          marginBottom: 8,
        }}
      >
        {kicker}
      </div>
      <h2 style={{ margin: 0, fontSize: 24, fontWeight: 800, letterSpacing: "-.01em" }}>
        {title}
      </h2>
    </div>
  );
}

/** Horizontal bar chart for one scenario; bar length ∝ throughput. */
function BarChart({ scenario }: { scenario: BenchScenario }) {
  const max = Math.max(...scenario.bars.map((b) => b.value));
  return (
    <div className="glass-card" style={{ padding: 26 }}>
      <div
        style={{
          display: "flex",
          alignItems: "baseline",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
          marginBottom: 4,
        }}
      >
        <h3 style={{ margin: 0, fontSize: 17, fontWeight: 700 }}>{scenario.title}</h3>
        {scenario.note && (
          <Pill color="#ffd98a" border="rgba(255,189,46,.4)" bg="rgba(255,189,46,.08)">
            ⚠ {scenario.note}
          </Pill>
        )}
      </div>
      <div style={{ fontSize: 12.5, color: "#64748b", marginBottom: 20 }}>
        {scenario.unit}
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {scenario.bars.map((bar) => (
          <div key={bar.target} style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <div
              style={{
                width: 116,
                flex: "none",
                fontSize: 13.5,
                color: bar.axiam ? "#e2e8f0" : "#94a3b8",
                fontWeight: bar.axiam ? 700 : 500,
              }}
            >
              {bar.target}
            </div>
            <div
              style={{
                flex: 1,
                height: 24,
                background: "rgba(255,255,255,.05)",
                borderRadius: 6,
                overflow: "hidden",
                minWidth: 40,
              }}
            >
              <div
                style={{
                  height: "100%",
                  width: `${Math.max((bar.value / max) * 100, 2)}%`,
                  background: bar.axiam ? AXIAM_FILL : OTHER_FILL,
                  borderRadius: 6,
                  transition: "width .3s",
                }}
              />
            </div>
            <div
              style={{
                width: 74,
                flex: "none",
                textAlign: "right",
                fontSize: 14,
                color: bar.axiam ? "#67e8f9" : "#94a3b8",
                fontWeight: bar.axiam ? 700 : 500,
                fontFamily: "ui-monospace,Menlo,monospace",
              }}
            >
              {bar.display}
            </div>
          </div>
        ))}
      </div>
      <p
        style={{
          margin: "20px 0 0",
          fontSize: 13,
          color: "#94a3b8",
          lineHeight: 1.6,
          borderTop: "1px solid rgba(0,212,255,.1)",
          paddingTop: 16,
        }}
      >
        {scenario.takeaway}
      </p>
    </div>
  );
}

/* ---- resource-usage charts --------------------------------------------- */

function SeriesLegend() {
  return (
    <div
      style={{
        display: "flex",
        flexWrap: "wrap",
        gap: 16,
        marginBottom: 18,
        fontSize: 12.5,
        color: "#94a3b8",
      }}
    >
      {TARGET_SERIES.map((s) => (
        <span key={s.label} style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
          <span
            aria-hidden="true"
            style={{
              width: 11,
              height: 11,
              borderRadius: 3,
              background: s.color,
              flex: "none",
            }}
          />
          {s.label}
        </span>
      ))}
    </div>
  );
}

/** One target's bar inside a resource-chart row. */
function ResourceBar({
  label,
  color,
  value,
  max,
  text,
}: {
  label: string;
  color: string;
  value: number | null;
  max: number;
  text: string;
}) {
  return (
    <div
      style={{ display: "flex", alignItems: "center", gap: 10 }}
      title={`${label}: ${text}`}
    >
      <div
        style={{
          flex: 1,
          height: 12,
          background: "rgba(255,255,255,.05)",
          borderRadius: 4,
          overflow: "hidden",
          minWidth: 40,
        }}
      >
        {value !== null && (
          <div
            style={{
              height: "100%",
              width: `${Math.max((value / max) * 100, 1.5)}%`,
              background: color,
              borderRadius: 4,
            }}
          />
        )}
      </div>
      <div
        style={{
          width: 76,
          flex: "none",
          textAlign: "right",
          fontSize: 12.5,
          color: value === null ? "#64748b" : "#cbd5e1",
          fontFamily: "ui-monospace,Menlo,monospace",
        }}
      >
        {text}
      </div>
    </div>
  );
}

/**
 * Grouped bars: one group per scenario, one bar per target, in fixed series
 * order. `scale: "row"` normalises each group to its own maximum — used where
 * the values span three orders of magnitude and a shared axis would flatten
 * every small group into nothing; every bar is labelled with its absolute
 * value, and the caption says so.
 */
function ResourceChart({
  title,
  unit,
  rows,
  format,
  scale = "shared",
  footnote,
}: {
  title: string;
  unit: string;
  rows: BenchResourceRow[];
  format: (n: number) => string;
  scale?: "shared" | "row";
  footnote?: string;
}) {
  const allValues = rows.flatMap((r) => r.values.filter((v): v is number => v !== null));
  const sharedMax = Math.max(...allValues);
  return (
    <div className="glass-card" style={{ padding: 26 }}>
      <h3 style={{ margin: 0, fontSize: 17, fontWeight: 700 }}>{title}</h3>
      <div style={{ fontSize: 12.5, color: "#64748b", margin: "4px 0 20px" }}>{unit}</div>
      <SeriesLegend />
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
        {rows.map((row) => {
          const rowMax =
            scale === "row"
              ? Math.max(...row.values.filter((v): v is number => v !== null))
              : sharedMax;
          return (
            <div key={row.scenario}>
              <div
                style={{
                  fontSize: 13,
                  color: "#e2e8f0",
                  fontWeight: 600,
                  marginBottom: 7,
                }}
              >
                {row.scenario}
                {row.marker && <span style={{ color: "#ffd98a" }}>{row.marker}</span>}
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                {TARGET_SERIES.map((s, i) => (
                  <ResourceBar
                    key={s.label}
                    label={s.label}
                    color={s.color}
                    value={row.values[i]}
                    max={rowMax}
                    text={row.values[i] === null ? "—" : format(row.values[i] as number)}
                  />
                ))}
              </div>
            </div>
          );
        })}
      </div>
      <p
        style={{
          margin: "20px 0 0",
          fontSize: 12.5,
          color: "#64748b",
          lineHeight: 1.6,
          borderTop: "1px solid rgba(0,212,255,.1)",
          paddingTop: 16,
        }}
      >
        {scale === "row"
          ? "Bars are scaled within each scenario — the absolute values differ by orders of magnitude between scenarios, so the numbers, not the bar lengths, compare across groups. "
          : "All bars share one scale. "}
        {footnote}
      </p>
    </div>
  );
}

/** Server memory drawn against the identical 2,048 MiB container cap. */
function MemoryCapChart() {
  return (
    <div className="glass-card" style={{ padding: 26 }}>
      <h3 style={{ margin: 0, fontSize: 17, fontWeight: 700 }}>
        Server memory vs the container cap
      </h3>
      <div style={{ fontSize: 12.5, color: "#64748b", margin: "4px 0 22px" }}>
        highest per-scenario average over the whole run · MiB · the full track is
        the identical {BENCH_MEMORY_CAP.toLocaleString("en-US")} MiB cap every
        server got
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        {TARGET_SERIES.map((s, i) => {
          const value = BENCH_MEMORY_WORST.values[i] as number;
          const pct = (value / BENCH_MEMORY_CAP) * 100;
          return (
            <div
              key={s.label}
              style={{ display: "flex", alignItems: "center", gap: 14 }}
              title={`${s.label}: ${value} MiB of ${BENCH_MEMORY_CAP} MiB`}
            >
              <div
                style={{
                  width: 92,
                  flex: "none",
                  fontSize: 13.5,
                  color: "#e2e8f0",
                  fontWeight: 600,
                }}
              >
                {s.label}
              </div>
              <div
                style={{
                  flex: 1,
                  height: 22,
                  background: "rgba(255,255,255,.05)",
                  border: "1px dashed rgba(148,163,184,.28)",
                  borderRadius: 6,
                  overflow: "hidden",
                  minWidth: 40,
                }}
              >
                <div
                  style={{
                    height: "100%",
                    width: `${pct}%`,
                    background: s.color,
                    borderRadius: 5,
                  }}
                />
              </div>
              <div
                style={{
                  width: 148,
                  flex: "none",
                  textAlign: "right",
                  fontSize: 13,
                  color: "#cbd5e1",
                  fontFamily: "ui-monospace,Menlo,monospace",
                }}
              >
                {value.toLocaleString("en-US")} MiB · {pct.toFixed(0)}%
              </div>
            </div>
          );
        })}
      </div>
      <p
        style={{
          margin: "20px 0 0",
          fontSize: 13,
          color: "#94a3b8",
          lineHeight: 1.6,
          borderTop: "1px solid rgba(0,212,255,.1)",
          paddingTop: 16,
        }}
      >
        The cap is 2 GiB for every target — raised from 1 GiB in earlier runs,
        equally for all, because Keycloak could not reliably survive sustained
        password-login load below it. Across this entire matrix AXIAM's server
        averaged 54–75 MiB, under 4% of the same allowance; Keycloak 26.8.1's
        averaged 708–941 MiB, which is no visible reduction against the
        710–853 MiB Keycloak 26.7.0 averaged in run 5 (a different host, so a
        direction rather than a measurement of the release-note claim);
        Zitadel's averaged 127–137 MiB.
      </p>
    </div>
  );
}

/** Upstream issues in the pinned SurrealDB 4.0.1 build (runs 6 to 7): #7667 closed 2026-11-29 without a linked fix, #7716 open. */
const SURREALDB_BUG_URL = "https://github.com/surrealdb/surrealdb/issues/7667";
const SURREALDB_EVENT_BUG_URL = "https://github.com/surrealdb/surrealdb/issues/7716";

/* ---- headline stat cards ---------------------------------------------- */

const HEADLINES = [
  {
    label: "Authorization decisions",
    value: "8,266/s",
    sub: "single REST checks at 2 CPUs (41,295/s in batches) — 16.8× run 6, the one-round-trip query plus the decision cache",
  },
  {
    label: "Token issuance",
    value: "25,308/s",
    sub: "at a 2.7 ms p95 and 2 CPUs (34,181/s at 4) — 32.6× Keycloak, measured in run 8 with the harness's rate limit out of the way",
  },
  {
    label: "Server memory under load",
    value: "49–66 MiB",
    sub: "AXIAM's server across the whole run-7 matrix, against 698–1,139 MiB for Keycloak and 127–136 MiB for Zitadel",
  },
];

/* ---- environment facts ------------------------------------------------- */

const TARGETS = [
  [
    "AXIAM",
    "AXIAM 1.4.0 — the published release image, pinned by digest; read caches on, as shipped",
    "SurrealDB v4.0.1 + RabbitMQ 4 (TLS)",
  ],
  ["Keycloak", "Keycloak 26.8.1 (JVM) — run 6's image, by digest", "PostgreSQL 16 (uniformly tuned)"],
  ["Zitadel", "Zitadel v4.19.5 (Go) — run 6's image, by digest", "PostgreSQL 16 (uniformly tuned)"],
  ["authentik", "authentik 2026.8.5 (Python) — server + worker, run 6's image", "PostgreSQL 16 (uniformly tuned), no Redis"],
];

/* ---- what this run found ----------------------------------------------- */

const FINDINGS = [
  {
    title: "1.4.0 moved AXIAM's ceiling off the database on the read paths",
    body: "Run 6 found every data-touching AXIAM cell pegged in SurrealDB while the server idled. 1.4.0 answered with two changes: fewer database round trips per request (one per authorization check instead of three; client, tenant and account read together; batched audit writes) and read caches on by default (decision, session-validation and tenant/client/user records, 5 s). On the same host, caches off against caches on separates them: the query work alone lifts nothing past Keycloak on introspection or userinfo, the caches multiply authorization 5–13×, userinfo 1.8–2.1×, token issuance about 10× and introspection about 7× (run 8). The AXIAM server now does real work (1.3–1.6 of its 2 cores, against 0.3–0.8 in run 6).",
  },
  {
    title: "Token issuance and introspection, measured past the old harness limit (run 8)",
    body: "In run 7 the harness's neutralized AXIAM limiter (1,000,000 requests/min, about 16,667/s) capped both cells, which failed the gate on 429s. Run 8 raised it to 100,000,000/min on the same VM and measured the same 1.4.0 image, valid 3 of 3 everywhere: token issuance 25,308/s at 2 CPUs (p95 2.7 ms) and 34,181/s at 4; introspection 17,594/s (p95 3.1 ms) and 28,817/s at 4. The WebSocket engine adds nothing on these cache-served cells (25,334 and 17,610). axiam-server is the bottleneck now. Against run 7's competitor figures (same VM, different day): 32.6× Keycloak on token issuance, 6.2× on introspection.",
  },
  {
    title: "Keycloak still wins login and refresh — hashing and refresh rotation are where AXIAM is next",
    body: "Password login: Keycloak 95 against AXIAM 57/s (151 against 109 at 4 CPUs), both at their CPU cap on Argon2id, with different, OWASP-equivalent parameters. Run 8 gave Keycloak AXIAM's parameters and the gap closed: 46 against AXIAM's 52/s at 2 CPUs, 94 against 98 at 4 — the parameters, not the implementation, made the difference (see the caveats). The OAuth2 refresh grant, measured like for like for the first time: Keycloak 810 against 413/s (1,614 against 756). AXIAM's refresh rotation consumes one row and creates another; no cache helps a write, the server idles at 0.27 cores and SurrealDB is pegged — the path surrealdb/surrealdb#7667 taxes.",
  },
  {
    title: "SurrealDB 4.0.2 changes nothing measurable for AXIAM (run 8)",
    body: "AXIAM 1.4.0 on SurrealDB 4.0.2, same VM, every cell valid, beside a same-day 4.0.1 control: login 52 on both, refresh grant 351 against 375, session refresh 347 against 374, userinfo 7,323 against 7,690 — within the day's noise, with the write paths still where SurrealDB sits at its cap. surrealdb/surrealdb#7667's per-write cost is still there. Every AXIAM cell of run 8 sits 8–11% below run 7 on the same host, JWKS (no database at all) included: that is the day, not 4.0.2, which is why 4.0.2 is compared with the same-day control only.",
  },
  {
    title: "The WebSocket datastore engine is worth another 20–40% and most of the tail",
    body: "The opt-in `AXIAM__DB__ENGINE=ws`, same caps and caches: userinfo 8,365 → 10,395/s, gRPC userinfo 7,704 → 10,755, authorization checks 8,266 → 10,142 (REST) and 7,769 → 10,489 (gRPC), and p95 from 47 ms to about 5 ms on REST cells. Write paths and login are unchanged. It stays opt-in until its reconnect behaviour has the field record of the HTTP engine.",
  },
  {
    title: "A faster host, measured by the competitors",
    body: "Run 7 ran on a new instance booted from the snapshot. Its CPU qualified 34% faster (sysbench 71,331 against 53,300 events/s) and the pinned competitor images moved +33% to +102% on the same cells (Zitadel's fixed 200 ms gRPC floor aside) (Keycloak userinfo 3,862 → 6,182, client credentials 411 → 777; Zitadel introspection 827 → 1,118). AXIAM's gains are many times that, but any cross-run AXIAM delta carries the host with it: within-run comparisons are the clean ones.",
  },
];

const CAVEATS = [
  {
    title: "Password login compared two Argon2id configurations — run 8 equalised them",
    body: "Both products hash with Argon2id (v1.3, one lane, 32-byte output) but at different costs. AXIAM uses 19,456 KiB of memory and 2 passes, fixed in its code — the first configuration OWASP lists. Keycloak 26.8.1 ships 7,168 KiB and 5 passes, and the benchmark leaves that default in place. OWASP's Password Storage Cheat Sheet lists both among its equivalent minimum configurations: \"an equal level of defense\", trading memory for CPU. AXIAM's setting is therefore not the more secure one, only the more memory-hard: 2.7× the memory per hash, 2.5× fewer passes, about 9% more memory processed in total (38,912 against 35,840 KiB × passes). Run 8 measured Keycloak with AXIAM's parameters on the same VM (verified against the stored credential's hash parameters): at 2 CPUs 46 logins/s (p95 1,180 ms, 44.4 whole-stack cpu·ms per login) against AXIAM's 52 (47.9 cpu·ms), at 4 CPUs 94 against 98. With its shipped parameters the same Keycloak did 65/s. One limit: Keycloak's login is the first cell after its bring-up, and a cold JVM ran 22–29% slower there than in later positions in run 7 — warm, Keycloak at equal parameters would sit about level with AXIAM, not behind. Either way the run-7 gap was the parameters.",
  },
  {
    title: "Run 8's AXIAM bars sit beside run 7's competitors",
    body: "Run 8 re-measured AXIAM only (plus Keycloak's login). Its token-issuance and introspection bars are therefore compared with competitor figures from a different day on the same VM — and run 8's AXIAM cells came in 8–11% below run 7 across the board, JWKS included, so the day was the slower one. The multiples are, if anything, conservative.",
  },
  {
    title: "The head-to-head runs every target with its shipped caches — including AXIAM's, now",
    body: "AXIAM's read caches are on by default from 1.4.0 (5 s TTL): a revoked session or a changed grant is seen at once on the replica that handles the write and within 5 s on the others; deployments that need revocation on every replica at the next request turn them off. Keycloak and authentik always shipped their caches on; Zitadel ships its object caches off — with them on (the zitadel-on pass) its JWKS rises 2,696 → 8,517/s and userinfo 1,192 → 1,812/s. Every cell records its cache posture.",
  },
  {
    title: "SurrealDB 3.3.5 did not run AXIAM 1.4.0 end to end in run 7",
    body: "Run 6c sized the SurrealDB 4.0.1 regression on AXIAM 1.3.1 (13–38% of throughput). On 1.4.0 the same unsupported 3.3.5 pairing passed its short dry run but failed under load in run 7: after earlier cells, password login answered errors and later cells could not mint a token. Run 8's isolated diagnostic did not reproduce it — 8,749 logins at 54.7/s, no failures — so the failure depends on state left by earlier cells and remains open. 3.3.5 is unsupported; the 4.0.1 cost on 1.4.0 stays unmeasured and the run-6c figures stand for 1.3.1 only.",
  },
  {
    title: "authentik: first valid cells, still no comparison",
    body: "authentik produced valid JWKS (34/s at 2 CPUs) and, at 4 CPUs, introspection and userinfo (38/s each), all at p95s near 1.7–1.9 s, with PostgreSQL its busiest container. Its login, token and refresh cells stay invalid. We make no head-to-head statement about authentik; its labels (protocol-variant login, fallback-op refresh, no p3) are unchanged.",
  },
  {
    title: "One cloud VM, qualified, shared tenancy",
    body: "A 16-vCPU AMD EPYC Genoa instance (Infomaniak Public Cloud), booted from the provisioned snapshot and qualified before the round: sysbench spread 0.00%, steal 0.00% under load, and 0 of 13,933 steal samples above 5% during the 39-hour round. Its vCPUs are SMT threads on shared hardware; absolute figures describe this instance.",
  },
  {
    title: "Not re-verified this round",
    body: "The production rate-limit table of run 5 (with its failing rows), the minimal profile and the new-feature cells were not part of run 7. Nothing on this page should be read as confirming the limiter fixes.",
  },
];

const NEXT = [
  "A full head-to-head on one day with the raised rate limit, so token issuance and introspection compare like for like with every competitor",
  "Password login at equal Argon2id parameters with Keycloak's JVM warmed first, to remove the cold-start term",
  "Refresh rotation, the cell AXIAM still loses: the write path, and SurrealDB's per-write cost (surrealdb/surrealdb#7667, unchanged in 4.0.2)",
  "Reproduce the SurrealDB 3.3.5 login failure from the cell order that triggered it in run 7",
  "The WebSocket engine's reconnect record, before it can become the default",
  "The deferred passes: production rate-limit table, minimal profile, new-feature cells",
  "Profile the Python and TypeScript SDK gaps, now visible against a 2 ms wire baseline",
];

/* ---- why build AXIAM at all? ------------------------------------------- */

/**
 * The question the field invites — Keycloak is mature and ubiquitous,
 * Zitadel is modern and well-engineered — answered from run 7's
 * measurements, with the cons attached.
 */
const WHY_AXIAM = [
  {
    n: "1",
    title: "Efficient where it counts, and now measured to be",
    body: "With 1.4.0's query work and caches, AXIAM leads every read path in the head-to-head — token issuance by 32.6×, introspection by 6.2× (run 8's AXIAM against run 7's Keycloak), JWKS 5.7×, REST userinfo 1.35× — from a 49–66 MiB server where Keycloak's holds 698–1,139 MiB. Server-only it spends half Keycloak's CPU per userinfo (0.16 against 0.32 cpu·ms). The floor Rust buys finally reaches the client, because the database is no longer the ceiling on those paths.",
  },
  {
    n: "2",
    title: "Nobody else treats the machine/IoT edge as the main stage",
    body: "Authorization decisions as a first-class, benchmarked hot path — 8,266 hierarchy-aware RBAC checks/s single and 41,295 batched at 2 CPUs, 71,465 batched at 4; a gRPC data plane serving 31× Zitadel's gRPC userinfo; and in-process mutual TLS within a few percent of plaintext, which makes per-device client certificates the cheap option for IoT fleets. If your workload is humans logging into web apps, Keycloak is faster at login and refresh today. If it is services and devices asking \"may I?\" many times a second, that workload is what AXIAM is shaped around.",
  },
  {
    n: "3",
    title: "Security posture as defaults, and their price stated",
    body: "Argon2id, EdDSA short-lived tokens, single-use rotating refresh tokens with reuse detection, append-only audit (now batched, and no longer shed under load), encrypted-at-rest secrets and abuse rate limits ship on. 1.4.0's caches trade a 5 s revocation window on other replicas for the read-path gains, and say so; strict mode is one setting away. This series keeps publishing its misses beside its wins: a harness limit that hid the two biggest numbers until run 8 lifted it, and a login gap that turned out to be hash parameters, not code.",
  },
  {
    n: "4",
    title: "Deny-override RBAC and a real device flow, not just device-shaped marketing",
    body: "The RBAC engine is default-deny with deny-override: an explicit deny grant beats every allow, at any depth of the resource hierarchy and at equal specificity. The OAuth2 Device Authorization Grant ships end to end for the headless devices and CLIs a browser-redirect flow can't reach.",
  },
];

const WHY_AXIAM_CONS =
  "AXIAM is young: a fraction of Keycloak's protocol surface, extension ecosystem, hosting options and community. Keycloak is faster at the OAuth2 refresh grant (about 2×) and, with its shipped hash parameters, at password login (at AXIAM's parameters run 8 measured them about level), and its whole-stack CPU per userinfo is lower; AXIAM's full stack carries SurrealDB and RabbitMQ, and by working set Zitadel's stack is smaller at rest; SurrealDB is a decade younger than PostgreSQL, and its 4.0 regression on AXIAM's write paths is not fixed in 4.0.2 (run 8). Choosing AXIAM today means choosing a young system whose read-path efficiency, machine-first design and measurement culture you value over incumbent breadth.";


/* ---- page -------------------------------------------------------------- */

export default function Benchmarks() {
  return (
    <div style={{ maxWidth: 1000, margin: "0 auto", padding: "56px 40px 90px" }}>
      <Pill color="#67e8f9" border="rgba(0,212,255,.3)">
        Benchmarks
      </Pill>
      <h1
        style={{
          margin: "16px 0 10px",
          fontSize: "clamp(32px, 6vw, 46px)",
          fontWeight: 800,
          letterSpacing: "-.02em",
        }}
      >
        Measured on equal footing
      </h1>
      <p style={{ margin: "0 0 24px", fontSize: 17, color: "#94a3b8", maxWidth: 720 }}>
        A vendor-neutral harness drives the identical logical workload through a
        per-target adapter, comparing AXIAM against Keycloak, Zitadel and
        authentik across OAuth2/OIDC flows. Below are the results of{" "}
        <strong style={{ color: "#e2e8f0" }}>run 7</strong> (2026-12-03/05):
        the published <code style={{ color: "#67e8f9" }}>1.4.0</code> release
        image, pulled by digest, against the same competitor and SurrealDB
        images runs 6–6c measured, on a qualified server-class cloud VM, median
        of three runs across plaintext, TLS&nbsp;1.3 and native mutual TLS —
        plus passes at 4 CPUs, with AXIAM's caches off, on its WebSocket
        datastore engine and with Zitadel's caches on. <strong style={{ color: "#e2e8f0" }}>Run 8</strong>{" "}
        (2026-12-05, same VM) added three targeted measurements: AXIAM's token
        issuance and introspection with the harness's rate limit raised,
        Keycloak's login with AXIAM's Argon2id parameters, and AXIAM on
        SurrealDB 4.0.2.
      </p>
      <p style={{ margin: "0 0 44px", fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 720 }}>
        Run 6 found AXIAM bound by its database on every cell that touches
        data, and Keycloak ahead on introspection and REST userinfo. 1.4.0
        answered with fewer database round trips per request and read caches
        on by default, and{" "}
        <strong style={{ color: "#e2e8f0" }}>AXIAM now leads every read path</strong>{" "}
        — token issuance at 25,308/s once run 8 lifted the benchmark's own rate
        limit — while Keycloak stays ahead on the OAuth2 refresh grant; its
        login lead was its hash parameters (run 8). Every
        target runs its shipped caches; run 7 is a different, faster VM
        instance than run 6, so cross-run figures carry the host with them.
      </p>

      {/* ---- Upstream SurrealDB 4 bug ---- */}
      <div
        className="glass-card"
        style={{
          padding: "18px 22px",
          borderColor: "rgba(255,189,46,.4)",
          background: "rgba(255,189,46,.08)",
          marginBottom: 44,
          marginTop: -20,
        }}
      >
        <div style={{ fontSize: 15, fontWeight: 700, color: "#ffd98a", marginBottom: 6 }}>
          Known upstream bugs in SurrealDB 4.0.x — 4.0.2 measured, no change
        </div>
        <p style={{ margin: "0 0 10px", fontSize: 14, lineHeight: 1.65, color: "#e2e8f0" }}>
          Both issues report 4.0.x as a regression from 3.3.x, and both were
          open during runs 6 to 7. Since then, #7667 was{" "}
          <strong>closed upstream on 29 November 2026, without a linked fix</strong>
          , and SurrealDB 4.0.2 shipped on 4 December; none of its changes
          names either issue, and #7716 is still open. Run 8 measured 4.0.2
          on the same VM beside a same-day 4.0.1 control:{" "}
          <strong>no measurable change</strong> on any cell, caches on or off.{" "}
          <a
            href={SURREALDB_BUG_URL}
            target="_blank"
            rel="noreferrer"
            style={{ color: "#67e8f9" }}
          >
            surrealdb/surrealdb#7667
          </a>{" "}
          reports that every write statement costs about 350&nbsp;µs of CPU in
          the query executor, 10–17× more than in 3.3.5, unchanged in 4.0.1; it
          sits on AXIAM's request path.{" "}
          <a
            href={SURREALDB_EVENT_BUG_URL}
            target="_blank"
            rel="noreferrer"
            style={{ color: "#67e8f9" }}
          >
            surrealdb/surrealdb#7716
          </a>{" "}
          reports that every CREATE firing a <code>DEFINE EVENT</code>{" "}
          re-plans the whole event body. AXIAM's shipped schema defines no
          events, so <strong>#7716 has no measurable effect on AXIAM</strong>;
          it is listed because it is a regression of the exact build pinned.
        </p>
        <p style={{ margin: 0, fontSize: 14, lineHeight: 1.65, color: "#e2e8f0" }}>
          <strong>How much, measured.</strong> On AXIAM 1.3.1, run 6c measured
          the 4.0.1 server costing{" "}
          <strong>13–38% of AXIAM's throughput at 2 CPUs</strong> and 8–37% at
          4 against a SurrealDB 3.3.5 server (see{" "}
          <a href="#run-6c" style={{ color: "#67e8f9" }}>run 6c</a>). 1.4.0
          takes most of the database work off the read paths, so the
          regression weighs less there; it still sits on the write path of
          refresh rotation, where SurrealDB stays at its cap and Keycloak
          leads. On 1.4.0 the cost could not be re-measured: the
          unsupported 3.3.5 pairing failed password login under load.{" "}
          <strong>
            Run 8 re-measured the database-bound cells on SurrealDB 4.0.2
          </strong>
          , caches on and off: refresh grant 351 against 4.0.1's 375 on the
          same day, session refresh 347 against 374, login 52 on both — within
          the day's noise.
        </p>
        <p
          style={{
            margin: "12px 0 0",
            padding: "12px 14px",
            fontSize: 14.5,
            lineHeight: 1.65,
            color: "#e2e8f0",
            borderLeft: "3px solid #67e8f9",
            background: "rgba(0,212,255,.06)",
            borderRadius: 6,
          }}
        >
          <strong>Our reading:</strong> the 4.0.1 figures carry the server
          regression on top of AXIAM's own cost. On 1.3.1 that regression was
          13–38% of throughput (run 6c); on 1.4.0 it is concentrated on the
          write paths. We expect a further gain there once a SurrealDB release
          carries a fix for #7667; run 8 shows 4.0.2 is not that release. Until
          then, the 4.0.x figures are what a supported deployment gets, since AXIAM requires
          SurrealDB 4.0.
        </p>
      </div>

      {/* ---- Headline numbers ---- */}
      <div style={{ marginBottom: 52 }} className="ax-grid-3">
        {HEADLINES.map((h) => (
          <div key={h.label} className="glass-card ax-lift" style={{ padding: 24 }}>
            <div
              style={{
                fontSize: 12,
                textTransform: "uppercase",
                letterSpacing: ".12em",
                color: "#67e8f9",
                marginBottom: 12,
              }}
            >
              {h.label}
            </div>
            <div style={{ fontSize: 30, fontWeight: 800, color: "#00d4ff" }}>
              {h.value}
            </div>
            <p style={{ margin: "8px 0 0", fontSize: 13, lineHeight: 1.5, color: "#94a3b8" }}>
              {h.sub}
            </p>
          </div>
        ))}
      </div>

      {/* ---- How it's designed ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Method" title="How the benchmark is designed" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          Four open-source IAM servers are driven with the <em>identical logical
          workload</em> through a vendor-neutral{" "}
          <a
            href="https://k6.io"
            target="_blank"
            rel="noreferrer"
            style={{ color: "#67e8f9" }}
          >
            k6
          </a>{" "}
          harness. A thin adapter layer per target isolates the only thing that
          legitimately differs between vendors — the exact endpoint paths and
          request shapes — so the work each server performs for a given scenario
          is the same. Scenarios cover the OAuth2/OIDC surface: machine-to-machine
          token issuance, introspection, JWKS, userinfo over both REST and gRPC,
          session/token refresh and password login.
        </p>
        <div className="glass-card" style={{ padding: 4, marginTop: 20, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13.5, minWidth: 480 }}>
            <thead>
              <tr>
                {["Target", "Server", "Datastore"].map((h) => (
                  <th
                    key={h}
                    style={{
                      textAlign: "left",
                      padding: "12px 16px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {TARGETS.map((row) => (
                <tr key={row[0]}>
                  {row.map((cell, ci) => (
                    <td
                      key={ci}
                      style={{
                        padding: "11px 16px",
                        borderBottom: "1px solid rgba(255,255,255,.06)",
                        color: ci === 0 ? "#e2e8f0" : "#cbd5e1",
                        fontWeight: ci === 0 ? 700 : 400,
                      }}
                    >
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* ---- How it's run ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Setup" title="How it was run — on a cloud VM" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          Everything ran on one Infomaniak Public Cloud instance — AMD EPYC
          Genoa, 16 vCPUs, 64&nbsp;GiB RAM, local disk, Ubuntu 24.04 with kernel
          6.8 — booted from the provisioned snapshot and qualified before the
          round: three sysbench passes within 0.00% of each other, 0.00% CPU
          steal under load, and 0 of 13,933 steal samples above 5% during the
          39-hour round. The whole round ran unattended from one script. The
          targets were benchmarked sequentially, never concurrently. Each server
          runs in a container capped identically at 2 CPUs and 2048&nbsp;MiB, so
          no target can buy throughput with extra hardware.
        </p>
        <div className="ax-grid-2" style={{ marginTop: 20, gap: 14 }}>
          {[
            ["Load model", "Closed-loop, 50 virtual users, k6 2.3. 30 s warm-up + 120 s measured window per scenario — repeated 3×, median reported."],
            ["Profiles", "Three, all median-of-3: p0-plaintext, p2-tls13 (TLS 1.3 terminated in-process, gRPC included; authentik's is its own TLS listener over HTTP/1.1) and p3-mtls (in-process mutual TLS; authentik has none)."],
            ["Validity gates", "A cell counts only if error rate ≤ 1% and p95 < 2000 ms. Failing cells are labelled, never charted as a head-to-head — 68 of 95 cells passed the run of record. The 27 others: authentik's 12, Zitadel's login, refresh and refresh grant (9), and AXIAM's token issuance and introspection (6), whose errors are 429s from the harness's own rate limit — run 8 re-measured both validly with the limit raised."],
            ["Container caps", "IAM server 2 CPU / 2 GiB · database 2 CPU / 1 GiB · RabbitMQ (AXIAM only) 1 CPU / 512 MiB · authentik's worker 2 CPU / 2 GiB, like its server. Unchanged since run 5; a second pass raises every server and database to 4 CPUs."],
          ].map(([t, b]) => (
            <div key={t} className="glass-card" style={{ padding: 20 }}>
              <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6, color: "#e2e8f0" }}>
                {t}
              </div>
              <div style={{ fontSize: 13.5, color: "#94a3b8", lineHeight: 1.6 }}>{b}</div>
            </div>
          ))}
        </div>
      </section>

      {/* ---- Fairness ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Fairness" title="Keeping it fair" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760, marginBottom: 16 }}>
          Comparing different systems fairly is the hard part, so the data is
          collected to remove every advantage we can find:
        </p>
        <ul style={{ margin: 0, paddingLeft: 22, color: "#cbd5e1", lineHeight: 1.75, maxWidth: 760 }}>
          <li style={{ marginBottom: 8 }}>
            <strong>Identical envelope.</strong> Same host, same container caps,
            same 50-VU closed loop and measurement window for every target —
            and every matrix cell is the median of three runs, on a VM whose
            steal time was checked before and during the run.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Provenance recorded.</strong> Every container in every cell
            records its image digest, and this run benchmarks a{" "}
            <em>published</em> artifact —{" "}
            <code style={{ overflowWrap: "anywhere" }}>ghcr.io/ilpanich/axiam/server:1.4.0</code>, pinned by
            digest and pulled exactly as any reader would pull it — so the
            numbers describe a release anyone can fetch rather than a working
            tree only we can build.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Competitors tuned, not hobbled.</strong> PostgreSQL is
            minimally and <em>uniformly</em> tuned for Keycloak, Zitadel and
            authentik;
            SurrealDB runs stock. AXIAM's own per-IP rate limits are neutralized
            so they don't cap the load generator — at 1,000,000 requests/min in run 7,
            which 1.4.0 outran on two cells, and at 100,000,000/min in run 8.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Caches declared.</strong> Every target runs its shipped
            read caches (AXIAM's are on from 1.4.0, Keycloak's and authentik's
            always were, Zitadel's ship off), every cell records the posture,
            and two labelled passes show the other side: AXIAM with its caches
            off, Zitadel with its caches on.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Telemetry recorded.</strong> Every cell logs per-container
            CPU and memory, host statistics and load-generator CPU at 1-second
            resolution, with CPU steal sampled throughout — so a saturated
            container, a noisy neighbour or a saturated generator is visible
            rather than hidden.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Only valid cells count.</strong> Fallback operations and cells
            that breach a validity gate are labelled and excluded from every
            head-to-head claim — including AXIAM's own.
          </li>
        </ul>
      </section>

      {/* ---- Headline results ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Results" title="Head-to-head throughput" />
        <p style={{ fontSize: 14, color: "#64748b", lineHeight: 1.6, maxWidth: 760, marginBottom: 22 }}>
          Plaintext (p0) profile, capped matrix, median of three runs. Higher is
          better. Each chart is a valid cell from the full result matrix; where
          a cell is not a like-for-like race, the chart carries the label that
          says so. A value in parentheses failed the validity gate and is shown
          only so that a target is not silently missing. AXIAM's token-issuance
          and introspection bars come from run 8 (same VM, harness rate limit
          raised); every other bar is run 7.
        </p>
        <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
          {BENCH_SCENARIOS.map((s) => (
            <BarChart key={s.id} scenario={s} />
          ))}
        </div>
      </section>

      {/* ---- What 1.4.0 changed ---- */}
      <section id="release" style={{ marginBottom: 52, scrollMarginTop: 90 }}>
        <SectionTitle kicker="AXIAM 1.4.0" title="Queries, caches, engine: what each one bought" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          1.4.0 changed three things on the request path, and run 7 separates
          them on AXIAM at 2 CPUs, p0. <strong style={{ color: "#e2e8f0" }}>Caches
          off</strong> is 1.4.0 with its decision, session-validation and record
          caches disabled: the query work alone (one round trip per
          authorization check, merged token and userinfo reads, batched audit
          writes). <strong style={{ color: "#e2e8f0" }}>Shipped</strong> adds the
          caches, as 1.4.0 ships. <strong style={{ color: "#e2e8f0" }}>WS engine</strong>{" "}
          adds the opt-in WebSocket datastore engine. The 1.3.1 column is run
          6b's control on the previous VM instance; the competitors moved
          1.3–2.0× between those instances, so that step carries the host.
        </p>
        <div className="glass-card" style={{ padding: 4, marginTop: 20, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, minWidth: 640 }}>
            <thead>
              <tr>
                {["Scenario", "1.3.1 (run 6b)", "1.4.0 caches off", "1.4.0 shipped", "1.4.0 WS engine"].map((h, i) => (
                  <th
                    key={h}
                    style={{
                      textAlign: i === 0 ? "left" : "right",
                      padding: "12px 14px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                      whiteSpace: "nowrap",
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_RELEASE.map((row) => (
                <tr key={row.scenario}>
                  <td
                    style={{
                      padding: "11px 14px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 600,
                    }}
                  >
                    {row.scenario}
                  </td>
                  {[row.v131, row.strict, row.shipped, row.ws].map((cell, ci) => (
                    <td
                      key={ci}
                      style={{
                        padding: "11px 14px",
                        borderBottom: "1px solid rgba(255,255,255,.06)",
                        textAlign: "right",
                        whiteSpace: "nowrap",
                        fontFamily: "ui-monospace,Menlo,monospace",
                        color: ci === 2 ? "#67e8f9" : "#cbd5e1",
                        fontWeight: ci === 2 ? 700 : 400,
                      }}
                    >
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "12px 4px 0", fontSize: 12.5, color: "#64748b", lineHeight: 1.6 }}>
          Requests/s, p0-plaintext, 2 CPUs per server and database, median of
          three. † marks a run-8 figure (same VM, harness rate limit raised):
          run 7 could only bound those cells from below (≥16,890 and ≥15,967). Batch rows are operations/s; each carries five checks.
        </p>
        <ul style={{ margin: "20px 0 0", paddingLeft: 22, color: "#cbd5e1", lineHeight: 1.75, maxWidth: 760 }}>
          <li style={{ marginBottom: 8 }}>
            <strong>The query work alone</strong> roughly triples authorization
            and userinfo against 1.3.1 — 451 → 1,353 REST checks/s, 1,320 →
            4,007 userinfo/s — on a host where the competitors gained 1.3–2.0×,
            so the code's own share is roughly 1.5–2.3×. On its own it does not overtake
            Keycloak on introspection (2,458 vs 2,849) or userinfo (4,007 vs
            6,182).
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>The caches carry the head-to-head</strong>: on the same
            host they multiply authorization checks 4.8–6.1× (batches 11–13×),
            userinfo 1.8–2.1×, and token issuance and introspection past the
            harness's limit. They do nothing for refresh, login or the refresh
            grant — writes and hashing are not cached.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>The WebSocket engine adds 20–40% on reads</strong> and cuts
            the REST p95 from about 47 ms to 5–6 ms. It is opt-in; the default
            HTTP engine is what the head-to-head measures.
          </li>
        </ul>
      </section>

      {/* ---- Run 7 at 4 CPUs ---- */}
      <section id="caps-4x4" style={{ marginBottom: 52, scrollMarginTop: 90 }}>
        <SectionTitle kicker="Scaling" title="Twice the cores" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          The same plaintext comparison on the same VM with{" "}
          <strong style={{ color: "#e2e8f0" }}>4 CPUs for every server and every
          database</strong> — the same step for every target and role, memory
          unchanged, shipped caches. Median of three runs; 24 of 34 cells
          valid.
        </p>
        <div className="glass-card" style={{ padding: 4, marginTop: 20, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, minWidth: 720 }}>
            <thead>
              <tr>
                {["Scenario", "AXIAM", "Keycloak", "Zitadel"].map((h) => (
                  <th
                    key={h}
                    style={{
                      textAlign: "left",
                      padding: "12px 14px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_CAPS.map((row) => (
                <tr key={row.scenario}>
                  <td
                    style={{
                      padding: "11px 14px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 600,
                    }}
                  >
                    {row.scenario}
                  </td>
                  {row.cells.map((cell, ci) => (
                    <td
                      key={ci}
                      style={{
                        padding: "11px 14px",
                        borderBottom: "1px solid rgba(255,255,255,.06)",
                        verticalAlign: "top",
                      }}
                    >
                      {cell === null ? (
                        <span style={{ color: "#64748b" }}>—</span>
                      ) : (
                        <>
                          <div
                            style={{
                              fontFamily: "ui-monospace,Menlo,monospace",
                              color: ci === 0 ? "#67e8f9" : "#cbd5e1",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {cell.from} → {cell.to}
                          </div>
                          <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 2 }}>
                            {cell.factor} · bound: {cell.bound}
                          </div>
                        </>
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "12px 4px 0", fontSize: 12.5, color: "#64748b", lineHeight: 1.6 }}>
          Requests/s at 2 → 4 CPUs per server and per database, p0-plaintext.
          “Bound” names the container at ≥ 95% of its cap at 4/4. AXIAM's JWKS
          saturates the load generator at both levels; its token-issuance and
          introspection rows are run 8's, measured with the harness's rate limit
          raised, where axiam-server is the bound.
        </p>
        <ul style={{ margin: "20px 0 0", paddingLeft: 22, color: "#cbd5e1", lineHeight: 1.75, maxWidth: 760 }}>
          <li style={{ marginBottom: 8 }}>
            <strong>Every product scales near 2×</strong> where it is CPU-bound:
            AXIAM 1.61–1.91×, Keycloak 1.59–2.05×, Zitadel 1.52–1.88×.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>The 4-CPU head-to-head</strong>: userinfo AXIAM 14,863 vs
            Keycloak 12,658 (Keycloak's p50 still lower, 1.5 vs 2.8 ms);
            introspection AXIAM 28,817 vs 5,452; token issuance 34,181 vs
            1,593 (AXIAM from run 8); login Keycloak 151 vs 109; refresh grant Keycloak 1,614 vs
            756.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Authorization reaches 15,098 single and 71,465 batched
            checks/s</strong> over REST at 4 CPUs, at a 4–5 ms p95.
          </li>
        </ul>
      </section>

      {/* ---- Run 6c: SurrealDB 3.3.5 ---- */}
      <section id="run-6c" style={{ marginBottom: 52, scrollMarginTop: 90 }}>
        <SectionTitle kicker="Run 6c · AXIAM 1.3.1" title="The SurrealDB 4.0.1 regression, sized" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          One variable: the database server. The same AXIAM 1.3.1 image, by
          digest, ran the matrix (all three profiles) against a{" "}
          <strong style={{ color: "#e2e8f0" }}>SurrealDB 3.3.5 server</strong>{" "}
          instead of 4.0.1, at both cap levels, on the same VM, on a freshly
          created database volume for every block, and is compared cell by
          cell at plaintext with run 6b's AXIAM on 4.0.1. Median of three runs,
          33 of 33 cells valid in each pass. Every figure here is labelled{" "}
          <em>SurrealDB 3.3.5 server, unsupported, benchmark-only</em>: AXIAM
          1.3 requires 4.0, and run 6c never enters a head-to-head table. It
          remains the only measurement of the regression: in run 7, AXIAM
          1.4.0 on the same 3.3.5 server failed password login under load, and
          every later cell that needed a login could not mint one, so the
          pass could not size the regression on 1.4.0.
        </p>
        <div className="glass-card" style={{ padding: 4, marginTop: 20, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, minWidth: 720 }}>
            <thead>
              <tr>
                {["Scenario", "2 CPUs · 4.0.1 → 3.3.5", "4 CPUs · 4.0.1 → 3.3.5", "DB cores / 1k req (2 CPUs)"].map((h) => (
                  <th
                    key={h}
                    style={{
                      textAlign: "left",
                      padding: "12px 14px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                      whiteSpace: "nowrap",
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_SURREAL.map((row) => (
                <tr key={row.scenario}>
                  <td
                    style={{
                      padding: "11px 14px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 600,
                    }}
                  >
                    {row.scenario}
                  </td>
                  {[row.caps2, row.caps4, row.dbCost].map((cell, ci) => (
                    <td
                      key={ci}
                      style={{
                        padding: "11px 14px",
                        borderBottom: "1px solid rgba(255,255,255,.06)",
                        color: ci === 2 ? "#94a3b8" : "#cbd5e1",
                        fontFamily: "ui-monospace,Menlo,monospace",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "12px 4px 0", fontSize: 12.5, color: "#64748b", lineHeight: 1.6 }}>
          Requests/s on 4.0.1 → on 3.3.5, the ratio, and how much less
          throughput 4.0.1 delivers. Batch rows are operations/s (five checks
          each). The last column is SurrealDB's CPU per 1,000 requests.
        </p>
        <ul style={{ margin: "20px 0 0", paddingLeft: 22, color: "#cbd5e1", lineHeight: 1.75, maxWidth: 760 }}>
          <li style={{ marginBottom: 8 }}>
            <strong>The 4.0.1 server costs AXIAM up to 38%.</strong> Every
            database-bound cell is faster on 3.3.5, and SurrealDB stays at its
            cap in all of them but one — so each request costs the database
            less, rather than the bottleneck moving. The exception is refresh
            at 4 CPUs (+9%, database at 3.7 of 4 cores): its limit there is no
            longer database CPU.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>The shape is not #7667's alone.</strong> #7667 describes a
            cost on write statements with reads almost unchanged, so the
            write-heavy token and refresh cells should gain most. At 4 CPUs they
            gain least (4.0.1 costs them 8–16%), and the authorization checks
            and userinfo reads gain most (20–37%).
            Either those cells write more per request than their labels
            suggest, or 4.0.1's extra cost is not only on writes. We report
            that as found; finding which queries got more expensive is the next
            step, and goes upstream.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Password login and JWKS do not move with the database.</strong>{" "}
            Login stays bound on Argon2id (within ±5%), and JWKS, which never
            queries the database, is within 3% on either server.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>What 1.4.0 did about it.</strong> Fewer round trips and the
            read caches take most database work off the read paths, so the
            regression now weighs mainly on the write path — refresh
            rotation, where Keycloak leads in run 7 (login, which Keycloak also
            leads, is bound by password hashing, not by the database).
          </li>
        </ul>
      </section>

      {/* ---- Efficiency ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Efficiency" title="Throughput per core & CPU cost" />
        <p style={{ fontSize: 14, color: "#64748b", lineHeight: 1.6, maxWidth: 760, marginBottom: 20 }}>
          Whole-stack, plaintext, 2 CPUs, valid cells only — AXIAM's token
          issuance and introspection are capped by the harness and carry no
          efficiency figure. AXIAM's figures include its audit broker and
          SurrealDB. Keycloak is cheaper per request on userinfo, the refresh
          grant and login whole-stack; server-only, AXIAM is cheaper on
          userinfo and the refresh grant — see the CPU chart below.
        </p>
        <div className="glass-card" style={{ padding: 4, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13.5, minWidth: 560 }}>
            <thead>
              <tr>
                {["Scenario", "req/s per core (higher better)", "cpu·ms/req (lower better)"].map(
                  (h) => (
                    <th
                      key={h}
                      style={{
                        textAlign: "left",
                        padding: "12px 16px",
                        borderBottom: "1px solid rgba(0,212,255,.18)",
                        color: "#67e8f9",
                        fontWeight: 700,
                      }}
                    >
                      {h}
                    </th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {BENCH_EFFICIENCY.map((row) => (
                <tr key={row.scenario}>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 600,
                    }}
                  >
                    {row.scenario}
                  </td>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#cbd5e1",
                      fontFamily: "ui-monospace,Menlo,monospace",
                    }}
                  >
                    <span style={{ color: "#67e8f9", fontWeight: 700 }}>{row.perCore[0]}</span>
                    {" · "}
                    {row.perCore[1]} · {row.perCore[2]}
                  </td>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#cbd5e1",
                      fontFamily: "ui-monospace,Menlo,monospace",
                    }}
                  >
                    <span style={{ color: "#67e8f9", fontWeight: 700 }}>{row.cpuMs[0]}</span>
                    {" · "}
                    {row.cpuMs[1]} · {row.cpuMs[2]}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "12px 4px 0", fontSize: 12.5, color: "#64748b" }}>
          Each cell reads <span style={{ color: "#67e8f9" }}>AXIAM</span> · Keycloak · Zitadel.
        </p>
      </section>

      {/* ---- Resource usage ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Resource usage" title="What it costs to run" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          Memory and CPU are sampled per container, every second, throughout
          every cell — so the throughput numbers above come with the bill for
          producing them. Same load, same 2-CPU / 2&nbsp;GiB envelope for every
          server. All figures are run 7's p0-plaintext profile, median of three
          runs.
        </p>

        <div style={{ display: "flex", flexDirection: "column", gap: 20, marginTop: 22 }}>
          <MemoryCapChart />

          <ResourceChart
            title="Server memory by scenario"
            unit="average resident memory of the server container · MiB · lower is better"
            rows={BENCH_MEMORY_AVG}
            format={(n) => `${n.toLocaleString("en-US")} MiB`}
            footnote="† Authorization checks and batches have no competitor equivalent; AXIAM's server ran them in 52–53 MiB. Token issuance and introspection are not charted: AXIAM's cells there are capped by the harness. Zitadel has no valid login or refresh cell (its default bcrypt cost, and fallback operations)."
          />

          <ResourceChart
            title="CPU cost per request"
            unit="cpu·ms per request · whole stack unless noted · lower is better"
            rows={BENCH_CPU_PER_REQ}
            format={(n) => n.toFixed(2)}
            scale="row"
            footnote="Whole-stack, Keycloak is cheaper on userinfo and the refresh grant — AXIAM's figures carry SurrealDB at its cap plus RabbitMQ. Server-only, AXIAM spends half Keycloak's CPU per userinfo (0.16 against 0.32 cpu·ms) and a quarter per refresh grant (0.66 against 2.47): what remains is database work. Both views are published; neither is hidden."
          />

          <ResourceChart
            title="Throughput per GiB of stack memory"
            unit="requests/s per GiB of whole-stack RAM · higher is better"
            rows={BENCH_RPS_PER_GIB}
            format={(n) => n.toLocaleString("en-US")}
            scale="row"
            footnote="Whole-stack means server + database + broker: AXIAM's denominator includes SurrealDB and RabbitMQ, Keycloak's and Zitadel's include PostgreSQL."
          />
        </div>

        <div className="glass-card" style={{ padding: 4, marginTop: 20, overflowX: "auto" }}>
          <table
            style={{ width: "100%", borderCollapse: "collapse", fontSize: 13.5, minWidth: 640 }}
          >
            <thead>
              <tr>
                {["Target", "Under load (avg)", "At rest · RSS", "At rest · working set", "What's in it"].map((h) => (
                  <th
                    key={h}
                    style={{
                      textAlign: "left",
                      padding: "12px 16px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_STACK_MEMORY.map((row) => (
                <tr key={row[0]}>
                  {row.map((cell, ci) => (
                    <td
                      key={ci}
                      style={{
                        padding: "11px 16px",
                        borderBottom: "1px solid rgba(255,255,255,.06)",
                        color: ci === 0 ? "#e2e8f0" : "#cbd5e1",
                        fontWeight: ci === 0 ? 700 : 400,
                        fontFamily: ci >= 1 && ci <= 3 ? "ui-monospace,Menlo,monospace" : undefined,
                      }}
                    >
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <p
          style={{
            margin: "18px 0 0",
            fontSize: 14,
            color: "#94a3b8",
            lineHeight: 1.7,
            maxWidth: 760,
          }}
        >
          Whole-stack MiB. Under load is the range of per-cell averages over
          every valid cell; at rest is the median of a freshly started stack.
          Read plainly: <strong style={{ color: "#e2e8f0" }}>which stack is
          smallest at rest depends on the measure</strong>. By resident memory
          AXIAM's is (332 MiB against Zitadel's 581), by cgroup working set
          Zitadel's is (172 against 208) — PostgreSQL's shared buffers count in
          its resident set. Under load AXIAM's server averaged 49–66 MiB
          across the entire matrix, of the same 2 GiB allowance that
          Keycloak's filled to 1,139.
        </p>
      </section>

      {/* ---- AXIAM-only authz ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="AXIAM-only" title="Authorization decisions" />
        <p style={{ fontSize: 14, color: "#64748b", lineHeight: 1.6, maxWidth: 760, marginBottom: 22 }}>
          No head-to-head here — no other target exposes an equivalent decision
          endpoint. Each check is a full RBAC evaluation (tenant-scoped roles,
          resource hierarchy, scopes) against live data, over REST and gRPC.
          Batch bars are checks/s at the shipped{" "}
          <code style={{ color: "#67e8f9" }}>coalesced</code> default, five
          checks per batch. The first four bars are 1.4.0 as shipped, decision
          cache on (5 s TTL; a changed grant is seen at once on the replica that
          handles the write); the last two have every cache off.
        </p>
        <BarChart scenario={BENCH_AUTHZ} />
      </section>

      {/* ---- TLS / mTLS cost ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Security cost" title="What TLS 1.3 and mutual TLS cost" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760, marginBottom: 20 }}>
          Throughput delta against the plaintext cell of the same scenario, from
          the run of record at median-of-3. Both encrypted profiles terminate
          in-process — no proxy, no sidecar — and on p3 the verified client
          certificate is the identity source. Most REST rows measure TLS{" "}
          <em>plus</em> an HTTP/1.1→2 protocol change together, and are labelled
          as such in the raw report.
        </p>
        <div className="glass-card" style={{ padding: 4, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13.5, minWidth: 480 }}>
            <thead>
              <tr>
                {["Scenario", "TLS 1.3 (p2)", "Mutual TLS (p3)"].map((h) => (
                  <th
                    key={h}
                    style={{
                      textAlign: "left",
                      padding: "12px 16px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_TLS_COST.map((row) => (
                <tr key={row.scenario}>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 600,
                    }}
                  >
                    {row.scenario}
                  </td>
                  {[row.tls, row.mtls].map((cell, ci) => (
                    <td
                      key={ci}
                      style={{
                        padding: "11px 16px",
                        borderBottom: "1px solid rgba(255,255,255,.06)",
                        color: "#cbd5e1",
                        fontFamily: "ui-monospace,Menlo,monospace",
                      }}
                    >
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "16px 4px 0", fontSize: 13.5, color: "#94a3b8", lineHeight: 1.7, maxWidth: 760 }}>
          Native mutual TLS stays cheap with the server now doing real work:{" "}
          <strong style={{ color: "#e2e8f0" }}>
            within 3.1% of plaintext on userinfo, single authorization checks
            and the refresh grant
          </strong>
          ; the REST batch loses 3.9% / 7.1% and session refresh 6.9% under
          mTLS
          . JWKS, where the server works hardest, shows the cost of the
          cryptography itself: −12.1% under TLS&nbsp;1.3 and −12.5% under mTLS,
          about what Keycloak pays there (−13.1% / −10.3%). Keycloak's login
          loses 18.9% under either encrypted profile; Zitadel's valid cells sit
          within −2.3% and +0.1%. AXIAM's token issuance and introspection are
          capped by the harness at every profile and carry no delta.
        </p>
      </section>

      {/* ---- SDK benchmarks ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="SDKs" title="What the client libraries cost" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760 }}>
          All eleven official SDKs (1.3.1) run the same four operations against
          AXIAM 1.4.0 with its shipped caches at plaintext —{" "}
          <strong>three passes each, medianed</strong> — with a
          matched-concurrency k6 wire baseline measured on the same host. That
          baseline is what makes the last column meaningful: it is the
          authorization-check p95 an SDK adds over raw HTTP at the same
          concurrency. Every SDK ran clean, all three passes, zero errors.
        </p>

        <div className="glass-card" style={{ padding: 4, marginTop: 22, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, minWidth: 720 }}>
            <thead>
              <tr>
                {[
                  "SDK",
                  "login p50",
                  "refresh p50",
                  "check p50",
                  "check p95",
                  "check thr",
                  "p95 overhead vs wire",
                ].map((h, i) => (
                  <th
                    key={h}
                    style={{
                      textAlign: i === 0 ? "left" : "right",
                      padding: "12px 14px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                      whiteSpace: "nowrap",
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_SDK_LATENCY.map((row) => (
                <tr key={row.sdk}>
                  <td
                    style={{
                      padding: "11px 14px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 700,
                    }}
                  >
                    {row.sdk}
                    {row.serial && (
                      <span style={{ color: "#64748b", fontWeight: 500 }}> · serial</span>
                    )}
                    {row.flag && (
                      <div style={{ fontSize: 11.5, color: "#ffd98a", fontWeight: 500, marginTop: 2 }}>
                        ⚠ {row.flag}
                      </div>
                    )}
                  </td>
                  {[row.login, row.refresh, row.checkP50, row.checkP95, row.thr, row.overhead].map(
                    (cell, ci) => (
                      <td
                        key={ci}
                        style={{
                          padding: "11px 14px",
                          borderBottom: "1px solid rgba(255,255,255,.06)",
                          textAlign: "right",
                          whiteSpace: "nowrap",
                          fontFamily: "ui-monospace,Menlo,monospace",
                          color:
                            ci === 5 && row.best
                              ? "#67e8f9"
                              : cell === "—"
                                ? "#64748b"
                                : "#cbd5e1",
                          fontWeight: ci === 5 && row.best ? 700 : 400,
                        }}
                      >
                        {cell}
                      </td>
                    ),
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "12px 4px 0", fontSize: 12.5, color: "#64748b", lineHeight: 1.6 }}>
          Milliseconds unless noted; throughput in requests/s; concurrency 16.
          The two <em>serial</em> harnesses (C and PHP) drive a single worker by
          their own design, so their throughput and latencies — login
          included, which never queues behind other hashes — are not
          comparable with the others, and no overhead is computed for them.
        </p>

        <ul style={{ margin: "20px 0 0", paddingLeft: 22, color: "#cbd5e1", lineHeight: 1.75, maxWidth: 760 }}>
          <li style={{ marginBottom: 8 }}>
            <strong>Authorization checks are now sub-2 ms.</strong> With
            1.4.0's caches the wire baseline is a 2.16 ms p95 at 16 concurrent
            callers (run 6: 71 ms), and the fastest SDKs — Rust, C++, C# —
            check at a 1.2 ms p50 and 6,700–7,600 checks/s.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>The server still sets the floor on login and refresh</strong>:
            301–311 ms p50 for login and 8.9–11 ms for refresh across the nine
            concurrent SDKs — server-side Argon2id and the database write.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Overhead is under 1.5 ms at p95</strong> for seven of the
            nine concurrent SDKs. Rust's and C++'s read −0.2 ms against the
            wire — within noise at this scale, shown in parentheses and not
            claimed.
          </li>
          <li style={{ marginBottom: 8 }}>
            <strong>Python and TypeScript now show their own cost</strong>:
            against a 2 ms baseline, Python adds 49 ms at p95 (652 checks/s)
            and TypeScript 6.9 ms (2,474/s). With the server out of the way, the
            SDK runtime is what a client sees.
          </li>
        </ul>

        <h3 style={{ margin: "34px 0 6px", fontSize: 17, fontWeight: 700 }}>
          Client-side footprint
        </h3>
        <p style={{ fontSize: 14, color: "#94a3b8", lineHeight: 1.7, maxWidth: 760, margin: "0 0 18px" }}>
          Each SDK's own process CPU over the whole bench and its peak resident
          memory, median of three passes — half the story for IoT and sidecar
          deployments, where the client is the constrained side.
        </p>
        <div className="glass-card" style={{ padding: 4, overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13.5, minWidth: 480 }}>
            <thead>
              <tr>
                {["SDK", "Runtime", "Client CPU (s)", "Peak RSS (MiB)"].map((h, i) => (
                  <th
                    key={h}
                    style={{
                      textAlign: i > 1 ? "right" : "left",
                      padding: "12px 16px",
                      borderBottom: "1px solid rgba(0,212,255,.18)",
                      color: "#67e8f9",
                      fontWeight: 700,
                    }}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {BENCH_SDK_FOOTPRINT.map((row) => (
                <tr key={row.sdk}>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#e2e8f0",
                      fontWeight: 700,
                    }}
                  >
                    {row.sdk}
                    {row.serial && (
                      <span style={{ color: "#64748b", fontWeight: 500 }}> · serial</span>
                    )}
                  </td>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      color: "#94a3b8",
                    }}
                  >
                    {row.runtime}
                  </td>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      textAlign: "right",
                      fontFamily: "ui-monospace,Menlo,monospace",
                      color: row.cpu <= 4.6 ? "#67e8f9" : "#cbd5e1",
                      fontWeight: row.cpu <= 4.6 ? 700 : 400,
                    }}
                  >
                    {row.cpu.toFixed(1)}
                  </td>
                  <td
                    style={{
                      padding: "11px 16px",
                      borderBottom: "1px solid rgba(255,255,255,.06)",
                      textAlign: "right",
                      fontFamily: "ui-monospace,Menlo,monospace",
                      color: row.rss <= 23 ? "#67e8f9" : "#cbd5e1",
                      fontWeight: row.rss <= 23 ? 700 : 400,
                    }}
                  >
                    {row.rss}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "16px 4px 0", fontSize: 13.5, color: "#94a3b8", lineHeight: 1.7, maxWidth: 760 }}>
          C++ remains the cheapest concurrent client on both CPU and memory
          (2.4 s, 15 MiB), with Go close on CPU; C, C++ and Rust are the
          smallest on memory (10, 15 and 23 MiB — the embedded/IoT lane); the
          JVM SDKs pay the expected 381–695 MiB runtime tax; Python is the most
          expensive on CPU <em>and</em> the slowest. Rust's client CPU (18 s)
          still reads high against its footprint and its latency — the fastest
          concurrent SDK on this run — and stays on the list to be traced.
        </p>
      </section>

      {/* ---- Sensitivity ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Findings" title="What run 7 found" />
        <p style={{ fontSize: 14, color: "#64748b", lineHeight: 1.6, maxWidth: 760, marginBottom: 20 }}>
          Readings of the matrix and its labelled passes, each with the
          evidence behind it.
        </p>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {FINDINGS.map((s) => (
            <div key={s.title} className="glass-card" style={{ padding: 22 }}>
              <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 6, color: "#67e8f9" }}>
                {s.title}
              </div>
              <p style={{ margin: 0, fontSize: 13.5, color: "#94a3b8", lineHeight: 1.65 }}>
                {s.body}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* ---- Caveats ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Honesty" title="Weaknesses & caveats" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760, marginBottom: 20 }}>
          The results are encouraging, but still temporary — and where a
          measurement was wrong, we say so and withdraw it, including when the
          error was in our favor. Stated plainly:
        </p>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {CAVEATS.map((c) => (
            <div key={c.title} className="glass-card" style={{ padding: 22 }}>
              <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 6, color: "#ffd98a" }}>
                {c.title}
              </div>
              <p style={{ margin: 0, fontSize: 13.5, color: "#94a3b8", lineHeight: 1.65 }}>
                {c.body}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* ---- §10 excerpt: why build AXIAM at all? ---- */}
      <section style={{ marginBottom: 52 }}>
        <SectionTitle kicker="Reading the numbers" title="Why build AXIAM at all?" />
        <p style={{ fontSize: 15, color: "#cbd5e1", lineHeight: 1.7, maxWidth: 760, marginBottom: 20 }}>
          A fair question given this field: Keycloak is mature and ubiquitous,
          Zitadel is modern and well-engineered, Auth0 and Okta are excellent
          managed products. Seven runs of measurements into this project, with
          this run's wins and losses both on the table, the answer is:
        </p>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {WHY_AXIAM.map((w) => (
            <div key={w.n} className="glass-card" style={{ padding: 22, display: "flex", gap: 16 }}>
              <div
                aria-hidden="true"
                style={{
                  flex: "none",
                  width: 30,
                  height: 30,
                  borderRadius: 8,
                  display: "grid",
                  placeItems: "center",
                  background: "rgba(0,212,255,.08)",
                  border: "1px solid rgba(0,212,255,.25)",
                  color: "#67e8f9",
                  fontWeight: 800,
                  fontSize: 14,
                }}
              >
                {w.n}
              </div>
              <div>
                <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 6, color: "#67e8f9" }}>
                  {w.title}
                </div>
                <p style={{ margin: 0, fontSize: 13.5, color: "#94a3b8", lineHeight: 1.65 }}>
                  {w.body}
                </p>
              </div>
            </div>
          ))}
          <div
            className="glass-card"
            style={{
              padding: 22,
              borderColor: "rgba(255,189,46,.35)",
              background: "rgba(255,189,46,.06)",
            }}
          >
            <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 6, color: "#ffd98a" }}>
              And the honest cons, in the same breath
            </div>
            <p style={{ margin: 0, fontSize: 13.5, color: "#e2e8f0", lineHeight: 1.7 }}>
              {WHY_AXIAM_CONS}
            </p>
          </div>
        </div>
      </section>

      {/* ---- Next ---- */}
      <section>
        <SectionTitle kicker="Roadmap" title="What happens next" />
        <div className="glass-card" style={{ padding: 26 }}>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
            {NEXT.map((n) => (
              <span
                key={n}
                className="ax-pill"
                style={{
                  background: "rgba(0,212,255,.06)",
                  border: "1px solid rgba(0,212,255,.2)",
                  color: "#cbd5e1",
                  padding: "7px 14px",
                  fontSize: 13,
                }}
              >
                {n}
              </span>
            ))}
          </div>
          <p
            style={{
              margin: "22px 0 0",
              fontSize: 13,
              color: "#64748b",
              lineHeight: 1.6,
              borderTop: "1px solid rgba(0,212,255,.1)",
              paddingTop: 18,
            }}
          >
            Metric definitions live in the repository under{" "}
            <code style={{ color: "#67e8f9", fontFamily: "ui-monospace,Menlo,monospace" }}>
              benchmarks/docs/methodology.md
            </code>
            ;{" "}
            <code style={{ color: "#67e8f9", fontFamily: "ui-monospace,Menlo,monospace" }}>
              benchmarks/PUBLIC_BENCH_ANALYSIS.md
            </code>{" "}
            is the eighth draft, written from run 7 (runs 6–6c for context);
            every figure on this page is cited there. Sources: benchmark run 7
            of 2026-12-03/05, driven end to end by{" "}
            <code style={{ color: "#67e8f9", fontFamily: "ui-monospace,Menlo,monospace" }}>
              infra/bench-vm/scripts/run7.sh
            </code>
            : the run of record (median-of-3 capped matrix × three profiles ×
            four targets, 68 of 95 cells valid, against the digest-pinned{" "}
            <code style={{ color: "#67e8f9", fontFamily: "ui-monospace,Menlo,monospace" }}>
              1.4.0
            </code>{" "}
            release image with its shipped caches); p0 passes at 4/4 for all
            four targets, with AXIAM's caches off at 2/2 and 4/4, on AXIAM's
            WebSocket engine, with Zitadel's caches on, and on SurrealDB 3.3.5
            (unsupported, incomplete); resting footprints of the four stacks;
            an 11-language SDK median-of-3 pass with a matched-VU wire baseline
            and client CPU/RSS telemetry; per-cell k6 summaries with 1-second
            container and host telemetry. Target versions: AXIAM 1.4.0,
            Keycloak 26.8.1, Zitadel v4.19.5, authentik 2026.8.5, SurrealDB
            v4.0.1, PostgreSQL 16, every non-AXIAM image at run 6's digest.
            Host: Infomaniak Public Cloud, AMD EPYC Genoa, 16 vCPUs, 64 GiB, a
            new instance booted from the run-6 snapshot. Run 6c (AXIAM 1.3.1 on
            SurrealDB 3.3.5, 2026-11-23/24) is the source of the regression
            figures.
          </p>
        </div>
      </section>
    </div>
  );
}
