#!/usr/bin/env bash
# Run the Kotlin SDK bench. The Kotlin SDK (ilpanich/axiam-kotlin-sdk) is implemented and
# this bench glue is now wired: `gradle run` builds src/main/kotlin/Bench.kt against the SDK
# (via the includeBuild composite in settings.gradle.kts, pointing at the sibling
# axiam-kotlin-sdk checkout) and prints one axiam.sdk-bench/v1 JSON record to stdout.
#
# Prefer the pinned `./gradlew` wrapper (reproducible Gradle version) but fall back to a
# system `gradle` install if the wrapper can't fetch its distribution zip (e.g. GitHub
# release-asset egress blocked in a sandboxed environment — services.gradle.org redirects
# there for the actual binary). Only stdout is captured as the JSON record; Gradle/JVM
# diagnostics on stderr (including the JVM's "Picked up JAVA_TOOL_OPTIONS" banner) pass
# through live and never pollute the single-JSON-object stdout contract.
#
# If neither Gradle path works, or the build itself fails (most likely: Maven Central /
# Gradle Plugin Portal dependency resolution blocked — see TODO.md), this degrades to a
# 'pending' record instead of crashing, per HARNESS-SPEC.md.
#
# Both Gradle invocations take stdin from /dev/null. This is not cosmetic: the Gradle
# daemon CLIENT runs a DaemonClientInputForwarder thread that reads System.in and, on
# EOF, sends the daemon a `CloseInput` message. That message is part of the shutdown
# handshake — without it the client never sends `Finished`, never exits, and the `$( )`
# capture below blocks forever even though the build already SUCCEEDED. Inherit an
# interactive terminal's stdin (which never reaches EOF) and that is exactly what
# happens: on 2026-08-25 a p0-plaintext dry run hung here with a complete, status:ok
# record sitting in the daemon log, and the daemon logging
# "Timed out waiting for finished message from client" 60s after dispatching Success.
# No bench in this harness reads stdin, so closing it costs nothing and removes the
# only way a language bench can wedge a sweep.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

# The SDK version this bench reports is READ from the sibling checkout it
# builds against, not declared as a literal in the harness — see
# ../_sdkversion.sh for why eight of these literals had gone stale at once.
# Sourced before any `cd`, like _tlspaths.sh, and a no-op when the checkout
# is absent (the bench then keeps its own fallback literal).
# shellcheck disable=SC1091
source "$HERE/../_sdkversion.sh"; export_sdk_version kotlin
# Resolve the TLS input paths (BENCH_CA_CERT and, for p3-mtls,
# BENCH_CLIENT_CERT/BENCH_CLIENT_KEY) to absolute paths before `cd "$HERE"` —
# profiles/*.env sets them relative to benchmarks/ (the caller's cwd), and
# Gradle runs the bench JVM with its own cwd here in sdk/kotlin/.
# shellcheck disable=SC1091
source "$HERE/../_tlspaths.sh"; absolutize_tls_paths
cd "$HERE"

command -v java >/dev/null || { source "$HERE/../_pending.sh"; emit_pending kotlin; exit 0; }

OUT=""
OK=0
if [[ -x "$HERE/gradlew" ]] && OUT="$("$HERE/gradlew" -q --console=plain run </dev/null)"; then
  OK=1
elif command -v gradle >/dev/null && OUT="$(gradle -q --console=plain run </dev/null)"; then
  OK=1
fi

if [[ "$OK" -ne 1 ]]; then
  source "$HERE/../_pending.sh"
  emit_pending kotlin
  exit 0
fi

echo "$OUT"
