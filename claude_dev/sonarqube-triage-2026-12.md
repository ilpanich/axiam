# SonarQube Cloud — triage of the first scan (2026-12-17)

## Scope and method

The first SonarQube Cloud analysis of the twelve AXIAM repositories (`ilpanich_axiam` and the eleven
`ilpanich_axiam-<lang>-sdk` projects) opened **1966 issues**. Security Hotspots: none open. Every issue was
read against the code at its file and line; no rule was dismissed wholesale.

| Outcome | Issues | Action taken in SonarQube Cloud |
|---|---:|---|
| Invalid (false positive) | 999 | Marked *False Positive*, with a comment giving the evidence |
| Valid — security / correctness / supply chain | 133 | Left open; listed below |
| Valid — shell style (`shell:S7688`, prefer `[[` over `[` in bash) | 834 | Left open; see §4 |

Where an issue is invalid, the reason is recorded as a comment on the issue itself, so the decision can be
audited and reversed in SonarQube Cloud.

### What the invalid findings were

* **Test keys and passwords (106).** Every `secrets:S6706` hit is the same throwaway Ed25519 test key pair,
  used only in `tests/`, `benches/` or `#[cfg(test)]` modules; `secrets:S9131` are JWK test vectors in
  `jose.rs` tests; the `S2068` hits are dummy passwords in tests and one i18n label ("Contraseña").
  These match the findings already dismissed on the other scanners.
* **Tests whose assertion the analyzer cannot see (~430).** Generated management-surface tests in the
  Java and TypeScript SDKs fail through a mock server that rejects any unmatched request; PHP
  `new X()` inside `expectException`; C# and Java "must not throw" tests.
* **C analyzer misreads (~140).** Generated list code in `management_ops.c` frees through `*_free`
  helpers defined in another translation unit; null dereferences guarded by `cJSON_IsString()`;
  uninitialised reads after an `AXIAM_OK` assertion that aborts the test.
* **Vendored code** (`third_party/` cJSON, Unity, nlohmann/json) and **spec identifiers mistaken for URLs**
  (`http://schemas.openid.net/event/backchannel-logout`).
* **Test fixtures where the insecure value is the point of the test** (http:// URLs the SDK must refuse,
  `user:pass@` userinfo that must be stripped, `rand()` for unique fixture passwords).

## 1. Priority findings

These are the valid findings worth fixing first, verified by hand.

| # | Repository | Location | Rule | Finding | Suggested fix |
|---|---|---|---|---|---|
| 1 | axiam-cplusplus-sdk | `src/http_curl.cpp:322`, `:342` | cpp:S4423 | No `CURLOPT_SSLVERSION` on either handle pool: the TLS floor is whatever libcurl/OpenSSL defaults to. The C SDK sets TLS 1.2 (`transport_curl.c:287`); the C++ SDK does not. | Set `CURL_SSLVERSION_TLSv1_2` (or `TLSv1_3`) in the per-handle TLS setup, as the C SDK does. |
| 2 | axiam-kotlin-sdk | `TlsFactory.kt:56` | kotlin:S4423 | `SSLContext.getInstance("TLS")` with no protocol floor; the project requires TLS 1.3 for external traffic. | Use `"TLSv1.3"` or set `enabledProtocols` on the engine/socket parameters. |
| 3 | axiam | `.github/workflows/fapi-conformance.yml:178` | githubactions:S8482, S6506 | `curl https://just.systems/install.sh \| sudo bash` — unverified installer run as root. | Download a pinned `just` release and check its SHA-256, as `infra/bench-vm` already does. |
| 4 | axiam | `docker/Dockerfile.server:252` | docker:S6504 | Server binary copied with `--chown=65532`, the UID it runs as: the process can overwrite its own executable. | Keep it root-owned, mode 0755. |
| 5 | axiam | `k8s/server/deployment.yml:123` | kubernetes:S6907 | ConfigMap sets `AXIAM__AUTH__SECRET_PROVIDER=vault` (documented as mandatory in production); the Deployment overrides it to `file`. | Choose one source of truth. |
| 6 | axiam-java-sdk | `AxiamAutoConfiguration.java:203` | java:S9352 | With `axiam.oidc.enabled=true` two `AxiamClient` beans exist and the WebMvc configurer injects one without `@Qualifier`: startup fails or silently uses the OIDC client. | `@Qualifier("axiamClient")` or `@Primary`. |
| 7 | axiam, axiam-rust-sdk, axiam-go-sdk | release / CI workflows, `Dockerfile.server` | `*:S8549` | `cargo build` without `--locked` although `Cargo.lock` is committed. | Add `--locked`. |
| 8 | axiam, axiam-typescript-sdk, axiam-rust-sdk | `npm ci` / `npm install -g npm@latest`, incl. publish jobs holding `id-token: write` | `*:S6505`, S8543 | Install scripts run, and npm floats, in jobs with publishing credentials. | `--ignore-scripts`; pin npm exactly. |
| 9 | axiam-c-sdk, axiam-cplusplus-sdk, axiam-swift-sdk | `sdk-ci-*.yml`, `docs.yml` | githubactions:S8233 | `contents: write` granted to the whole workflow, so PR jobs get a write token. | Default `contents: read`; grant write to the publishing job only. |
| 10 | axiam-c-sdk, axiam-cplusplus-sdk, axiam-php-sdk | LLVM key / `llvm.sh` / `phpDocumentor.phar` downloads | S6506, S5332 | Downloads follow redirects, one over plain http, no checksum. | `curl --proto '=https' --tlsv1.2`, pinned version and SHA-256. |
| 11 | axiam-csharp-sdk | `AxiamAuthMiddleware.cs:337`, `OidcLoginEndpoints.cs:282`, `AxiamPolicyHandler.cs:500` | csharpsquid:S8949 | Error responses written without `context.RequestAborted`. | Pass the request-aborted token. |
| 12 | axiam-java-sdk | `JwksVerifier.java:1219` | java:S2142 | `catch (Exception)` swallows `InterruptedException` and clears the interrupt flag. | Catch it separately and re-interrupt. |

## 2. Lower-priority findings

* **Unpinned tool installs in CI** (`pip install` without version/`--only-binary`, `go install …@latest`,
  `conan>=2.0`, `gcovr`): python, c, cpp SDKs and `axiam` scripts.
* **Lockfiles not committed** (rust `Cargo.lock`, swift `Package.resolved`, python, benchmark harnesses).
  A library may omit its lockfile on purpose; if that is the policy, these can be marked *Won't fix*.
* **Unchecked index in C tests** (`c:S3519` ×10): `oidc_last_call()` / `last_call_to()` return -1 when no
  request was recorded and the result is used unchecked — a regression would read out of bounds instead
  of failing. Assert `i >= 0` first.
* **C idioms** (`c:S912` ×3): cursor advanced inside a short-circuited condition in the duplicated UUID
  validator (`oidc.c:144`, `uma.c:744`) and `management_manifest.c:315`; dead conditional in `error.c:17`.
* **Examples**: Express apps leave `X-Powered-By` on; Django views accept every method; website cards not
  keyboard-reachable; a tautological `assertSame($spec, $spec)` in PHP; blocking file I/O on the async
  runtime in `mtls_anchors.rs:273`.

## 3. Full list of valid findings


### axiam

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/ci.yml:212` | githubactions:S8549 | MAJOR | cargo build runs without --locked although Cargo.lock is committed and other workflows already use --locked, so a stale lockfile would be silently re-resolved. | Add --locked to the cargo build invocation. |
| `.github/workflows/ci.yml:787` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/ci.yml:827` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/ci.yml:868` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/ci.yml:875` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/ci.yml:1158` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/coverage.yml:268` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/examples-smoke.yml:111` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/examples-smoke.yml:128` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/examples-smoke.yml:137` | githubactions:S8541 | MAJOR | pip install pyyaml installs an unpinned sdist-capable package, allowing setup scripts from whatever release is current. | Pin pyyaml==<version> with --only-binary :all: (or use a hashed requirements file). |
| `.github/workflows/examples-smoke.yml:137` | githubactions:S8544 | MAJOR | pip install pyyaml has no version pin or lock, so the YAML lint job pulls whatever release is current. | Pin the version (ideally with --require-hashes). |
| `.github/workflows/examples-smoke.yml:262` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/fapi-conformance.yml:178` | githubactions:S8482 | BLOCKER | https://just.systems/install.sh is piped straight into sudo bash with no checksum or signature verification. | Download a pinned just release archive and verify it against a committed SHA-256 before installing. |
| `.github/workflows/fapi-conformance.yml:178` | githubactions:S6506 | MAJOR | curl -fsSL follows redirects without restricting protocol and pipes an unverified installer script into sudo bash. | Use --proto '=https' --tlsv1.2, or better download a pinned just release tarball and verify its sha256 as infra/bench-vm does. |
| `.github/workflows/release-opaque.yml:399` | githubactions:S8549 | MAJOR | cargo build runs without --locked although Cargo.lock is committed and other workflows already use --locked, so a stale lockfile would be silently re-resolved. | Add --locked to the cargo build invocation. |
| `.github/workflows/release.yml:655` | githubactions:S8549 | MAJOR | cargo build runs without --locked although Cargo.lock is committed and other workflows already use --locked, so a stale lockfile would be silently re-resolved. | Add --locked to the cargo build invocation. |
| `.github/workflows/release.yml:731` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `.github/workflows/release.yml:735` | githubactions:S6505 | MAJOR | npx --yes downloads @cyclonedx/cyclonedx-npm (exact version, but its transitive deps unlocked) and runs it with install scripts inside the release workflow. | Add @cyclonedx/cyclonedx-npm as a lockfile-pinned devDependency (or run with --ignore-scripts via npm exec) instead of an on-demand npx --yes download. |
| `.github/workflows/sdk-openapi-drift.yml:55` | githubactions:S8549 | MAJOR | cargo build runs without --locked although Cargo.lock is committed and other workflows already use --locked, so a stale lockfile would be silently re-resolved. | Add --locked to the cargo build invocation. |
| `.github/workflows/website-publish.yml:58` | githubactions:S6505 | MAJOR | npm ci runs dependency lifecycle scripts in CI although no package in the committed lockfile needs one, so --ignore-scripts is free supply-chain hardening. | Add --ignore-scripts to npm ci (no dependency in the lockfile needs an install script; fsevents is macOS-only), or set ignore-scripts=true in .npmrc. |
| `benchmarks/sdk/kotlin/build.gradle.kts:None` | text:S8569 | MAJOR | Kotlin SDK benchmark build has no gradle.lockfile / verification metadata. | Enable Gradle dependency locking and commit gradle.lockfile (optionally verification-metadata.xml). |
| `benchmarks/sdk/php/composer.json:None` | text:S8567 | MAJOR | PHP SDK benchmark harness has no composer.lock, so benchmark results depend on whatever versions resolve. | Commit composer.lock. |
| `benchmarks/sdk/typescript/package.json:None` | text:S8564 | MAJOR | TypeScript SDK benchmark harness has no package-lock.json, so benchmark dependency versions are not reproducible. | Commit a package-lock.json and install with npm ci. |
| `benchmarks/sdk/typescript/run.sh:46` | shell:S6505 | MAJOR | npm install (no lockfile, lifecycle scripts enabled) in the benchmark harness's sibling SDK checkout. | Use npm ci --ignore-scripts against the SDK's lockfile. |
| `benchmarks/sdk/typescript/run.sh:47` | shell:S6505 | MAJOR | Fallback `npx tsup` downloads an unpinned tsup if the local one is missing. | Drop the fallback and keep only `npx --no-install tsup` (tsup is a devDependency). |
| `benchmarks/sdk/typescript/run.sh:53` | shell:S6505 | MAJOR | npm install without lockfile or --ignore-scripts in the TypeScript benchmark harness (it has no package-lock.json). | Commit a lockfile and use npm ci --ignore-scripts. |
| `crates/axiam-server/src/mtls_anchors.rs:273` | rust:S7493 | MAJOR | Admin-triggered trust-anchor reload does blocking create_dir_all + bundle write on an async (actix) worker in production code. | Wrap the directory creation and write_bundle in tokio::task::spawn_blocking (or use tokio::fs). |
| `docker/Dockerfile.frontend:84` | docker:S6505 | MAJOR | npm ci in the frontend image build runs lifecycle scripts although no lockfile dependency needs them. | Use RUN npm ci --ignore-scripts. |
| `docker/Dockerfile.server:97` | docker:S8549 | MAJOR | Release image cargo build runs without --locked, so a stale Cargo.lock would be re-resolved silently inside the shipped image build. | Add --locked to both the dependency-cache build and the final build. |
| `docker/Dockerfile.server:99` | docker:S8549 | MAJOR | Release image cargo build runs without --locked, so a stale Cargo.lock would be re-resolved silently inside the shipped image build. | Add --locked to both the dependency-cache build and the final build. |
| `docker/Dockerfile.server:112` | docker:S8549 | MAJOR | Release image cargo build runs without --locked, so a stale Cargo.lock would be re-resolved silently inside the shipped image build. | Add --locked to both the dependency-cache build and the final build. |
| `docker/Dockerfile.server:114` | docker:S8549 | MAJOR | Release image cargo build runs without --locked, so a stale Cargo.lock would be re-resolved silently inside the shipped image build. | Add --locked to both the dependency-cache build and the final build. |
| `docker/Dockerfile.server:252` | docker:S6504 | MINOR | The server binary is copied --chown=65532 (the runtime user), so the non-root process can overwrite its own executable. | Drop --chown (keep root:root, mode 0755) for the binary; the nonroot user only needs execute permission. |
| `examples/b7-mcp-server/walkthrough.sh:241` | shell:S6505 | MAJOR | npm ci with lifecycle scripts enabled in the b7 walkthrough although its lockfile has no package needing install scripts. | Use npm ci --ignore-scripts. |
| `infra/axiam-tech-vm/host/install.sh:112` | shell:S6506 | MAJOR | Docker apt GPG key fetched with -L but without --proto =https; the key is the trust root for the repo, so it is worth hardening. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/axiam-tech-vm/host/install.sh:137` | shell:S6506 | MAJOR | Caddy apt GPG key fetched with -L but without --proto =https and no fingerprint check; it is the repo's trust root. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/axiam-tech-vm/host/install.sh:138` | shell:S6506 | MAJOR | Caddy apt sources list fetched with -L without --proto =https. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/bench-vm/scripts/01-docker-k6.sh:69` | shell:S6506 | MAJOR | k6 tarball is fetched with --location and installed with no checksum verification and no --proto =https. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/bench-vm/scripts/02-sdk-toolchains.sh:93` | shell:S6506 | MAJOR | NodeSource apt GPG key fetched with -L without --proto =https or fingerprint check. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/bench-vm/scripts/02-sdk-toolchains.sh:114` | shell:S6506 | MAJOR | Go tarball from go.dev is fetched with --location and installed without checksum verification (only the fallback path is verified). | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/bench-vm/scripts/02-sdk-toolchains.sh:142` | shell:S6506 | MAJOR | dotnet-install.sh is fetched with --location and executed under sudo without verification or --proto =https. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/bench-vm/scripts/02-sdk-toolchains.sh:156` | shell:S6506 | MAJOR | swiftly tarball is fetched with --location and executed without checksum verification or --proto =https. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/rpi5-k3s/scripts/01-install-k3s.sh:74` | shell:S6506 | MAJOR | get.k3s.io installer is fetched with -L and piped into sh without --proto =https or checksum. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/rpi5-k3s/scripts/01-install-k3s.sh:128` | shell:S6506 | MAJOR | OpenTofu zip is fetched with --location and installed without checksum verification or --proto =https. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `infra/rpi5-k3s/scripts/01-install-k3s.sh:151` | shell:S6506 | MAJOR | helm tarball is fetched with --location and installed without checksum verification or --proto =https. | Add --proto '=https' --tlsv1.2 (and verify a pinned checksum/signature where possible). |
| `k8s/server/deployment.yml:123` | kubernetes:S6907 | MAJOR | AXIAM__AUTH__SECRET_PROVIDER is set to "vault" in the axiam-config ConfigMap (envFrom, described as mandatory for production) and overridden to "file" in the Deployment env, a contradictory configuration. | Pick one source of truth: remove the key from the ConfigMap or the Deployment and align the comments. |
| `scripts/bootstrap-dev-tools.sh:44` | shell:S6505 | MAJOR | npx -y @opengsd/gsd-core@latest executes whatever version is latest on the registry, with lifecycle scripts. | Pin an exact version (and ideally --ignore-scripts / verify integrity). |
| `scripts/bootstrap-dev-tools.sh:70` | shell:S6505 | MAJOR | npx -y ruflo@latest executes whatever version is latest on the registry, with lifecycle scripts. | Pin an exact version of ruflo. |
| `scripts/provision-agent-tooling.sh:66` | shell:S6505 | MAJOR | npm install with lifecycle scripts in a third-party GSD checkout during agent-tooling provisioning. | Use npm ci --ignore-scripts against a pinned commit's lockfile. |
| `scripts/provision-agent-tooling.sh:76` | shell:S6505 | MAJOR | npm install with lifecycle scripts in a third-party ruflo checkout during agent-tooling provisioning. | Use npm ci --ignore-scripts against a pinned commit's lockfile. |
| `website/src/components/DocBlocks.tsx:469` | typescript:S6848 | MAJOR | DocBlocks cards are clickable divs with onClick and cursor:pointer but no role, tabIndex or keyboard handler, so keyboard users cannot activate them. | Render them as <a>/<button> (or add role="link", tabIndex=0 and Enter/Space handling). |
| `website/src/pages/NewsIndex.tsx:35` | typescript:S6848 | MAJOR | NewsIndex post cards are clickable divs with onClick and cursor:pointer but no role, tabIndex or keyboard handler, so keyboard users cannot activate them. | Render them as <a>/<button> (or add role="link", tabIndex=0 and Enter/Space handling). |
| `website/src/pages/SdksOverview.tsx:41` | typescript:S6848 | MAJOR | SdksOverview SDK cards are clickable divs with onClick and cursor:pointer but no role, tabIndex or keyboard handler, so keyboard users cannot activate them. | Render them as <a>/<button> (or add role="link", tabIndex=0 and Enter/Space handling). |

### axiam-c-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/coverage.yml:22` | githubactions:S8541 | MAJOR | CI installs a tool from PyPI (gcovr) without --only-binary, so a source distribution's setup code could run in CI. | Add --only-binary :all: (pip) or install from a hash-pinned requirements file. |
| `.github/workflows/coverage.yml:22` | githubactions:S8544 | MAJOR | CI installs gcovr unpinned, so every run resolves whatever version is newest (supply-chain/reproducibility risk). | Pin the version (e.g. a requirements file with ==version and --require-hashes). |
| `.github/workflows/docs.yml:10` | githubactions:S8233 | MAJOR | Least privilege: contents: write is granted at workflow level in docs.yml, so every job gets a write token. | Set workflow-level permissions to contents: read and grant contents: write only on the job that publishes. |
| `.github/workflows/sdk-ci-c.yml:10` | githubactions:S8233 | MAJOR | Least privilege: contents: write is granted at workflow level in sdk-ci-c.yml, so every job gets a write token (including pull_request builds). | Set workflow-level permissions to contents: read and grant contents: write only on the job that publishes. |
| `.github/workflows/sdk-ci-c.yml:158` | githubactions:S6506 | MAJOR | wget fetches the LLVM signing key, which anchors trust for all packages from that repo, while following redirects without restriction (an https to http downgrade is possible). | Use curl --proto '=https' --tlsv1.2 -fsSL (or wget --max-redirect=0 / --https-only) and preferably pin the key fingerprint. |
| `.github/workflows/sdk-ci-c.yml:160` | githubactions:S5332 | MINOR | The LLVM apt source is added over plain http://apt.llvm.org; packages are signature-checked, but https is available and avoids metadata tampering/replay. | Use deb https://apt.llvm.org/noble/ llvm-toolchain-noble-23 main (optionally with signed-by=). |
| `.github/workflows/sdk-ci-c.yml:332` | githubactions:S8541 | MAJOR | CI installs a tool from PyPI (conan) without --only-binary, so a source distribution's setup code could run in CI. | Add --only-binary :all: (pip) or install from a hash-pinned requirements file. |
| `.github/workflows/sdk-ci-c.yml:332` | githubactions:S8544 | MAJOR | CI installs conan unpinned, so every run resolves whatever version is newest (supply-chain/reproducibility risk). | Pin the version (e.g. a requirements file with ==version and --require-hashes). |
| `src/error.c:17` | c:S3923 | MAJOR | Dead conditional: the 5xx if and the fallthrough both return AXIAM_ERR_NETWORK, as do the 400/408/429 cases, so the branches do nothing. | Drop the redundant 5xx check and NETWORK cases, or keep them as a comment/table if the explicit mapping is wanted for documentation. |
| `src/management_manifest.c:315` | c:S912 | BLOCKER | Maintainability: the cycle guard's guard++ is hidden in the short-circuited right operand, so it is skipped when e or depends_on is NULL; correct today but easy to break. | Move the guard increment into the loop body (e.g. for (size_t guard = 0; e && e->depends_on && guard <= m->count; guard++)). |
| `src/oidc.c:144` | c:S912 | BLOCKER | Maintainability: the UUID validator advances 'at' via s[at++] only when g < 4 inside a short-circuit, so the cursor movement is hidden in the condition (the same validator is duplicated in oidc.c and uma.c). | Split it: if (g < 4) { if (s[at] != '-') return 0; at++; } and share one UUID validator. |
| `src/uma.c:744` | c:S912 | BLOCKER | Maintainability: the UUID validator advances 'at' via s[at++] only when g < 4 inside a short-circuit, so the cursor movement is hidden in the condition (the same validator is duplicated in oidc.c and uma.c). | Split it: if (g < 4) { if (s[at] != '-') return 0; at++; } and share one UUID validator. |
| `tests/test_account.c:1075` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_device_grant_client_auth.c:81` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_idp_hint.c:445` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_oidc.c:489` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_oidc_branches.c:671` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_oidc_login_providers.c:602` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_oidc_wire.c:635` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_oidc_wire.c:647` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_oidc_wire.c:660` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |
| `tests/test_webauthn.c:1373` | c:S3519 | BLOCKER | Real (test-only, low priority): the index comes from a call-lookup helper that returns -1 when no matching request was recorded and is used unchecked, so a regression would read out of bounds instead of failing the assertion cleanly. | Assert the index from oidc_last_call/last_call_to is >= 0 (TEST_ASSERT_TRUE(i >= 0)) before indexing the recorded-call arrays, or make the helper fail the test itself. |

### axiam-cplusplus-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/docs.yml:10` | githubactions:S8233 | MAJOR | contents: write is granted at workflow level, so every job (including verify-on-main which only needs read) inherits it unless it overrides. | Set workflow-level permissions to contents: read and grant contents: write only on the publishing job. |
| `.github/workflows/sdk-ci-cpp.yml:11` | githubactions:S8233 | MAJOR | contents: write at workflow level is inherited by all build/test jobs, including those running on pull_request, though only the release job needs it. | Set workflow-level permissions to contents: read and grant contents: write only in the release job. |
| `.github/workflows/sdk-ci-cpp.yml:74` | githubactions:S6506 | MAJOR | CI downloads apt.llvm.org/llvm.sh with wget (redirects followed) and runs it with sudo without any integrity check. | Use wget --max-redirect=0 / curl --proto =https and verify a pinned checksum, or add the apt.llvm.org repo with a pinned signing key instead of running the script. |
| `.github/workflows/sdk-ci-cpp.yml:259` | githubactions:S8544 | MAJOR | pip install "conan>=2.0" in validate-packaging installs an unpinned, unhashed version. | Pin conan to an exact version (ideally with --require-hashes). |
| `.github/workflows/sdk-ci-cpp.yml:259` | githubactions:S8541 | MAJOR | pip install "conan>=2.0" may build from an sdist and execute setup scripts in CI. | Add --only-binary :all: (conan ships wheels) along with a pinned version. |
| `src/http_curl.cpp:322` | cpp:S4423 | CRITICAL | Pooled handles are configured without CURLOPT_SSLVERSION, so the minimum TLS version is whatever the linked libcurl/OpenSSL defaults to rather than the TLS 1.2+/1.3 the project mandates. | Set curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 (or TLSv1_3)) in the per-request/per-handle TLS setup. |
| `src/http_curl.cpp:342` | cpp:S4423 | CRITICAL | The cookie-less handle pool is likewise created without any CURLOPT_SSLVERSION floor, leaving the minimum TLS version to library defaults. | Apply the same explicit CURLOPT_SSLVERSION minimum (TLS 1.2 or 1.3) to plain handles. |

### axiam-csharp-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `Axiam.Sdk.AspNetCore/AxiamAuthMiddleware.cs:337` | csharpsquid:S8949 | MAJOR | WriteAsJsonAsync for the error response does not pass context.RequestAborted, so the write is not cancelled when the client disconnects. | Pass `context.RequestAborted` as the cancellationToken to WriteAsJsonAsync. |
| `Axiam.Sdk.AspNetCore/AxiamPolicyHandler.cs:500` | csharpsquid:S8949 | MAJOR | WriteAsJsonAsync for the error response does not pass context.RequestAborted, so the write is not cancelled when the client disconnects. | Pass `context.RequestAborted` as the cancellationToken to WriteAsJsonAsync. |
| `Axiam.Sdk.AspNetCore/OidcLoginEndpoints.cs:282` | csharpsquid:S8949 | MAJOR | WriteAsJsonAsync for the error response does not pass context.RequestAborted, so the write is not cancelled when the client disconnects. | Pass `context.RequestAborted` as the cancellationToken to WriteAsJsonAsync. |

### axiam-go-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/sdk-ci-go.yml:64` | githubactions:S8545 | MAJOR | `go install govulncheck@latest` pulls an unpinned tool version into CI on every run. | Pin govulncheck to an explicit version (e.g. @v1.x.y). |
| `.github/workflows/sdk-ci-go.yml:122` | githubactions:S8549 | MAJOR | CI builds the checked-out axiam server crate (which has a committed Cargo.lock) without --locked, so the interop build can resolve different dependency versions. | Use `cargo build --locked -p axiam-opaque --example interop`. |

### axiam-java-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `src/main/java/io/axiam/sdk/internal/JwksVerifier.java:1219` | java:S2142 | MAJOR | awaitInFlightForTesting catches Exception (incl. InterruptedException) from f.get(...) and swallows it, clearing the thread's interrupt status; it is a test seam but lives in production code. | Catch InterruptedException separately and call Thread.currentThread().interrupt() (or narrow the catch to ExecutionException\|TimeoutException). |
| `src/main/java/io/axiam/sdk/spring/AxiamAutoConfiguration.java:203` | java:S9352 | CRITICAL | With axiam.oidc.enabled=true both axiamClient and axiamOidcClient (type AxiamClient) can be registered, and axiamAuthorizationWebMvcConfigurer(AxiamClient client) injects by type without @Qualifier, so startup can fail with NoUniqueBeanDefinitionException (or silently take the OIDC client depending on bean ordering). | Annotate the parameter with @Qualifier("axiamClient") (the OIDC routes already use @Qualifier("axiamOidcClient")), or mark one bean @Primary. |

### axiam-kotlin-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `src/main/kotlin/io/axiam/sdk/internal/TlsFactory.kt:56` | kotlin:S4423 | CRITICAL | SSLContext.getInstance("TLS") enables the JDK's default protocol set with no explicit floor, while AXIAM mandates TLS 1.3 for external traffic; nothing in TlsFactory/PostQuantumTls restricts enabled protocols. | Use getInstance("TLSv1.3") or set enabledProtocols to [TLSv1.3] (optionally TLSv1.2) on created sockets/engines via the existing wrapper. |

### axiam-php-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/docs-publish.yml:68` | githubactions:S6506 | MAJOR | docs-publish downloads phpDocumentor.phar from a 'latest' URL with curl -sSL (no -f, no --proto =https) and executes it without any checksum. | Pin a release version, add `--proto '=https' --tlsv1.2 -f`, and verify a SHA-256 before running. |
| `tests/ReactorRegistryTest.php:33` | php:S5863 | MAJOR | `assertSame($spec, $spec)` is a tautology that can never fail and tests nothing. | Remove it or assert something real, e.g. `assertSame($spec, ReactorEvents::specFor($spec->name))`. |

### axiam-python-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/coverage.yml:32` | githubactions:S8544 | MAJOR | CI installs the SDK's dev/framework extras with only version ranges and no lock/constraints file, so transitive deps float between runs. | Add a pinned constraints/lock file (e.g. uv.lock or requirements-dev.lock with hashes) and install with -c/--require-hashes. |
| `.github/workflows/docs-publish.yml:61` | githubactions:S8541 | MAJOR | Third-party packaging tools (pip/setuptools or build/twine) are installed in CI without restricting to wheels, allowing setup-script execution. | Add `--only-binary :all:` (and pin versions/hashes). |
| `.github/workflows/docs-publish.yml:61` | githubactions:S8544 | MAJOR | CI installs pip/setuptools or build/twine unpinned (latest or open range). | Pin exact versions (ideally with hashes). |
| `.github/workflows/docs-publish.yml:65` | githubactions:S8544 | MAJOR | CI installs the SDK's dev/framework extras with only version ranges and no lock/constraints file, so transitive deps float between runs. | Add a pinned constraints/lock file (e.g. uv.lock or requirements-dev.lock with hashes) and install with -c/--require-hashes. |
| `.github/workflows/sdk-ci-python.yml:51` | githubactions:S8544 | MAJOR | CI installs the SDK's dev/framework extras with only version ranges and no lock/constraints file, so transitive deps float between runs. | Add a pinned constraints/lock file (e.g. uv.lock or requirements-dev.lock with hashes) and install with -c/--require-hashes. |
| `.github/workflows/sdk-ci-python.yml:74` | githubactions:S8541 | MAJOR | Third-party packaging tools (pip/setuptools or build/twine) are installed in CI without restricting to wheels, allowing setup-script execution. | Add `--only-binary :all:` (and pin versions/hashes). |
| `.github/workflows/sdk-ci-python.yml:74` | githubactions:S8544 | MAJOR | CI installs pip/setuptools or build/twine unpinned (latest or open range). | Pin exact versions (ideally with hashes). |
| `.github/workflows/sdk-ci-python.yml:129` | githubactions:S8541 | MAJOR | Pinned grpcio-tools install in CI permits sdist builds (setup.py execution) where a wheel exists. | Add `--only-binary :all:` to the grpcio-tools install. |
| `.github/workflows/sdk-ci-python.yml:162` | githubactions:S8544 | MAJOR | CI installs the SDK's dev/framework extras with only version ranges and no lock/constraints file, so transitive deps float between runs. | Add a pinned constraints/lock file (e.g. uv.lock or requirements-dev.lock with hashes) and install with -c/--require-hashes. |
| `.github/workflows/sdk-ci-python.yml:179` | githubactions:S8544 | MAJOR | CI installs the SDK's dev/framework extras with only version ranges and no lock/constraints file, so transitive deps float between runs. | Add a pinned constraints/lock file (e.g. uv.lock or requirements-dev.lock with hashes) and install with -c/--require-hashes. |
| `.github/workflows/sdk-ci-python.yml:209` | githubactions:S8541 | MAJOR | Third-party packaging tools (pip/setuptools or build/twine) are installed in CI without restricting to wheels, allowing setup-script execution. | Add `--only-binary :all:` (and pin versions/hashes). |
| `.github/workflows/sdk-ci-python.yml:209` | githubactions:S8544 | MAJOR | CI installs pip/setuptools or build/twine unpinned (latest or open range). | Pin exact versions (ideally with hashes). |
| `.github/workflows/sdk-ci-python.yml:283` | githubactions:S8541 | MAJOR | Pinned grpcio-tools install in CI permits sdist builds (setup.py execution) where a wheel exists. | Add `--only-binary :all:` to the grpcio-tools install. |
| `.github/workflows/sdk-ci-python.yml:292` | githubactions:S8541 | MAJOR | Third-party packaging tools (pip/setuptools or build/twine) are installed in CI without restricting to wheels, allowing setup-script execution. | Add `--only-binary :all:` (and pin versions/hashes). |
| `.github/workflows/sdk-ci-python.yml:292` | githubactions:S8544 | MAJOR | CI installs pip/setuptools or build/twine unpinned (latest or open range). | Pin exact versions (ideally with hashes). |
| `examples/django_middleware.py:76` | python:S3752 | MINOR | The example Django view accepts any HTTP method; samples are copied into real apps. | Add @require_GET to protected_view. |
| `pyproject.toml:None` | text:S8565 | MAJOR | No lock file or fully pinned requirements exists for the project, so CI/dev environments are not reproducible. | Commit a lock file (uv.lock/pylock.toml) used by CI; keep ranges in pyproject for consumers. |
| `src/axiam_sdk/django/mcp.py:148` | python:S3752 | MINOR | The Django protected-resource-metadata view accepts every HTTP method although it only serves a static GET document. | Decorate the view with @require_safe (GET/HEAD). |

### axiam-rust-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/release-wasm-npm.yml:97` | githubactions:S6505 | MAJOR | `npm install -g npm@latest` runs without --ignore-scripts in the release (publishing) job. | Add --ignore-scripts to the npm self-upgrade. |
| `.github/workflows/release-wasm-npm.yml:97` | githubactions:S8543 | MAJOR | The release job installs an unpinned `npm@latest` right before publishing with trusted-publishing credentials. | Pin a specific npm version (>= 11.5.1), e.g. npm@11.6.2. |
| `.github/workflows/sdk-ci-rust.yml:181` | githubactions:S8549 | MAJOR | cargo build in CI runs without a committed Cargo.lock / --locked, so dependency resolution floats. | Commit Cargo.lock and add --locked to CI cargo invocations. |
| `.github/workflows/sdk-ci-rust.yml:246` | githubactions:S8549 | MAJOR | cargo build in CI runs without a committed Cargo.lock / --locked, so dependency resolution floats. | Commit Cargo.lock and add --locked to CI cargo invocations. |
| `.github/workflows/sdk-ci-rust.yml:277` | githubactions:S8549 | MAJOR | cargo build in CI runs without a committed Cargo.lock / --locked, so dependency resolution floats. | Commit Cargo.lock and add --locked to CI cargo invocations. |
| `.github/workflows/sdk-ci-rust.yml:436` | githubactions:S8549 | MAJOR | cargo build in CI runs without a committed Cargo.lock / --locked, so dependency resolution floats. | Commit Cargo.lock and add --locked to CI cargo invocations. |
| `Cargo.toml:None` | text:S8570 | MAJOR | Cargo.lock is gitignored for the workspace, so CI resolves dependency versions freshly on every run. | Commit the workspace Cargo.lock (crates.io consumers ignore it) and use --locked in CI. |
| `axiam-sdk-macros/Cargo.toml:None` | text:S8570 | MAJOR | This crate is a workspace member and the workspace Cargo.lock is gitignored, so its dependency versions are unpinned in CI. | Covered by committing the root workspace Cargo.lock. |
| `axiam-sdk-wasm/Cargo.toml:None` | text:S8570 | MAJOR | axiam-sdk-wasm is excluded from the workspace and has no committed lockfile, so the npm-published wasm build resolves dependencies freshly. | Commit axiam-sdk-wasm/Cargo.lock and build with --locked in the release workflow. |
| `vendor/axiam-opaque/Cargo.toml:None` | text:S8570 | MAJOR | This crate is a workspace member and the workspace Cargo.lock is gitignored, so its dependency versions are unpinned in CI. | Covered by committing the root workspace Cargo.lock. |

### axiam-swift-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/coverage.yml:32` | githubactions:S7694 | MAJOR | CI runs `swift build` with no committed Package.resolved (it is gitignored), so dependency versions float between runs. | Commit Package.resolved and build with `--force-resolved-versions` in CI. |
| `.github/workflows/docs.yml:10` | githubactions:S8233 | MAJOR | docs.yml grants contents: write at workflow level; only the docc publish job needs it (verify-on-main already overrides to read). | Set workflow-level permissions to contents: read and grant contents: write on the docc job only. |
| `.github/workflows/sdk-ci-swift.yml:52` | githubactions:S7694 | MAJOR | CI runs `swift build` with no committed Package.resolved (it is gitignored), so dependency versions float between runs. | Commit Package.resolved and build with `--force-resolved-versions` in CI. |
| `Package.swift:26` | swift:S7694 | MAJOR | Package.resolved is gitignored, so CI and contributors resolve dependency ranges (`from:`) to whatever is newest at build time. | Commit Package.resolved (consumers of the library ignore it) so CI builds are reproducible. |

### axiam-typescript-sdk

| Location | Rule | Severity | Why it is valid | Suggested fix |
|---|---|---|---|---|
| `.github/workflows/coverage.yml:36` | githubactions:S6505 | MAJOR | npm ci in coverage job runs dependency lifecycle scripts (read-only token, lower risk). | Use npm ci --ignore-scripts. |
| `.github/workflows/docs-publish.yml:83` | githubactions:S6505 | MAJOR | npm ci in docs-publish job with contents: write runs dependency lifecycle scripts. | Use npm ci --ignore-scripts. |
| `.github/workflows/sdk-ci-typescript.yml:49` | githubactions:S6505 | MAJOR | npm ci in CI test job runs dependency lifecycle scripts (read-only token, lower risk). | Use npm ci --ignore-scripts. |
| `.github/workflows/sdk-ci-typescript.yml:245` | githubactions:S6505 | MAJOR | Publish job (id-token: write) runs `npm install -g npm@latest`, executing lifecycle scripts of an unpinned package. | Pin npm to an exact version and add --ignore-scripts. |
| `.github/workflows/sdk-ci-typescript.yml:245` | githubactions:S8543 | MAJOR | Publish job installs npm@latest, an unpinned floating version, before publishing with OIDC provenance. | Pin an exact npm version (e.g. npm@11.x.y). |
| `.github/workflows/sdk-ci-typescript.yml:288` | githubactions:S6505 | MAJOR | npm ci in the publish job (id-token: write) runs dependency lifecycle scripts (esbuild, protobufjs) with the OIDC publish capability present. | Use npm ci --ignore-scripts (esbuild works via optional platform packages). |
| `examples/express-app.ts:44` | typescript:S5689 | MINOR | Example Express app leaves X-Powered-By enabled. | Add app.disable('x-powered-by') after express(). |
| `examples/express-oidc-login.ts:51` | typescript:S5689 | MINOR | Example Express OIDC login app leaves X-Powered-By enabled. | Add app.disable('x-powered-by') after express(). |
| `examples/uma-resource-server.ts:104` | typescript:S5689 | MINOR | Example Express app (copied by integrators of an IAM SDK) leaves the default X-Powered-By header enabled. | Add app.disable('x-powered-by') (or helmet) after express(). |

## 4. Shell style: `shell:S7688` (834 issues)

All flagged scripts are bash (`#!/usr/bin/env bash` or `#!/bin/bash`), so the rule's advice — use
`[[ … ]]` rather than `[ … ]` — is applicable and therefore not a false positive. It is, however, a
style finding with no security or correctness impact. Recommended handling, in order of preference:
either convert the scripts gradually (largest offenders below), or deactivate `shell:S7688` in the
organization's quality profile if POSIX-style tests are the house convention.

| Script | Issues |
|---|---:|
| `benchmarks/runner/seed.sh` | 125 |
| `benchmarks/runner/run-benchmark.sh` | 107 |
| `examples/b7-mcp-server/walkthrough.sh` | 42 |
| `benchmarks/run-improvement-tasks.sh` | 39 |
| `scripts/e2e-mtls-check.sh` | 35 |
| `scripts/e2e-mtls-native-check.sh` | 34 |
| `benchmarks/runner/h5-revocation-check.sh` | 24 |
| `benchmarks/runner/credential-selftest.sh` | 20 |
| `scripts/e2e-bootstrap.sh` | 18 |
| `conformance/scripts/tests/validate_inputs_test.sh` | 18 |
| `conformance/scripts/register-clients.sh` | 18 |
| `examples/b6-organization-scope/walkthrough.sh` | 18 |
| `scripts/e2e-mail-check.sh` | 16 |
| `examples/b2-iot-device-quickstart/device-quickstart.sh` | 16 |
| `examples/b7-mcp-server/smoke-test.sh` | 15 |
| `examples/b5-rp-logout-app/smoke-test.sh` | 14 |
| `benchmarks/runner/resting-sample.sh` | 13 |
| `conformance/scripts/register-user.sh` | 12 |
| `conformance/scripts/serve-axiam.sh` | 11 |
| `benchmarks/sdk/dry-run.sh` | 11 |
| `benchmarks/run-memory-experiment.sh` | 11 |
| `examples/b1-deny-override/walkthrough.sh` | 10 |
| `benchmarks/sdk/test-client-cert-wiring.sh` | 10 |
| `benchmarks/runner/rl-prod-posture-selftest.sh` | 9 |
| `benchmarks/resource/host-sampler.sh` | 9 |
| `conformance/scripts/tests/suite_client_test.sh` | 8 |
| `conformance/scripts/run-plan.sh` | 8 |
| `benchmarks/sdk/_sdkversion.sh` | 8 |
| `benchmarks/runner/h2-clamp-probe.sh` | 8 |
| `benchmarks/runner/bulk-seed.sh` | 8 |
| `docker/radius/tests/fetch-crl-test.sh` | 7 |
| `benchmarks/runner/authentik-selftest.sh` | 7 |
| `scripts/e2e-console-resolver-check.sh` | 7 |
| `benchmarks/runner/h6-connection-probe.sh` | 7 |
| `benchmarks/runner/bench-creds.sh` | 6 |
| `conformance/scripts/render-plan.sh` | 6 |
| `benchmarks/sdk/typescript/run.sh` | 6 |
| `scripts/check-doc-links.sh` | 6 |
| `scripts/bootstrap-dev-tools.sh` | 6 |
| `benchmarks/runner/pull-pinned-images.sh` | 5 |
| `benchmarks/sdk/test-sdk-version.sh` | 5 |
| `benchmarks/runner/nested-selftest.sh` | 5 |
| `benchmarks/sdk/run-all.sh` | 5 |
| `scripts/provision-agent-tooling.sh` | 5 |
| `conformance/scripts/run-some.sh` | 4 |
| `conformance/scripts/gen-certs.sh` | 4 |
| `benchmarks/sdk/test-median-provenance.sh` | 4 |
| `benchmarks/sdk/java/run.sh` | 4 |
| `scripts/session-start-tooling.sh` | 4 |
| `benchmarks/runner/deploy-profile-selftest.sh` | 3 |
| `benchmarks/runner/scenario-filter-selftest.sh` | 3 |
| `benchmarks/sdk/_pending.sh` | 3 |
| `benchmarks/runner/gen-certs.sh` | 3 |
| `benchmarks/sdk/_preflight.sh` | 3 |
| `benchmarks/sdk/python/run.sh` | 3 |
| `benchmarks/sdk/rust/run.sh` | 3 |
| `crates/axiam-federation/tests/fixtures/saml/generate.sh` | 2 |
| `scripts/first-boot-token.sh` | 2 |
| `benchmarks/runner/record-provenance.sh` | 2 |
| `benchmarks/sdk/kotlin/run.sh` | 2 |
| `benchmarks/sdk/_tlspaths.sh` | 2 |
| `benchmarks/resource/sampler.sh` | 2 |
| `benchmarks/runner/pack-selftest.sh` | 1 |
| `benchmarks/sdk/php/run.sh` | 1 |
| `scripts/gen_grpc.sh` | 1 |

## 5. Keeping the next scans clean

* `third_party/**` is excluded from analysis in the C and C++ SDK workflows, so vendored code no longer
  produces findings.
* The new `sonarqube.yml` workflow in each repository uses **secretless analysis** (GitHub OIDC); see the
  workflow header for the two one-off settings it needs in SonarQube Cloud.

