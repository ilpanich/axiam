import type {
  Sdk,
  Post,
  Phase,
  BenchScenario,
  BenchEfficiencyRow,
  BenchResourceRow,
  BenchSdkRow,
  BenchSdkFootprintRow,
  BenchCapsRow,
  BenchSurrealRow,
} from "./types";

/**
 * Content model for the AXIAM website. Mirrors the design's data source: the
 * eleven official client SDKs, the news posts, the 19-phase roadmap, and the
 * preliminary benchmark scenarios.
 */

export const SDKS: Sdk[] = [
  {
    id: "rust",
    name: "Rust",
    abbr: "Rs",
    registry: "crates.io",
    registryUrl: "https://crates.io/crates/axiam-sdk",
    docsLabel: "docs.rs",
    docsUrl: "https://docs.rs/axiam-sdk",
    repoUrl: "https://github.com/ilpanich/axiam-rust-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-rust-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-rust-sdk?branch=main",
    pkg: "axiam-sdk",
    install: "cargo add axiam-sdk",
    blurb: "Native async client with the full REST, gRPC and AMQP surface.",
    highlights: [
      "REST, gRPC & AMQP transports",
      "Tokio-native async, TLS always on",
      "Sensitive<T> wrappers redact secrets",
    ],
    quickstart: `use axiam_sdk::AxiamClient;

let axiam = AxiamClient::builder()
    .base_url("https://iam.acme.dev")
    .tenant_slug("acme")
    .org_slug("acme")
    .build()?;

axiam.login(&email, &password).await?;
let ok = axiam.can("read", "doc:1").await?;`,
    guardLabel: "Guard by macro",
    guardExample: `use axiam_sdk::require;

// The attribute macro runs the authorization check before the
// handler body — a 403 short-circuits automatically.
#[require("read", "doc:{id}")]
async fn get_doc(path: web::Path<String>) -> impl Responder {
    HttpResponse::Ok().body("secret document")
}`,
  },
  {
    id: "typescript",
    name: "TypeScript",
    abbr: "Ts",
    registry: "npm",
    registryUrl: "https://www.npmjs.com/package/axiam-sdk",
    docsLabel: "API reference",
    docsUrl: "https://ilpanich.github.io/axiam-typescript-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-typescript-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-typescript-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-typescript-sdk?branch=main",
    pkg: "axiam-sdk",
    install: "npm install axiam-sdk",
    blurb:
      "One package, two personas — tree-shaken REST for the browser, gRPC/AMQP for Node.",
    highlights: [
      "Browser + Node subpath entries",
      "Express / Fastify / NestJS guards",
      "httpOnly cookies, auto CSRF & refresh",
    ],
    quickstart: `import { AxiamClient } from 'axiam-sdk';

const axiam = new AxiamClient({
  baseUrl: 'https://iam.acme.dev',
  tenantSlug: 'acme',
  orgSlug: 'acme',
});

await axiam.login(email, password);
const ok = await axiam.can('read', 'doc:1');`,
    guardLabel: "Guard by decorator (NestJS)",
    guardExample: `import { RequirePermission } from 'axiam-sdk/nest';

@Controller('docs')
export class DocsController {
  // The decorator guards the route — the check runs before the method.
  @Get(':id')
  @RequirePermission('read', 'doc:{id}')
  findOne(@Param('id') id: string) {
    return this.docs.find(id);
  }
}`,
  },
  {
    id: "python",
    name: "Python",
    abbr: "Py",
    registry: "PyPI",
    registryUrl: "https://pypi.org/project/axiam-sdk/",
    docsLabel: "API reference",
    docsUrl: "https://ilpanich.github.io/axiam-python-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-python-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-python-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-python-sdk?branch=main",
    pkg: "axiam-sdk",
    install: "pip install axiam-sdk",
    blurb:
      "Sync and async clients with FastAPI dependency and Django middleware extras.",
    highlights: [
      "AxiamClient + AsyncAxiamClient",
      "FastAPI & Django integrations",
      "grpcio / grpc.aio + aio-pika",
    ],
    quickstart: `from axiam_sdk import AxiamClient

with AxiamClient(base_url="https://iam.acme.dev",
                 tenant_slug="acme",
                 org_slug="acme") as axiam:
    axiam.login(email, password)
    ok = axiam.can("resource:read", "doc:1")`,
    guardLabel: "Guard by dependency (FastAPI)",
    guardExample: `from fastapi import Depends, FastAPI
from axiam_sdk.fastapi import requires

app = FastAPI()

# The dependency enforces the check before the handler runs.
@app.get("/docs/{doc_id}")
def read_doc(doc_id: str,
             _=Depends(requires("read", "doc:{doc_id}"))):
    return {"id": doc_id}`,
  },
  {
    id: "java",
    name: "Java",
    abbr: "Jv",
    registry: "Maven Central",
    registryUrl:
      "https://central.sonatype.com/artifact/io.github.ilpanich/axiam-sdk",
    docsLabel: "javadoc.io",
    docsUrl: "https://javadoc.io/doc/io.github.ilpanich/axiam-sdk",
    repoUrl: "https://github.com/ilpanich/axiam-java-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-java-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-java-sdk?branch=main",
    pkg: "io.github.ilpanich:axiam-sdk",
    install: 'implementation("io.github.ilpanich:axiam-sdk:1.0.0")',
    blurb:
      "Fluent builder client for the JVM, with servlet and Spring-friendly guards.",
    highlights: [
      "Builder-style construction",
      "Blocking & reactive call sites",
      "Ships generated gRPC stubs",
    ],
    quickstart: `AxiamClient axiam = AxiamClient.builder()
    .baseUrl("https://iam.acme.dev")
    .tenantSlug("acme")
    .orgSlug("acme")
    .build();

axiam.login(email, password);
boolean ok = axiam.can("read", "doc:1");`,
    guardLabel: "Guard by annotation",
    guardExample: `import io.github.ilpanich.axiam.RequirePermission;

@RestController
class DocController {
    // The annotation guards the endpoint before it is invoked.
    @GetMapping("/docs/{id}")
    @RequirePermission(action = "read", resource = "doc:{id}")
    Doc getDoc(@PathVariable String id) {
        return service.find(id);
    }
}`,
  },
  {
    id: "csharp",
    name: "C#",
    abbr: "C#",
    registry: "NuGet",
    registryUrl: "https://www.nuget.org/packages/Axiam.Sdk",
    docsLabel: "API reference",
    docsUrl: "https://ilpanich.github.io/axiam-csharp-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-csharp-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-csharp-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-csharp-sdk?branch=main",
    pkg: "Axiam.Sdk",
    install: "dotnet add package Axiam.Sdk",
    blurb:
      "Async-first .NET client with ASP.NET Core middleware for authN and authZ.",
    highlights: [
      "Task-based async API",
      "ASP.NET Core middleware",
      "TLS pinning via custom CA",
    ],
    quickstart: `var axiam = new AxiamClient(new AxiamOptions {
    BaseUrl = "https://iam.acme.dev",
    TenantSlug = "acme",
    OrgSlug = "acme",
});

await axiam.LoginAsync(email, password);
bool ok = await axiam.CanAsync("read", "doc:1");`,
    guardLabel: "Guard by attribute",
    guardExample: `[ApiController]
[Route("docs")]
public class DocsController : ControllerBase
{
    // The attribute guards the action before it executes.
    [HttpGet("{id}")]
    [AxiamAuthorize("read", "doc:{id}")]
    public IActionResult Get(string id) => Ok(_docs.Find(id));
}`,
  },
  {
    id: "php",
    name: "PHP",
    abbr: "Php",
    registry: "Packagist",
    registryUrl: "https://packagist.org/packages/axiam/axiam-sdk",
    docsLabel: "API reference",
    docsUrl: "https://ilpanich.github.io/axiam-php-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-php-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-php-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-php-sdk?branch=main",
    pkg: "axiam/axiam-sdk",
    install: "composer require axiam/axiam-sdk",
    blurb: "PSR-friendly client with middleware for Laravel and Symfony apps.",
    highlights: [
      "PSR-7 / PSR-18 compatible",
      "Laravel & Symfony guards",
      "Composer-installable, no build step",
    ],
    quickstart: `use Axiam\\AxiamClient;

$axiam = new AxiamClient([
    'baseUrl' => 'https://iam.acme.dev',
    'tenantSlug' => 'acme',
    'orgSlug' => 'acme',
]);

$axiam->login($email, $password);
$ok = $axiam->can('read', 'doc:1');`,
    guardLabel: "Guard by attribute",
    guardExample: `use Axiam\\Attributes\\RequirePermission;

class DocController
{
    // The PHP 8 attribute guards the action before it runs.
    #[RequirePermission('read', 'doc:{id}')]
    public function show(string $id): Response
    {
        return response()->json(Doc::find($id));
    }
}`,
  },
  {
    id: "go",
    name: "Go",
    abbr: "Go",
    registry: "pkg.go.dev",
    registryUrl: "https://pkg.go.dev/github.com/ilpanich/axiam-go-sdk",
    docsLabel: "pkg.go.dev",
    docsUrl: "https://pkg.go.dev/github.com/ilpanich/axiam-go-sdk#section-documentation",
    repoUrl: "https://github.com/ilpanich/axiam-go-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-go-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-go-sdk?branch=main",
    pkg: "github.com/ilpanich/axiam-go-sdk",
    install: "go get github.com/ilpanich/axiam-go-sdk",
    blurb:
      "Context-aware client with net/http middleware and idiomatic error types.",
    highlights: [
      "context.Context on every call",
      "net/http middleware",
      "Generated gRPC + protobuf types",
    ],
    quickstart: `client, _ := axiam.New(axiam.Config{
    BaseURL:    "https://iam.acme.dev",
    TenantSlug: "acme",
    OrgSlug:    "acme",
})

client.Login(ctx, email, password)
ok, _ := client.Can(ctx, "read", "doc:1")`,
    guardLabel: "Guard by middleware",
    guardExample: `mux := http.NewServeMux()

// Require wraps the handler with an authorization check that
// runs before it — a denied request never reaches getDoc.
mux.Handle("GET /docs/{id}",
    axiam.Require("read", "doc:{id}")(http.HandlerFunc(getDoc)))`,
  },
  {
    id: "kotlin",
    name: "Kotlin",
    abbr: "Kt",
    registry: "Maven Central",
    registryUrl:
      "https://central.sonatype.com/artifact/io.github.ilpanich/axiam-sdk-kotlin",
    docsLabel: "javadoc.io",
    docsUrl: "https://javadoc.io/doc/io.github.ilpanich/axiam-sdk-kotlin",
    repoUrl: "https://github.com/ilpanich/axiam-kotlin-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-kotlin-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-kotlin-sdk?branch=main",
    pkg: "io.github.ilpanich:axiam-sdk-kotlin",
    install: 'implementation("io.github.ilpanich:axiam-sdk-kotlin:1.0.0")',
    blurb:
      "Coroutine-native REST client for the JVM, with Ktor route guards and declarative helpers.",
    highlights: [
      "Coroutines — every op is a suspend fn",
      "Ktor plugin + guard annotations",
      "Sensitive<T> secrets, strict TLS & mTLS",
    ],
    quickstart: `import io.axiam.sdk.AxiamClient
import kotlinx.coroutines.runBlocking

runBlocking {
    AxiamClient.builder("https://iam.acme.dev", tenantId = "acme")
        .orgSlug("acme")
        .build()
        .use { axiam ->
            val result = axiam.login(email, password)
            if (result.mfaRequired)
                axiam.verifyMfa(result.challengeToken!!, totpCode)
            val ok = axiam.can("read", resourceId = "doc:1")
        }
}`,
    guardLabel: "Guard by Ktor plugin",
    guardExample: `import io.axiam.sdk.ktor.*

install(AxiamAuthentication) { client = axiamClient }

routing {
    // requireAccess runs the check before the body — a deny short-circuits.
    get("/documents/{id}") {
        val user = call.requireAccess("read", call.parameters["id"]!!)
            ?: return@get
        call.respondText("hello \${user.userId}")
    }
}`,
  },
  {
    id: "swift",
    name: "Swift",
    abbr: "Sw",
    registry: "SwiftPM",
    registryUrl: "https://github.com/ilpanich/axiam-swift-sdk",
    docsLabel: "DocC",
    docsUrl: "https://ilpanich.github.io/axiam-swift-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-swift-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-swift-sdk/tree/main/Examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-swift-sdk?branch=main",
    pkg: "AxiamSDK",
    install:
      '.package(url: "https://github.com/ilpanich/axiam-swift-sdk.git", from: "1.0.0")',
    blurb:
      "Cross-platform REST client on SwiftNIO — client-cert mTLS works on Linux and Apple platforms alike.",
    highlights: [
      "AsyncHTTPClient + NIOSSL, one code path",
      "async/await, single-flight refresh",
      "Sensitive<T>, custom-CA & client-cert mTLS",
    ],
    quickstart: `import AxiamSDK

let config = try AxiamConfig(
    baseURL: URL(string: "https://iam.acme.dev")!,
    tenantSlug: "acme",
    orgSlug: "acme")
let axiam = try AxiamClient(config: config)

switch try await axiam.login(email: email, password: password) {
case .authenticated(let user): print("in as \\(user.userID)")
case .mfaRequired:             try await axiam.verifyMfa(totpCode)
case .mfaSetupRequired:        break
}
let ok = try await axiam.can("read", resource: "doc:1")`,
    guardLabel: "Guard by helper factory",
    guardExample: `// makeGuards() returns declarative check factories (§11).
let guards = axiam.makeGuards()
let requireRead = guards.requireAccess("read", resource: "doc:1")

let ctx = AxiamRequestContext(
    headers: ["Authorization": "Bearer \\(jwt)", "X-Tenant-ID": "acme"],
    cookies: ["axiam_access": cookieJwt])

// Throws AuthzError (403) if denied — never reaches your handler.
let user = try await requireRead(ctx)`,
  },
  {
    id: "c",
    name: "C",
    abbr: "C",
    registry: "vcpkg · CMake",
    registryUrl: "https://github.com/ilpanich/axiam-c-sdk#install",
    docsLabel: "Doxygen",
    docsUrl: "https://ilpanich.github.io/axiam-c-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-c-sdk",
    examplesUrl: "https://github.com/ilpanich/axiam-c-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-c-sdk?branch=main",
    pkg: "axiam-c-sdk",
    install: "vcpkg install axiam-c-sdk --overlay-ports=./ports",
    blurb:
      "C11 client over libcurl + OpenSSL — a small, offline-friendly REST surface with mTLS.",
    highlights: [
      "C11, every symbol axiam_-prefixed",
      "libcurl HTTP, strict TLS & in-memory mTLS",
      "Framework-agnostic route guard",
    ],
    quickstart: `#include <axiam/axiam.h>

axiam_client_config_t *cfg = axiam_client_config_new();
axiam_client_config_set_base_url(cfg, "https://iam.acme.dev");
axiam_client_config_set_tenant_slug(cfg, "acme");
axiam_client_config_set_org_slug(cfg, "acme");

axiam_error_t err;
axiam_client_t *axiam = axiam_client_new(cfg, &err);
axiam_client_config_free(cfg);

axiam_login_result_t login = {0};
axiam_login(axiam, email, password, &login, &err);

axiam_check_result_t res = {0};
axiam_check_access(axiam, "read", "doc:1", NULL, NULL, &res, &err);
printf("allowed: %d\\n", res.allowed);`,
    guardLabel: "Guard by macro",
    guardExample: `#include <axiam/guard.h>

// The adapter fills axiam_headers_t from the real request; the guard
// verifies the session (JWKS) then runs the check — fail closed.
axiam_guard_status_t st =
    AXIAM_REQUIRE_ACCESS(axiam, &headers, "read", "doc:1", NULL);

if (st != AXIAM_GUARD_ALLOW)
    return respond(st);   // 401 / 403 / 503 — never reaches the handler`,
  },
  {
    id: "cpp",
    name: "C++",
    abbr: "C++",
    registry: "vcpkg · Conan",
    registryUrl: "https://github.com/ilpanich/axiam-cplusplus-sdk#install",
    docsLabel: "Doxygen",
    docsUrl: "https://ilpanich.github.io/axiam-cplusplus-sdk/",
    repoUrl: "https://github.com/ilpanich/axiam-cplusplus-sdk",
    examplesUrl:
      "https://github.com/ilpanich/axiam-cplusplus-sdk/tree/main/examples",
    coverageUrl: "https://coveralls.io/github/ilpanich/axiam-cplusplus-sdk?branch=main",
    pkg: "axiam-cpp-sdk",
    install: "vcpkg install axiam-cpp-sdk --overlay-ports=./ports",
    blurb:
      "Idiomatic C++17 client over libcurl + OpenSSL — exceptions, RAII and framework-agnostic guards.",
    highlights: [
      "C++17, axiam:: namespace, RAII",
      "libcurl + OpenSSL, strict TLS & mTLS",
      "Route guards + AXIAM_REQUIRE_ACCESS",
    ],
    quickstart: `#include <axiam/axiam.hpp>

axiam::Client axiam = axiam::Client::builder()
    .base_url("https://iam.acme.dev")
    .tenant_slug("acme")
    .org_slug("acme")
    .build();

auto login = axiam.login(email, password);
if (login.mfa_required)
    login = axiam.verify_mfa(login.challenge_token, totp);

axiam::AccessDecision d = axiam.check_access("read", "doc:1");
std::cout << "allowed=" << std::boolalpha << d.allowed << "\\n";`,
    guardLabel: "Guard by helper",
    guardExample: `#include <axiam/guard.hpp>

// The host adapter authenticates the request into an AxiamUser; the
// helpers compose on top of check_access and fail closed.
void handler(axiam::Client& axiam,
             const std::optional<axiam::AxiamUser>& user) {
    axiam::require_auth(user);                 // 401 if unauthenticated
    AXIAM_REQUIRE_ACCESS(axiam, user, "read", "doc:1");  // 403 if denied
    // ... serve the protected resource ...
}`,
  },
];

export const POSTS: Post[] = [
  {
    slug: "axiam-1-3-0",
    date: "2026-11-08",
    dateShort: "Nov 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.3.0",
    excerpt:
      "AXIAM 1.3.0 moves to SurrealDB 4.0 — a breaking, one-way change for the database — removes the five advisory ignores that only 4.0 could clear, and fixes the write-conflict races 4.0 made visible in the device grant, CIBA and the migration runner. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "SurrealDB 4.0 is now required, and the database upgrade is one-way. Five advisory ignores removed, five remain. No route, no schema version and no contract change. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.3.0 is" },
      {
        type: "p",
        text: "1.3.0 is a minor release because of one breaking change: AXIAM now requires **SurrealDB 4.0.0**. The server's SurrealDB dependency moves to 4.0.0, and every shipped manifest — Compose, Kubernetes, CI — pins `surrealdb/surrealdb:v4.0.0`. A 3.x client refuses a 4.0 server and the reverse, so the database and AXIAM move together. Nothing else moves: the schema stays at v115, the SDK contract at 1.66, and no route is added or changed. The minimum Rust for the server workspace is now 1.95 (SurrealDB 4's dependencies need it) and 1.89 for `axiam-opaque`.",
      },
      { type: "h", text: "Upgrading the database" },
      {
        type: "p",
        text: "A fresh datastore needs nothing. For an existing 3.x datastore, follow the upgrade note in the [deployment guide](https://github.com/ilpanich/axiam/blob/main/docs/deployment/README.md): take and verify a `surreal export` first, move the 3.x server to the latest 3.3 release, then start 4.0.0 once with `SURREAL_EXPERIMENTAL_UPGRADE_FROM_3X=true`. SurrealDB's in-place upgrade is experimental and one-way — afterwards 3.x can no longer open the data — and SurrealDB itself recommends waiting for 4.1 for production datastores. Weigh that before you upgrade a datastore you could not rebuild from its export; 1.2.5 remains available on 3.x, with the exposure stated below.",
      },
      { type: "h", text: "Why now: the advisories" },
      {
        type: "p",
        text: "SurrealDB 4.0 is the only fix for RUSTSEC-2026-0452 (`surrealkv`) and RUSTSEC-2026-0454 (`surrealdb-core`), which 1.2.5 had to ignore with a review date, and it clears RUSTSEC-2026-0194 and RUSTSEC-2026-0195 (`quick-xml` 0.39) with them; `wasmtimer` 0.4.5 drops the unmaintained `pin-utils` (RUSTSEC-2026-0441). All five ignores are removed. Five remain, each with its reason and review date in `deny.toml`. Separately, `axiam-opaque-wasm` — the build behind `@axiam/opaque-wasm` and the admin console — updates `ctutils` for RUSTSEC-2026-0385 (non-constant-time mask generation, and branching `u128` comparisons on 32-bit targets, which wasm32 is). CI now audits that lockfile too, which it did not before.",
      },
      { type: "h", text: "The races SurrealDB 4 made visible" },
      {
        type: "p",
        text: "On SurrealDB 4 the loser of a write conflict can learn of it while the winner's transaction is still open, and the release fixes what that exposed. A device-grant token poll racing another poll of the same approved grant could be told the code had already been used while the grant was still unredeemed; a CIBA token request losing a conflict to a concurrent poll was told the same; and two servers starting together without the migration lease could fail on a conflict before the other had recorded the version. Each now retries, and the status guards still allow exactly one redemption. The retry budgets for contended rows are sized for 4.0's conflicts, and the rate-limit sweep's stale-bucket query is served from its index again. The race probe that measures SurrealDB's conflict detection is re-run for each engine version, and 4.0.0 is its current row (`tools/surreal-race-probe/RESULTS.md`).",
      },
      { type: "h", text: "What is not in 1.3.0" },
      {
        type: "p",
        text: "The OpenID Foundation submissions ([#513](https://github.com/ilpanich/axiam/issues/513)) are the maintainer's and stay open: AXIAM is not certified, and every conformance figure on this site is a self-run. Benchmark run 6 ([#561](https://github.com/ilpanich/axiam/issues/561)) is not done; the Benchmarks page's numbers are run 5, measured on SurrealDB 3.",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.3.0 is a minor release of the first stable line. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-2-3-to-1-2-5",
    date: "2026-11-06",
    dateShort: "Nov 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.2.3, 1.2.4 and 1.2.5",
    excerpt:
      "Three patch releases in one day, all on the supply chain: a patched OpenSSL in the server image, four actix advisories fixed, and two SurrealDB advisories ignored — with their exposure stated — until 1.3.0. 1.2.3 is the first 1.2 release with published artifacts. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "No feature, no schema version, no contract change: three patches for what the scanners found. 1.2.3 is the first release since 1.1.2 whose artifacts were published.",
      },
      { type: "h", text: "Why nothing was published from 1.1.3 to 1.2.2" },
      {
        type: "p",
        text: "The release workflow does not publish a server image in which its Trivy scan finds a fixable High or Critical vulnerability, and from 1.1.3 on it found one: the pinned distroless base carried `libssl3` 3.0.20, with CVE-2026-84782 (HIGH). 1.1.3, 1.2.1 and 1.2.2 were tagged, but none produced a published release (1.2.1 also stopped earlier, on a package renamed on the Ubuntu 26.04 runners, which 1.2.2 fixed). The base image's current digest still carried the old library, so a bump could not clear it. **1.2.3** overlays the builder's patched `libssl3` 3.0.22 on the distroless image, which clears that CVE and the other OpenSSL CVEs fixed in the same version. AXIAM uses no DTLS, so the High was not reachable in the server; the gate stopped the release anyway, which is what it is for. A failed scan now also prints its table to the job log.",
      },
      { type: "h", text: "1.2.4 and 1.2.5" },
      {
        type: "p",
        text: "**1.2.4** ignores RUSTSEC-2026-0441 (`pin-utils` unmaintained, no patched version), which reaches the lockfile only through SurrealDB's wasm32 dependencies, so no AXIAM artifact contains it; and the release tooling now bumps the C SDK's version macros. **1.2.5** moves `actix-http` to 3.20.3 and `actix-web` to 4.18.2, fixing HTTP/1 request smuggling through malformed chunked trailers (RUSTSEC-2026-0446) and memory exhaustion from compressed request bodies (RUSTSEC-2026-0447, RUSTSEC-2026-0448, RUSTSEC-2026-0455) — both on AXIAM's own listener.",
      },
      { type: "h", text: "An ignore that says what it costs" },
      {
        type: "p",
        text: "1.2.5 also ignores RUSTSEC-2026-0452 (`surrealkv`) and RUSTSEC-2026-0454 (`surrealdb-core`), whose only fix was SurrealDB 4.0.0. The ignore does not pretend they are unreachable: both affect the deployed database, which on 1.2.5 runs SurrealDB 3 on `surrealkv` storage, so keep its volume and port private. 1.3.0 moves to SurrealDB 4.0 and removes both ignores two days later.",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** These are patch releases of the first stable line. AXIAM has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies.",
      },
    ],
  },
  {
    slug: "axiam-1-2-1",
    date: "2026-11-04",
    dateShort: "Nov 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.2.1",
    excerpt:
      "AXIAM 1.2.1 carries the untagged 1.2.0 and closes three follow-ups: a federated sign-in is bound to the browser that started it, re-authentication is forwarded to the upstream provider, and logout reaches grants issued before a console refresh. SDK contract 1.66. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "1.2.0 was prepared and never tagged, so 1.2.1 carries it. Three follow-ups, two schema versions (v114, v115, both additive), the threat model at 2.46.0, contract 1.66. An SSO sign-in in flight during the upgrade must be started again. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "Login CSRF: a federated sign-in finishes where it started" },
      {
        type: "p",
        text: "An attacker could start a federated sign-in with their own account at the identity provider and get the victim's browser to complete it, leaving the victim signed in as the attacker. The four public start operations now set `__Host-axiam_fed_bind` — `HttpOnly`, `Secure`, `SameSite=Strict`, 256 random bits — and record only its digest on the login state. The OIDC, OAuth2 and SAML callbacks and the federation handoff refuse a request that does not carry it with the uniform `401`, before any code is redeemed or assertion used; the SAML and Apple cross-site returns carry the binding on the handoff code to its redemption ([#837](https://github.com/ilpanich/axiam/issues/837), threat T-495). A non-browser client that drives the public federation endpoints must send the start and the completion through the same cookie jar; the C and Swift SDKs before contract 1.66 did not, so use the 1.66 releases.",
      },
      { type: "h", text: "Re-authentication reaches the provider" },
      {
        type: "p",
        text: "When a relying party asks for a fresh sign-in, AXIAM now passes that on: `prompt=login` to an OIDC provider (with `max_age=0` for Google and Apple), `ForceAuthn=\"true\"` to a SAML IdP, `auth_type=reauthenticate` to Facebook, and it refuses an `auth_time` or `AuthnInstant` from before the start. A provider that asserts no instant is accepted on the request alone, as documented ([#838](https://github.com/ilpanich/axiam/issues/838), T-493 amended).",
      },
      { type: "h", text: "Logout reaches every grant of the sign-in" },
      {
        type: "p",
        text: "1.2.0 made logout revoke a session's refresh tokens, with a limit it stated: a console refresh gives the session a new id, so grants authorized before it were missed. Every session now carries a **lineage** key, minted at sign-in and copied by every refresh, and each single-session logout — `/auth/logout`, `/oauth2/end_session`, SAML single logout — ends the lineage: every grant of the sign-in is revoked, an `id_token_hint` from before a refresh ends the live console session, and back-channel logout reaches every client that joined ([#844](https://github.com/ilpanich/axiam/issues/844), T-249 amended). The `sid` claim is unchanged. A console session that refreshed before the upgrade keeps the 1.2.0 limit for its older grants. See [the logout guide](https://github.com/ilpanich/axiam/blob/main/docs/api/logout.md).",
      },
      { type: "h", text: "The threat model and the SDKs" },
      {
        type: "p",
        text: "Model 2.46.0 holds **495 threats: 464 mitigated, 21 open, 10 not applicable**; T-495 enters mitigated. Contract 1.66 adds `reauthenticate` to the three federation start requests and names the C and Swift cookie-jar defects the rule 12b ports found. Check a registry for the published version before you pin it.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "Read the `[1.2.1]` and `[1.2.0]` sections of the [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) before you upgrade. The schema moves to v115 additively, with no backfill. (Update, 1.2.3: 1.2.1's release run did not publish its artifacts; 1.2.3 is the first 1.2 release that did — see its post.)",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.2.1 is a patch release of the first stable line. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-2-0",
    date: "2026-11-01",
    dateShort: "Nov 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.2.0: native sign-in and the social-login gap",
    excerpt:
      "AXIAM 1.2.0 closes the social-login gap: native apps sign in with the ID token their provider's SDK produced, relying parties can hint the provider, a replayed refresh token revokes its session, and logout revokes the session's refresh tokens. SDK contract 1.65. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "One grant, one authorize parameter, one client field, the schema from v109 to v113 additively, and two behaviour changes an operator should read first. The threat model at 2.45.0, contract 1.65 in all eleven SDKs. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.2.0 is" },
      {
        type: "p",
        text: "On 2026-10-30 an analysis compared AXIAM's social sign-in with what mobile and multi-provider deployments expect, and named four gaps (G-A to G-D, [#816](https://github.com/ilpanich/axiam/issues/816) … [#819](https://github.com/ilpanich/axiam/issues/819)). 1.2.0 closes them, with the findings filed while they were built. Each wave ended in a security review of its own diff, and every finding of those reviews is fixed in its wave or recorded on its issue. (1.1.3, on 2026-10-29, was dependency maintenance only.) 1.2.0 was prepared but never tagged: it ships in 1.2.1.",
      },
      { type: "h", text: "Native sign-in with a provider ID token" },
      {
        type: "p",
        text: "A mobile app that signed the user in with Sign in with Google, Sign in with Apple or another OIDC provider's native SDK can now exchange that ID token at `POST /oauth2/token` (`grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`) for the client's ordinary token set — no browser round trip. It is off until an operator enables `native_login` on a provider and lists the app's client IDs, and a client must list the grant. The app sends its raw nonce and the token must carry its SHA-256; each provider ID token is accepted once in the whole deployment; every refusal is the same `invalid_grant`; every interactive-sign-in gate applies. It is not token exchange: an ID token is still refused there. See [the native sign-in guide](https://github.com/ilpanich/axiam/blob/main/docs/api/native-sign-in.md) and threats T-489 to T-492.",
      },
      { type: "h", text: "A provider hint and a default provider" },
      {
        type: "p",
        text: "`/oauth2/authorize` and `/oauth2/par` accept `axiam_idp_hint` — a provider's UUID, slug or branded kind name — and a client may register a `default_idp`. Both are resolved on the server against the tenant's enabled providers; a hint that names nothing is ignored and the response is identical to one without it, so the parameter is no oracle. The sign-in page then starts the matched provider by itself, behind a \"Choose another way to sign in\" control, and never loops. There is deliberately no `kc_idp_hint` alias; [the guide](https://github.com/ilpanich/axiam/blob/main/docs/admin/oidc-authn-parameters.md) has a Keycloak migration note (T-493, T-494).",
      },
      { type: "h", text: "Read before you upgrade: replay and logout" },
      {
        type: "p",
        text: "**A replayed refresh token now revokes its session** — on `standard` clients, and on `fapi2` clients once their 60-second grace has passed. The answer is still `invalid_grant`, but the session and every refresh token issued under it are now revoked, and only the token's own client, passing its sender constraint, can trigger it. `oauth2.refresh_reuse_response: refuse` on the organization restores the 1.1.x behaviour. **Logging a session out now revokes its refresh tokens**, for every client and grant bound to it; a relying party that kept refreshing after its user signed out now gets `invalid_grant`. A replayed authorization code and an administrator's MFA reset revoke refresh tokens too. Tokens issued by token exchange now carry the `client_id` of the client that exchanged them and a marker that keeps them from being reused as an `actor_token` (G-D).",
      },
      { type: "h", text: "The threat model and the SDKs" },
      {
        type: "p",
        text: "Model 2.45.0 holds **494 threats: 463 mitigated, 21 open, 10 not applicable**. Six entries enter, all mitigated; T-254's \"detectable and invalidates the family\" is true again on the `standard` lane for the first time since 1.0.0-beta13. Two residuals are recorded rather than closed: native-sign-in trust is per tenant, not per client (T-489), and the first-sign-in account-existence signal is shared with browser login (T-491). Contract 1.65 specifies the native sign-in helper and `idp_hint`; the eleven SDKs ship it as minor releases, the C SDK at SOVERSION 3 and the C++ SDK at SOVERSION 5.",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.2.0 is a minor release of the first stable line. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-1-2",
    date: "2026-10-24",
    dateShort: "Oct 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.1.2",
    excerpt:
      "AXIAM 1.1.2 closes seventy-six Low and Informational findings of the 1.1.1 reviews and of its own waves, takes a real migration lease, adds no route and no migration, and carries SDK contract 1.64 in all eleven SDKs. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "Seventy-six issues closed, the threat model at 2.44.0, contract 1.64 in all eleven SDKs. No route and no migration. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.1.2 is" },
      {
        type: "p",
        text: "1.1.2 is a patch release of the 1.1 line. It closes the findings the 1.1.1 reviews, the maintainer's contract answers, the 1.1.2 wave reviews and the combined review filed ([#720](https://github.com/ilpanich/axiam/issues/720) … [#806](https://github.com/ilpanich/axiam/issues/806)): the erasure path, PKI and Vault, rate limiting, audit attribution and the boot, the schema runner, OAuth2 clients and the spec, network policy, the FreeRADIUS recipe, CI and tooling. Each wave ended in a security review of its own diff, and a combined review and a sweep followed.",
      },
      { type: "h", text: "Contract 1.64 and the SDKs" },
      {
        type: "p",
        text: "Contract 1.64 answers the maintainer's three questions: the recovered erasure row may carry `certificates_revoked: null`, a device poll waits out `429 rate_limit_exceeded`, and the wording of C163-10 is relaxed. All eleven SDKs re-sync and port it. Check a registry for the published version before you pin it.",
      },
      { type: "h", text: "The threat model" },
      {
        type: "p",
        text: "Model 2.44.0 holds **488 threats: 457 mitigated, 21 open, 10 not applicable**. The entries the waves amended are reconciled; no status changed.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "Read the `[1.1.2]` section of the [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) before you upgrade. There is no migration; the schema stays at v109. The migration runner takes a real lease, so the 1.1.1 advice to roll replicas one at a time is withdrawn; give a starting replica time to wait for the lease. `AXIAM__RATE_LIMIT__TRUSTED_PROXIES=none` is new, audit rows' `ip_address` follows the limiters' rule, and every `X-Forwarded-For` field line is now read. SCIM refuses a request that carries both the `axiam_access` cookie and a provisioning token. The admin client `PUT` gains two `422` codes and bounds a DCR or CIMD client's logout URIs.",
      },
      { type: "h", text: "What is not in 1.1.2" },
      {
        type: "p",
        text: "The OpenID Foundation submissions ([#513](https://github.com/ilpanich/axiam/issues/513)) are the maintainer's and stay open: AXIAM is not certified, and every conformance figure on this site is a self-run. Benchmark run 6 ([#561](https://github.com/ilpanich/axiam/issues/561)) is not done.",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.1.2 is a patch release of the first stable line. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-1-1",
    date: "2026-10-20",
    dateShort: "Oct 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.1.1",
    excerpt:
      "AXIAM 1.1.1 closes the fifty-two Low and Informational findings of the 1.1.0 reviews, renames the FreeRADIUS recipe's profiles Static and Live, and carries SDK contract 1.63 in all eleven SDKs. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "Fifty-two issues closed, the threat model at 2.43.0, contract 1.63 in all eleven SDKs. Some upgrades need an operator first. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.1.1 is" },
      {
        type: "p",
        text: "1.1.1 is a patch release of the 1.1 line. It closes the findings the 1.1.0 reviews filed ([#664](https://github.com/ilpanich/axiam/issues/664) … [#718](https://github.com/ilpanich/axiam/issues/718)): PKI, Vault and the cleanup path, rate limiting, the device grant and UMA, the network write gate, the FreeRADIUS recipe and CI. Each wave ended in a security review of its own diff and the whole branch in a last one. Two Medium findings were found in the release's own diff and fixed in their wave; the combined review found none.",
      },
      { type: "h", text: "Contract 1.63 and the SDKs" },
      {
        type: "p",
        text: "Contract 1.63 keeps cookies and `X-CSRF-Token` off `/oauth2/*`, takes SCIM `expected_updated_at` from the response's string and states which helper may refuse the reserved audit actions. All eleven SDKs port it; Java, Kotlin and C++ move to 1.2.0. Check a registry for the published version before you pin it.",
      },
      { type: "h", text: "The threat model" },
      {
        type: "p",
        text: "Model 2.43.0 holds **488 threats: 457 mitigated, 21 open, 10 not applicable**. T-488 enters (a UMA resource server and a set it did not register); T-483 and T-484, the network write gate's residuals, are mitigated.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "Read the `[1.1.1]` section of the [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) before you upgrade. The schema moves from v107 to v109, additively. (Update, 1.1.2: the “roll replicas one at a time” advice that stood here is withdrawn; 1.1.2 takes a real migration lease, see the `[1.1.2]` section of the CHANGELOG.) Set `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` if a proxy sits in front of AXIAM or native TLS is on. The organization scope's `super-admin` loses the network permissions at the first boot. Public DPoP-bound clients sign in again once. The FreeRADIUS recipe's profiles are now Static and Live, with renamed files, and `fetch-crl.sh` exits 3 on a list near expiry.",
      },
      { type: "h", text: "What is not in 1.1.1" },
      {
        type: "p",
        text: "The OpenID Foundation submissions ([#513](https://github.com/ilpanich/axiam/issues/513)) are the maintainer's and stay open: AXIAM is not certified, and every conformance figure on this site is a self-run. Benchmark run 6 ([#561](https://github.com/ilpanich/axiam/issues/561)) is not done. The Low and Informational findings of the 1.1.1 reviews are filed for 1.1.2.",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.1.1 is a patch release of the first stable line. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-1-0",
    date: "2026-10-16",
    dateShort: "Oct 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.1.0",
    excerpt:
      "AXIAM 1.1.0 adds the RADIUS decision route (the Live profile, formerly D4) for 802.1X with AXIAM-issued device certificates, closes the forty-two Low and Informational findings of the 1.0.1 reviews, and carries SDK contract 1.62 in all eleven SDKs. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "1.0.1 was prepared and never tagged, so 1.1.0 carries it. Forty-three issues closed, the threat model at 2.42.0, contract 1.62 in all eleven SDKs. Some upgrades need an operator first. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.1.0 is" },
      {
        type: "p",
        text: "1.1.0 is the first release after 1.0.0. The 1.0.1 patch was prepared but never tagged, so everything in it ships here. On top of it, 1.1.0 closes the forty-two Low and Informational findings the 1.0.1 reviews filed ([#615](https://github.com/ilpanich/axiam/issues/615) … [#656](https://github.com/ilpanich/axiam/issues/656)) and the last deliverable of the RADIUS tracker ([#563](https://github.com/ilpanich/axiam/issues/563)). Each of the six waves ended in a security review of its own diff and the whole branch in a last one; three Medium findings were found in the release's own diff and fixed in their wave, and the combined review found none.",
      },
      { type: "h", text: "RADIUS: the decision route" },
      {
        type: "p",
        text: "AXIAM still speaks no RADIUS. With the `rlm_rest` recipe, FreeRADIUS asks AXIAM once per authentication where an 802.1X device belongs: network segments and typed reply profiles are managed in AXIAM, a certificate-bound service account asks `POST /api/v1/network/decide`, and every negative answer reads the same. It adds nine `network:*` permissions, two limiters, the console's *Network access* section and contract §36. The FreeRADIUS guide and the end-to-end test are in the repository.",
      },
      { type: "h", text: "The 1.0.1 findings" },
      {
        type: "p",
        text: "The findings span the CRL and Vault paths, certificate serials and subjects, SAML and federation rate limiting, the device grant, tenant purge and erasure durability, the stop budget, the console and CI. The device grant now authenticates its client at both endpoints, the CRL number cannot go down, certificate serials are random and unique per issuer, and Ed25519 keys are returned in a form OpenSSL 3.0 reads. The [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) has one line per issue.",
      },
      { type: "h", text: "Contract 1.62 and the SDKs" },
      {
        type: "p",
        text: "Contract 1.62 records the `network` operations and manifest namespace, the device grant's credential at both endpoints and a change-taking form of the SSF stream update. All eleven SDKs port it at version 1.1.0; the C and C++ SDKs move their shared-library ABI to version 2. Check a registry for the published version before you pin it.",
      },
      { type: "h", text: "The threat model" },
      {
        type: "p",
        text: "Model 2.42.0 holds **487 threats: 454 mitigated, 23 open, 10 not applicable**. The ten new entries cover the network write gate and the decision route. Open at High or Critical are eleven, none a defect awaiting a fix in AXIAM's code. The reviews' Low and Informational findings are filed on the `1.1.x` milestone.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "Read the `[1.1.0]` section of the [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) before you upgrade; its first group lists what needs an operator. The schema moves from v94 to v107 at startup, additively; an email-verification link mailed before the upgrade no longer verifies, and a fresh one is a resend away. In particular: a confidential client that uses the device grant must now authenticate at both device endpoints; the administrator API refuses scopes above a self-registered client's ceiling; the first retention runs delete expired certificate rows; and the orderly stop is 38 seconds inside a 40-second grace period.",
      },
      { type: "h", text: "What is not in 1.1.0" },
      {
        type: "p",
        text: "The OpenID Foundation submissions ([#513](https://github.com/ilpanich/axiam/issues/513)) are the maintainer's and stay open: AXIAM is not certified, and every conformance figure on this site is a self-run. Benchmark run 6 ([#561](https://github.com/ilpanich/axiam/issues/561)) is not done; the Benchmarks page's numbers are run 5. The native RADIUS front end is not built.",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.1.0 is a minor release of the first stable line: REST, gRPC, AMQP and the SDK contract are under semantic versioning. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-0-1",
    date: "2026-10-14",
    dateShort: "Oct 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.0.1",
    excerpt:
      "AXIAM 1.0.1 is the first `1.0.x` patch: it closes the twenty-five Low and Informational findings of the 1.0.0 reviews and the two deferred items, adds a FreeRADIUS recipe for 802.1X with AXIAM-issued device certificates, and carries SDK contract 1.61. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "First 1.0.x patch. Twenty-seven issues closed, the threat model at 2.41.0, contract 1.61 in all eleven SDKs, and a FreeRADIUS recipe. No change breaks REST, gRPC, AMQP or the SDK contract. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.0.1 is" },
      {
        type: "p",
        text: "1.0.0 promised that security fixes ship as `1.0.x` patches, and this is the first. It closes the twenty-five Low and Informational findings the 1.0.0 security reviews filed ([#590](https://github.com/ilpanich/axiam/issues/590) … [#614](https://github.com/ilpanich/axiam/issues/614)), and the two items 1.0.0 deferred by name: certificates bound to users ([#533](https://github.com/ilpanich/axiam/issues/533)) and SAML single logout tested against a real service provider ([#538](https://github.com/ilpanich/axiam/issues/538)). The release was four waves of fixes, a wave for the RADIUS recipe and one for the SDK contract, each wave ending in a security review of its own diff and the whole branch in a last one. Those reviews found one High and eight Medium findings in the release's own diff or in code it touched, and every one was fixed before the release; the High (a received SAML signature could name transforms that the verifier evaluated before it checked the signature) was in 1.0.0 too.",
      },
      { type: "h", text: "PKI, the revocation list and Vault" },
      {
        type: "p",
        text: "The CRL route re-signs each CA's list on its own, decides whether anything changed from a light read and answers `503` rather than wait without a bound for a crypto permit ([#607](https://github.com/ilpanich/axiam/issues/607)). Every replica now serves the same bytes for the same state, and the list's `max-age` runs to its refresh, not to `nextUpdate`, so an intermediary can no longer keep the pre-revocation list for a day ([#608](https://github.com/ilpanich/axiam/issues/608)). The distribution point written into a certificate is the URL that was validated, and a base URL with credentials is refused ([#609](https://github.com/ilpanich/axiam/issues/609)). The four Vault clients never follow a redirect with the token attached ([#611](https://github.com/ilpanich/axiam/issues/611)); a revocation Vault refuses for good backs off instead of starving the sweep ([#603](https://github.com/ilpanich/axiam/issues/603)); and revoking a tenant signing CA under Vault custody reaches its parent's list there ([#612](https://github.com/ilpanich/axiam/issues/612)). One replica purges a tombstoned tenant, and endpoint-level revocation is tested over a real TLS connection ([#610](https://github.com/ilpanich/axiam/issues/610)). A `User` certificate now names its account, and deleting or erasing the account revokes it ([#533](https://github.com/ilpanich/axiam/issues/533)).",
      },
      { type: "h", text: "SAML and federation" },
      {
        type: "p",
        text: "A byte-order mark no longer hides an XML declaration from the SP's plain-UTF-8 refusal ([#605](https://github.com/ilpanich/axiam/issues/605)), though a single leading mark is still accepted because Microsoft Entra ID's metadata starts with one. The SHA-1 escape hatch admits SHA-1 and the SHA-2 family, not every algorithm xmlsec knows ([#606](https://github.com/ilpanich/axiam/issues/606)); a received signature may use only `enveloped-signature` and the canonicalisation family; and the verifications run off the request workers. The federation flow routes are rate limited ([#614](https://github.com/ilpanich/axiam/issues/614)), federation no longer sends a client secret or an access token through a redirect ([#591](https://github.com/ilpanich/axiam/issues/591)), and replacing a SAML configuration's assertion certificate is audited ([#611](https://github.com/ilpanich/axiam/issues/611)). OIDC back-channel logout is delivered through the one-hop SSRF guard. Single logout is now tested in both directions on both bindings against Keycloak, with no AXIAM defect found ([#538](https://github.com/ilpanich/axiam/issues/538)). The wave also found a use-after-free in `libxml-rs` 0.3.3 that made valid documents fail intermittently; AXIAM no longer passes the encoding name that triggers it.",
      },
      { type: "h", text: "OAuth2 and tenant lifecycle" },
      {
        type: "p",
        text: "The device grant asks whether the account may still sign in before it mints ([#604](https://github.com/ilpanich/axiam/issues/604)). A tombstoned tenant's clients no longer authenticate ([#601](https://github.com/ilpanich/axiam/issues/601)). A scope a tenant withdraws from `dcr_allowed_scopes` is gone from its self-registered clients at their next request ([#613](https://github.com/ilpanich/axiam/issues/613)), which also withholds scopes an administrator put on such a client; the CHANGELOG has the upgrade note. A tenant purge deletes only the audit rows the export holds ([#602](https://github.com/ilpanich/axiam/issues/602)), and a client may make three CIBA requests for one hint in ten minutes ([#599](https://github.com/ilpanich/axiam/issues/599)). Deleting a client voids its device grants and CIBA requests.",
      },
      { type: "h", text: "Durability, operations, the console and CI" },
      {
        type: "p",
        text: "The GDPR records' dead letter is off the request worker, durable and owner-only ([#594](https://github.com/ilpanich/axiam/issues/594)), and its lines carry the time and the reason ([#595](https://github.com/ilpanich/axiam/issues/595)). A refused in-process enqueue no longer writes on the producer's path ([#596](https://github.com/ilpanich/axiam/issues/596)), and SCIM reconciliation paces itself and reaches a target's links before its users in the minimal profile. An orderly stop no longer waits without a bound for the cleanup task, and the stop after a lost lease fits its backstop ([#598](https://github.com/ilpanich/axiam/issues/598)). The console's tenant settings page stops writing an inherited `false` into an override ([#600](https://github.com/ilpanich/axiam/issues/600)), and the SSF streams page stops reverting a receiver's change ([#590](https://github.com/ilpanich/axiam/issues/590)). The conformance workflow validates its image input ([#592](https://github.com/ilpanich/axiam/issues/592)) and its gate sees a newly parked module ([#593](https://github.com/ilpanich/axiam/issues/593)). The open-register wording [#597](https://github.com/ilpanich/axiam/issues/597) asked for was already correct in the 1.0.0 model; it was checked again.",
      },
      { type: "h", text: "A FreeRADIUS recipe, not a RADIUS server" },
      {
        type: "p",
        text: "AXIAM still speaks no RADIUS. What 1.0.1 ships is a guide, a Compose file that references the upstream FreeRADIUS image and carries only configuration, and an end-to-end test that drives `eapol_test` through issuing a `Device` certificate, binding it, an accepted device, a wrong CA, another tenant's device and a revoked certificate ([#563](https://github.com/ilpanich/axiam/issues/563)). FreeRADIUS terminates RADIUS and EAP-TLS; AXIAM is the CA and publishes the list the recipe consumes. The guide states what it costs: on plain UDP the EAP-TLS keys travel under MD5 obfuscation unless RadSec is used, and a revoked device is admitted until FreeRADIUS has read the new list, at least 300 seconds in the shipped configuration. Those two are recorded as open threats (T-450 and T-462), not hidden as not applicable. The `rlm_rest` authorize endpoint stays unscheduled.",
      },
      { type: "h", text: "Contract 1.61 and the SDKs" },
      {
        type: "p",
        text: "Contract 1.61 is additive. It records `Certificate.user_id` and the optional `user_id` on certificate issue and CSR signing, `expected_updated_at` on the SSF stream update with the `409` it carries and the three meanings of `events_requested`, and `total_pending` and `truncated` on the CIBA pending list, plus informative notes on what else 1.0.1 changed. No operation is added. All eleven SDKs port it; each lists what changed in its own `[1.0.1]` changelog entry. Check a registry for the published version before you pin it.",
      },
      { type: "h", text: "The threat model" },
      {
        type: "p",
        text: "Model 2.41.0 holds **477 threats: 443 mitigated, 19 open, 15 not applicable**. T-476 (a Vault redirect carries the token off-host) and T-477 (a received signature chooses what the verifier evaluates) are new and mitigated; four RADIUS entries move from not applicable to mitigated with the end-to-end test as their evidence, two to open; and more than twenty entries carry dated corrections in their own text.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "1.0.1 was never tagged: its changes are in 1.1.0. Read the `[1.1.0]` section of the [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) before you upgrade. The schema moves from v94 to v98 at startup, additively. The behaviour changes it calls out: scopes an administrator added to a self-registered client outside `dcr_allowed_scopes` are no longer served; `AXIAM__PKI__CRL_BASE_URL` with credentials, and a Vault address or an IdP endpoint that redirects, are refused; a SAML signature may use only `enveloped-signature` and the canonicalisation family; the federation flow routes share the browser rate-limit bucket; the dead-letter file is `0600`; the Vault token needs `update` on `pki/revoke`; and the stop adds up to 37 seconds inside a 40-second grace period, which an orchestrator that sets its own must match.",
      },
      { type: "h", text: "What is not in 1.0.1" },
      {
        type: "p",
        text: "The OpenID Foundation submissions for Basic OP and FAPI 2.0 ([#513](https://github.com/ilpanich/axiam/issues/513)) are the maintainer's and stay open: AXIAM is not certified, and every conformance figure on this site is a self-run. Benchmark run 6 ([#561](https://github.com/ilpanich/axiam/issues/561)) is not done; the Benchmarks page's numbers are run 5. The FreeRADIUS-backed `rlm_rest` authorize endpoint (D4 of [#563](https://github.com/ilpanich/axiam/issues/563)) is not built, and that issue stays open for it. The reviews filed their Low and Informational findings as [#615](https://github.com/ilpanich/axiam/issues/615) … [#656](https://github.com/ilpanich/axiam/issues/656), all on `1.0.x`; among them are the unbounded wait of the SAML verifications on the crypto semaphore ([#654](https://github.com/ilpanich/axiam/issues/654)), a cleanup cut that holds a tenant purge for an hour ([#655](https://github.com/ilpanich/axiam/issues/655)) and a contract sentence on the CIBA list's per-address backstop ([#656](https://github.com/ilpanich/axiam/issues/656)).",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.0.1 is a patch of the first stable release: REST, gRPC, AMQP and the SDK contract are under semantic versioning, and security fixes ship in `1.0.x`. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "axiam-1-0-0",
    date: "2026-10-10",
    dateShort: "Oct 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM 1.0.0",
    excerpt:
      "AXIAM 1.0.0 is the first stable release: REST, gRPC, AMQP and the SDK contract are under semantic versioning from here, and security fixes ship in `1.0.x`. No independent third-party audit has been performed.",
    body: [
      {
        type: "quote",
        text: "First stable release. REST, gRPC, AMQP and the SDK contract are under semantic versioning from here; security fixes ship in 1.0.x. No independent third-party audit has been performed; the shared-responsibility checklist applies.",
      },
      { type: "h", text: "What 1.0.0 means" },
      {
        type: "p",
        text: "It is a compatibility promise. The REST API, the gRPC services, the AMQP messages and the SDK behavioural contract follow [semantic versioning](https://semver.org/) from this release: within `1.x`, an addition arrives in a minor release and a change that breaks an integration waits for `2.0`. Security fixes ship as `1.0.x` patch releases, and only the latest `1.0.x` patch is supported ([SECURITY.md](https://github.com/ilpanich/axiam/blob/main/SECURITY.md)). It is not an audit, and it is not a claim that AXIAM suits every deployment: the shared-responsibility checklist in the Security section is still what makes a deployment safe, and part of it is yours.",
      },
      {
        type: "p",
        text: "1.0.0 closes the beta line. It opened with `1.0.0-beta01` on 26 August 2026 and ran through `1.0.0-beta18`, tagged on 6 October, hardening what an end-to-end suite, the first OpenID Foundation conformance runs, an external integration and three competitor comparisons found. `1.0.0-beta19`'s changes merged on 7 October but were never tagged; 1.0.0 supersedes it. The release itself was four waves, each ending in a security review of its own diff.",
      },
      { type: "h", text: "W1 — the security findings that must not ship in a 1.0" },
      {
        type: "p",
        text: "Fifteen issues. A relying party's access token can no longer approve a device authorization in its user's name: the approval routes take a console sign-in only and answer `403` otherwise ([#549](https://github.com/ilpanich/axiam/issues/549)). A locked account costs the same password verify an unknown name costs, on REST and on gRPC, so timing no longer tells them apart ([#564](https://github.com/ilpanich/axiam/issues/564)). Each issuing CA publishes a **certificate revocation list**, and AXIAM's own `tls_client_auth` refuses a certificate it revoked ([#565](https://github.com/ilpanich/axiam/issues/565)). Deleting an OAuth2 client revokes what it was granted ([#517](https://github.com/ilpanich/axiam/issues/517)); deleting a tenant now erases it — tombstone, revoke, purge ([#523](https://github.com/ilpanich/axiam/issues/523)). A token exchange's `actor_token` must belong to the exchanging client ([#518](https://github.com/ilpanich/axiam/issues/518)). Federated sessions keep refreshing ([#519](https://github.com/ilpanich/axiam/issues/519)); UserInfo and introspection stop answering for a suspended account, and narrowing a client's scopes narrows its refresh tokens ([#520](https://github.com/ilpanich/axiam/issues/520)). A tenant's email provider is held to an outbound address policy ([#529](https://github.com/ilpanich/axiam/issues/529)), and its stored secret follows only the same server ([#525](https://github.com/ilpanich/axiam/issues/525)). `/oauth2/authorize` is rate-limited ([#532](https://github.com/ilpanich/axiam/issues/532)), and a `require_par` client's unpushed request is refused before anyone is asked to sign in ([#524](https://github.com/ilpanich/axiam/issues/524)). The SAML service provider refuses SHA-1 signatures and DTDs ([#531](https://github.com/ilpanich/axiam/issues/531)) and can check and cache an identity provider's signed metadata ([#530](https://github.com/ilpanich/axiam/issues/530)); discovery publishes how the revocation and introspection endpoints authenticate, and a changed telephone number loses its verification ([#526](https://github.com/ilpanich/axiam/issues/526)). The wave's review found two more, both fixed before the release: a tenant purge that took revoked certificates off the CRL, and `tls_client_auth` accepting a certificate chained to another organization's trust anchor.",
      },
      { type: "h", text: "W2 — durability, operations and the CIBA gap" },
      {
        type: "p",
        text: "Ten items. A per-target breaker stops one unresponsive SCIM downstream stalling every tenant's provisioning ([#550](https://github.com/ilpanich/axiam/issues/550)). A notification rule mails once per event type and window, the next mail counting what it held back ([#551](https://github.com/ilpanich/axiam/issues/551)). Lost request-audit rows are counted on `/health/jobs`, signalled and dead-lettered ([#553](https://github.com/ilpanich/axiam/issues/553)), and the dead-letter file is provisioned in the production Compose file and the Kubernetes manifest ([#552](https://github.com/ilpanich/axiam/issues/552)). A dying consumer or gRPC server goes through the orderly stop instead of ending the process mid-flight, and the stop grace period covers the shutdown and the audit drain ([#554](https://github.com/ilpanich/axiam/issues/554), [#569](https://github.com/ilpanich/axiam/issues/569)). A signed-in user can list their pending CIBA requests, so an account with no vouched address can approve one ([#566](https://github.com/ilpanich/axiam/issues/566)), and the console shows and switches the SAML identity provider and the SSF transmitter ([#536](https://github.com/ilpanich/axiam/issues/536)). The webhook deliverer no longer follows redirects, five cleanup sweeps are listed on `/health/jobs`, and the rate-limit check and the benchmark stacks were tightened ([#555](https://github.com/ilpanich/axiam/issues/555), [#535](https://github.com/ilpanich/axiam/issues/535), [#568](https://github.com/ilpanich/axiam/issues/568), [#567](https://github.com/ilpanich/axiam/issues/567)). The wave's review found two more, both fixed before the release: the notification window serialized the audit worker, and the dead-letter file had no size bound.",
      },
      { type: "h", text: "W3 — contract 1.60 in all eleven SDKs" },
      {
        type: "p",
        text: "Contract 1.60 is the 1.0.0 release's contract. It answers, one testable sentence each, the questions the contract 1.59 ports raised ([#588](https://github.com/ilpanich/axiam/issues/588)); makes the SSF receiver's replay store fallible — a store that cannot answer gives no verdict — which is a breaking change to Rust's `ReplayStore` and Go's store interface, taken now because a 1.0 is the last cheap moment; and carries the release's few additions, all optional to an SDK. All eleven SDKs port it and are tagged `v1.0.0` in the same run as the platform; check a registry for the published version before you pin it.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "Read the `[1.0.0]` section of the [CHANGELOG](https://github.com/ilpanich/axiam/blob/main/CHANGELOG.md) before you upgrade. The behaviour changes it calls out: SAML responses signed with SHA-1 are refused unless a federation sets `allow_sha1_signatures`, which is audited; deleting a tenant erases it, and deleting a client revokes its tokens; a token minted for an OAuth2 client is answered `403` on the device approval routes; webhook receivers behind a redirect must be registered at their final URL; an SMTP relay on a private address needs `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`; a Vault token used for PKI custody needs `update` on the revoke path; an explicit `null` now clears a federation configuration's nullable fields; and the stop grace period is longer, so an orchestrator that sets its own must match it.",
      },
      { type: "h", text: "What is not in 1.0.0" },
      {
        type: "p",
        text: "Deferred to `1.0.x`, and said so on each issue: certificates bound to users, which needs a schema migration and a contract field ([#533](https://github.com/ilpanich/axiam/issues/533)); SAML single logout tested against a real service provider ([#538](https://github.com/ilpanich/axiam/issues/538)); and benchmark run 6 ([#561](https://github.com/ilpanich/axiam/issues/561)) — the Benchmarks page's numbers are run 5, against the versions it names. The OpenID Foundation submissions for Basic OP and FAPI 2.0 ([#513](https://github.com/ilpanich/axiam/issues/513)) are the maintainer's and stay open past the tag: AXIAM is not certified, and every conformance figure on this site is a self-run. RADIUS stays on request, unscheduled ([#563](https://github.com/ilpanich/axiam/issues/563)). Carried into `1.0.x` from items that ship: the SCIM per-target concurrency budget, CRLs in the rustls verifiers and OCSP, and `may_act` for token exchange.",
      },
      {
        type: "p",
        text: "The two wave reviews filed their findings below Medium, and the waves three follow-ups, as [#590](https://github.com/ilpanich/axiam/issues/590) … [#614](https://github.com/ilpanich/axiam/issues/614), all on `1.0.x`. By area: the CRL route's lock, its consistency across replicas and the distribution point it names (#607 – #609); edges of tenant deletion — a tombstoned tenant's clients, audit rows no export covers, sweeps across replicas (#601, #602, #610); Vault custody — a revocation sweep that can starve, redirects, a tenant CA's revocation not forwarded to its parent (#603, #611, #612); the SAML service provider — the SHA-1 escape hatch admitting every algorithm, a byte-order mark, an unaudited certificate replacement, the AuthnRequest route's missing limiter (#605, #606, #611, #614); the device grant not asking whether the account may act (#604); the audit dead-letter path (#594 – #596); the stop budget and the CIBA pending list's bounds (#598, #599); the console's SSF streams page and tenant settings (#590, #600); federation credentials through a redirect-following guard (#591); the conformance workflow (#592, #593); dynamic-registration scope narrowing (#613); and the open-register prose (#597).",
      },
      { type: "h", text: "The caution" },
      {
        type: "p",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM 1.0.0 is the first stable release: REST, gRPC, AMQP and the SDK contract are under semantic versioning from here, and security fixes ship in `1.0.x`. It has not undergone an independent third-party penetration test or security certification. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },
  {
    slug: "competitor-gap-closure-and-the-open-register",
    date: "October 9, 2026",
    dateShort: "Oct 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "The enterprise gaps closed, and why the open register grew",
    excerpt:
      "`1.0.0-beta18` closes the gaps three competitor comparisons agreed on: AXIAM is now a SAML identity provider, signs users in against LDAP and Active Directory, transmits shared signals, serves CIBA, provisions outward over SCIM and runs without a broker. `1.0.0-beta19` fixes three things CI found.",
    body: [
      {
        type: "p",
        text: "This post covers two releases. `1.0.0-beta18`, tagged on 6 October, is Phase 23, the competitor-gap closure, and shipped without a post of its own; `1.0.0-beta19` merged on 7 October, but its tag was never pushed, so no beta19 image, GitHub Release or package was published — 1.0.0 supersedes it. Between them the threat model went from 2.17.0 to **2.37.0: 469 threats, 426 mitigated, 22 open and 21 not applicable**. The open register grew from 13 to 22, and this post says why rather than rounding it off.",
      },
      { type: "h", text: "1.0.0-beta18 — eight gaps closed" },
      {
        type: "p",
        text: "The comparisons with Keycloak, Zitadel and authentik agreed that AXIAM wins on authorization depth, high-assurance OAuth and PKI, and loses on enterprise integration, certification and a handful of newer protocol surfaces. Phase 23 closed eight of the gaps they named. Each new surface waits for an operator or a tenant administrator to switch it on or configure it:",
      },
      {
        type: "p",
        text: "**A SAML 2.0 identity provider.** A tenant can now be the identity provider for SAML service providers: SP- and IdP-initiated sign-on on the Redirect and POST bindings, assertions signed by an RSA-4096 credential issued under the tenant's own CA, a pairwise persistent `NameID` by default, so one user looks different to two service providers, and single logout tied to session revocation. It sits behind the `saml` build feature and the layered `saml_idp_enabled` setting, off by default, with a service-provider registry (contract §29) and a console page. The work also found a Critical defect on AXIAM's SAML *service-provider* side: the assertion consumer verified only the first signature in a response, so a document the upstream identity provider had signed for another purpose could vouch for a forged assertion. It is fixed, and it was present in every release that shipped SAML federation ([T-67](#/security/diagram/3/T-67)).",
      },
      {
        type: "p",
        text: "**LDAP and Active Directory as an identity source.** Users sign in with their directory password, bound as themselves over LDAPS or StartTLS and never in plaintext; they are provisioned just in time, and gain AXIAM group memberships only through an explicit mapping table, so a directory group called `admins` gains nothing unless an administrator mapped it. A sync job marks an account whose entry vanished or was disabled `Inactive` and revokes its sessions; it cannot grant anything. AXIAM is read-only against the directory, and the path is tested against a real OpenLDAP and a real Samba AD domain controller (contract §30).",
      },
      {
        type: "p",
        text: "**RFC 7592 client configuration.** A dynamically registered client can read, replace and delete its own registration at `/oauth2/register/{client_id}` with the registration access token it was handed once; a delete revokes its refresh tokens and frees its quota slot (contract §28.12, [T-289](#/security/diagram/2/T-289)).",
      },
      {
        type: "p",
        text: "**A Shared Signals Framework transmitter.** AXIAM emits the CAEP events `session-revoked`, `credential-change` and `assurance-level-change` and the RISC events `account-disabled`, `account-enabled` and `account-purged` as signed SETs, pushed (RFC 8935) or polled (RFC 8936), to receivers a tenant administrator registers (contract §32). `ssf_enabled` is off by default, and in a multi-tenant deployment the transmitter stays inactive unless per-tenant issuers are on, so two tenants never share an issuer ([T-390](#/security/diagram/6/T-390)). Producing an event is best effort: treat a signal as a hint, and read the account's state from AXIAM when you need certainty ([T-405](#/security/diagram/6/T-405)).",
      },
      {
        type: "p",
        text: "**Outbound SCIM provisioning.** Register downstream SCIM 2.0 service providers and AXIAM pushes the tenant's user and group lifecycle to them, reconciles nightly and on demand, notifies on a dead letter and propagates GDPR erasure (contract §31). The credential is sealed and bound to the URL it is sent to. Deleting a target deprovisions nothing downstream. Delivery is one attempt at a time per replica, and a per-target breaker stops calling a downstream after five consecutive failures until its backoff has passed, so an unresponsive one no longer holds the others back for every queued reference ([ilpanich/axiam#550](https://github.com/ilpanich/axiam/issues/550)).",
      },
      {
        type: "p",
        text: "**CIBA.** OpenID Connect CIBA Core 1.0 in poll and ping modes: a client that knows whom it wants authenticated calls `POST /oauth2/bc-authorize`, and the user approves on the console after a full sign-in, stepping up where the request asks for more; an approval mail links to that page. Signed requests and the FAPI-CIBA client are supported. A hint that names nobody is answered exactly like a real one and simply expires, so the endpoint is not a user oracle (contract §33).",
      },
      {
        type: "p",
        text: "**A minimal profile without the broker.** `AXIAM__AMQP__ENABLED=false` runs AXIAM on SurrealDB alone, as one instance by design, enforced by a lease in the datastore; a restart loses queued deliveries and mail, and the audit rows they would have written ([T-445](#/security/diagram/7/T-445)). Measured at rest rather than under load, the minimal stack holds **207.3 MiB** against **330.9 MiB** for the full one, about 124 MiB, or 37 %, for the broker.",
      },
      {
        type: "p",
        text: "**The groundwork for certification.** The changes the Basic OP and FAPI 2.0 plans needed, the written judgement of every `REVIEW` and `WARNING` module, and the submission package for both. No final run has been made and nothing has been sent to the OpenID Foundation: AXIAM is not certified, and the published conformance receipts are a self-run, not a certification.",
      },
      {
        type: "p",
        text: "Alongside the eight: an *Identity for agents* guide, a design for verifiable credentials with no code behind it yet, authentik as a fourth benchmark target, and the harness and runbook for benchmark run 6.",
      },
      { type: "h", text: "The threat model, 2.17.0 to 2.37.0" },
      {
        type: "p",
        text: "Phase 23 entered **181 threats**, T-289 to T-469, taking the model from 288 to 469; 154 of them are mitigated. Twenty-one are *not applicable*: the RADIUS front end the phase decided not to build is drawn as a design-only diagram so its threats stay on record, and they count as neither mitigated nor open. Every entry written ahead of its code, Open until the task building its control landed, has closed. Open went from 13 to 22, and the nine added are of three kinds. Three are corrections, older entries reopened because the control they recorded was never built: request audit is best effort ([T-108](#/security/diagram/6/T-108)), the batched alert mail never existed ([T-117](#/security/diagram/6/T-117)), and AXIAM has never published a certificate revocation list, so a relying party outside AXIAM has no revocation channel ([T-102](#/security/diagram/5/T-102)). Two are defects the W5 and W6 security reviews found, each with a fix filed: a relying party's access token can approve a device authorization in its user's name — the W5 review closed the same hole for CIBA, and the device grant's twin waits on its fix ([T-447](#/security/diagram/2/T-447)), and a locked account is told apart by timing ([T-469](#/security/diagram/1/T-469)). Four are trade-offs of the new surfaces, accepted and stated: a leaked SAML signing key keeps forging assertions after its credential is retired, because SAML gives a service provider no revocation channel to consult ([T-306](#/security/diagram/3/T-306)), service-provider sessions outlive the AXIAM session ([T-380](#/security/diagram/3/T-380)), a security event can be lost silently (T-405), and the minimal profile's losses on restart (T-445). The 13 open at 2.17.0 are all still open. By kind, the 22 are five defects with a fix filed, five accepted trade-offs, eight deployment responsibilities and four on the integrator, device or distribution side.",
      },
      { type: "h", text: "What Phase 23 declined" },
      {
        type: "p",
        text: "Five things were decided against, and are recorded so that nobody rediscovers them. **Kerberos / SPNEGO** for the directory: it needs a browser-facing negotiate handshake and a keytab on the server, and LDAP bind covers the directory case. **SAML assertion encryption**: a service provider registered asking for it is refused; signed assertions over TLS are what the three competitors default to. **Front-channel logout**. **CIBA push mode**, and `user_code` with it: poll and ping only. And **a native RADIUS front end**: the spike recommends the FreeRADIUS-backend route when a named adopter asks, and its finding that AXIAM publishes no CRL is now T-102.",
      },
      { type: "h", text: "1.0.0-beta19 — three fixes" },
      {
        type: "p",
        text: "A SAML sign-on could fail under concurrency: a write conflict on the per-service-provider participant record was taken as proof that another sign-on held it, which on SurrealKV it is not, and the write is now retried. The admin dashboard read the clock during render, which the newer linter refuses; it reads it once. And a timing test of the directory path's dummy verify failed under load; it now measures its reference on both sides of each case. All three were found by CI; the rest of `1.0.0-beta19` is dependency updates.",
      },
      { type: "h", text: "The SDKs: contract 1.58 in all eleven" },
      {
        type: "p",
        text: "Contracts 1.53 to 1.58 carried Phase 23 to the SDKs: RFC 7592's three operations in 1.53; management namespaces for the directory, SAML service providers, SSF streams and outbound SCIM targets in 1.54 to 1.57, which take the registry to 190 operations across 28 namespaces (202 across 29 since 1.62's `network` namespace); the SSF receiver helper in 1.56, which verifies a SET and refuses one it has already seen within a replay window that cannot be set below seven days; and the CIBA client helper, with the signed request form, in 1.58. All eleven repositories merged them on 9 October, the four REST-only SDKs, Kotlin, Swift, C and C++, taking the receiver and CIBA helpers as well. They are merged on each default branch, **not yet in a tagged SDK release**. With the receiver helper and its replay test in every SDK, a captured SET replayed to its receiver closed at model 2.37.0 ([T-388](#/security/diagram/6/T-388)). The cross-SDK review of those ports, contract 1.59, read them the same day: every section is implemented in all eleven, and every port has defects its required tests had let through — the worst a `poll` that can lose security events in every SDK, and, in TypeScript, a write-only secret printed from a failed write's error. The contract gained twelve clarifications, and each SDK has a follow-up issue ([ilpanich/axiam#576](https://github.com/ilpanich/axiam/issues/576) … [#586](https://github.com/ilpanich/axiam/issues/586)).",
      },
      { type: "h", text: "Still to come" },
      {
        type: "p",
        text: "**Benchmark run 6.** The harness, the runbook and the pins shipped in `1.0.0-beta18`: Keycloak 26.8.0, Zitadel v4.19.4 and authentik 2026.8.3. The maintainer runs it against `1.0.0-beta18`, and **no run-6 number exists yet**; the Benchmarks page cites run 5 until it does.",
      },
      {
        type: "p",
        text: "**The OpenID Foundation submissions** for Basic OP and FAPI 2.0 ([ilpanich/axiam#513](https://github.com/ilpanich/axiam/issues/513)) wait on the maintainer's final runs. Until the Foundation lists AXIAM, every conformance figure on this site is a self-run, not a certification.",
      },
      { type: "h", text: "The caution, unchanged" },
      {
        type: "p",
        text: "This post was written during the beta line, when the advice was not to put AXIAM in front of production identity traffic. The beta line ended with 1.0.0, the first stable release (see the AXIAM 1.0.0 post); the rest of the caution still holds: AXIAM has had no independent third-party penetration test and no security certification, and the compliance posture is a self-assessment rather than a certified audit.",
      },
    ],
  },
  {
    slug: "mcp-surfaces-and-the-dogfooding-remediation",
    date: "September 25, 2026",
    dateShort: "Sep 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "An authorization server MCP clients can find, and what the first integration found",
    excerpt:
      "`1.0.0-beta16` made AXIAM an authorization server an MCP client can discover, register with and get a correctly addressed token from. `1.0.0-beta17` fixes what the first external integration found — a signing CA that issued for tenants it did not belong to among them.",
    body: [
      {
        type: "p",
        text: "This post covers two releases. `1.0.0-beta16`, tagged on 19 September, shipped without a post of its own; `1.0.0-beta17` follows this one. Together they add seventeen threats to the model, all of them mitigated, taking it to **288 threats, 275 mitigated and 13 open** — the open register neither gains nor loses an item.",
      },
      { type: "h", text: "1.0.0-beta16 — the MCP authorization surfaces" },
      {
        type: "p",
        text: "A Model Context Protocol client is handed a URL and nothing else. For AXIAM to be its authorization server it has to be discoverable at the path those clients probe, accept a client that holds no secret and listens on whatever port the operating system gave it, let a client register itself or be known by a URL, and mint a token addressed at the MCP server rather than at AXIAM. `1.0.0-beta16` does all of it, and every piece is off, or unchanged, until an operator turns it on:",
      },
      {
        type: "p",
        text: "**RFC 8414 discovery** at `/.well-known/oauth-authorization-server` — the same document as the OIDC path, an alias rather than a second implementation.",
      },
      {
        type: "p",
        text: "**Public clients** (`token_endpoint_auth_method: \"none\"`), with PKCE required, and **loopback redirects on any port**, as RFC 8252 requires — widened by the port and by nothing else ([T-278](#/security/diagram/2/T-278)).",
      },
      {
        type: "p",
        text: "**RFC 8707 resource indicators**: `resource` names the service a token is for, the audience travels with the grant and cannot widen at refresh, and introspection reports `aud` ([T-277](#/security/diagram/2/T-277)).",
      },
      {
        type: "p",
        text: "**RFC 7591 dynamic client registration**, off by default, in an administrator-gated or an open mode — with the tenant, not the client, choosing a self-registered client's audiences, and a consent screen it cannot skip ([T-273](#/security/diagram/2/T-273)).",
      },
      {
        type: "p",
        text: "**Client ID metadata documents**, off by default: a `client_id` that is a URL is fetched through the SSRF guard, and only from a publisher the tenant trusts ([T-274](#/security/diagram/2/T-274)).",
      },
      {
        type: "p",
        text: "**Per-tenant path issuers**, `{root}/t/{tenant_id}`, opt-in, for one AXIAM fronting more than one tenant's MCP servers. One key set signs every tenant, so two checks keep a tenant-A token off tenant B's path ([T-279](#/security/diagram/2/T-279)).",
      },
      {
        type: "p",
        text: "**Contract 1.48's §28 helpers** — the RFC 9728 document and the `WWW-Authenticate` challenge an MCP server publishes — in all eleven SDKs, reviewed across them in 1.49.",
      },
      {
        type: "p",
        text: "The phase ended in a security review of those surfaces. It fixed one finding in its own task: AXIAM's own audiences are well-formed URIs, so they could be named as resources, and `client_credentials` could mint a token carrying the user audience — the `axiam` scheme is now reserved. It filed four more, and all four closed the same day, before the release: a stranger could hold a tenant's registration quota for thirty days, and now for an hour ([T-272](#/security/diagram/2/T-272)); client rows created from metadata documents had no quota and no sweep ([T-275](#/security/diagram/2/T-275)); the trusted-publisher list admitted `*` ([T-276](#/security/diagram/2/T-276)); and an error raised before the redirect matcher never reached a desktop client's ephemeral port ([T-280](#/security/diagram/2/T-280)).",
      },
      {
        type: "p",
        text: "The OpenID Foundation suite was then re-run as four full plans on 18 September, against a build carrying all of it: **165 modules, zero `FAILED`** — 150 `PASSED`, 10 `REVIEW` with every screenshot published and matched to its condition, 3 `WARNING` and 2 `SKIPPED`. The eight modules that had passed only when run individually are passes in the sweep. It is still a self-run against a working-tree build, and not a certification.",
      },
      { type: "h", text: "1.0.0-beta17 — what the first external integration found" },
      {
        type: "p",
        text: "`axiam-domo-demo` is the first external integration built on AXIAM, and it filed what it found. The remediation ships in `1.0.0-beta17`, and the most serious item was an isolation failure. A signing CA issued for any tenant of its organization, because the lookup never read the tenant the CA belongs to, so a tenant administrator could mint a certificate that chained to the root every relying party in the organization trusts — and the demo rode one to a full MQTT session. A CA the caller may not use is now a `404`, checked before anything about it is disclosed ([T-281](#/security/diagram/5/T-281)). **Leaves already issued across the boundary are not revoked on upgrade**: that is an operator's decision, and the PKI guide has the reach table.",
      },
      {
        type: "p",
        text: "**Server certificates behind a name fence** — a `Server` type with explicit subject alternative names, admitted only by an organization list that is empty by default and that tenants may only narrow — and a usage profile on every leaf, so a server certificate authenticates nobody ([T-288](#/security/diagram/5/T-288)).",
      },
      {
        type: "p",
        text: "**Device tokens bound to their certificate** (`cnf.x5t#S256`), so a token lifted off a device is no longer as good as its key ([T-283](#/security/diagram/5/T-283)), and **a limiter on the device login**, the one auth route that had none ([T-282](#/security/diagram/5/T-282)).",
      },
      {
        type: "p",
        text: "**Client certificates on the gRPC listener**, off by default, sharing the REST listener's trust anchors and its reload ([T-286](#/security/diagram/0/T-286)).",
      },
      {
        type: "p",
        text: "**Service accounts on the management API**, for eight families and authorized by their own roles, so provisioning no longer needs a person's password — and the audit log tells a machine's write from a person's ([T-287](#/security/diagram/0/T-287)).",
      },
      {
        type: "p",
        text: "**`inherit: false`**, a role assignment that stops at its resource ([T-285](#/security/diagram/4/T-285)).",
      },
      {
        type: "p",
        text: "**`axiam-server setup-token --remint`** for an operator who lost the first-boot token, refused on any deployment that has been bootstrapped ([T-284](#/security/diagram/7/T-284)).",
      },
      {
        type: "p",
        text: "The SDKs follow in contract **1.51**, which carries the wave to all eleven, and **1.52**, the cross-SDK review of those ports. The review is the honest half: every SDK had at least one defect against the rules it then wrote, and four recurred across unrelated codebases — a device credential that outlived a later login, a refresh guard that reached the device token, tenant ids compared as strings, and a malformed device-login response adopted as an empty credential. Each SDK fixed its own in one pull request, and every repository now vendors 1.52.",
      },
      { type: "h", text: "Three corrections" },
      {
        type: "p",
        text: "The documentation was wrong in three places, and each is stated as a correction rather than quietly replaced. **Device certificates must be bound to a service account** — the guide said a `Device` certificate needed no bind, so a fleet commissioned by the guide failed every login. **RSA-4096 CA generation works** under every custodian; the guide said it failed outside Vault.",
      },
      {
        type: "p",
        text: "And **four secret variables were read by nothing**: the documentation, a dozen error messages and the repository's own recipes named `AXIAM__PKI__ENCRYPTION_KEY`, `AXIAM__EMAIL_ENCRYPTION_KEY`, `AXIAM__GDPR_PSEUDONYM_PEPPER` and `AXIAM__FEDERATION_ENCRYPTION_KEY`, while the server reads every secret from `AXIAM__AUTH__<NAME>`. **If your deployment set any of those four, it was ignored** — the feature that needed it stayed off — and the startup warning now says so, naming both spellings.",
      },
      { type: "h", text: "Upgrading" },
      {
        type: "p",
        text: "Leaves issued before `1.0.0-beta17` carry no usage profile and behave as before until they are rotated.",
      },
      {
        type: "p",
        text: "A device token minted before it carries no `cnf` and is accepted until it expires — one access-token lifetime.",
      },
      {
        type: "p",
        text: "A tenant that issued leaves directly under the organization CA needs a signing CA of its own before it can issue again.",
      },
      {
        type: "p",
        text: "Under Vault custody a `Server` certificate is issued by `POST /api/v1/certificates`; a `Server` CSR is refused there by design.",
      },
      {
        type: "p",
        text: "A client that mapped a `403` at the device login should map `401` and read the body.",
      },
      { type: "h", text: "The caution, unchanged" },
      {
        type: "p",
        text: "This post was written during the beta line, when the advice was not to put AXIAM in front of production identity traffic. The beta line ended with 1.0.0, the first stable release (see the AXIAM 1.0.0 post); the rest of the caution still holds: AXIAM has had no independent third-party penetration test and no security certification, and the compliance posture is a self-assessment rather than a certified audit.",
      },
    ],
  },
  {
    slug: "first-factors-csrs-and-refusing-earlier",
    date: "September 15, 2026",
    dateShort: "Sep 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "First factors, certificates for keys we never see, and refusing earlier",
    excerpt:
      "`1.0.0-beta15` closes the first-login MFA residuals, issues end-entity certificates from a CSR, and stops sending people through a sign-in for an authorization request that was dead before they started.",
    body: [
      {
        type: "p",
        text: "Two waves landed after `1.0.0-beta14` and ship together in `1.0.0-beta15`. The first is the first-login enrolment residuals and end-entity certificates from a CSR; the second is the authorization endpoint learning to refuse a request that cannot succeed **before** anyone is asked to sign in for it. Both are in the threat model, which is now at **271 threats, 258 mitigated and 13 open** — the open register neither gains nor loses an item.",
      },
      { type: "h", text: "A reset that actually resets" },
      {
        type: "p",
        text: "An administrative MFA reset cleared `mfa_enabled` and the TOTP secret and left every registered WebAuthn credential in place. The forced TOTP setup then turned the flag back on, the credential count had never been zero, and the authenticator an account was reset *because of* came back as a live second factor at the next login ([T-34](#/security/diagram/1/T-34)). A reset now evicts every factor, the credentials as well as the secret, in the same call that revokes the sessions.",
      },
      {
        type: "p",
        text: "**If you reset an account before this release because a key was lost or suspected compromised, the key still worked.** That is the operational consequence and it is worth acting on: re-check the accounts you reset for that reason, and remove the credential explicitly if it is still listed.",
      },
      {
        type: "p",
        text: "A second residual on the same path: a user could take their own account below their tenant\u2019s MFA floor by resetting it themselves. `POST /users/{own id}/reset-mfa` is now refused with `403` and the error code `mfa_enforced` where the caller\u2019s tenant enforces MFA, and an administrator does it for them ([T-267](#/security/diagram/1/T-267)). The administrative form under `users:admin` is unaffected, and where the tenant does not enforce MFA the self-service reset still works \u2014 such a user was free to run at one factor anyway.",
      },
      { type: "h", text: "A passkey as the first factor" },
      {
        type: "p",
        text: "Forced first-login enrolment offered TOTP and nothing else, so a tenant whose authenticator policy is built around security keys still had to hand every new user a TOTP app to get in. `POST /api/v1/auth/webauthn/setup/register/start` and `/finish` now run the same WebAuthn registration ceremony from the same setup token, under the same attestation and user-verification policies as the profile page\u2019s, and `finish` completes the interrupted login exactly as the TOTP confirmation does ([T-269](#/security/diagram/1/T-269)). A setup token still adds an account\u2019s **first** factor and never a second, on both paths. A new user who arrived through a relying party\u2019s `/oauth2/authorize` hop now also lands back at that relying party rather than in the admin dashboard.",
      },
      { type: "h", text: "A certificate for a key we never see" },
      {
        type: "p",
        text: "`POST /api/v1/certificates/sign-csr` issues an end-entity certificate from an uploaded PKCS#10 request, so a key can be born in an HSM, an offline ceremony or a device\u2019s own secure element and never cross the wire in either direction ([T-268](#/security/diagram/5/T-268)). What AXIAM decides rather than the request: possession is proved by the request\u2019s own signature; the key must be Ed25519 or RSA with a **measured** modulus of at least 4096 bits, read off the SPKI rather than taken from a label; a CSR asking for `subjectAltName`, `keyUsage` or `extendedKeyUsage` is refused by name rather than silently stripped, because Vault\u2019s `sign-verbatim` would otherwise honour exactly those three and a silent strip would hold on one custodian and not the other; every other requested extension is discarded; and a CSR asking to be a CA comes back a leaf. The response is a plain `Certificate` with no key field, because there is no key to carry.",
      },
      { type: "h", text: "Refusing before the sign-in page" },
      {
        type: "p",
        text: "`/oauth2/authorize` could not look at a pushed request while answering an anonymous browser: a `request_uri` is single-use and is spent in the handler, once there is a principal to spend it for. So a browser presenting a handle that had already been used, had expired, or had been issued to a different client was sent to `/login`, the person typed a password, and the request was refused on the way back. The endpoint now reads the handle first, by a read that spends nothing ([T-270](#/security/diagram/2/T-270)). It is a **read**: a handle that is merely unfinished still reaches the sign-in page, so the same `request_uri` may still be presented twice before the first authorization completes, and the single-use decision stays exactly where it was.",
      },
      {
        type: "p",
        text: "The refusal now reaches the relying party when it can act on it: `error=invalid_request_uri` with the request\u2019s own `state`, on a `redirect_uri` that client registered and compared exactly (RFC 6749 \u00a74.1.2.1, OIDC Core \u00a73.1.2.6). Anything else is answered in place, and a handle issued to a *different* client keeps `invalid_request` \u2014 a different failure that stays distinguishable. A missing or unsupported `response_type` is decided the same way and before the same hop, and only when no `request_uri` is present, because with PAR the pushed value is the authoritative one. Contract **1.46** records both forms in \u00a726.2 rule 3; it is documentation only, and all eleven SDKs have re-vendored it. A conformant SDK\u2019s authorization URL carries no `redirect_uri`, so the redirected form is out of its reach by construction.",
      },
      {
        type: "p",
        text: "On the FAPI 2.0 profile a pushed `state` or `nonce` is now bounded at 256 characters, with `invalid_request` beyond it \u2014 six times what a 32-byte value needs, and below the 384- and 1000-character probes the OpenID Foundation suite requires to be refused, pinned by a `const` block ([T-271](#/security/diagram/2/T-271)). The `standard` profile is deliberately left alone: an opaque value carries no meaning past its entropy, but a cap is a breaking change for a client that packs data into `state`, and there the exposure is an authenticated client reflecting text into its own registered redirect under a 16 KiB body cap and a 60-second handle. That residual is stated rather than argued away.",
      },
      {
        type: "p",
        text: "Eight OpenID Foundation modules moved from `REVIEW` to `PASSED` **when run individually** \u2014 the three FAPI PAR `request_uri` refusals, `oidcc-response-type-missing`, and the four long or mismatched `state` / `nonce` probes. That is a per-module measurement and not a sweep: no plan was re-run as a plan, and the published receipts remain the 2026-09-11 full runs \u2014 165 modules, zero `FAILED`, a self-run against a working-tree build and not a certification.",
      },
      { type: "h", text: "Two corrections" },
      {
        type: "p",
        text: "Both are recorded rather than absorbed. The first: the `503` with `Retry-After: 1` that a contended write answers with, shipped on 2026-09-12, was rendered by REST and gRPC but not by `axiam-scim`\u2019s own error type, which fell through its 5xx catch-all as `500` for a day \u2014 on the one surface the defect had been found on. It has carried the `503` since 2026-09-13, with a test over the wire ([T-262](#/security/diagram/0/T-262)).",
      },
      {
        type: "p",
        text: "The second is a dependency. RUSTSEC-2026-0285 \u2014 rustls 0.23.43 accepting TLS 1.3 handshake messages across encryption-level boundaries, CVSS 5.3 \u2014 was published on 2026-09-14, the scan went red the same day, and the lock moved to 0.23.45, verified by re-running the FAPI 2.0 mTLS conformance plan against the rebuilt binary ([T-127](#/security/diagram/7/T-127)). **The `1.0.0-beta14` release artefacts carry the vulnerable version**; this is the first release that does not. If you are running beta14 images, that is the reason to move.",
      },
      { type: "h", text: "The caution, unchanged" },
      {
        type: "p",
        text: "This post was written during the beta line, when the advice was not to put AXIAM in front of production identity traffic. The beta line ended with 1.0.0, the first stable release (see the AXIAM 1.0.0 post); the rest of the caution still holds: AXIAM has had no independent third-party penetration test and no security certification, and the compliance posture is a self-assessment rather than a certified audit.",
      },
    ],
  },
  {
    slug: "basic-op-and-the-residual-pass",
    date: "September 13, 2026",
    dateShort: "Sep 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "Basic OP, a conformance suite, and the residuals we had been living with",
    excerpt:
      "Three releases: the OpenID Connect Basic OP surface, the first runs of the OpenID Foundation's conformance suite — which found something no internal review had — and a pass over the caveats the threat model had been carrying quietly.",
    body: [
      {
        type: "p",
        text: "`1.0.0-beta12` through `1.0.0-beta14` cover two pieces of work. The first is the OpenID Connect **Basic OP** programme and the first runs of the OpenID Foundation's own conformance suite against a live AXIAM. The second, a week later, is a pass over the residual risks the threat model had recorded and then lived with — the sentences at the end of a mitigation that begin *the residual is*.",
      },
      { type: "h", text: "Running somebody else's tests" },
      {
        type: "p",
        text: "Until beta13 our OAuth2 and OIDC evidence was our own: RFC MUST matrices, checked in control by control, with the test that satisfies each row. That is worth having and it is not the same thing as running the suite the ecosystem actually uses. Four plans now run against a live server — the OIDC Core Basic OP plan and the three FAPI 2.0 Security Profile (Final) variants — and every report is committed alongside the earlier ones, green and red alike.",
      },
      {
        type: "p",
        text: "The 2026-09-11 result is **165 modules with zero `FAILED`**. It is worth being precise about what that is and is not. It is a self-run against a working-tree build, **not a certification**, and no submission has been made. The `REVIEW` and `WARNING` verdicts are published rather than counted as passes — a `REVIEW` is a screenshot-evidence module the suite cannot decide automatically and a human must judge, and the one `WARNING` per FAPI plan is a module that now runs where it used to be skipped. `conformance-run` exits non-zero on them, deliberately.",
      },
      {
        type: "p",
        text: "Getting there took nine waves. The authorization endpoint could not answer an anonymous browser, so a third-party relying party had nowhere to send a user who was not already signed in; it can now, through a per-client `browser_sso` switch and an OP session cookie scoped to that one path. Nine OIDC authentication-request parameters were parsed and honoured by nobody, which is worse than not accepting them: a per-client honour lane now makes them mean what they say, and a FAPI 2.0 client is refused them outright rather than half-served. `address` and `phone` scopes arrived behind four gates re-asked at every UserInfo call, with a consent screen and Art. 7 self-service withdrawal. `POST /oauth2/userinfo` answers the body carrier RFC 6750 §2.2 specifies. And `client_secret_basic` is accepted — the Basic OP plan runs 37 of its 38 modules with it — while remaining the method we tell you not to use.",
      },
      { type: "h", text: "What the suite found" },
      {
        type: "p",
        text: "The point of publishing receipts is that the reader learns it from us. The first run found a **Critical**: the identity cache was laundering a bound token into a bearer one. Signature and expiry are facts about a token and can be cached; which certificate the connection presented and which DPoP proof accompanied it are facts about the *request*, and the cache was serving the first while skipping the second. A sender-constrained token could therefore be presented by anyone who had a copy of it. It is recorded as the Critical it was ([T-246](#/security/diagram/2/T-246)) rather than filed as a conformance detail, and the extractors every protected route runs now re-derive the request facts even when the cached identity is used.",
      },
      {
        type: "p",
        text: "The second was a replay: a DPoP proof was single-use at the token endpoint and not at the resource endpoints, so one proof could be replayed against a protected resource ([T-247](#/security/diagram/2/T-247)). Proofs are now recorded through the same store at the resource endpoints too — *after* they verify, so a forged proof cannot burn a victim's key — and a proof that cannot be recorded is refused rather than admitted. No internal review had found either.",
      },
      { type: "h", text: "The residuals" },
      {
        type: "p",
        text: "A residual recorded inside an entry the model calls *Mitigated* is the most expensive thing to leave alone: it is invisible to every count and every page, and the next reader sees a control that sounds whole. Five of them are now structural rather than written down. The personal-data column lists behind erasure and export became one declared inventory, with a test that introspects the live schema after migrations and fails on a column classified nowhere — so adding a column is a failing build rather than a subject who keeps a telephone number. A `claims` request now rides the refresh token, so a long-lived session no longer quietly loses it. A default tenant id that does not parse is reported once at boot, describing the value's shape and never the value. A contended write that stays lost answers `503` with `Retry-After: 1` rather than `500`, which an identity provider reads as a failed sync. And the datastore and broker credentials come through the secret provider, so the Vault token is now the only credential a container spec has to carry.",
      },
      {
        type: "p",
        text: "Two entries were open because the remedy had never been built. Audit **collection** is now boundable as retention always was, deployment-wide and off by default ([T-110](#/security/diagram/6/T-110), closed). And the server can publish an optional revocation feed — the hashed ids of sessions revoked within the last token lifetime — which narrows the fifteen-minute window a stateless access token leaves open.",
      },
      { type: "h", text: "A feed nobody polls narrows nothing" },
      {
        type: "p",
        text: "That last one was deliberately left **open** when the server half shipped. Two entries — [T-39](#/security/diagram/1/T-39) on the token service and [T-143](#/security/diagram/8/T-143) on the SDK route guard — are the same fifteen-minute window seen from each side, and they had sat there since the first version of the model. Publishing a document no client reads does not close either of them.",
      },
      {
        type: "p",
        text: "On 13 September the client half landed in all eleven SDK repositories: a poller attached to the JWKS verifier, opt-in, never on the request path, and never fail-closed — an unreachable feed, a non-`200`, an unparseable body or an unknown `alg` verifies exactly as with no feed at all, and specifically **not** as an empty list, which would be a guard silently honouring no revocations while appearing to honour them. It can only ever turn an accept into a reject. Both entries are closed, and the honest residual is stated: the window is now one poll interval rather than zero, and both halves are opt-in. The accepted-trade-off bullet stays on the Security page for exactly that reason — the trade is narrowed, not removed.",
      },
      { type: "h", text: "The model" },
      {
        type: "p",
        text: "The threat model is at **266 threats, 253 mitigated and 13 open**. The authentication diagram now carries no open item at all, for the first time. So does the OAuth2 diagram — including the one item this work opened on AXIAM's own request path: the 60-second grace a rotated refresh token kept, recorded open at beta13 ([T-254](#/security/diagram/2/T-254)) rather than absorbed, and then closed by a decision in the same release. The grace is now a FAPI 2.0 behaviour only, where it is required and where every token is sender-constrained; every other client has its predecessor revoked at rotation, and a refresh token presented after rotation is counted on its session and audited either way.",
      },
      {
        type: "p",
        text: "The thirteen that remain are in the open risk register on the Security page, generated from the same model the diagrams render from. They are backup encryption, cluster RBAC, package-registry trust and the rest — the things AXIAM cannot close from inside the application, written down with what to do about each.",
      },
      {
        type: "p",
        text: "This post was written during the beta line, when the advice was not to put AXIAM in front of production identity traffic; the beta line ended with 1.0.0, the first stable release (see the AXIAM 1.0.0 post). The rest of the caution still holds: AXIAM has had no independent third-party penetration test and no security certification, and running somebody else's conformance suite is not either of those things — it is evidence that a protocol surface behaves as specified, which is a narrower claim and a useful one.",
      },
    ],
  },
  {
    slug: "beta-phase",
    date: "August 30, 2026",
    dateShort: "Aug 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM reaches beta",
    excerpt:
      "Seven beta releases in, AXIAM officially enters its beta phase — still not for production, but from here the hardening is the work.",
    body: [
      {
        type: "p",
        text: "AXIAM has left alpha. The beta line opened with 1.0.0-beta01 on 26 August 2026 and has run to 1.0.0-beta07, which — correcting an issue in the SDK contract fan-out — is the release we intend as the official beta candidate. All eleven SDKs are tagged alongside it.",
      },
      {
        type: "p",
        text: "Beta means the shape of the system is settled. The domain model, the wire contracts and the security posture are no longer moving under integrators: the OpenAPI document is content-digested, the SDK behavioral contract is versioned and vendored, and a drift gate in CI fails the build when any of the eleven SDK repositories falls behind either one. What changes from here should be defects, not design.",
      },
      { type: "h", text: "What beta does not mean" },
      {
        type: "p",
        text: "It does not mean production-ready, and we would rather say so plainly than let the label imply it. AXIAM is not yet usable in production. Everything in it needs deeper testing than it has had, and it has had no independent third-party penetration test or security certification.",
      },
      {
        type: "p",
        text: "Some surfaces need testing from the ground up, and they are worth naming rather than leaving a reader to discover: SAML and OIDC federation, and SCIM provisioning. All three are implemented, specified and unit-tested, and the admin UI drives their configuration — but no end-to-end run has yet exercised them against a real external identity provider or a real Okta or Entra tenant. The end-to-end federation tests today mock the external IdP redirect. Treat those three as implemented-but-unproven, not as tested.",
      },
      {
        type: "quote",
        text: "Beta is where the label stops being about features and starts being about evidence. We would rather name the surfaces we have not proven than let the word do it for us.",
      },
      { type: "h", text: "What the beta line has hardened so far" },
      {
        type: "p",
        text: "Seven releases in five days, almost all of them driven by one thing: a full end-to-end permission matrix run against the production container image rather than a development proxy. That run found problems no unit test was ever going to. A tenant administrator could flip a certificate authority's mTLS trust-anchor flag and mint identities trusted across sibling tenants. The machine-facing REST surface was unreachable by a machine. An empty environment variable closed the first-run bootstrap gate entirely. The admin console could keep rendering the previous tenant's rows after a switch.",
      },
      {
        type: "p",
        text: "Those are fixed, and the fixes brought structure with them: organization-level actions now require a principal that lives in the organization scope rather than merely holding the permission; a role assignment can be confined to named tenants; enrolling a passkey turns the second-factor requirement on; device authentication requires the certificate chain to reach a CA an administrator has enabled as a trust anchor, on the proxy-terminated path exactly as on the native one; and a rolling deployment no longer logs its surviving replicas out of the datastore.",
      },
      {
        type: "p",
        text: "The STRIDE threat model grew to 211 threats across nine diagrams, 196 of them mitigated and 15 recorded openly as shared-responsibility or accepted items. Every one of the findings above is written down there rather than quietly absorbed — the Security section carries the model, the compliance self-assessment and the open risk register in full.",
      },
      {
        type: "p",
        text: "Addendum, 5 September 2026: four releases on, the model is now 236 threats, 220 mitigated and 16 open. Two of the waves it grew by had been written into the STRIDE document at beta08 without ever reaching the Threat Dragon JSON, so the site spent three releases rendering a model its own source had outgrown; that gap is closed.",
      },
      {
        type: "p",
        text: "What those four releases changed, one sentence each. The backend now sits on the public origin terminating its own TLS 1.3, which removed a proxy hop and the cleartext container-network leg every password and token used to cross, and fixed the rate-limit key with it ([T-212](#/security/diagram/7/T-212)…[T-217](#/security/diagram/7/T-217)). A public login surface arrived — an unauthenticated providers listing that cannot tell an unknown organization from an unconfigured one, sign-in buttons, a plain-OAuth2 variant with its downgrade stated, and 60-second single-use handoff codes that can only be delivered to the deployment's own origins ([T-218](#/security/diagram/3/T-218)…[T-225](#/security/diagram/3/T-225)). An assignment naming no resource became tenant-wide rather than silently inert, scoped grants now inherit down the resource lineage without widening sideways, and the authorization-check endpoints resolve the acting tenant through the same reach check as every other route ([T-226](#/security/diagram/4/T-226)…[T-228](#/security/diagram/4/T-228)). WebAuthn user verification became a tightening-only policy instead of a library constant, so a security key with no PIN enrols as a second factor ([T-229](#/security/diagram/1/T-229), [T-230](#/security/diagram/1/T-230)). And Vault is run as the production secret store it is: Raft storage, a policy that is one checked file, and a seeder that can no longer mistake a refused read for an empty Vault and mint fresh keys over the live ones ([T-231](#/security/diagram/7/T-231), [T-232](#/security/diagram/7/T-232)).",
      },
      {
        type: "p",
        text: "One of the new entries is recorded open rather than closed, which is the point of keeping the register honest: the unseal key sitting on the same disk as the sealed data ([T-216](#/security/diagram/7/T-216)). A second, the gRPC listener reading its certificate once at startup ([T-234](#/security/diagram/7/T-234)), was published open and has since been closed — the listener now terminates its own TLS and shares the REST listener's reloadable certificate, so one `SIGHUP` renews both. Neither is on AXIAM's own request path, which still carries no open Critical or High finding.",
      },
      { type: "h", text: "Trying it, and telling us what breaks" },
      {
        type: "p",
        text: "The quickstart in the documentation brings a full stack up on Docker Compose and walks the first-run bootstrap. Run it against something you do not mind breaking, and please report what you find — issues on GitHub for defects, and the private advisory form in SECURITY.md for anything security-relevant. Reproductions from people integrating against the SDKs are the most useful thing we can receive right now, and federation, SAML, OIDC and SCIM are where we most need them.",
      },
    ],
  },
  {
    slug: "alpha-release",
    date: "July 16, 2026",
    dateShort: "Jul 2026",
    tag: "Release",
    author: "The AXIAM team",
    title: "AXIAM ships its first alpha release",
    excerpt:
      "The first alpha is out. The platform is feature-complete, but heavy testing and benchmarking lie ahead before it can reach beta.",
    body: [
      {
        type: "p",
        text: "Today AXIAM cuts its first alpha release. Every phase on the roadmap is implemented — authentication and MFA, the RBAC authorization engine, REST/gRPC/AMQP surfaces, OAuth2 & OIDC, SAML/OIDC federation, PKI, webhooks and the tamper-evident audit trail are all in place and wired together end to end.",
      },
      {
        type: "p",
        text: "Alpha means exactly what it says: the feature set is complete, but the release is early. Before AXIAM can move to beta it needs a great deal more testing under load and a real, measured benchmark campaign — and until those land, it should not be used in production.",
      },
      { type: "h", text: "What happens before beta" },
      {
        type: "p",
        text: "The road to beta is about confidence, not features. We are expanding integration and end-to-end coverage, running long-duration soak and fuzz tests across every protocol, and hardening the security-sensitive paths. In parallel, the benchmark harness will replace the placeholder figures on the Benchmarks page with real, reproducible numbers comparing AXIAM against other open-source IAM systems.",
      },
      {
        type: "quote",
        text: "Feature-complete is the start line for hardening, not the finish line. Alpha is where the heavy testing and benchmarking begin.",
      },
      {
        type: "p",
        text: "We'll publish results and progress here as the test and benchmark corpus grows. Feedback, bug reports and reproductions from early adopters are hugely welcome while we drive toward a stable beta.",
      },
    ],
  },
  {
    slug: "feature-complete",
    date: "June 18, 2026",
    dateShort: "Jun 2026",
    tag: "Milestone",
    author: "The AXIAM team",
    title: "AXIAM reaches feature-complete across all 19 phases",
    excerpt:
      "From project foundation to a security-audited, SDK-complete platform — every phase on the roadmap is now marked done.",
    body: [
      {
        type: "p",
        text: "Nineteen phases and sixty-four tasks after the first commit, AXIAM has reached feature-complete. Authentication, the authorization engine, REST/gRPC/AMQP surfaces, OAuth2 & OIDC, federation, PKI, webhooks and the audit trail are all in place — and each was built through human-AI pair programming.",
      },
      { type: "h", text: 'What "done" means' },
      {
        type: "p",
        text: "Every phase shipped with tests and passed review. That said, AXIAM was then a work in progress, not to be used in production before a stable release; the core was complete and the hardening continued, through the alpha and beta lines, to 1.0.0, the first stable release.",
      },
      {
        type: "quote",
        text: "One architect, pairing with an AI coding agent, producing a production-quality IAM system — that was always the experiment.",
      },
      {
        type: "p",
        text: "Next up: expanding the benchmark corpus against Keycloak and Zitadel, and cutting the first tagged SDK releases.",
      },
    ],
  },
  {
    slug: "seven-sdks",
    date: "May 2, 2026",
    dateShort: "May 2026",
    tag: "SDKs",
    author: "The AXIAM team",
    title: "Seven SDKs, one behavioral contract",
    excerpt:
      "Rust, TypeScript, Python, Java, C#, PHP and Go — each vendoring the same cross-language contract, OpenAPI spec and protobufs.",
    body: [
      {
        type: "p",
        text: "AXIAM now ships seven official client SDKs. They live in their own repositories, but each one vendors a copy of the same CONTRACT.md, openapi.json and proto/ definitions — so behavior is identical no matter which language you reach for.",
      },
      { type: "h", text: "A shared contract" },
      {
        type: "p",
        text: "The contract spans §1–§11: login and MFA, REST/gRPC/AMQP authorization, Sensitive<T> secret handling, strict TLS, single-flight refresh, and declarative route guards. CI gates enforce conformance per language.",
      },
      {
        type: "p",
        text: "Tenant is always an explicit constructor parameter — AXIAM is multi-tenant, and there is no default tenant.",
      },
      {
        type: "p",
        text: "Addendum, August 2026: there are now eleven. Kotlin, Swift, C and C++ joined the seven above, and the contract they all vendor has grown well past §11 — UMA, OPAQUE, reactors, WebAuthn, the account lifecycle, pushed authorization requests and the management API. The SDKs page carries the current set and what each one covers.",
      },
    ],
  },
  {
    slug: "why-rust",
    date: "March 14, 2026",
    dateShort: "Mar 2026",
    tag: "Engineering",
    author: "The AXIAM team",
    title: "Why we built AXIAM in Rust on SurrealDB",
    excerpt:
      "Performance, memory safety and a smaller footprint — plus a document/graph store that maps naturally to a resource hierarchy.",
    body: [
      {
        type: "p",
        text: "IAM is on the hot path of every request. Rust lets AXIAM deliver competitor-level throughput at a smaller footprint, with memory safety that closes off entire vulnerability classes by construction.",
      },
      { type: "h", text: "Why SurrealDB" },
      {
        type: "p",
        text: "Roles, permissions and groups cascade through resource trees. A document/graph hybrid models that hierarchy directly, instead of forcing it into rows and join tables.",
      },
      {
        type: "p",
        text: "The crypto stack — Argon2id, EdDSA (Ed25519) and AES-256-GCM — rounds out a system that is secure by design.",
      },
    ],
  },
];

/**
 * Roadmap phases. Start/end dates are approximate, reconstructed from the
 * project's GitHub issue tracker (each task issue carries a `phase:N` label and
 * a close date) and commit history; phases are sequential and do not overlap.
 * Phases 0–18 are the delivered 64-task roadmap; phase 19 is the hardening
 * effort that began after the platform reached feature-complete and closed
 * when it reached beta; phase 20 is the beta line, which closed with
 * `1.0.0-beta19` on Oct 9, 2026; phase 21 is the 1.0.0 release (Phase 24 of
 * `claude_dev/roadmap.md`), "ongoing" until the maintainer tags it.
 */
export const PHASES: Phase[] = [
  {
    n: 0,
    title: "Project foundation",
    focus: "CI, dev environment, tooling",
    start: "Feb 24, 2026",
    end: "Feb 25, 2026",
    status: "done",
  },
  {
    n: 1,
    title: "Core domain types & DB repositories",
    focus: "Domain model on SurrealDB",
    start: "Feb 25, 2026",
    end: "Feb 26, 2026",
    status: "done",
  },
  {
    n: 2,
    title: "Authentication",
    focus: "Password, JWT, MFA",
    start: "Feb 26, 2026",
    end: "Feb 27, 2026",
    status: "done",
  },
  {
    n: 3,
    title: "Authorization engine",
    focus: "RBAC with resource hierarchy",
    start: "Feb 27, 2026",
    end: "Feb 28, 2026",
    status: "done",
  },
  {
    n: 4,
    title: "REST API",
    focus: "Actix-Web",
    start: "Feb 28, 2026",
    end: "Mar 3, 2026",
    status: "done",
  },
  {
    n: 5,
    title: "gRPC API",
    focus: "Tonic + Protocol Buffers",
    start: "Mar 3, 2026",
    end: "Mar 4, 2026",
    status: "done",
  },
  {
    n: 6,
    title: "AMQP integration",
    focus: "RabbitMQ via Lapin",
    start: "Mar 4, 2026",
    end: "Mar 5, 2026",
    status: "done",
  },
  {
    n: 7,
    title: "Audit logging",
    focus: "Append-only, tamper-evident",
    start: "Mar 5, 2026",
    end: "Mar 6, 2026",
    status: "done",
  },
  {
    n: 8,
    title: "PKI & certificates",
    focus: "Hierarchical X.509, mTLS",
    start: "Mar 6, 2026",
    end: "Mar 8, 2026",
    status: "done",
  },
  {
    n: 9,
    title: "Webhook system",
    focus: "HMAC-SHA256 signed delivery",
    start: "Mar 8, 2026",
    end: "Mar 10, 2026",
    status: "done",
  },
  {
    n: 10,
    title: "OAuth2 & OIDC",
    focus: "PKCE, client credentials, rotation",
    start: "Mar 10, 2026",
    end: "Mar 14, 2026",
    status: "done",
  },
  {
    n: 11,
    title: "Federation",
    focus: "SAML + OIDC SSO",
    start: "Mar 14, 2026",
    end: "Mar 15, 2026",
    status: "done",
  },
  {
    n: 12,
    title: "Hierarchical settings & password policy",
    focus: "Cascading configuration",
    start: "Mar 15, 2026",
    end: "Mar 19, 2026",
    status: "done",
  },
  {
    n: 13,
    title: "Email service & account flows",
    focus: "Verification, recovery",
    start: "Mar 19, 2026",
    end: "Mar 22, 2026",
    status: "done",
  },
  {
    n: 14,
    title: "Advanced MFA",
    focus: "TOTP step-up and beyond",
    start: "Mar 22, 2026",
    end: "Mar 26, 2026",
    status: "done",
  },
  {
    n: 15,
    title: "Admin frontend",
    focus: "React admin UI",
    start: "Mar 26, 2026",
    end: "Mar 28, 2026",
    status: "done",
  },
  {
    n: 16,
    title: "Docker & Kubernetes",
    focus: "Deployment manifests",
    start: "Mar 28, 2026",
    end: "Mar 31, 2026",
    status: "done",
  },
  {
    n: 17,
    title: "SDKs",
    focus: "Rust, TS, Python, Java, C#, PHP, Go — Kotlin, Swift, C and C++ followed",
    start: "Mar 31, 2026",
    end: "Jul 3, 2026",
    status: "done",
  },
  {
    n: 18,
    title: "Security audit, compliance, docs",
    focus: "Hardening & documentation",
    start: "Jul 3, 2026",
    end: "Jul 12, 2026",
    status: "done",
  },
  {
    n: 19,
    title: "Benchmarking, testing, fixing & improving",
    focus: "Load & soak testing, benchmarks, bug fixes and the hardening that reached beta",
    start: "Jul 12, 2026",
    end: "Aug 26, 2026",
    status: "done",
  },
  {
    n: 20,
    title: "Beta line — stabilisation toward 1.0",
    focus:
      "End-to-end-driven hardening, SDK contract fan-out, and the deeper testing federation, SAML, OIDC and SCIM still need before 1.0 — plus the beta08…beta11 wave: the backend on the public origin terminating its own TLS, a public login-provider surface, the authorization-reach fixes, and Vault run as a production secret store — and then the OpenID Connect Basic OP surface, the first OpenID Foundation conformance runs, and the residual pass that made the model's remaining caveats structural, with the SDK half of every contract addition landed in all eleven repositories, the first-login enrolment residuals and end-entity certificates from a CSR, and the authorization endpoint refusing a request that cannot succeed before anyone signs in for it — then the MCP authorization surfaces — public clients, resource indicators, dynamic registration, client ID metadata documents and per-tenant issuers — and the remediation of what the first external integration found: a signing CA bound to its tenant, certificate-bound device tokens, server certificates behind a name fence, client certificates on gRPC, and service accounts on the management API — then Phase 23, the competitor-gap closure: a SAML 2.0 identity provider, LDAP and Active Directory as an identity source, RFC 7592 client configuration, a Shared Signals Framework transmitter, outbound SCIM provisioning, CIBA, a minimal profile without the broker and the groundwork for the OpenID certification submissions, carried into all eleven SDKs at contract 1.58, and then the cross-SDK review of those ports (contract 1.59) that handed the 1.0.0 release its list",
    start: "Aug 26, 2026",
    end: "Oct 9, 2026",
    status: "done",
  },
  {
    n: 21,
    title: "1.0.0 — the first stable release",
    focus:
      "Phase 24 of the development roadmap: the security findings that must not ship in a 1.0 (device approval, account-lockout timing, a certificate revocation list, actor-token binding, tenant deletion, the SAML verifier's SHA-1 and DTD refusal), durability and operations (the SCIM breaker, the audit dead-letter file, orderly shutdown, the pending CIBA list), contract 1.60 in all eleven SDKs and the release pipelines read for the first stable tag — after which the REST, gRPC and AMQP surfaces and the SDK contract are under semantic versioning, and security fixes ship in 1.0.x. No independent third-party audit has been performed",
    start: "Oct 9, 2026",
    end: "Ongoing",
    status: "ongoing",
  },
];

/**
 * Benchmark scenarios, transcribed from the run-7 report (`report.md` of the
 * 2026-12-03/05 run): AXIAM 1.4.0 — the published release image, pulled by
 * digest — on SurrealDB v4.0.1, vs Keycloak 26.8.1, Zitadel v4.19.5 and
 * authentik 2026.8.5, every non-AXIAM image pinned to run 6's digests, on a
 * qualified 16-vCPU AMD EPYC Genoa cloud VM. p0-plaintext, every server and
 * database at 2 CPUs, every target with its SHIPPED read caches, median of 3.
 * A parenthesised value failed the validity gate. AXIAM's token-issuance and
 * introspection bars are run 8's (2026-12-05, same VM, harness rate limit
 * raised): run 7 could only bound them from below. Competitor bars stay run 7's.
 */
export const BENCH_SCENARIOS: BenchScenario[] = [
  {
    id: "client_credentials",
    title: "Machine-to-machine token issuance",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "AXIAM", value: 25308, display: "25,308", axiam: true },
      { target: "Keycloak", value: 777, display: "777" },
      { target: "Zitadel", value: 577, display: "577" },
      { target: "authentik", value: 6, display: "(6)" },
    ],
    takeaway:
      "Measured, no longer a lower bound: in run 7 AXIAM 1.4.0 hit the harness's own rate limit (1,000,000 requests/min) at ≥16,890/s; run 8 raised the limit and the same image issued 25,308 tokens/s at a 2.7 ms p95, valid in 3 of 3 runs — 32.6× Keycloak and 44× Zitadel, with axiam-server itself the bottleneck. At 4 CPUs it reaches 34,181/s. With every cache off it issues 2,263–2,545/s (runs 8 and 7), still about 3× Keycloak.",
    note: "AXIAM bar from run 8; competitors from run 7 (same VM, different day)",
  },
  {
    id: "introspection",
    title: "Token introspection (RFC 7662)",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "AXIAM", value: 17594, display: "17,594", axiam: true },
      { target: "Keycloak", value: 2849, display: "2,849" },
      { target: "Zitadel", value: 1118, display: "1,118" },
      { target: "authentik", value: 19, display: "(19)" },
    ],
    takeaway:
      "The cell Keycloak won in run 6 is AXIAM's by a wide margin: with the harness's rate limit raised (run 8), 17,594 introspections/s at a 3.1 ms p95, valid in 3 of 3 runs — 6.2× Keycloak and 16× Zitadel; 28,817/s at 4 CPUs. With caches off, 1.4.0 introspects 2,323–2,458/s, behind Keycloak's 2,849: the win is the caches, on top of the query work.",
    note: "AXIAM bar from run 8; competitors from run 7 (same VM, different day)",
  },
  {
    id: "jwks",
    title: "JWKS fetch (RFC 7517)",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "AXIAM", value: 55220, display: "55,220", axiam: true },
      { target: "Keycloak", value: 9700, display: "9,700" },
      { target: "Zitadel", value: 2696, display: "2,696" },
      { target: "authentik", value: 34, display: "34" },
    ],
    takeaway:
      "The database-free cell: 55,220 req/s at a 1.4 ms p95, 5.7× Keycloak and 20× Zitadel, with the server at 1.4 of its 2 cores and the load generator still the limit. authentik produced its first valid cells in this series here and at 4 CPUs — at a 1.9 s p95.",
  },
  {
    id: "userinfo",
    title: "OIDC userinfo — REST",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "AXIAM", value: 8365, display: "8,365", axiam: true },
      { target: "Keycloak", value: 6182, display: "6,182" },
      { target: "Zitadel", value: 1192, display: "1,192" },
      { target: "authentik", value: 26, display: "(26)" },
    ],
    takeaway:
      "AXIAM leads again — 1.35× Keycloak and 7× Zitadel — where run 6 had Keycloak 2.7× ahead. Keycloak still has the lower p50 (1.5 vs 2.6 ms); AXIAM the lower p95 (47 vs 75 ms). With caches off, 1.4.0 serves 4,007/s, behind Keycloak: as with introspection, the lead is the caches. On the opt-in WebSocket database engine the same cell reaches 10,395/s at a 5 ms p95.",
    note: "Zitadel: token minted via client_credentials in setup()",
  },
  {
    id: "userinfo_grpc",
    title: "OIDC userinfo — gRPC",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "AXIAM", value: 7704, display: "7,704", axiam: true },
      { target: "Zitadel", value: 247, display: "247" },
    ],
    takeaway:
      "7,704 identity reads/s at a 23 ms p95 — 31× Zitadel's gRPC userinfo, which holds the same flat 200 ms floor as in run 6. Keycloak and authentik expose no gRPC equivalent. 2.5× run 6's figure on a faster host; on the WebSocket engine 10,755/s at 6 ms p95.",
  },
  {
    id: "password_login",
    title: "Password login (real hashing)",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "Keycloak", value: 95, display: "95" },
      { target: "AXIAM", value: 57, display: "57", axiam: true },
      { target: "Zitadel", value: 2, display: "(2)" },
      { target: "authentik", value: 1, display: "(1)" },
    ],
    takeaway:
      "With its shipped hash parameters Keycloak wins login in run 7: 95 against 57 logins/s, at a lower p95 (584 vs 907 ms), and at 4 CPUs 151 against 109. Both hash with Argon2id, with different parameters OWASP rates equivalent: AXIAM m=19,456 KiB, t=2, p=1 (OWASP's first-listed setting, more memory-hard), Keycloak's shipped default m=7,168 KiB, t=5, p=1 (more passes) — not a more secure AXIAM, a different memory/CPU trade-off. AXIAM spends 29.8 server cpu·ms per login against Keycloak's 21.1 (44.0 against 21.8 whole-stack), with its server at 1.7 of 2 cores and SurrealDB at 0.7 — the hash, not the caches or the database, sets this cell. Run 8 gave Keycloak AXIAM's parameters: the gap closes. Same day, both cold, Keycloak with m=19,456/t=2/p=1 logs in 46/s against AXIAM's 52 at 2 CPUs (94 against 98 at 4), at 44.4 against 47.9 whole-stack cpu·ms per login; with its shipped parameters the same cold Keycloak does 65/s. The parameters, not the implementation, explain the gap (run 7's warm-JVM positions ran up to ~29% faster than Keycloak's first cell, so a warm Keycloak at equal parameters would sit about level with AXIAM). AXIAM's server holds 64 MiB during the burst against Keycloak's 698. Zitadel (default bcrypt cost) and authentik stay over the gate.",
    note: "2 of 4 targets excluded by the validity gate",
  },
  {
    id: "refresh_grant",
    title: "OAuth2 refresh-token grant (like for like)",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "Keycloak", value: 810, display: "810" },
      { target: "AXIAM", value: 413, display: "413", axiam: true },
      { target: "Zitadel", value: 2, display: "(2)" },
      { target: "authentik", value: 3, display: "(3)" },
    ],
    takeaway:
      "New this run, and the first like-for-like refresh comparison: every target answers grant_type=refresh_token with the same client credentials; AXIAM's first refresh token comes from the authorization-code flow with PKCE, Keycloak's from its password grant. Keycloak serves 2× AXIAM (810 vs 413/s; 1,614 vs 756 at 4 CPUs). AXIAM's rotation is a database write path the caches cannot help: its server idles at 0.27 cores while SurrealDB is pegged. Zitadel and authentik issue no refresh token non-interactively (fallback-op, excluded).",
  },
  {
    id: "token_refresh",
    title: "Session / token refresh",
    unit: "throughput · requests/s · plaintext · median of 3",
    bars: [
      { target: "Keycloak", value: 828, display: "828" },
      { target: "AXIAM", value: 420, display: "420", axiam: true },
    ],
    takeaway:
      "Informational, not a like-for-like race. AXIAM supports the OAuth2 refresh-token grant (measured above), but this cell obtains user tokens through a password login, and AXIAM's token endpoint has no password (ROPC) grant. So AXIAM's cell measures session-cookie refresh (CSRF double-submit, single-use rotation), while Keycloak's measures the OAuth2 refresh-token grant. The two AXIAM paths cost the same (420 vs 413/s): both are bound by SurrealDB writes. Zitadel's and authentik's cells are fallback operations and are excluded.",
    note: "protocol-variant",
  },
];

/**
 * Whole-stack efficiency, head-to-head (run 7, p0-plaintext, 2/2, shipped
 * caches, median-of-3) — valid cells only: AXIAM's token-issuance and
 * introspection cells are limiter-bound and carry no efficiency figure.
 * `req/s per core` is higher-is-better; `cpu·ms/req` is lower-is-better.
 */
export const BENCH_EFFICIENCY: BenchEfficiencyRow[] = [
  { scenario: "JWKS fetch", perCore: ["22,341", "4,786", "936"], cpuMs: ["0.05", "0.21", "1.07"] },
  { scenario: "OIDC userinfo", perCore: ["2,264", "3,068", "—"], cpuMs: ["0.44", "0.33", "—"] },
  { scenario: "OAuth2 refresh grant", perCore: ["163", "395", "—"], cpuMs: ["6.13", "2.53", "—"] },
  { scenario: "Password login", perCore: ["23", "46", "—"], cpuMs: ["44.0", "21.8", "—"] },
];

/**
 * AXIAM-only authorization decisions (run 7, p0, 2/2): each check is a full
 * RBAC evaluation against live data. Batch bars are checks/s (operations × 5).
 * Shipped = decision, session-validation and record caches on (5 s);
 * caches off = `caches=strict`, every request doing its full database work.
 */
export const BENCH_AUTHZ: BenchScenario = {
  id: "authz",
  title: "Authorization decisions (AXIAM-only)",
  unit: "decisions/s · plaintext · median of 3 · 2 CPUs",
  bars: [
    { target: "REST · single", value: 8266, display: "8,266", axiam: true },
    { target: "gRPC · single", value: 7769, display: "7,769", axiam: true },
    { target: "REST · batch", value: 41295, display: "41,295", axiam: true },
    { target: "gRPC · batch", value: 37635, display: "37,635", axiam: true },
    { target: "REST · single, caches off", value: 1353, display: "1,353", axiam: true },
    { target: "gRPC · single, caches off", value: 1633, display: "1,633", axiam: true },
  ],
  takeaway:
    "The largest change of 1.4.0. With its shipped caches AXIAM answers 8,266 REST and 7,769 gRPC single checks/s, and a batch of five turns 8,259 operations/s into 41,295 checks/s — at 4 CPUs 15,098 single and 71,465 batched. Run 6 measured 492 and 645 single checks/s on SurrealDB-bound 1.3.0. With the caches off, the one-round-trip query alone gives 1,353 / 1,633 (2.7× / 2.5× run 6, on a faster host whose competitors moved 1.3–1.9×). The p95 fell from 153 ms to 47 ms (REST) and 21 ms (gRPC).",
  note: "AXIAM-only — no competitor exposes an equivalent decision endpoint",
};

/**
 * Resource usage during the tests (run 7, p0-plaintext, 2/2, median-of-3),
 * every server capped identically at 2 CPUs / 2,048 MiB. `[AXIAM, Keycloak,
 * Zitadel]`; `null` is no valid cell.
 */

/** Average RSS of the *server* container in MiB, by scenario. */
export const BENCH_MEMORY_AVG: BenchResourceRow[] = [
  { scenario: "JWKS fetch", values: [49, 1139, 135] },
  { scenario: "OIDC userinfo", values: [52, 865, 127] },
  { scenario: "OAuth2 refresh grant", values: [51, 796, null] },
  { scenario: "Session / token refresh", values: [51, 866, null] },
  { scenario: "Password login", values: [64, 698, null] },
  { scenario: "Authorization check / batch", values: [52, null, null], marker: "†" },
];

/** The highest per-scenario server average observed anywhere in the run, in MiB. */
export const BENCH_MEMORY_WORST: BenchResourceRow = {
  scenario: "Highest scenario average, whole run",
  values: [66, 1139, 136],
};

/** The identical per-server container memory cap, in MiB. */
export const BENCH_MEMORY_CAP = 2048;

/**
 * Whole-stack memory, in MiB: the range of per-cell averages under load
 * (valid cells, all profiles, run 7), and the median RSS / cgroup working set
 * at rest on a freshly started stack.
 */
export const BENCH_STACK_MEMORY: [string, string, string, string, string][] = [
  ["AXIAM", "351–466", "332", "208", "server + SurrealDB + RabbitMQ"],
  ["Keycloak", "851–1,243", "1,047", "909", "server + PostgreSQL"],
  ["Zitadel", "279–467", "581", "172", "server + PostgreSQL"],
  ["authentik", "1,181–1,261", "1,660", "1,071", "server + worker + PostgreSQL"],
];

/** CPU-milliseconds per request, whole stack unless noted (lower is better). */
export const BENCH_CPU_PER_REQ: BenchResourceRow[] = [
  { scenario: "JWKS fetch", values: [0.05, 0.21, 1.07] },
  { scenario: "JWKS fetch (server only)", values: [0.03, 0.21, 0.31] },
  { scenario: "OIDC userinfo", values: [0.44, 0.33, null] },
  { scenario: "OIDC userinfo (server only)", values: [0.16, 0.32, null] },
  { scenario: "OAuth2 refresh grant", values: [6.13, 2.53, null] },
  { scenario: "OAuth2 refresh grant (server only)", values: [0.66, 2.47, null] },
];

/** Requests per second per GiB of whole-stack RAM (higher is better). */
export const BENCH_RPS_PER_GIB: BenchResourceRow[] = [
  { scenario: "OIDC userinfo", values: [20831, 6222, null] },
  { scenario: "OAuth2 refresh grant", values: [983, 847, null] },
  { scenario: "JWKS fetch", values: [133177, 7988, 9850] },
];

/**
 * Security cost of TLS 1.3 (p2) and native, in-process mutual TLS (p3) on
 * AXIAM, as a throughput delta against the plaintext (p0) cell of the same
 * scenario — run 7, median-of-3, valid cells only. Negative is a cost.
 */
export const BENCH_TLS_COST: { scenario: string; tls: string; mtls: string }[] = [
  { scenario: "OIDC userinfo — REST / gRPC", tls: "−2.4% / −0.6%", mtls: "−3.1% / 0.0%" },
  { scenario: "Authz check — REST / gRPC", tls: "+1.2% / −2.6%", mtls: "−2.8% / −2.5%" },
  { scenario: "Authz batch — REST / gRPC", tls: "−3.9% / +2.6%", mtls: "−7.1% / −0.4%" },
  { scenario: "OAuth2 refresh grant", tls: "−1.2%", mtls: "0.0%" },
  { scenario: "Session refresh", tls: "+1.2%", mtls: "−6.9%" },
  { scenario: "Password login", tls: "+1.8%", mtls: "+1.8%" },
  { scenario: "JWKS fetch", tls: "−12.1%", mtls: "−12.5%" },
];

/**
 * SDK client benchmarks — run 7. All eleven official SDKs ran the same four
 * operations against AXIAM 1.4.0 (shipped caches, 2/2) at plaintext, three
 * passes each, medianed, with a matched-concurrency k6 wire baseline
 * (authorization-check p95 2.16 ms at 16 VUs) on the same host.
 */
export const BENCH_SDK_LATENCY: BenchSdkRow[] = [
  { sdk: "Rust", login: "303.0", refresh: "9.3", checkP50: "1.17", checkP95: "1.97", thr: "7,562", overhead: "(−0.2)", best: true },
  { sdk: "C#", login: "303.2", refresh: "11.0", checkP50: "1.26", checkP95: "2.35", thr: "7,378", overhead: "+0.2" },
  { sdk: "C++", login: "301.3", refresh: "9.6", checkP50: "1.20", checkP95: "1.98", thr: "6,746", overhead: "(−0.2)" },
  { sdk: "Java", login: "304.5", refresh: "9.5", checkP50: "1.61", checkP95: "3.45", thr: "6,516", overhead: "+1.3" },
  { sdk: "Kotlin", login: "304.6", refresh: "8.9", checkP50: "1.50", checkP95: "3.37", thr: "5,985", overhead: "+1.2" },
  { sdk: "Go", login: "305.0", refresh: "9.0", checkP50: "1.76", checkP95: "3.51", thr: "5,275", overhead: "+1.4" },
  { sdk: "Swift", login: "306.9", refresh: "9.2", checkP50: "1.93", checkP95: "3.03", thr: "5,143", overhead: "+0.9" },
  { sdk: "TypeScript", login: "307.2", refresh: "10.4", checkP50: "6.01", checkP95: "9.04", thr: "2,474", overhead: "+6.9", flag: "event-loop bound at this rate" },
  { sdk: "Python", login: "311.3", refresh: "10.3", checkP50: "22.31", checkP95: "51.06", thr: "652", overhead: "+48.9", flag: "slowest concurrent SDK — being profiled" },
  { sdk: "C", login: "47.6", refresh: "9.5", checkP50: "0.67", checkP95: "0.90", thr: "1,439", overhead: "—", serial: true },
  { sdk: "PHP", login: "48.4", refresh: "8.8", checkP50: "0.92", checkP95: "1.21", thr: "1,056", overhead: "—", serial: true },
];

/** Each SDK's own client-side process cost over its whole bench (median of three passes). */
export const BENCH_SDK_FOOTPRINT: BenchSdkFootprintRow[] = [
  { sdk: "C", runtime: "gcc 13, C11", cpu: 2.0, rss: 10, serial: true },
  { sdk: "C++", runtime: "g++ 13, C++17", cpu: 2.4, rss: 15 },
  { sdk: "Go", runtime: "go 1.27", cpu: 4.6, rss: 34 },
  { sdk: "PHP", runtime: "php 8.3", cpu: 5.6, rss: 39, serial: true },
  { sdk: "Swift", runtime: "swift 6.4", cpu: 6.4, rss: 54 },
  { sdk: "C#", runtime: ".NET 10", cpu: 11.6, rss: 93 },
  { sdk: "TypeScript", runtime: "node 22", cpu: 11.6, rss: 161 },
  { sdk: "Rust", runtime: "rustc 1.99", cpu: 17.9, rss: 23 },
  { sdk: "Kotlin", runtime: "JVM 21", cpu: 18.4, rss: 695 },
  { sdk: "Java", runtime: "JVM 21", cpu: 19.5, rss: 381 },
  { sdk: "Python", runtime: "python 3.12, uvloop", cpu: 48.3, rss: 83 },
];

/**
 * Run 7, same host: 2 CPUs → 4 CPUs per server and per database for every
 * target (memory unchanged), p0, shipped caches, median of 3. Authorization
 * batch rows are checks/s (operations × 5). `[AXIAM, Keycloak, Zitadel]`.
 */
export const BENCH_CAPS: BenchCapsRow[] = [
  {
    scenario: "Client credentials",
    cells: [
      { from: "25,308", to: "34,181", factor: "1.35×", bound: "server (run 8)" },
      { from: "777", to: "1,593", factor: "2.05×", bound: "server" },
      { from: "577", to: "877", factor: "1.52×", bound: "none ≥ 95%" },
    ],
  },
  {
    scenario: "Token introspection",
    cells: [
      { from: "17,594", to: "28,817", factor: "1.64×", bound: "server (run 8)" },
      { from: "2,849", to: "5,452", factor: "1.91×", bound: "server" },
      { from: "1,118", to: "2,033", factor: "1.82×", bound: "none ≥ 95%" },
    ],
  },
  {
    scenario: "OIDC userinfo — REST",
    cells: [
      { from: "8,365", to: "14,863", factor: "1.78×", bound: "SurrealDB" },
      { from: "6,182", to: "12,658", factor: "2.05×", bound: "server" },
      { from: "1,192", to: "2,235", factor: "1.88×", bound: "PostgreSQL" },
    ],
  },
  {
    scenario: "OIDC userinfo — gRPC",
    cells: [
      { from: "7,704", to: "14,141", factor: "1.84×", bound: "none ≥ 95%" },
      null,
      { from: "247", to: "245", factor: "0.99×", bound: "none — 200 ms floor" },
    ],
  },
  {
    scenario: "JWKS fetch",
    cells: [
      { from: "55,220", to: "49,987", factor: "0.91×", bound: "load generator" },
      { from: "9,700", to: "17,863", factor: "1.84×", bound: "server" },
      { from: "2,696", to: "4,913", factor: "1.82×", bound: "PostgreSQL" },
    ],
  },
  {
    scenario: "Password login",
    cells: [
      { from: "57", to: "109", factor: "1.91×", bound: "none ≥ 95% (server 3.4)" },
      { from: "95", to: "151", factor: "1.59×", bound: "server" },
      null,
    ],
  },
  {
    scenario: "OAuth2 refresh grant",
    cells: [
      { from: "413", to: "756", factor: "1.83×", bound: "SurrealDB" },
      { from: "810", to: "1,614", factor: "1.99×", bound: "server" },
      null,
    ],
  },
  {
    scenario: "Authz check — REST / gRPC",
    cells: [
      { from: "8,266 / 7,769", to: "15,098 / 13,568", factor: "1.83× / 1.75×", bound: "SurrealDB / none" },
      null,
      null,
    ],
  },
  {
    scenario: "Authz batch — REST / gRPC (checks/s)",
    cells: [
      { from: "41,295 / 37,635", to: "71,465 / 60,580", factor: "1.73× / 1.61×", bound: "SurrealDB / none" },
      null,
      null,
    ],
  },
];

/**
 * What 1.4.0 changed, AXIAM at 2/2, p0, median of 3. "1.3.1" is run 6b's
 * control pass (a different VM instance); "caches off" and "shipped" are run 7
 * (`caches=strict` and the default), so caches-off → shipped is a same-host
 * comparison and 1.3.1 → caches-off crosses hosts (competitors moved 1.3–1.9×
 * on the same cells between those instances). "WS engine" is shipped caches on
 * the opt-in WebSocket datastore engine. `†` = run 8 (same VM, harness rate limit
 * raised): run 7 could only bound these two cells from below (≥16,890 / ≥15,967).
 */
export const BENCH_RELEASE: { scenario: string; v131: string; strict: string; shipped: string; ws: string }[] = [
  { scenario: "Client credentials", v131: "1,448", strict: "2,545", shipped: "25,308†", ws: "25,334†" },
  { scenario: "Token introspection", v131: "1,438", strict: "2,458", shipped: "17,594†", ws: "17,610†" },
  { scenario: "OIDC userinfo — REST", v131: "1,320", strict: "4,007", shipped: "8,365", ws: "10,395" },
  { scenario: "OIDC userinfo — gRPC", v131: "2,795", strict: "4,220", shipped: "7,704", ws: "10,755" },
  { scenario: "Authz check — REST", v131: "451", strict: "1,353", shipped: "8,266", ws: "10,142" },
  { scenario: "Authz check — gRPC", v131: "572", strict: "1,633", shipped: "7,769", ws: "10,489" },
  { scenario: "Authz batch — REST (ops/s)", v131: "445", strict: "658", shipped: "8,259", ws: "9,921" },
  { scenario: "OAuth2 refresh grant", v131: "—", strict: "325", shipped: "413", ws: "420" },
  { scenario: "Session refresh", v131: "305", strict: "393", shipped: "420", ws: "431" },
  { scenario: "Password login", v131: "46", strict: "56", shipped: "57", ws: "54" },
];

/**
 * Run 6c (2026-11-23/24) — AXIAM 1.3.1 against a SurrealDB **3.3.5** server
 * (unsupported, benchmark-only), compared at p0-plaintext with run 6b's AXIAM
 * 1.3.1 on 4.0.1 at equal caps. Median of 3. "costs" is how much lower
 * 4.0.1's throughput is than 3.3.5's: 1 − thr(4.0.1)/thr(3.3.5). Kept because
 * it is the only measurement of the SurrealDB 4.0 regression: AXIAM 1.4.0 no
 * longer completes the matrix on a 3.3.5 server (run 7).
 */
export const BENCH_SURREAL: BenchSurrealRow[] = [
  { scenario: "Client credentials", caps2: "1,448 → 1,970 · 1.36× · 26%", caps4: "3,234 → 3,853 · 1.19× · 16%", dbCost: "1.40 → 1.04" },
  { scenario: "Token introspection", caps2: "1,438 → 1,661 · 1.16× · 13%", caps4: "3,272 → 3,609 · 1.10× · 9%", dbCost: "1.41 → 1.23" },
  { scenario: "OIDC userinfo — REST", caps2: "1,320 → 2,081 · 1.58× · 37%", caps4: "2,963 → 4,372 · 1.48× · 32%", dbCost: "1.54 → 0.98" },
  { scenario: "OIDC userinfo — gRPC", caps2: "2,795 → 4,026 · 1.44× · 31%", caps4: "6,369 → 8,743 · 1.37× · 27%", dbCost: "0.73 → 0.51" },
  { scenario: "Session refresh", caps2: "305 → 450 · 1.48× · 32%", caps4: "707 → 771 · 1.09× · 8%", dbCost: "6.62 → 4.49" },
  { scenario: "Authz check — REST", caps2: "451 → 714 · 1.58× · 37%", caps4: "1,007 → 1,593 · 1.58× · 37%", dbCost: "4.48 → 2.84" },
  { scenario: "Authz check — gRPC", caps2: "572 → 914 · 1.60× · 37%", caps4: "1,320 → 1,955 · 1.48× · 32%", dbCost: "3.53 → 2.22" },
  { scenario: "Authz batch — REST", caps2: "445 → 716 · 1.61× · 38%", caps4: "974 → 1,556 · 1.60× · 37%", dbCost: "4.54 → 2.84" },
  { scenario: "Authz batch — gRPC", caps2: "577 → 679 · 1.18× · 15%", caps4: "1,229 → 1,540 · 1.25× · 20%", dbCost: "3.50 → 2.99" },
  { scenario: "Password login", caps2: "46 → 47 · 1.02×", caps4: "93 → 89 · 0.96×", dbCost: "14.8 → 8.1" },
  { scenario: "JWKS fetch (no database)", caps2: "41,523 → 40,430 · 0.97×", caps4: "43,232 → 41,737 · 0.97×", dbCost: "—" },
];

export const GITHUB_URL = "https://github.com/ilpanich/axiam";

/**
 * Line coverage for the server workspace and the admin frontend, reported to
 * Coveralls by `.github/workflows/coverage.yml` on every push to main. Each
 * SDK repository reports its own coverage the same way — see `coverageUrl` on
 * the entries in `SDKS`.
 */
export const COVERALLS_URL =
  "https://coveralls.io/github/ilpanich/axiam?branch=main";
