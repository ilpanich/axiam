# AXIAM gRPC API

**Milestone:** `1.0.0` — first stable release
**Last verified:** 2026-07-06

Low-latency gRPC surface for service-mesh authorization checks, JWT
validation/introspection, and user lookups. Backed by [Tonic](https://github.com/hyperium/tonic)
server-side (`crates/axiam-api-grpc`) and generated client stubs across
every SDK language via [buf](https://buf.build).

This guide references the `.proto` files by path rather than transcribing
them — the `.proto` files are the source of truth; regenerate stubs (below)
rather than hand-editing generated code.

## Services

| Proto file | Service | RPCs |
|---|---|---|
| [`proto/axiam/v1/authorization.proto`](../../proto/axiam/v1/authorization.proto) | `AuthorizationService` | `CheckAccess` (single access check), `BatchCheckAccess` (up to 100 checks in one round-trip; `action` and `scope` at most 256 bytes) |
| [`proto/axiam/v1/token.proto`](../../proto/axiam/v1/token.proto) | `TokenService` | `ValidateToken` (signature, expiry, audience and tenant only: it checks neither the session nor whether the account or client behind the token was disabled or deleted), `IntrospectToken` (RFC 7662-style full claims; inactive once its session is revoked, or the user, service account or client it names may no longer act, or the service account's secret was rotated since, #520, H-026, #1112) |
| [`proto/axiam/v1/user.proto`](../../proto/axiam/v1/user.proto) | `UserService` | `GetUser` (lookup by ID), `ValidateCredentials` (username/email + password check, no token issued) |

All request/response messages are tenant-scoped (`tenant_id` on every
request) — see each `.proto` file for exact field lists and comments.

`UserService` authorizes each call (SA-12, N4): `GetUser` answers a caller
reading its own record and otherwise requires `users:get`, as REST's
`GET /api/v1/users/{user_id}` does. `ValidateCredentials` answers only a
service-account token (`aud = axiam:m2m`, `sub_kind = service_account`)
whose account holds `users:validate_credentials` — a permission no default
role carries — and records every answer as an `auth.credentials_validated`
audit row. Any other caller gets `PERMISSION_DENIED`.

`UserInfoService/GetUserInfo` and `UserService/GetUser` return `email_verified`
beside `email` (from 1.10.0). Where it is `false` or absent, the address may be
no more than what the account's holder entered: do not recognise a person by it.

`GetUser`, like REST's `GET /api/v1/users/{user_id}`, is a read of the account,
not a release of OIDC claims: both return `email` whatever scopes the token
carries. The `email` scope governs the ID token, UserInfo and
`GetUserInfo`. A client that must not reach them is given a token for a resource
([resource indicators](resource-indicators.md)), which both refuse.

## Server

The gRPC server is started by `axiam-server` alongside the REST/AMQP
listeners (`crates/axiam-api-grpc::start_grpc_server`, wired in
`crates/axiam-server/src/main.rs`). It binds to `127.0.0.1:50051` by
default (`GrpcConfig`, `crates/axiam-api-grpc/src/config.rs`) — loopback
only unless explicitly reconfigured behind mTLS or an internal network.
Configure via the `AXIAM__GRPC__*` env vars (see
[`docs/deployment/README.md`](../deployment/README.md) for the full
deployment env-var reference).

Rate limiting is **per method family**, not server-wide:
`AXIAM__GRPC__GRPC_AUTHZ_PER_SEC` sizes `AuthorizationService`,
`AXIAM__GRPC__GRPC_IDENTITY_PER_SEC` sizes `UserInfoService` +
`TokenService`, `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` sizes `UserService` and
`ReactorAdminService`, and gRPC reflection/health share a fixed,
deliberately generous 100/s bucket.
All three knobs are per second per client IP. Leaving
`GRPC_IDENTITY_PER_SEC` unset derives it as 5x the authz ceiling; leaving
`GRPC_ADMIN_PER_SEC` unset gives a flat 10/s in **every** posture, because
`UserService/ValidateCredentials` is an Argon2id verification and its
ceiling is a CPU guard rather than a read ceiling (SEC-079).
See [Sizing your rate limits § 3.1](../deployment/rate-limit-sizing.md).

## Consuming the API

Client stubs are pre-generated and committed per SDK; you do not need to
run codegen yourself to consume the API from a supported SDK language.
Each SDK lives in its own repository (`ilpanich/axiam-<lang>-sdk`), vendors a
copy of `proto/` from here, and owns its codegen step — `buf generate` for
Rust/TypeScript/Go, and language-specific tooling for Python (grpc_tools),
Java (protobuf-maven-plugin) and C#/PHP (protoc); see each SDK's `buf.gen.yaml`
or build file.
The [`sdk-buf-gates.yml`](../../.github/workflows/sdk-buf-gates.yml) CI job
runs `buf lint` + `buf breaking` against `proto/` on every change, so the
`.proto` contracts are guarded against accidental breaking changes at the
source.

- **Rust:** `axiam-sdk`'s `grpc` feature exposes `AuthzGrpcClient` (see
  the [Rust SDK](https://github.com/ilpanich/axiam-rust-sdk)) — a shared,
  lazily-connected `tonic::Channel` client for `check_access`/`batch_check`.
- **Other languages:** each SDK's own README documents its gRPC client
  surface; all share the same `.proto` contract above.

If you are integrating from a language without a published AXIAM SDK,
generate your own stubs directly from the `.proto` files with `buf generate`
(or `protoc` + your language's gRPC plugin) — the files are
self-contained (proto3, no external imports beyond well-known types).
