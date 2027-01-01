# Third-party notices

AXIAM's own source code is licensed under the [Apache License 2.0](LICENSE).

The server, the admin console and their container images also contain software of other
authors, each under its own licence. This file names the components whose licence is not a
permissive one, and says where the list of all others is.

## Where the complete list is

`THIRD_PARTY_LICENSES.txt` lists every other component with its version, licence and licence
text. It is written when a release artifact is built, from the locked dependencies of that
artifact, by [`scripts/gen-third-party-licenses.py`](scripts/gen-third-party-licenses.py).

| Artifact | Where the notices are |
| --- | --- |
| Server image | `/usr/share/licenses/axiam-server/` |
| Console image | `/usr/share/licenses/axiam-frontend/` |
| `axiam-server-<arch>-linux.tar.gz` | beside the binary |

To write it from a checkout:

```bash
cargo fetch --locked
scripts/gen-third-party-licenses.py --cargo Cargo.toml:axiam-server -o THIRD_PARTY_LICENSES.txt
```

## Server: components under other than permissive licences

The server binary is built from these crates, unmodified, as published on
[crates.io](https://crates.io). The source of a crate is at
`https://crates.io/crates/<name>/<version>`; the version is in `Cargo.lock` and in
`THIRD_PARTY_LICENSES.txt`.

| Component | Licence | Source repository |
| --- | --- | --- |
| `surrealdb` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-cbor` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-cnf` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-collections` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-common` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-engine-api` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-iam` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-parse-common` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-rpc` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-types` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `surrealdb-types-derive` | BUSL-1.1 | <https://github.com/surrealdb/surrealdb> |
| `crypto-glue` | MPL-2.0 | <https://github.com/kanidm/crypto-glue> |
| `webauthn-attestation-ca` | MPL-2.0 | <https://github.com/kanidm/webauthn-rs> |
| `webauthn-rs` | MPL-2.0 | <https://github.com/kanidm/webauthn-rs> |
| `webauthn-rs-core` | MPL-2.0 | <https://github.com/kanidm/webauthn-rs> |
| `webauthn-rs-proto` | MPL-2.0 | <https://github.com/kanidm/webauthn-rs> |

### Business Source License 1.1 (SurrealDB)

The full text, with its parameters, is in
[`licenses/BUSL-1.1-SurrealDB.txt`](licenses/BUSL-1.1-SurrealDB.txt), copied from the crates.
The parameters are:

- **Licensor:** SurrealDB Ltd.
- **Licensed Work:** SurrealDB 4.0. The Licensed Work is (c) 2026 SurrealDB Limited.
- **Additional Use Grant:** "You may make use of the Licensed Work, provided that you may not
  use the Licensed Work as a Database Service. 'Database Service' means any product, service,
  platform, or commercial offering in which the Licensed Work is used to provide database
  functionality to third parties, other than your direct employees or contractors working on
  your behalf, that enables third parties to create, manage, or control schemas or tables."
- **Change Date:** 2030-11-03. The licence applies to each version separately, and changes on
  the Change Date or on the fourth anniversary of that version's first public distribution,
  whichever comes first.
- **Change License:** Apache License, Version 2.0.

The SurrealDB database server is a program of its own. AXIAM's artifacts do not contain it;
the Compose files and Kubernetes manifests refer to the vendor's image.

### Mozilla Public License 2.0

The full text is in [`licenses/MPL-2.0.txt`](licenses/MPL-2.0.txt).

## Server: Swagger UI

The binary serves [Swagger UI](https://github.com/swagger-api/swagger-ui) 5.32.6, Apache-2.0,
Copyright 2020-2021 SmartBear Software Inc. Its notices are in
[`licenses/swagger-ui-5.32.6.txt`](licenses/swagger-ui-5.32.6.txt).

## Admin console

The packages bundled into the console, and the crates of its WebAssembly module, are all
under permissive licences. The console image lists them in `THIRD_PARTY_LICENSES.txt`.

## Operating-system packages in the images

The images contain separate programs and shared libraries of their base images and
distributions.

- **Server image:** [distroless](https://github.com/GoogleContainerTools/distroless)
  `cc-debian12`, with shared libraries of Debian 12 for SAML and TLS. The copyright and licence
  of each package is in `/usr/share/doc/<package>/copyright`, the texts of the common licences
  in `/usr/share/common-licenses/`. They include the GNU C library (LGPL-2.1-or-later),
  `libgcc`, `libstdc++` and `libgomp` (GPL-3.0-or-later WITH GCC-exception-3.1), `libltdl`
  (LGPL-2.0-or-later), `netbase` (GPL-2.0-only) and the CA certificates (MPL-2.0, scripts
  GPL-2.0-or-later). The source is at <https://sources.debian.org> and, for every version
  published, at <https://snapshot.debian.org>.
- **Console image:** [nginx-unprivileged](https://github.com/nginx/docker-nginx-unprivileged) on
  Alpine Linux. `apk list -I` in the image prints each package with its version and licence.
  They include BusyBox and `apk-tools` (GPL-2.0-only), `gettext-envsubst` (GPL-3.0-or-later AND
  LGPL-2.1-or-later AND MIT) and the CA certificates (MPL-2.0 AND MIT). The texts of the GNU
  licences are in `/usr/share/common-licenses/`, nginx's in `/usr/share/licenses/nginx/`. The
  source of each package is named by its build recipe at
  <https://gitlab.alpinelinux.org/alpine/aports> and by nginx's at
  <https://github.com/nginx/pkg-oss>.

The label `org.opencontainers.image.licenses` of each image names all these licences. Parts in
the public domain have no SPDX identifier and are not in it.
