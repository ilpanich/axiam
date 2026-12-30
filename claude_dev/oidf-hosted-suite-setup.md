# Setting up the certification test plans on www.certification.openid.net

How to create and run AXIAM's six certification plans on the OpenID Foundation's **hosted**
conformance suite, against the `axiam.tech` VM. It is the hands-on companion of
[`axiam-tech-vm-runbook.md`](axiam-tech-vm-runbook.md) §11. Judging the results and submitting
them is unchanged: [`fapi-conformance-runbook.md`](fapi-conformance-runbook.md) and
[`fapi-certification-submission.md`](fapi-certification-submission.md).

**How sure each step is.** Steps marked *(OIDF)* come from the Foundation's OP testing guide,
<https://openid.net/certification/connect_op_testing/>, and its submission page,
<https://openid.net/certification/op_submission/>, read on 2026-12-13. Steps marked
*(check on screen)* come from the suite's API, which `conformance/scripts/` already drives, or
from the local suite's UI. The hosted UI is behind a login and could not be read from here, so
labels there may differ slightly.

---

## 0. What you create

| # | Plan (suite name) | Variant | Template (`conformance/plans/`) | Alias, which is part of the redirect URI |
|---|---|---|---|---|
| 1 | `oidcc-basic-certification-test-plan` | server_metadata `discovery`, client_registration `static_client` | `oidcc-basic-static.json` | `axiam-oidcc-basic` |
| 2 | `fapi2-security-profile-final-test-plan` | fapi_profile `plain_fapi`, client_auth_type `mtls`, sender_constrain `mtls`, openid `openid_connect` | `fapi2-security-profile-final-mtls.json` | `axiam-fapi2-mtls` |
| 3 | same | same as 2 | `fapi2-security-profile-final-self-signed.json` | `axiam-fapi2-self-signed` |
| 4 | same | client_auth_type `private_key_jwt`, sender_constrain `dpop`, the rest as 2 | `fapi2-security-profile-final-private-key-jwt.json` | `axiam-fapi2-private-key-jwt` |
| 5 | `oidcc-rp-initiated-logout-certification-test-plan` | client_registration `static_client`, response_type `code` | `oidcc-rp-initiated-logout.json` | `axiam-oidcc-rp-logout` |
| 6 | `oidcc-backchannel-rp-initiated-logout-certification-test-plan` | same as 5 | `oidcc-backchannel-logout.json` | `axiam-oidcc-backchannel-logout` |

Plans 5 and 6 need an AXIAM release newer than 1.8.0. 1.8.0 signs the browser out without
asking when the `id_token_hint` is missing or invalid, where RP-Initiated Logout 1.0 §2 says it
must ask. **All six plans must run against the same release** to be submitted together.

The Config OP plan (`oidcc-config-certification-test-plan`) is not here because AXIAM fails it:
its one module requires `RS256` in `id_token_signing_alg_values_supported`, and AXIAM signs ID
tokens with EdDSA only, by decision (`basic-op-gap-plan.md` §9).

Give the module-level variants (`fapi_request_method`, `fapi_response_mode`) **no value**: the
plan fixes them for each module, and the suite refuses a plan that sets them (the templates'
own comments explain why).

The alias must be unique on the hosted instance *(OIDF)*. Another user with the same alias
would interfere with your runs. If the UI reports an alias as taken, change it **in the
template's `alias`** and re-register the clients (§3), because the redirect URIs contain it.

## 1. Before you start (once)

1. **The VM passes its own checks.** `./run.sh install` ended without a `✗`, and
   `./run.sh check-ports` is green.
2. **A dedicated tenant exists.** In the console, create a tenant for certification, for example
   `certification`, **in the organization your administrator belongs to**. Note its UUID. The
   registrars switch to it from the administrator's session, and AXIAM never lets a session act
   on another organization's tenant.
3. **Sign in to the hosted suite** at <https://www.certification.openid.net/> with a Google or
   GitLab account *(OIDF)*. Use the account whose name you want on the published logs; it
   cannot be changed afterwards.
4. **An API token, for the scripted path only** *(check on screen)*. The suite's menu has a
   token page. Create a token there, copy it once, and keep it in your password manager. It
   goes into an environment variable when you need it (§4.1), never into a file in the
   repository.

## 2. Settings on your PC

In an AXIAM checkout **at the same release tag** as the VM, create `conformance/suite.local.env`.
The file is gitignored and is never committed:

```bash
cat >> conformance/suite.local.env <<'EOF'
SUITE_BASE_URL=https://www.certification.openid.net
AXIAM_ISSUER=https://id.axiam.tech
AXIAM_ADMIN_BASE_URL=https://id.axiam.tech
AXIAM_MTLS_BASE_URL=https://id.axiam.tech:8443
AXIAM_TENANT_ID=<certification tenant UUID>
AXIAM_ORG_SLUG=<organization slug, the same as AXIAM_ADMIN_ORG_SLUG>
AXIAM_TENANT_SLUG=certification
AXIAM_ADMIN_ORG_SLUG=<organization slug of the super-admin>
AXIAM_ADMIN_USER=<super-admin username>
EOF
```

`AXIAM_ADMIN_BASE_URL` is where the registrars sign in; without it they call the local rig,
`https://localhost:8444`. `SUITE_BASE_URL` is what makes `register-clients.sh` register the hosted suite's redirect
URIs, `https://www.certification.openid.net/test/a/<alias>/callback` *(OIDF)*, in place of the
local suite's.

## 3. Clients, certificates, test user

```bash
just conformance-certs
```

This writes `conformance/certs/`: a test-only CA, a client certificate it issued, and a
self-signed one. Install **only the CA certificate** on the VM, as the client-CA bundle of the
8443 listener, then point discovery at the tenant and open the certification window:

```bash
scp conformance/certs/ca.crt ubuntu@id.axiam.tech:/tmp/client-ca.pem && ssh ubuntu@id.axiam.tech 'sudo install -o 65532 -g 65532 -m 0644 /tmp/client-ca.pem ~/axiam/docker/.secrets/server-tls/client-ca.pem && rm /tmp/client-ca.pem'
```

```bash
infra/axiam-tech-vm/run.sh up --tenant <certification tenant UUID>
```

```bash
infra/axiam-tech-vm/run.sh up --window on
```

Register the clients and the test user against the VM. The scripts sign in as
`AXIAM_ADMIN_USER` and prompt for the password with input hidden; do not export it. If the
organization uses OPAQUE they sign in with it, which needs `cargo` on your PC. With MFA
enabled they also ask for a TOTP code (a passkey alone does not work in a terminal). A code is
accepted once, so wait for a new one before answering the second command:

```bash
just conformance-register
```

```bash
just conformance-register-basic
```

```bash
just conformance-register-logout
```

The second command also creates the test user (through a temporary SCIM user and role named
`conformance-scim-…`, which it deletes again), and turns on `sensitive_scopes_enabled` for the
**whole organization**, which the `address` and `phone` modules need.

Every command must print `[admin] tenant <UUID> (certification)`. If they stop with
`cannot work in tenant`, nothing was registered: check `AXIAM_TENANT_ID` (§2).

Check that each client's `redirect_uris` start with `https://www.certification.openid.net/test/a/`.

## 4. Create and run the plans

### 4.1 Scripted (recommended for the FAPI plans)

The scripts call the suite's own API with your token (P-2, runbook §3.3):

```bash
read -rs SUITE_API_TOKEN && export SUITE_API_TOKEN
```

Most modules wait for a browser sign-in. In a **second terminal**, export the token the same way
and leave the driver running (the first two commands are needed once):

```bash
npm --prefix frontend ci
```

```bash
(cd frontend && npx playwright install chromium)
```

```bash
just conformance-drive
```

Then, in the first terminal, one plan at a time:

```bash
just conformance-run
```

```bash
just conformance-run-basic
```

```bash
just conformance-run-logout
```

The last one runs plans 5 and 6. In the back-channel module AXIAM calls the suite, so the VM
needs outbound HTTPS to `www.certification.openid.net`.

Each command creates the plan on the hosted suite, starts every non-interactive module and
prints the plan id. Open the plan in the hosted UI: it appears under your plans, the page the
`plans.html` link shows. Finish the interactive modules there (§4.3).

The first time, prove reachability before anything else (runbook §11.1). Create plan 2 only,
run its discovery module, then one module that authenticates with the client certificate. It
must pass. If it fails with a TLS or `invalid_client` error, the hosted suite cannot reach 8443
or the VM does not trust `ca.crt`, and running forty more modules will not help.

### 4.2 By hand, in the UI *(OIDF, with the labels to check on screen)*

For each row of §0:

1. Render the plan's configuration on your PC. The output holds client ids, secrets and the
   test client's private keys; it lands in the gitignored `conformance/.run/`:

   ```bash
   conformance/scripts/render-plan.sh conformance/plans/fapi2-security-profile-final-mtls.json conformance/.run/plan-mtls.json
   ```

2. In the suite, choose **Create a new test plan** *(OIDF)*.
3. Choose the plan from the **"Test an OpenID Provider"** section of the menu *(OIDF)*: "OpenID
   Connect Core: Basic Certification Profile Authorization server test" for row 1, "FAPI 2.0
   Security Profile Final" for rows 2–4 *(check the exact wording on screen)*.
4. Set the variant drop-downs to the values in §0. Leave the module-level ones unset.
5. Enter the configuration. The page offers a form; switch it to its **JSON** view *(check on
   screen)* and paste the rendered file **without** its `variant` object, because the
   drop-downs carry that. The `_comment` keys are ignored by the suite, but you may delete
   them.
6. Check that the alias shown matches §0, then create the plan.

### 4.3 Running the modules

- Start the modules from the plan page. Read the **blue box** at the top of each module before
  starting it *(OIDF)*: it says what the module expects you to do.
- An interactive module waits for a browser and shows a URL to visit. Open it in a **clean
  browser profile**, sign in as the conformance user (`register-user.sh` printed its
  organization, tenant and username), and complete the step. The suite records the
  screenshots it asks for; the published logs show this browser.
- `drive-browser.mjs` can drive these visits from your PC (`just conformance-drive`, with
  `SUITE_API_TOKEN` exported). It is the least-tested part against the hosted suite, so watch
  the first module it drives.
- Basic OP has modules that ask you to **upload a screenshot**, for example of an error page
  the OP shows. Take it in the same clean profile.

## 5. What "done" means for certification *(OIDF)*

- Every module of a plan is **FINISHED**. Results may be PASSED, REVIEW, WARNING or SKIPPED,
  but **never FAILED or INTERRUPTED**. Warnings are acceptable.
- Every REVIEW and WARNING has a written judgement in `docs/conformance/REVIEW-JUDGEMENTS.md`
  before anything is published (`fapi-conformance-runbook.md`).
- Record for each plan: the plan id, the suite version from the UI's footer or the results
  page, and the AXIAM image digests (runbook §11.5).

## 6. Publishing and the package *(OIDF)*

1. **Deactivate the certification clients and revoke their keys before publishing** *(OIDF,
   op_submission)*. The published logs contain client credentials and, for the mTLS plans,
   private keys. In the console, disable every `axiam-conformance-…` client, then rotate the
   conformance CA (`just conformance-certs` writes a new one) and close the window:

   ```bash
   infra/axiam-tech-vm/run.sh up --window off
   ```

2. On each plan, use **Publish for certification** *(OIDF)*. Upload the signed
   `OpenID-Certification-of-Conformance.pdf` and choose **Create Certification Package**
   *(OIDF)*. The result is one `.zip` per certification profile.
3. Rename each zip as the Foundation's example does, `<Org>-<Product>-<Profile>-<date>.zip`, and
   submit through <https://openid.net/certification/request> with the fee
   (`fapi-certification-submission.md` §3–§5 for the declaration's exact fields, including
   `www.certification.openid.net` and the suite version in "Conformance Test Suite Software").

## 7. If something goes wrong

| Symptom | Likely cause | Where to look |
|---|---|---|
| Discovery module fails on the issuer | The issuer is not `https://id.axiam.tech`, or the discovery URL has a query string | runbook §10.1; the templates' W9 comments |
| Every mTLS module fails at the token endpoint | 8443 unreachable from the suite, or `client-ca.pem` is not the CA of `conformance/certs/` | `./run.sh check-ports`; §3 |
| `certificate_expired` at PAR or the token endpoint | The client certificates last 30 days | `just conformance-renew-certs`; the CA on the VM stays the same |
| A module stays at `...` for minutes | It waits for a browser and no driver is running | `just conformance-drive`, §4.1 |
| `invalid_redirect_uri` | Clients registered before `SUITE_BASE_URL` was set, or the alias was changed | §2, §3 |
| Login modules answer 429 | The window is closed | `./run.sh up --status` (on the VM) |
| `401` from the suite's API in the scripts | Token expired, or `SUITE_API_TOKEN` not exported | §1 step 4 |
| The plan is refused at creation | A module-level variant was set | §0 |
