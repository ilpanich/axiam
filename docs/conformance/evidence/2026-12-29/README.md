# REVIEW-module screenshot evidence — 2026-12-29

The image each `REVIEW` module uploaded during the maintainer's run of 2026-12-29.
`manifest.json` maps plan, module, log id, condition, image and md5. `REVIEW` is
the verdict of a module that needs a person to judge its screenshot; it is not a
failure.

## What was under test

The AXIAM deployed at `https://id.axiam.tech`, tested by the OpenID Foundation's
hosted suite (`www.certification.openid.net`), version **5.3.6**. The maintainer
drove the browser.

**Not recorded: the AXIAM image digest.** Nothing in the suite's logs or in the
reports names the build. The maintainer has to supply it before a submission can
rest on this run.

## Result

| Plan | Suite plan id | Modules | Passed | Not passing |
|---|---|---:|---:|---|
| `oidcc-basic-static` | `xtCDmAXsbstUl` | 35 | 30 | 4 REVIEW, 1 SKIPPED |
| `fapi2-security-profile-final-mtls` | `JXbEcmkXJN1r0` | 38 | 35 | 2 REVIEW, 1 WARNING |
| `fapi2-security-profile-final-self-signed` | `eP9FqUCKucTfp` | 38 | 35 | 2 REVIEW, 1 WARNING |
| `fapi2-security-profile-final-private-key-jwt` | `SHyaKqOpQRyXo` | 53 | 48 | 2 REVIEW, 1 WARNING, 2 SKIPPED |

164 modules; none ends `FAILED`. The ten `REVIEW` modules and the `WARNING` module
are those of 2026-09-25.

The module counts moved with the suite (`release-v5.2.4` before). Every FAPI plan
gained `ensure-holder-of-key-required-at-non-alias-token-endpoint`. In
`private-key-jwt` the new `ensure-invalid-client-assertions-fail` replaces five
modules: three on the assertion's `aud` and two on its `nbf`. Its log shows each of
their cases sent and answered as required.

### One `mtls` module was run more than once

`incorrect-pkce-code-verifier-rejected` failed twice before it passed. The plan
counts the last run, and so do these reports.

| Log | Outcome | Why |
|---|---|---|
| `i0oWIOlqoySKJhS` | `FAILED` | The sign-in came 125 s after the push; the `request_uri` lives 60 s, and AXIAM answered `invalid_request_uri` |
| `w8XU1bMtpuweUhP` | `FAILED` | The same, 70 s after the push |
| `rghtG96SNQx8XII` | no result | Interrupted |
| `UqnSUew79J513eV` | `PASSED` | Signed in within the 60 s |

Both failures are the browser operator's timing, and the refusal is what RFC 9126
§4 asks for: an expired `request_uri` is invalid. The harness's own report on the maintainer's machine was written
before the re-run and shows 34/38 with the first log.

## Verdict: 10 of 10 match their condition

Each module uploaded one image; five are distinct by md5, and all five were viewed.

| Evidence | Modules | The condition asks for | The screenshot shows | Match |
|---|---|---|---|:-:|
| `824c470291` | `ensure-unsigned-authorization-request-without-using-par-fails` (all three variants) | an error page, `invalid_request` | "this client must use pushed authorization requests (RFC 9126)…", `invalid_request` | ✅ |
| `9d1d47a100` | `oidcc-ensure-registered-redirect-uri`, `oidcc-ensure-request-object-with-redirect-uri` | the redirect URI error page | "redirect_uri not registered", `invalid_request` | ✅ |
| `1230c3b42e` | `oidcc-prompt-login` | a login page **for a second time** | the sign-in page with "Please sign in again to continue." | ✅ |
| `c078bfae98` | `oidcc-max-age-1` | the same | the same page and notice | ✅ |
| `e16247ad00` | `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` (all three variants) | the login page | the sign-in page, without the notice | ✅ |

On the sign-in pages an empty grey bar stands between the two "OR" dividers,
probably the provider buttons still loading. It does not touch what the conditions
ask for.

The wording difference noted on 2026-09-25 is unchanged: the unsigned-request
condition speaks of a missing request object, and AXIAM's page of a missing PAR.

## Skipped modules

| Plan | Module | Log | The suite's reason |
|---|---|---|---|
| `oidcc-basic-static` | `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | `DelQdgA6rjLUE7C` | AXIAM answers `request_not_supported`, "which is permitted behaviour" |
| `…-private-key-jwt` | `ensure-holder-of-key-required-at-non-alias-token-endpoint` | `i33yjUFHSvcBMyA` | Under DPoP the client presents no TLS certificate at the token endpoint |
| `…-private-key-jwt` | `ensure-signed-client-assertion-with-RS256-fails` | `skc1coUowZTQC6H` | The test client's key was ES256, and the module needs an RSA key |

The first two belong to the configuration. The third was the harness's doing. The
suite calls that skip harmless only for a server that does not support PS256, and
AXIAM advertises PS256. `register-clients.sh` now registers the `private_key_jwt`
clients with PS256 keys, so the module should run next time. **It has not run yet**;
that AXIAM refuses an RS256 assertion made with a PS256 key is asserted so far by the
unit tests in `crates/axiam-oauth2/src/jose.rs`.

## How this was produced

The reports were rendered by `report.py` from the hosted plans' module results, and
apart from the re-run above they equal the ones the harness wrote on the
maintainer's machine. The images were taken from the same plans' logs, in the naming
of `export-evidence.py`.
