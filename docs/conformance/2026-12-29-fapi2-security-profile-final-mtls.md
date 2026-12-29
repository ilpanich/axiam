# fapi2-security-profile-final-test-plan

- **Plan id**: `JXbEcmkXJN1r0`
- **Modules**: 38
- **Passed**: 35/38

**3 module(s) did not pass.** A submission built on this run would be a submission with 3 open question(s).

> `incorrect-pkce-code-verifier-rejected` failed twice, because the sign-in came after
> the 60-second `request_uri` had expired, and passed when re-run. The plan and this
> report count the last run; the earlier logs are listed in the
> [evidence README](evidence/2026-12-29/README.md#one-mtls-module-was-run-more-than-once).

## Verdict summary

| Verdict | Count | What it means |
|---|---:|---|
| `WARNING` | 1 | a non-fatal deviation; permitted, but worth understanding before submitting |
| `REVIEW` | 2 | the suite cannot decide automatically — a human must read the log and judge |
| `PASSED` | 35 | the module's assertions all held |

## Modules that did not pass

| Module | Verdict | Suite log |
|---|---|---|
| `fapi2-security-profile-final-test-claims-parameter-identity-claims` | `WARNING` | `1siiBZdX4sEspym` |
| `fapi2-security-profile-final-ensure-unsigned-authorization-request-without-using-par-fails` | `REVIEW` | `zrjCDdgJfBkKNF6` |
| `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` | `REVIEW` | `gzqnRFOmdmQpMwJ` |

Open a suite log with `<SUITE_BASE_URL>/log-detail.html?log=<id>`. See [`claude_dev/fapi-conformance-runbook.md`](../../claude_dev/fapi-conformance-runbook.md) for how to read one and how to re-run a single module.

<details><summary>Modules that passed</summary>

- `fapi2-security-profile-final-discovery-end-point-verification`
- `fapi2-security-profile-final-happy-flow`
- `fapi2-security-profile-final-user-rejects-authentication`
- `fapi2-security-profile-final-ensure-authorization-request-without-state-success`
- `fapi2-security-profile-final-ensure-authorization-request-without-nonce-success`
- `fapi2-security-profile-final-ensure-authorization-request-with-64-char-nonce-success`
- `fapi2-security-profile-final-ensure-other-scope-order-succeeds`
- `fapi2-security-profile-final-access-token-type-header-case-sensitivity`
- `fapi2-security-profile-final-ensure-different-nonce-inside-and-outside-request-object`
- `fapi2-security-profile-final-ensure-different-state-inside-and-outside-request-object`
- `fapi2-security-profile-final-ensure-authorization-request-with-long-nonce`
- `fapi2-security-profile-final-ensure-authorization-request-with-long-state`
- `fapi2-security-profile-final-state-only-outside-request-object-not-used`
- `fapi2-security-profile-final-ensure-request-object-without-redirect-uri-fails`
- `fapi2-security-profile-final-plain-fapi-tolerate-unregistered-redirect-uri`
- `fapi2-security-profile-final-ensure-redirect-uri-in-authorization-request`
- `fapi2-security-profile-final-ensure-response-type-code-idtoken-fails`
- `fapi2-security-profile-final-ensure-response-type-token-fails`
- `fapi2-security-profile-final-ensure-client-id-in-token-endpoint`
- `fapi2-security-profile-final-ensure-holder-of-key-required`
- `fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint`
- `fapi2-security-profile-final-ensure-authorization-code-is-bound-to-client`
- `fapi2-security-profile-final-attempt-reuse-authorization-code-after-one-second`
- `fapi2-security-profile-final-ensure-token-endpoint-fails-with-expired-auth-code`
- `fapi2-security-profile-final-refresh-token`
- `fapi2-security-profile-final-par-attempt-reuse-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`
- `fapi2-security-profile-final-par-authorization-request-containing-request_uri-form-param`
- `fapi2-security-profile-final-par-attempt-invalid-http-method`
- `fapi2-security-profile-final-par-ensure-pkce-required`
- `fapi2-security-profile-final-ensure-pkce-code-verifier-required`
- `fapi2-security-profile-final-incorrect-pkce-code-verifier-rejected`
- `fapi2-security-profile-final-par-plain-pkce-rejected`
- `fapi2-security-profile-final-par-without-duplicate-parameters`

</details>
