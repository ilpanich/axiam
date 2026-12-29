# Threat Modeling & Security

> **Website section source.** This document is written to become a new, dedicated
> **Security** section on the AXIAM website (a top-level nav entry alongside Docs,
> SDKs and Benchmarks). It is public-facing: it explains how AXIAM is designed to
> be secure, what it defends against, and where responsibility passes to whoever
> deploys it. The internal, code-level evidence lives in
> [`security-analysis-2026-08-02.md`](security-analysis-2026-08-02.md), the
> [`threat-model-stride.md`](threat-model-stride.md) STRIDE model, and the
> [`security-audit.md`](security-audit.md) compliance index — this page is the
> readable summary those documents hang from.
>
> ---
>
> ## Handoff — this document and the website section
>
> **Tables refreshed 2026-12-28 (model 2.50.0).** The coverage tables, the open
> risk register and the rows of the other tables were checked against the model
> and the code. The long sections under *How AXIAM defends each layer* were not
> re-derived, apart from the lines on audit signing, export encryption, webhook
> signatures and audit deletion.
>
> **Model 2.51.0 (2026-12-29).** T-19, T-103 and T-111 are open again: the model
> and several public texts described audit signing that AXIAM does not do.
> Nothing signs entries automatically, no signature is stored or verified, and
> nothing reports unsigned entries. The counts and the register below follow the
> model, and the website's Security section carries the corrected lines.
> Automatic signing is planned (ilpanich/axiam#1142).
>
> **Status: source current as of 2026-11-08 (the `1.3.0` tag, model 2.46.0 —
> the post-1.2.0 follow-ups and the website pass recorded below, on top of the
> `1.2.0` release branch's model 2.45.0 — the social-login gap plan's four waves and its reconciliation, on top of
> the `1.1.2` release's model (2.44.0, 2026-10-23: the waves and the reconciliation pass), on top of the
> `1.1.1` release's model (2.43.0, 2026-10-19: the waves and the reconciliation pass recorded below),
> on top of the 1.1.0 release's six waves (model 2.42.0, 2026-10-16), among them
> the Live profile of the RADIUS recipe (formerly D4), and the 1.0.1 release's four waves
> and its RADIUS recipe (model 2.41.0, 2026-10-14), Phase 23, the competitor-gap
> closure of `1.0.0-beta18`, the contract 1.58 SDK fan-out, and the 1.0.0
> release wave's fixes, both halves).** The Phase 23 paragraphs below record the waves;
> this plan
> ([`phase23-closeout-threat-model-and-docs-plan-2026-10-09.md`](phase23-closeout-threat-model-and-docs-plan-2026-10-09.md))
> records the close-out. The website's Security section mirrors this text and
> carries the same stamp; the 2026-09-25 pass before it brought the source to
> the Phase 21 MCP wave of `1.0.0-beta16` and the Phase 22 dogfooding wave of
> `1.0.0-beta17`
> ([`website-security-beta17-update-plan.md`](website-security-beta17-update-plan.md)).
>
> **The 1.0.0 release wave (model 2.39.0 — T-447, T-469, T-102 and T-470 closed; T-470, T-471, T-472, T-473 and T-474 enter; T-289, T-275, T-160, T-118, T-300, T-239, T-39, T-55, T-67, T-69 and T-474 amended. Written at 2.38.0 for the wave's security half; 2.39.0 merges it with the durability and operations half below, which closed T-108 and T-117 and amended T-414, T-444, T-445, T-416, T-112, T-129, T-406, T-431, T-446 and T-447).** The W5 F4 review
> had closed T-447 for CIBA and reported the device grant, where it was true
> since B2: `/api/v1/device/verify` and `/decide` admitted an access token AXIAM
> minted for an OAuth2 client, so a relying party holding one of its user's
> tokens could approve, in the user's name, a device authorization it started
> itself. Both routes now refuse such a token with `403`, by the check the CIBA
> approval routes call, so every approval surface takes a console sign-in only
> (#549); the test redeems an authorization-code token and fails to read,
> approve or refuse a device grant with it, while the user's console sign-in
> approves it. The same wave closes **T-469** (#564), and T-30's residual with
> it: the temporary-lockout branch of the password login now runs the equalising
> dummy verify under the same hash permit before it refuses — still before the
> directory is contacted, and never against the account's own hash — and gRPC
> `ValidateCredentials` runs it on every refusal, so with no permit to be had a
> locked account answers the `503` an unknown name answers, and every gRPC
> refusal the `UNAVAILABLE` a wrong password answers. It closes **T-102** too
> (#565): every issuing CA whose key AXIAM holds publishes a signed RFC 5280
> certificate revocation list at the unauthenticated, rate-limited
> `GET /pki/v1/{org_id}/ca/{ca_id}/crl` — `nextUpdate` a configured interval
> ahead, a CRL number, the CA's key identifier, an entry for every revoked and
> unexpired leaf and subordinate CA it signed, caching headers to `nextUpdate` —
> and every certificate AXIAM signs from then on names that list in a CRL
> distribution point; OAuth2 `tls_client_auth` and `self_signed_tls_client_auth`
> look the presented certificate up by fingerprint, as device sign-in does, and
> refuse one AXIAM issued and revoked. The tests parse the list, verify it under
> the CA's key for an Ed25519 and an RSA-4096 CA, check `nextUpdate`, the limiter
> and the distribution point, and refuse a revoked leaf at the token endpoint
> that the same endpoint accepted before the revocation. By decision D-6 the
> listeners' TLS handshakes still consult no list and there is no OCSP
> responder; both are `1.0.x` and stand in T-102 as residuals. The pass enters
> **T-470**, Open: a CA whose key Vault's PKI engine holds publishes no list
> AXIAM can sign, and AXIAM's revocations did not reach Vault's own — closed
> later in the wave, below. It amends
> **T-289** and **T-275** (#517): neither an administrator's client deletion
> nor the unused-client sweep revoked anything, so a `managed_by: cimd` client
> — whose `client_id` is its metadata URL, written back by its next request —
> came back with every refresh token, authorization code and pushed request
> issued before its row went. All three removal paths now revoke them through
> one function (refresh tokens marked revoked, codes and pushed requests
> deleted), the administrator's and the sweep's before the row goes; the tests
> delete or sweep a CIMD client, let it re-materialise, and are refused the
> pre-delete refresh token and code. It enters **T-471**, Mitigated (#518): token exchange took any valid
> same-tenant access token as the `actor_token` and wrote its `sub` into `act`,
> so a client holding somebody else's token — an MCP server holds its callers'
> by design — could attribute a delegation to that party. The actor token must
> now have been issued to the exchanging client (its `client_id` claim, or the
> `sub` of its client-credentials token); the tests accept the client's own
> tokens and refuse another client's, a console sign-in and a service account's
> with `invalid_request`. `may_act` stays `1.0.x`. It amends **T-160**
> (#519): the AXIAM session refresh applied the password login's
> email-verification grace, so a federated account — pending for life — had
> its session refused a day after it was provisioned; the refresh now asks
> `account_may_act`, which refuses a locked, inactive, anonymized or deleted
> account and never a pending one, and the test refreshes a pending account
> created two days earlier. It enters **T-472**, Mitigated (#523): deleting a
> tenant removed its row and little else, so the tenant's users, sessions,
> OAuth2 clients and refresh tokens, its credentials for other systems, its
> roles, groups, consents and audit entries stayed in the datastore — GDPR
> Art. 17 defeated for every data subject of the tenant — and its last session
> kept refreshing. Per decision D-4 the deletion now tombstones the tenant
> (it leaves every read, sign-in, token issuance and refresh at once) and
> revokes its sessions and refresh tokens in the request; the cleanup job's
> `tenant_purge` sweep then removes every tenant-scoped table's rows in the
> order the user erasure uses, the tenant's exported audit trail included,
> and the tenant row last, keeping the system-log `tenants.deleted` record
> and adding `tenants.purged`. A schema-scan test fails when a tenant-scoped
> table is missing from the purge; the slug stays claimed until the purge;
> and the sweep also purges, at start-up and daily, the rows earlier
> deletions left behind, their audit entries excepted. The test deletes a
> populated tenant, is refused its last session's refresh at once, runs the
> purge and finds every tenant-scoped table empty for it and another tenant
> untouched. It amends **T-118**, whose text said the tenant's audit entries
> went with it: they did not, and now the purge removes them. It enters
> **T-473**, Mitigated (#529, P23W3-11): the email provider an organization or
> tenant administrator configures — an SMTP host and port, or an HTTP
> provider's `api_url` — was dialled as written, outside every outbound address
> policy, so a saved configuration, or one press of the delivery self-test,
> made AXIAM connect to loopback, the metadata service or the pod network and
> send an SMTP greeting or a `POST` carrying the API key there: T-300's class,
> for email. The SMTP host is now held to the directory's connector address
> guard — moved to `axiam_pki::address` so both share one implementation,
> which amends **T-300** — resolved once, the connection pinned to the vetted
> address with the configured host as the TLS name, private ranges admitted
> only inside `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`; an `api_url` goes
> through `guarded_fetch_no_redirect`; both are checked when a configuration is
> saved, at either scope, and at every send; a host name's refusal and an
> unreachable provider each get one generic answer; and the test routes carry
> a limiter of their own. The tests refuse each class at save and at send with
> nothing dialled, admit a private relay inside the allow-list, and send to a
> name that answers a public address at the save and loopback at the send
> without reaching the loopback listener. It amends **T-239** (#520,
> P23W1-11): a `claims` parameter asking for `id_token.sub` with a value was
> dropped on every lane, where OIDC Core §5.5.1 forbids a token for any other
> user. The honour lane now answers it as it answers a mismatched
> `id_token_hint` — sign in again, then `login_required`, and at once under
> `prompt=none` — and a `fapi2` client, which that lane never serves, is
> refused it with `invalid_request`; the tests cover both lanes and the
> ignore-lane twin. It amends **T-39** (#520, P23W1-12): introspection
> reported a suspended user's refresh token active although the refresh grant
> refused it, and UserInfo answered the user's access token until `exp`. Both
> — over REST and gRPC — now ask `account_may_act` on every call, one indexed
> read: a locked, inactive, anonymized, deleted or removed account's token is
> `active: false` at introspection and `401` (`UNAUTHENTICATED`) at UserInfo,
> a pending account is answered, and the tests suspend an account behind live
> tokens and reactivate it. It amends **T-55** and **T-289** again (#520,
> P23W1-13): a registration narrowed by an RFC 7592 `PUT` or an
> administrator's update left every refresh token issued earlier with the
> wider scope list, copied forward at each rotation; the refresh grant now
> keeps only the scopes the client is still registered for and rotates to
> that set, and the test narrows a live grant, refreshes twice and finds the
> narrowing permanent. It amends **T-69** and **T-67** (#531, P23W3-08,
> D-3): the SAML SP verifier accepted `rsa-sha1` signatures and handed a
> DTD-bearing response to both its parsers, where the IdP's own request
> receiver refused both. The verifier now takes the receiver's SHA-2 list, with
> a per-federation `allow_sha1_signatures` escape hatch — off by default,
> audited when turned on — and refuses a markup declaration, or a document that
> is not plainly UTF-8, before parsing; the tests refuse a valid SHA-1-signed
> response by default and accept it with the flag, and refuse each declaration
> in front of a valid response and of a document no parser would read. It enters
> **T-474**, Low and Mitigated (#530, P23W3-07): the SAML SP read an IdP's
> sign-in URL from a metadata document it never signature-checked, and fetched
> it again at every SP-initiated sign-in, so whoever could serve the metadata
> URL chose where users were sent with their `AuthnRequest`, and every sign-in
> waited on the metadata host. A configuration may now name the certificate
> the IdP signs its metadata with; the document must then carry one SHA-2
> signature, on its `EntityDescriptor` root (D-23's placement rule), and is
> read only through it. Parsed metadata is cached per configuration, within
> `validUntil` and `cacheDuration` under a 24-hour cap, invalidated by any edit,
> and a refetch that moves the sign-in host writes an audit row. The tests read
> a signed document, refuse an unsigned one, an altered one, one signed by
> another key or with SHA-1 and every misplaced signature, sign in twice on one
> fetch, and find the moved host in the audit log; a later item amends it so
> that an update clearing the metadata certificate, or replacing it with
> another, writes an audit row too
> (`federation.metadata_signing_cert_cleared` / `…_changed`), as turning SHA-1
> on does. It closes **T-470**:
> revoking a leaf of a CA whose key Vault's PKI engine holds now also revokes
> it in Vault (`pki/revoke` by serial, through the token issuance uses), so
> Vault's own list — the one the relying parties of such a CA read — names it.
> AXIAM's revocation is written first and stands whatever Vault answers; a
> refusal or an unreachable Vault is audited
> (`certificate.vault_revocation_pending`) and retried by the cleanup job's
> `vault_revocation` sweep, which also forwards the revocations no request
> made (a directory deprovisioning revokes in bulk), until Vault accepts and
> the row records it (schema v94). The tests revoke against a stand-in Vault
> and find the serial there, leave a refused revocation standing and pending,
> forward it with the sweep once Vault accepts, forward one the repository
> alone wrote, and find the audit row the route writes. AXIAM's CRL route still
> answers `404` for such a CA; the PKI guide says where Vault publishes the
> list. A `vault_pki` tenant signing CA's own revocation is not forwarded to
> its parent's list in Vault, which the entry records as a residual. This half
> alone left **474 threats, 434 mitigated / 19 open**; merged with the
> durability and operations half below (T-108 and T-117 closed), model 2.39.0
> is **474 threats, 436 mitigated / 17 open / 21 not applicable**.
>
> **The wave's F4 review (model 2.39.0 — T-475 enters, Mitigated; T-102, T-472 and T-263 amended).** The
> review of the first half
> ([`security-review-release-1.0.0-w1-2026-10-10.md`](security-review-release-1.0.0-w1-2026-10-10.md))
> found that the two halves of the wave met badly at one point (R1W1-01):
> deleting a tenant revoked none of its certificates or signing CAs, and the
> tenant purge deleted their rows — so a leaf revoked before the deletion
> dropped off its organization CA's new revocation list once the tenant was
> purged, and the tenant's live certificates stayed valid outside AXIAM until
> they expired. The deletion now revokes every unexpired certificate and signing
> CA of the tenant (a `vault_pki` leaf forwarded to Vault, a CA's key released),
> and the purge keeps each revoked, unexpired row — without its metadata or a
> CA's key — until it expires, the one exemption the purge-completeness test
> allows, with its reason. The test deletes and purges a tenant and finds its
> leaf revoked beforehand, its live leaf, a leaf under its signing CA, the CA
> itself and a leaf issued during the deletion on the organization CA's list
> throughout, another tenant's leaf untouched, and an expired entry gone.
> The same review found an older hole on the path #565 had just changed
> (R1W1-02), entered as **T-475**, High, Mitigated: the deployment's one mTLS
> listener trusts every organization's flagged anchors at once, any
> organization administrator can flag a CA whose key they hold, and OAuth2
> `tls_client_auth` asked only that a certificate chained to *some* anchor and
> carried the client's registered DN — so one organization could take another's
> client's tokens. The listener now reports the chain it verified, as
> fingerprints, and `tls_client_auth` accepts a certificate AXIAM issued only in
> the client's own tenant, and any other only when its chain ends at a CA the
> client's organization holds and passes through no CA another organization or
> tenant holds; `self_signed_tls_client_auth` is unchanged. An anchor an
> operator placed in a bundle by hand must now be imported into each
> organization whose clients use it. The tests mint the victim's DN under
> another organization's CA and under a sibling tenant, and are refused; the
> same under the client's own CA authenticates. The model is **475 threats,
> 437 mitigated / 17 open / 21 not applicable**.
>
> **The 1.0.0 release pass (model 2.40.0 — no status changes; T-102, T-108,
> T-118, T-470, T-472 and T-474 corrected).** One pass over the entries the
> wave closed or entered, against the tests their text names (every one exists)
> and against the two F4 reviews' verdicts on the model's text. Six entries said
> more than the code does, and each now records a correction rather than a new
> sentence in place: until the purge a tombstoned tenant's OAuth2 client still
> authenticates — issuance refuses, but a CIBA request, an introspection and a
> PAR row are answered (T-472, #601); the purge deletes audit rows written after
> the export the deletion required (T-472, T-118, #602); the Vault revocation
> sweep re-reads the same oldest hundred rows, so revocations Vault refuses for
> good can hold later ones off its list (T-470, #603); a byte-order mark skips
> the "plainly UTF-8" check on federation metadata (T-474, #605); the CRL route
> is signed per replica and read per request (T-102, #607 … #609); and the GDPR
> request records dead-letter synchronously on the request path, in lines that
> carry no time (T-108, #594, #595). Each is a Low or Informational finding
> filed for `1.0.x`; none reopens its entry. The pass also corrects two counts
> this document carried a revision behind the model — Spoofing 105 and High 197
> since T-475 entered — and the ASVS row of the compliance table (106 controls,
> V2.1.7 Pass since F-03 was fixed). The model is **475 threats, 437 mitigated /
> 17 open / 21 not applicable**; the ten open at High or Critical are T-148 and
> T-306 (Critical) and T-18, T-94, T-124, T-133, T-135, T-146, T-180 and T-216
> (High), none of them a defect awaiting a fix in AXIAM's code.
>
> **The 1.0.1 release (model 2.41.0 — T-476 enters, Mitigated).** The Vault
> clients put the operator's token in an `X-Vault-Token` header, and reqwest
> strips only the standard credential headers on a cross-host redirect, so a
> Vault address that answered `3xx` would have been followed, token included
> (#611). All four clients (the startup secret provider's bootstrap and
> private-CA clients, the Vault KV CA key store and the Vault PKI client) now
> refuse redirects, and a `3xx` is an error naming the host. Entered as
> **T-476**, Medium, Mitigated, with a wiremock test per client in which the
> second host sees no request. The running total was then **476 threats, 438
> mitigated / 17 open / 21 not applicable** (W2's T-477 not yet counted);
> Information disclosure is 113 and Medium 200.
>
> **The 1.0.1 release (model 2.41.0 — T-102 amended, 2026-10-12).** The CRL
> route's availability correction no longer holds (#607): each CA's list is
> re-signed under a lock of its own, so a slow custodian or a saturated crypto
> gate holds up only that CA's changed list and never a cached answer; whether
> a list changed is read from fingerprints and revocation dates, the
> certificates only to sign; and a re-sign waits at most five seconds for a
> crypto permit, then answers `503`. A fake Vault that answers only when the
> test says so holds one CA's re-sign inside its key read while another CA's
> cached list and a third CA's first list are served. No status changes.
>
> **The 1.0.1 release (model 2.41.0 — T-102 amended again and T-472
> corrected, 2026-10-12).** The CRL route's consistency correction no longer
> holds either (#608). A list's `thisUpdate` and CRL number are derived from
> the newest revocation on it and a refresh epoch (half the `nextUpdate`
> interval, aligned to the Unix epoch), and both CA key types sign
> deterministically, so every replica signs the same state to the same bytes
> and `ETag`, and a relying party behind a balancer revalidates to `304`. The
> number still grows with every change: an expired entry now stays until a
> list issued after its expiry has named it (RFC 5280 §3.3) and leaves only at
> an epoch boundary, and the tenant purge keeps a revoked row eight days past
> its `notAfter` so it cannot take a listed entry off mid-epoch (T-472's
> retention, corrected). `Cache-Control: max-age` runs to the next scheduled
> re-sign, at most half the interval, not to `nextUpdate`. Two services over
> one store produce identical lists for an Ed25519 and an RSA-4096 CA. No
> status changes.
>
> **The 1.0.1 release (model 2.41.0 — T-470 amended, 2026-10-12).** The Vault
> revocation sweep's retry correction no longer holds (#603). A refusal backs a
> row off (schema v95: attempts, a sanitised reason, a next-attempt date; one
> minute, doubling, to six hours), so a serial Vault refuses for good leaves the
> front of the queue and no longer keeps later revocations off Vault's list.
> A replica claims a row by a conditional write of its next-attempt date before
> it asks Vault, so replicas sweeping at once make one call per due row between
> them. A row refused twelve times no longer fails the `vault_revocation` job;
> the separate job `vault_revocation_failing` in `/health/jobs` counts such
> rows. The tests show a refused serial asked for once while a later one is
> forwarded, two replicas making one call, and exactly one of eight concurrent
> claims winning. No status changes.
>
> **The 1.0.1 release (model 2.41.0 — T-470 amended again, 2026-10-12).** A
> revoked tenant signing CA now reaches its parent's list in Vault (#612): the
> entry's last residual no longer holds. Revoking a CA whose parent's key Vault's
> PKI engine holds releases the CA's own issuer and key, then revokes the CA's
> serial on the mount the parent signed it from (the root's), twice at most
> within ten seconds; a refusal is audited as
> `ca_certificate.vault_revocation_pending` and retried by the
> `vault_revocation` sweep from the CA's row (schema v96: `vault_revoked_at`
> and the leaves' three backoff columns on `ca_certificate`), with the same
> backoff, claim and failing threshold. The tests show the serial reaching the
> root mount after the issuer's deletion, a refused forward retried from the row
> alone, one of eight concurrent claims winning, and the refusal audited by the
> REST route. No status changes.
>
> **The 1.0.1 release (model 2.41.0 — T-472 amended, 2026-10-12).** One replica
> purges a deleted tenant (#610). The cleanup job runs on every replica, so two
> replicas purging one tombstoned tenant at once wrote two `tenants.purged`
> records, or the second found the tenant row gone and marked `tenant_purge`
> failed. A replica now claims the tenant first, by a conditional write of
> `tenant.purge_claimed_at` (schema v97) under a one-hour lease, and the others
> skip it; a lapsed claim is taken over and a failed purge releases its own. A
> purge that overlaps another after a lease ran out repeats idempotent steps,
> and only the one whose final delete removes the tenant row records the purge;
> the other's "already purged" is success. The tests show two replicas' sweeps
> run at once over one store writing one record with both `Ok`, and one of eight
> concurrent claims winning. The `vault_revocation` sweep's half of the issue was
> closed by its own claim (#603). No status changes.
>
> **The 1.0.1 release (model 2.41.0 — T-336 and T-187 amended, 2026-10-12).** A
> `User` certificate now names the account it was issued for (#533): schema v98
> adds `certificate.user_id`, which both issuance routes store from an optional
> field — only for a `User` certificate, only naming a live account of the
> tenant, and only agreeing with any `metadata.user_id` — and every read
> returns. Revoking an account's certificates matches the binding first and
> falls back to the 1.0.0 convention (`metadata.user_id`, or a common name equal
> to the username or email) only for a row with no binding, so another
> account's certificate with the same common name is left alone; rows from
> before v98 are not backfilled. Directory linking (T-336) uses it, and so now
> do an administrator's deletion and the Art. 17 purge, which before revoked no
> certificate (T-187); each revocation is dated, so it is on the issuer's list,
> and the Vault sweep forwards it under a `vault_pki` CA. The rows are kept,
> revoked; what they still hold about the person (the certificate's subject, the
> free-form metadata) is a recorded residual of T-187. No status changes.
>
> **The 1.0.1 W1 security review (model 2.41.0 — T-336 and T-187 corrected,
> 2026-10-13, R101W1-01).** The paragraph above left the 1.0.0 convention's
> common-name match unbounded, and with deletion and the self-service Art. 17
> erasure now running it, the over-matching it accepted was in new hands:
> usernames and emails are unique only case-sensitively, so erasing `Alice`
> revoked `alice`'s unbound certificate, and an account created after a
> certificate could be named after its common name and revoke it by erasing
> itself. The name match now reaches only an unbound certificate created at or
> after the account, and only a name no other account of the tenant holds,
> ignoring case, in any status; the binding and the `metadata.user_id` match are
> unchanged, and directory linking — which marks an account that already
> exists — takes the same bounds. An unbound certificate outside them stays
> active and is revoked by id. No status changes.
>
> **The 1.0.1 release wave, W2 (T-477 enters, Mitigated; T-69 corrected).** The
> wave's F4 review
> ([`security-review-release-1.0.1-w2-2026-10-13.md`](security-review-release-1.0.1-w2-2026-10-13.md),
> R101W2-01) found that nothing restricted the transforms or the
> canonicalisation a received XML signature names, and that the linked xmlsec —
> XSLT compiled in — evaluates them before it checks the signature value: an
> unauthenticated sender chose how much CPU AXIAM spent at the SAML assertion
> consumer, the SAML IdP's SSO and SLO receiver and the IdP-metadata check, the
> first two on the async workers. Entered as **T-477**, High, Mitigated: every
> signature may now name only `enveloped-signature` and the c14n family without
> comments, checked before xmlsec at all three, and all three verify on the
> blocking pool under the crypto semaphore. T-69's residual, which named the gap
> without its consequence, carries a dated correction. The running total was
> then **476 threats, 438 mitigated / 17 open / 21 not applicable** (the W1 half
> of the wave enters its own entry; the copies were reconciled once, at the end
> of the release, below). The same review's R101W2-04 found that W2.5's rule for **T-112**, "every
> credential-bearing outbound request uses `guarded_fetch_no_redirect`", was not
> yet true: OIDC back-channel logout POSTed its logout token — a signed JWT
> naming the user's session — to a `backchannel_logout_uri` that was never
> validated at registration, with a plain client that did no address check and
> followed redirects. It was the remaining exception and is now closed: delivery
> uses the one-hop guard (a `3xx` is a failed attempt), and registration refuses
> a URI that is not a public `https` URL (a **behaviour change**; rows written
> under 1.0.0 are not rewritten, and the guard refuses them at send time). T-112
> carries a second dated correction; no entry is added, so the counts above do
> not move.
>
> **The 1.0.1 release wave, W6 (model 2.41.0 — T-449, T-454, T-456 and T-459
> move from Not applicable to Mitigated, 2026-10-13).** Option B of the RADIUS
> spike ships as a recipe (#563, D3): `docs/pki/freeradius.md`, a compose file
> that references the upstream FreeRADIUS image by digest, and an `eapol_test`
> end-to-end (`radius_e2e.rs`, job `radius-e2e.yml`). FreeRADIUS, not AXIAM,
> terminates RADIUS and EAP-TLS, and its configuration closes four of the
> entries the declined native front end was written for, each with that
> end-to-end as its test: **T-449** (`require_message_authenticator = yes`; a
> request without the attribute is discarded), **T-456** (EAP-TLS only, TLS 1.3
> only; a TLS 1.2 supplicant and EAP-MD5 are refused), **T-459** (the tenant
> signing CA is the only trust anchor; another tenant's and another
> organization's devices are refused) and **T-454** (the recipe references an
> upstream image and vendors nothing). The elements they sit on, AXIAM's own
> listener and EAP state machine, are not built, so each entry's text keeps the
> requirement on a native build beside the recipe's control. The other seventeen
> stayed Not applicable at this point (two of them are Open since the
> reconciliation below) and each now says why: they are about code AXIAM would have
> to write, about a FreeRADIUS control the recipe does not test, or (T-462) about
> the revocation lag the guide states. **T-449** carries a dated correction from
> W6.1's re-read of RFC 2865 §5.33: `Proxy-State` is returned unmodified, not
> refused. T-453's correction (the duplicate cache's key) waited for the
> reconciliation below, and is in the entry. The running total was then **476
> threats, 442 mitigated / 17 open / 17 not applicable** on the basis of the
> copies above (`Axiam.json` itself also counted T-477 and read 443 / 17 / 17
> of 477; the copies were reconciled once, at the end of the release, below).
>
> **The W6 F4 review's fixes (2026-10-13; T-461 amended, T-459 corrected).** The wave's review
> ([`security-review-release-1.0.1-w6-2026-10-13.md`](security-review-release-1.0.1-w6-2026-10-13.md),
> R101W6-02) found that the recipe's placement table — the third of its
> pillars, "a valid certificate is not enough" — was keyed on the certificate's
> subject, written into FreeRADIUS's `files` entry unescaped. AXIAM accepts
> `DEFAULT` as a subject, and `rlm_files` matches a `DEFAULT` entry for every
> key, so one bound certificate named `DEFAULT` placed every certificate the
> tenant signing CA had issued, unbound ones included. The guide and the shipped
> `check-eap-tls` now key the table on `TLS-Client-Cert-Serial`, which AXIAM
> assigns and which is hex, and the end-to-end binds a certificate named
> `DEFAULT` and asserts that an unbound one stays refused. **T-461** carries the
> dated amendment and stays Not applicable; no count moves. The same review's
> R101W6-01 found that **T-459**'s test did not run the case the entry names:
> the end-to-end issued a fresh organization CA for every signing CA, so the
> "other tenant of the same organization" device chained to a different root,
> and it sent only its leaf. Both of the organization's signing CAs are now
> issued under one organization CA, and the other tenant's device is refused
> presenting its leaf, its signing CA and its whole chain up to that shared
> root, while the tenant's own device with its whole chain is admitted. T-459
> carries a dated correction and stays Mitigated; no count moves.
>
> **The 1.0.1 combined F4 review (2026-10-14; T-415 amended, T-445
> corrected).** The review of the merged release branch
> ([`security-review-release-1.0.1-2026-10-14.md`](security-review-release-1.0.1-2026-10-14.md),
> R101-01) found that the W4 fix which stopped a SCIM reconciliation at its
> first refused enqueue — so that its refusal rows no longer flooded the audit
> queue — had turned a deferral into a loss: a run offered the target's users
> first and its links last, so in the minimal profile a target larger than the
> 1 024-message queue stopped at the same user every night, and the retry of a
> refused erasure `DELETE`, the deprovisioning of accounts that left and the
> repairs found by reading the downstream were never offered. A reconciliation
> now waits for room instead of being refused (it runs off every request path,
> and leaves a quarter of the queue to live changes), offers the links —
> pending erasures first — before the users, and stops only at a closed queue,
> its deadline or a stop request, one step at a time; a stop ends the wait
> within a poll. **T-415** carries the dated amendment and **T-445** a dated
> correction of its earlier amendment; no status or count moves.
>
> **The 1.0.1 release, W2 (model 2.41.0 — T-67, T-69, T-112 and T-474 amended;
> no status change).** The federation wave's amendments besides T-477, above. A
> byte-order mark in front of a received document skipped the “plainly UTF-8”
> check while libxml2 honoured the declaration after it (R1W1-07, #605); every
> received SAML document is now parsed with the receiver's options (no recovery,
> no network access, UTF-8 whatever the declaration says), and one leading
> byte-order mark is stripped, not refused, because Microsoft Entra ID serves
> its metadata with one (R101W2-02, which overruled the first version of the
> fix) — T-67, T-69, T-474. Two defects found while fixing the High finding are
> dated corrections of the same entries: the libxml-rs option the receiver's
> parser set under the name “no default DTD” asked libxml to load an external
> DTD subset (unreachable, since every `<!DOCTYPE` is refused on the bytes
> first; now off), and the encoding name it passed reached libxml2 through freed
> memory (a libxml-rs 0.3.3 use-after-free, T-477), so a parse sometimes failed
> or read another encoding — no name is passed now. The SHA-1 escape hatch
> admitted every algorithm xmlsec can verify, not SHA-1 alone (R1W1-08, #606;
> T-69). The credential-bearing federation calls — the OIDC and OAuth2 token
> exchanges, the userinfo call and the GitHub verified-email call — go through
> the no-redirect guard, so an IdP's `3xx` can no longer carry a client secret,
> an authorization code or an access token to another host (#591; the first
> correction of T-112, whose second is above). Replacing or clearing a SAML
> assertion certificate is audited (#611), and the SAML sign-in request route
> and its four sibling federation flow routes carry the browser-endpoint
> limiter, each in a bucket of its own (#614) — both on T-474.
>
> **The 1.0.1 release, W3 (model 2.41.0 — T-39, T-55, T-102, T-118, T-163,
> T-275, T-289, T-422, T-424, T-472 and T-475 amended; no status change).**
> Eleven commits, none a new entry. The OAuth2 device grant (RFC 8628) was the
> one grant that redeemed an approval without asking the account again: it now
> applies the predicate CIBA uses before it mints, so a user suspended, locked
> out or deleted after approving is refused `invalid_grant` and nothing is
> minted (#604; T-39, T-163). A tombstoned tenant's OAuth2 clients authenticate
> nowhere — client authentication reads the tenant, and a tenant that is not
> found answers `invalid_client` (#601; T-472) — and the tenant purge deletes
> only the audit rows the export holds, copies nothing, and with no export time
> deletes none (#602, D-5; T-472, T-118). Deleting a client voids its device
> grants and CIBA requests (#610 (d); T-289, T-275), and a scope withdrawn from
> a tenant's `dcr_allowed_scopes` is a ceiling applied wherever a `dcr` or
> `cimd` client's scopes are read, not a write that waits for the client's next
> `PUT` (#613; T-289, T-55). A client may make at most three `bc-authorize`
> calls for one hint in any ten minutes, counted before the hint is resolved, so
> the refusal says nothing about whom a hint names (#599; T-424, T-422), and the
> pending list keeps its per-user limiter when the shared counter is off
> (R101W3-04; T-424). `tls_client_auth` is refused for a revoked leaf, and for a
> leaf of another tenant's or organization's CA, at the real `/oauth2/token`
> route through a real TLS handshake (#610 (b); T-102, T-475).
>
> **The 1.0.1 release, W4 (model 2.41.0 — T-108, T-406, T-444 and T-445 amended;
> no status change).** A dead-lettered audit line carries when the event
> happened and why (`occurred_at` and `reason`), and the GDPR records'
> dead-letter write moved off the request worker, owner-only and synced; the
> same pass corrected 2.40.0's account of two writers interleaving on a line,
> which never happened (#594, #595; T-108). The SSF stream `PUT` carries the
> version the form read (#590; T-406, above). Every stop has a budget whose sum
> is checked when the server is built: a `SIGTERM` stop is 20 + 5 + 2 + 5 + 5 =
> 37 s under a 38 s backstop and the shipped 40 s grace, and a lost lease's stop
> is 5 + 2 + 1 + 3 + 2 = 13 s inside the lease's 15 s, with the REST listener
> cut 5 s in (#598; T-444). A refused in-process enqueue no longer writes its
> audit row on the producer's path (#596), and request rows keep a quarter of
> the audit channel against a bulk producer (R101W4-01, R101W4-06; T-445, and
> T-415 above).
>
> **The 1.0.1 release, reconciliation (model 2.41.0, 2026-10-14).** The model is
> **477 threats, 443 mitigated / 19 open / 15 not applicable**. The running
> totals in the paragraphs above, each a revision behind the JSON as they said,
> are replaced by figures derived once from `Axiam.json` and stated in the five
> copies (the JSON, the STRIDE model, this document, and the website's generated
> model and its Security page). The pass changes two statuses and records what
> it found as corrections, dated in the entries' own text. **T-450** and
> **T-462** move from Not applicable to Open (R101W6-09, the W6 F4 review): the
> model defines Not applicable as “nothing is exposed”, and the shipped
> FreeRADIUS recipe exposes an adopter to both — on plain UDP, the only
> transport its end-to-end exercises, the EAP-TLS keys travel under MD5
> obfuscation (RadSec is the operator's choice, documented and not exercised),
> and a revoked device is admitted until FreeRADIUS has read the new list
> (`ca_path_reload_interval`, 300 s at the smallest) and a connected session
> until `Session-Timeout`, with no way to end it. Neither is a defect in AXIAM's
> own request path; their own text for a native build already said they stay
> Open. **T-453** records RFC 5080 §2.2.2's duplicate key (source address,
> source port, Identifier and receiving socket; a differing Request
> Authenticator purges the entry; a failing `Message-Authenticator` must not
> touch the cache) (R101W6-10). **T-472** and **T-444** record that the
> tenant-to-organization cache also serves W3.4's scope policy (R101-05 (a)),
> and that a cut cleanup join can delay a tenant purge by the length of its
> one-hour lease or lose the purge's record, so a cut can leave three states,
> not two (R101-03, #655; R101-05 (c)). **T-102** records that the distribution
> point written into a certificate is now the URL as validated, not as trimmed,
> and that a base URL with userinfo is refused (R1W1-11, #609), which the 2.40.0
> correction had left standing. **T-476** first said it was entered at 2.40.0,
> the release branch's model before this bump. The four Mitigated RADIUS entries
> and the two Open ones sit on elements that are the native front end's; each
> now says so in its out-of-scope reason and names the operator-run recipe that
> stands in for it, and the diagram's title says the native listener is not
> built. Open at High or Critical are now eleven: T-148 and T-306 (Critical),
> T-18, T-94, T-124, T-133, T-135, T-146, T-180, T-216 and T-450 (High), none of
> them a defect awaiting a fix in AXIAM's code.
>
> **The 1.1.0 release, W1 (model 2.42.0 — T-102, T-187, T-336, T-461, T-470,
> T-472 and T-476 amended; no status change; 2026-10-14).** A list's
> `thisUpdate` is clamped inside its refresh epoch and no entry is dated after
> it, so a datastore clock ahead of the signing replica no longer lowers the
> next epoch's CRL number; what remains is an interval change, which can step
> the number back once and is safe while the new interval is at most twice the
> old (#615; T-102, and the PKI guide's rule). Each CA's re-sign is one shared
> flight that a caller's hang-up no longer cancels (#616; T-102). The Vault
> revocation sweep re-releases a revoked CA's own issuer when Vault refuses its
> forward because it is still an issuer, and Vault's error text is sanitised
> before it reaches an audit row or a log (#617, #619; T-470). An erased
> account's certificates lose their `metadata`, and a new
> `certificate_retention` sweep deletes certificate rows eight days past
> `notAfter`; the retention's legal basis is restated as Art. 6(1)(f) and Art.
> 32, not Art. 17(3)(b) (#618; T-187). The startup secret provider's bootstrap
> client comes from one public no-redirect builder, shared with the private-CA
> client (#620; T-476). An orphaned tenant id's purge claims a marker row, so
> replicas whose scans coincide record it once, and both issuance routes re-read
> the account after the create and revoke when it is gone (#622; T-472, T-336).
> Serials are 20 random octets, unique per issuer, and a certificate's subject
> is validated on the local and the Vault paths alike (#653, #649, R110W1-02;
> T-461).
>
> **The 1.1.0 release, W2 (model 2.42.0 — T-102, T-474 and T-477 amended;
> 2026-10-15).** Every SAML verification waits for the crypto gate at most
> `hash_acquire_timeout_secs`: past it the ACS answers as for a bad signature
> and the identity provider's receivers `503` with `Retry-After`, with no state
> written (#654; T-477, T-102, T-474). The five federation flow routes have
> buckets of their own, keyed on the verified principal, with a per-address
> backstop kept outermost (#632, #633, R110W2-01; T-474), and the identity
> provider's self-checks parse with the receiver's options (#634).
>
> **The 1.1.0 release, W3 (model 2.42.0 — T-118, T-289, T-422, T-424 and T-472
> amended; 2026-10-15).** The device grant authenticates a confidential client
> at both endpoints by the path every other grant uses, refuses a foreign
> `client_id` before it counts a poll, and binds its tokens for DPoP and mTLS
> clients (#635; T-289); an administrator's `PUT` can no longer give a `dcr` or
> `cimd` client a scope beyond the tenant's ceiling (#636, a `422`; T-289); a
> tenant purge's audit bound is the receipt's own datastore timestamp, and the
> AMQP ingestion refuses every `tenants.*` and `gdpr.*` action (#637; T-118,
> T-472); the export is bounded by the datastore's clock (#640; T-118); the
> per-hint `bc-authorize` cap is a setting, counts no refused call and holds
> across replicas (#638, #639; T-424, T-422); a tombstoned tenant's device
> grants go at the tombstone and its service account authenticates nowhere
> (#641; T-472); the public-client token bucket keys on the limiter's client
> address, not the transport peer (R110W3-01; T-289); and a boot warning counts
> the confidential clients that hold the device grant (#675; T-289).
>
> **The 1.1.0 release, W4 (model 2.42.0 — T-108 and T-444 amended;
> 2026-10-15).** A tenant purge, an orphan purge and an account's erasure each
> run as a unit the cleanup task's abort does not reach, with a point of no
> return they never cross once the stop is requested, and a tenant purge's claim
> is released at every exit but success, so a cut purge resumes at the next
> start (#655, #624; T-444). The lease release is a 1 s step of the stop's
> budget — `SIGTERM` is now 38 s under a 39 s backstop and the shipped 40 s
> grace — and the cleanup task is told to stop when the REST listener returns,
> and at the loss itself after a lost lease (#628; T-444). The audit DLQ event
> is emitted before the dead-letter file is written (#625; T-108).
>
> **The 1.1.0 release, W5 (model 2.42.0 — T-454 and T-462 amended;
> 2026-10-15).** The recipe's revocation fetch ships as
> `docker/radius/fetch-crl.sh`: it installs a list only when `openssl crl
> -verify` prints exactly `verify OK`, its CRL number is not lower than the
> installed one's and the server answered `200`, stores one entity-tag bound to
> the installed file, holds a lock for the whole run, and runs `curl -q` with a
> pinned scheme and no redirect (#643, R110W5-01 … -03; T-462). The guide adds
> any shared cache's `max-age` to the revocation lag and says how `ca.pem` is
> replaced (#645, #644; T-462), the NAS's half of Blast-RADIUS (#646), and the
> VLAN attributes' tags as FreeRADIUS 3.2.8 puts them on the wire (#652).
> T-454's tests are `scripts/check-radius-vendors-nothing.py` and `cargo-deny`'s
> licence list, not the end-to-end (#648, #650, R110W5-04).
>
> **The 1.1.0 release, W6 (model 2.42.0 — RADIUS D4, #563: T-457, T-461, T-463,
> T-464 and T-468 move from Not applicable to Mitigated; T-478 … T-487 enter;
> T-459 and T-462 amended; 2026-10-15 and 2026-10-16).** The operator's
> FreeRADIUS now asks AXIAM where a device goes, once per EAP-TLS authentication
> (`POST /api/v1/network/decide`), over mutual TLS that ends at AXIAM, as a
> certificate-bound service account; a tenant describes its network as segments
> of a reserved `/network` resource subtree with typed reply profiles, through a
> management API whose every write passes one gate (H1 … H6, uncached,
> deny-override in force). The decision has one negative answer, writes one
> audit row, takes a closed body that carries no MAC address or user name, and
> checks the caller's tenant itself (T-468, T-457, T-463, T-464, T-459); the
> reply is rendered from the closed `axiam-radius-reply/1` dictionary and
> clamped to the tenant's cap (T-461, T-485), and the recipe sets each attribute
> itself rather than copying the answer (T-487). The write surface enters as
> T-478 … T-480 and T-485, Mitigated with their tests; T-482 (a writer placing
> itself) entered Open and was closed by the W6 F4 review's fix (R110W6-01);
> T-481, T-483 and T-484, three Low residuals of the gate, were kept Open by
> that review (#701 … #703); T-486 (AXIAM's availability is the network's) is
> Open, the operator's to carry. T-462 gains its D4 column: a revoked
> certificate or a disabled account is refused at the next authentication, and a
> connected session still lasts until `Session-Timeout`, so it stays Open (plan
> §12 Q9).
>
> **The 1.1.0 release, reconciliation (model 2.42.0, 2026-10-16).** The model is
> **487 threats, 454 mitigated / 23 open / 10 not applicable** (Critical 43 with
> 2 open; High 201, 9 open, 6 not applicable; Medium 204, 8 and 3; Low 39, 4 and
> 1), derived once from `Axiam.json` and stated in the five copies. No status
> changes in this pass; it records what it found as corrections, dated in the
> entries' own text. **T-444** said an orphaned id's purge had no point of no
> return; since W1's marker sits inside W4's purge it has one, the marker's
> removal, and one given up leaves the marker to the tombstoned-tenant sweep.
> **T-472** no longer says #655 is unfixed, and its "recorded once" is qualified
> by the 1.1.0 combined review's R110-04 (#714): a cut before the orphan unit
> holds its guard can, for a stale scan, write a second `tenants.purged`.
> **T-462**'s "the recipe does not call AXIAM per authentication" is the D3
> profile's. **T-212** gains the other direction of its rule, and **T-486** what
> it means for D4 (R110-01, #711): with no appending proxy in front of AXIAM's
> one listener, every per-address limiter keys on a caller-written
> `X-Forwarded-For`, so the listener FreeRADIUS reaches is exposed to the
> FreeRADIUS servers alone. **T-481**'s segment, profile and cap transactions
> re-check the row, not the writer's rights (R110-05 (d), #715); **T-478**'s
> administrative `Service-Type` is a `403` naming `network:grant_admin`, not a
> `400` (R110W6-02, #700); **T-483** and **T-484** record the W6 review's
> decision. The recipe guide is back in step with the entries: the W5 merge had
> kept its 1.0.1 text, and this pass restores the fetch script, the `ca.pem`
> rules, the NAS's half of Blast-RADIUS and the tagged placement table. Open at
> High or Critical are still eleven, none of them a defect awaiting a fix in
> AXIAM's code; open in AXIAM's own request path are the three Low residuals of
> the network write gate.
>
> **Post-quantum key exchange on AXIAM's own TLS endpoints (2026-12-06; released in
> `1.5.0`; contract 1.70).** The native REST listener and the gRPC listener
> (device mTLS included) and the outbound AMQP, LDAP, SMTP and HTTP clients moved
> from rustls' `ring` provider to `aws-lc-rs`, through one constructor
> (`axiam_core::tls::crypto_provider`, feature `tls`) that also becomes the
> process default at startup. Key exchange is `X25519MLKEM768`, X25519, P-256,
> P-384, in that order; the hybrid group protects recorded sessions against later
> decryption ("harvest now, decrypt later") unless both ML-KEM-768 and X25519 are
> broken. **What changed and what did not, precisely:** rustls servers select the
> first group *in the client's order* that they support, so the listeners make the
> hybrid group available and the client decides; a client without ML-KEM
> negotiates X25519 or P-256/P-384 as before, and nothing requires the hybrid
> group (no "require post-quantum" option was added). The shipped frontend
> nginx (OpenSSL 3.5.x, Alpine 3.24) pins `proxy_ssl_conf_command Groups
> X25519MLKEM768:X25519:prime256v1` towards the server, so the
> frontend-to-server hop of `just prod-up-security` is post-quantum; verified
> against an upstream accepting only X25519MLKEM768, with a negative control
> (nginx limited to X25519) that fails the handshake. Outbound, AXIAM offers it
> first and takes what the peer supports; an LDAP directory on TLS 1.2 stays
> classical. Signatures are unchanged: certificates, `CertificateVerify`, the
> Ed25519 JWTs and the PKI stay classical, and the signature algorithms accepted
> from device certificates were pinned to the set `ring` accepted (aws-lc-rs would
> otherwise add ECDSA P-521 and ML-DSA-44/65/87 to mTLS) — superseded the same
> day by the ECDSA P-384/P-521 entry below, which admits P-521 and keeps ML-DSA
> out. The server's *own* leaf key is now loaded by
> aws-lc-rs, which also loads a P-521 key that `ring` refused — an operator
> choice, not a client-reachable change. `ring` remains linked for non-TLS
> crypto (the Apple ES256 signer in `axiam-federation`,
> `axiam-auth`'s test authenticator) and as reqwest 0.12's fallback
> when no process default is installed, which `axiam-server` never leaves the
> case. Contract 1.70 (`sdks/CONTRACT.md` §6.2) has the eleven SDKs offer the
> hybrid group first wherever their runtime can, because without a client that
> asks, the server's support is unused. No threat id is added or changed by this
> entry; the STRIDE model's T-entries for TLS remain accurate (they never
> claimed post-quantum key exchange).
>
> **ECDSA P-384 and P-521 keys; P-521 accepted in TLS (2026-12-06; released in
> `1.5.0`; contract 1.71).** `KeyAlgorithm` gains `EcdsaP384` and
> `EcdsaP521` for CAs (generated, intermediate, imported) and leaves (generated,
> CSR-signed); CAs sign with SHA-384 and SHA-512, EC leaves are
> `digitalSignature`-only, and Vault custody maps them to `ec`/384 and `ec`/521.
> The motive is browser reach: tested against Chrome for Testing 158, an Ed25519
> TLS leaf and a P-521 TLS leaf both fail the handshake and NSS 3.98 cannot
> import an Ed25519 root, so before this change no AXIAM CA could issue a server
> certificate a browser accepts except under RSA. P-384 leaves and P-384 or P-521
> roots (installed locally) load. P-256 is not added: the Chrome Root Program
> refuses P-256 CA keys from Chrome 164 (2027-03-15); a P-256 import or CSR is a
> `400` naming P-384. Attack surface widened, deliberately: (1) every TLS
> endpoint's accepted signature set is now aws-lc-rs' minus ML-DSA, i.e. the
> earlier `ring` set plus ECDSA P-521 (SHA-256/384/512) and SHA-512 over
> P-256/P-384 — pre-authentication parsing of P-521 public keys and signatures
> in aws-lc, a FIPS-validated implementation, for keys AXIAM itself now issues;
> (2) the CSR path verifies EC self-signatures with aws-lc directly
> (`ca::verify_ec_csr_signature`), because x509-parser 0.18 verifies neither
> P-521 nor SHA-512 over P-384 — any other signature algorithm on an EC key is
> refused, and a tampered P-521 CSR is refused in a test; (3) rcgen moves from
> `ring` to its `aws_lc_rs` backend workspace-wide (ring has no P-521 signer),
> so every X.509 key AXIAM generates or loads now goes through aws-lc. ML-DSA
> stays out of both sets until its certificate profile and TLS code points are
> final and AXIAM can issue it: accepting a signature AXIAM cannot produce would
> widen the parser surface for no key AXIAM manages, and signatures are not what
> harvest-now-decrypt-later threatens. Schema v122 widens the two
> `key_algorithm` assertions with `OVERWRITE`, the first non-additive migration
> since 1.1.0 (#729), so the migration gap refusal applies to it. Contract 1.71
> (§34.15) makes `KeyAlgorithm` an open enumeration in every SDK, so a P-384
> certificate does not fail a list in an SDK built before it. No threat id is
> added; T-entries for certificate issuance remain accurate.
>
> **The 2026-12-16 audit remediation (model 2.48.0, 2026-12-21).** The model is
> **555 threats, 524 mitigated / 21 open / 10 not applicable** (Critical 43, High
> 215, Medium 238, Low 59), derived from `Axiam.json` by `npm run gen:threat-model`.
> 26 entries enter Mitigated, **T-530 … T-555**, one per confirmed finding C2–C6
> and per server lead that reproduced, plus the round's out-of-plan security items:
> organization CA visibility, a deleted tenant's credentials, the Go login glue's
> browser binding and `return_to`, RFC 7592 and CIBA, own-account step-up, the
> email-change notice and lock report, enforced MFA on a linked account's local
> sign-in, variant spellings of a locked name, reset timing, one answer for every
> refused account status, organization delete, the three account-deletion paths,
> the organization-wide audit scrub, account linking bound to the caller, the
> uma-ticket `claim_token`, an RPT as a REST credential, the exchange subject's
> liveness, DPoP `jti` on the UMA PAT and SSF receiver, reactor gates on every
> OAuth2 grant, a moved federation endpoint, the trust-anchor reload, the CSR
> extension allow-list and SCIM request bounds. **T-204** (C1) and **T-178** (N5)
> are amended. No status of an existing entry changes. Each entry names its fix,
> the test that failed on the unfixed code, and its residual; the record per task
> is the `EXECUTED` block in
> [`security-audit-2026-12-16-fix-plan.md`](security-audit-2026-12-16-fix-plan.md),
> and the residuals carried forward are in
> [`security-next-round-plan.md`](security-next-round-plan.md). As at 2.47.0, the
> section bodies of this document were **not** brought up in the same pass; the
> coverage tables below still state an earlier model, and the website's generated
> counts are the current ones.
>
> **The audit's release-pipeline and SDK leads (model 2.49.0, 2026-12-21).** The
> model is **562 threats, 530 mitigated / 22 open / 10 not applicable** (Critical
> 43, High 217, Medium 243, Low 59). Seven entries enter, **T-556 … T-562**: the
> tag-on-main gate fooled by a tag named `origin/main` (N9), the server's release
> signing identity (N8), the C and Swift guards' CSRF double-submit check (N20,
> N21), the PHP DPoP verifier's algorithm choice (N6), the PHP AMQP consumer's
> plaintext connection (N22) and the OPAQUE bindings' native-library loading in
> eight SDKs (N26, N27). Six are Mitigated; **T-557 is Open** until the maintainer
> confirms the hosted settings its binding depends on (a protected `production`
> environment with the write token in it, and a `v*` tag ruleset). **T-148** is
> amended for N10 and N11 and stays Open.
>
> **The hardening round after the 2026-12-16 audit (model 2.50.0, 2026-12-27).** The model is
> **578 threats, 546 mitigated / 22 open / 10 not applicable** (Critical 43, High 217, Medium
> 258, Low 60). 16 entries enter Mitigated, **T-563 … T-578**: the super-administrator of any
> organization creates further organizations (T-563); strangers lock out a person who has no
> password by guessing one (T-564); an account under a failed-login lockout is signed in
> through a provider or an exchange (T-565); the offer to link a provider during a sign-in
> joins the wrong person's account (T-566); a person without a password changes the ways in to
> an account on the strength of a session alone, or never can (T-567); somebody whose company
> removed them at its provider keeps a way in that they linked themselves (T-568); a connected
> system changes somebody's address without anybody hearing of it (T-569); the password pepper
> cannot be replaced after it leaks (T-570); one account's sign-ins or refreshes hold every
> place a reactor has (T-571); a client that registered itself gets a user's data without the
> user being asked (T-572); a spent proof is forgotten before it expires, or a replayed code
> revokes somebody else's tokens (T-573); a certificate names an organization, a group or a
> system account its holder does not belong to (T-574); an imported CA brings along others
> that nobody sees, or blocks the trust anchors of everybody (T-575); personal data survives
> an erasure, or its purpose, in rows no job looks at (T-576); a directory account is bound to
> an attribute its owner can write (T-577); access is reported as removed and remains (T-578).
> 25 entries are amended and no status changes; T-84 is corrected, because the check it
> described did not exist. The record per task is in
> [`security-next-round-plan.md`](security-next-round-plan.md). The section bodies and
> coverage tables below were **not** brought up in the same pass; the website's generated
> counts are the current ones.
>
> **Website pass at `1.4.1` (2026-12-05; model 2.47.0).** The website's Security
> section (`website/src/security.ts`) was brought up to `main` at `1.4.1` (version
> prepared, untagged at the time of the pass) and its stamp moved. What the pass
> covered: every change of `1.3.0` to `1.4.1` that touches a claim on the page —
> the 2026-11-14 audit's fixes as `CHANGELOG.md` [1.4.0] *Security* and model
> 2.47.0 record them (T-496 … T-529: typed access tokens, tenant suspension,
> the organization-level guards on the system audit partition, the organization
> baseline and the tenant audit export, the gRPC `UserService` permissions,
> sealed internal queues and signed AMQP authorization responses, the SSRF
> proxy bypass and metadata addresses, the mandatory SAML audience, PKCE
> downgrade, PAR ownership and session-aware introspection, the client-minted
> token at `/oauth2/authorize`, device login for an inactive account, OPAQUE and
> credential-version retirement on a password change, the MFA enrolment and
> lockout fixes, the production-parameter dummy hash, audit redaction, the
> manifest hardening and contracts 1.68 and 1.69); the session-validation and
> decision caches turning on by default at 5 s and the new record caches, which
> made the page's "off by default" sentence false; and the `rsa` 0.10 and
> `cookie` 0.18 dependency fixes of #903. Each was checked against the CHANGELOG,
> `claude_dev/threat-model-stride.md` and, for defaults, the code
> (`AuthConfig::require_access_token_typ`, `AuthzConfig::decision_cache_enabled`,
> `DEFAULT_RECORD_CACHE_TTL_SECS`, `internal_queues.require_signature`,
> `production_params()`). Claims those releases did not touch were not
> re-derived. The section bodies of *this* document were **not** brought up in
> the same pass, so for 1.4.0 the website is ahead of them; the counts are
> regenerated from `Axiam.json` and unchanged by the pass (**529 threats, 498
> mitigated / 21 open / 10 not applicable**).
>
> **Website pass at `1.3.0` (2026-11-08; model 2.46.0, unchanged since 1.2.1).** The
> section bodies below and the website's Security section were brought up to the
> `1.3.0` tag. What the pass covered: every change of `1.2.0` to `1.3.0` that
> touches a claim in those sections — the native sign-in grant (T-489 … T-492), the
> provider hint and `default_idp` (T-493, T-494), a refused refresh-token replay
> revoking its session (T-37, T-254), logout revoking the session's refresh tokens
> and reaching the grants of earlier console refreshes through the lineage key
> (T-249), the code-replay and MFA-reset revocations, `client_id` and the exchange
> marker on exchanged tokens (T-471), the browser binding against login CSRF
> (T-495), re-authentication forwarded upstream (T-493), and the release gate that
> held back `1.1.3` to `1.2.2` on the image scan — each added and checked against
> the code and the CHANGELOG; and the rest of the sections, read for statements
> those releases made stale (two were: the refresh-replay sentence in *Tokens*, and
> the model version in *Coverage by area*). Claims those releases did not touch
> were not re-derived. SurrealDB 4.0 (`1.3.0`) changes no claim in the sections
> and no threat; the counts are regenerated from `Axiam.json` and unchanged
> (**495 threats, 464 mitigated / 21 open / 10 not applicable**).
>
> **Post-1.2.0 follow-ups (model 2.46.0, 2026-11-04; #837, #838, #844).** The model is
> **495 threats, 464 mitigated / 21 open / 10 not applicable** (Low 41, 2 open and 1
> not applicable; the other severities unchanged), derived from `Axiam.json` and stated in the five
> copies. One entry enters Mitigated: **T-495**, a federated sign-in completed in a browser that did
> not start it (login CSRF), closed by the `__Host-axiam_fed_bind` browser binding (#837). Two are
> amended: **T-493** (re-authentication is forwarded upstream and a stale upstream instant refused,
> #838) and **T-249** (logout and RP-initiated logout reach a session's grants across console
> refreshes through its lineage key, #844).
>
> **The 1.2.0 release, reconciliation (model 2.45.0, 2026-11-01).** The model is
> **494 threats, 463 mitigated / 21 open / 10 not applicable** (Critical 43 with
> 2 open; High 202, 9 open, 6 not applicable; Medium 209, 8 and 3; Low 40, 2 and
> 1), derived from `Axiam.json` and stated in the five copies. No status changes.
> Six entries enter Mitigated: **T-489** to **T-492** (native sign-in with a
> provider ID token: audience, replay, stale or nonce-less input, the per-provider
> switch; #816) and **T-493**, **T-494** (the provider hint and a client's
> `default_idp`; #817). Three are amended: **T-37** and **T-254** (a refused
> refresh-token replay revokes its session by default, `oauth2.refresh_reuse_response`;
> #818, #821) and **T-471** (`client_id` and the exchange marker on exchanged
> tokens; #819). Residuals recorded rather than closed: native-sign-in trust is
> per tenant, not per client (T-489, D-N18), and the first-sign-in account-existence
> signal is shared with browser login (T-491, D-N20). The wave reviews are
> `claude_dev/security-review-social-gap-w{1,2,3}-*.md`; the combined review of the
> release branch is W5.3 and is not recorded here.
>
> **The 1.1.1 release, reconciliation (model 2.43.0, 2026-10-19).** The model is
> **488 threats, 457 mitigated / 21 open / 10 not applicable** (Critical 43 with
> 2 open; High 201, 9 open, 6 not applicable; Medium 204, 8 and 3; Low 40, 2 and
> 1), derived once from `Axiam.json` and stated in the five copies. Two statuses
> change: **T-483** (the organization scope's super-admin carries the network
> permissions into every tenant; #702) and **T-484** (a cleared network-sensitive
> write leaves no row of its own; #703) go from Open to Mitigated, each with the
> residuals the W4 review named — a tenant the boot reconcile cannot resolve
> (#728), a role delete and a cancelled write that leave no row (#727, #726) —
> and **T-488** enters Mitigated (a UMA resource server reaching a resource set it
> did not register; #705; it sits on the §5.3 resource-server actor, the model
> having no UMA element). The recipe's profiles are named **Static** (formerly D3)
> and **Live** (formerly D4) from 1.1.1; the entries use the names and the dated
> passes keep their words. Corrections, dated in the entries' own text: **T-457**
> gains residual (f), the global fingerprint read (#730); **T-462** now says the
> fetch script sends `Cache-Control: no-cache` (#696) and exits 3 near the list's
> `nextUpdate` (#695); **T-486** records the concurrent-`401` cache residual
> (#720) and what its tests do not show (#722); **T-487** counts nineteen
> refused stand-in answers; **T-212** and **T-428** no longer name the removed
> public-client bucket (#685). Open at High or Critical are still eleven, none of
> them a defect awaiting a fix in AXIAM's code; open in AXIAM's own request path
> is the one Low residual of the network write gate (T-481).
>
> **The contract 1.58 SDK fan-out (model 2.37.0 — T-388 closed).** A SET carries
> no `exp`, so refusing a replayed one was always the receiver's control, and
> T-388 stayed open from model 2.27.0 until it existed for integrators. It does
> now: the §32.7 receiver helper remembers every `jti` it accepted, in a
> pluggable store over a replay window that defaults to seven days and cannot be
> configured below it, and refuses a repeat as `replayed`. All eleven SDK
> repositories merged contract 1.58 on 2026-10-09 — the four REST-only SDKs
> taking the helper too — each with the replay test the contract requires (§32.8
> helper test 6), and the entry names the eleven merges and tests. A receiver
> written without the helper is still exposed, which is why the duty stays
> written on every receiver. Nothing else in the model changed. The model is
> **469 threats, 426 mitigated / 22 open / 21 not applicable**.
>
> **The SCIM per-target breaker (`1.0.0`, #550, P23W5-07 — T-414 amended, still
> Mitigated).** A downstream that accepts connections and never answers held
> each replica's one `scim_push` consumer for ten seconds per queued reference,
> for every tenant. The deliverer now reads a target's delivery state before it
> calls it, and a target with five or more consecutive failures whose last
> failure is inside its window — the consumer's own backoff, doubling with each
> further failure up to the ceiling — is answered with a retry, `target is
> failing; backing off`, without a request. The loopback tarpit test (ten
> references ahead of one for a healthy target, the healthy delivery inside one
> request timeout) and the 10 001-member dead-letter test the issue asked for
> are cited in the entry. What stays is named there: the five attempts that open
> a breaker and one per window still wait a full timeout, a slow downstream that
> succeeds now and then never opens it, and the per-target concurrency budget is
> deferred to `1.0.x`. Status and totals are unchanged.
>
> **Notification windows (`1.0.0`, #551, P23W5-13 — T-117 closed).** A
> notification rule mailed each recipient once per matching audit row, so a
> request-path event an attacker can produce in volume — failed sign-ins spread
> over addresses and accounts — mailed them once per attempt; the batching this
> entry recorded until model 2.35.0 never existed. Each rule now has a window,
> `window_minutes` (1 to 1440, 15 by default): of the events of one type that
> match one rule, the first in a window mails each recipient, the rest are
> counted, and the next mail says how many were not sent. The window of
> (tenant, rule, event) is claimed in the datastore with a conditional write,
> as T-418's gate is (schema v85), so two replicas still mail once; that gate
> keeps `scim_delivery_failed` at one notification per target per hour and the
> window does not apply to it again. The entry cites the issue's test — a
> hundred `LoginFailure` rows mail each recipient once and the next window's
> mail carries the count — and the two-replica, per-rule and per-event tests.
> What stays is named there: a second incident of the same event type inside a
> window reaches the recipients only as a count. The model is **469 threats,
> 427 mitigated / 21 open / 21 not applicable**; its version is unchanged until
> the wave's last item.
> *Amended after the wave's F4 review (R1W2-01, T-117 still Mitigated).* The
> claim first ran inline on the audit middleware's one worker per replica, and
> every replica wrote every event of a burst into the same window record, so a
> failed-sign-in flood on one tenant slowed every replica's worker until
> request-audit rows of every tenant were dropped. A replica now writes a window
> once when it learns it is open and counts the rest in memory, adding the count
> with one write at its next claim and every ten seconds; a claim that keeps
> losing a write conflict gives up after four attempts and is counted the same
> way; and the rules run on a queue and task of their own, so a slow
> notification drops notifications (counted and logged), never audit rows. The
> entry cites the burst test (a hundred rows through a 50 ms step, no audit row
> lost) and the eight-replica test (eight writes for a thousand events). Status
> and totals are unchanged.
>
> **Request-audit loss (`1.0.0`, #553, P23W5-A10 — T-108 closed).** The audit
> middleware drops a request's row when its queue is full and loses one when the
> append is refused; each left one log line and nothing to alert on, and the
> transactional write and compliance notification the entry once described never
> existed. Both are now counted since process start and reported as
> `request_audit` on `GET /health/jobs`, which reads `degraded` for fifteen
> minutes after a loss; the totals are logged at `ERROR` on `axiam.audit.loss`,
> at most once a minute; and when `AXIAM__GDPR_AUDIT_DLQ_FILE` is set each lost
> row is appended to it, off the request path, in the form the GDPR records use.
> The GDPR request records (`gdpr.data_export_requested`,
> `gdpr.erasure_requested`), which only logged a refused append, now take the
> same dead-letter route (#552, P23W5-A7/A8), and the file is provisioned in every
> shipped deployment: a named volume in both Compose files, an `emptyDir` in the
> Kubernetes manifests (it survives a container restart, not the pod's
> deletion, so it is replayed before a rollout), with one boot warning when it is
> unset.
> The tenant notification rules were not used: they are per tenant and per
> enumerated event, and run on the datastore whose failure is the news. The
> entry cites the tests and names what stays: rows in memory at a kill, no file
> configured (counted, not recoverable), and on Kubernetes a file that does not
> outlive its pod.
> The model is **469 threats, 428 mitigated / 20 open / 21 not applicable**; its
> version is unchanged until the wave's last item.
> *Amended after the wave's F4 review (R1W2-02, T-108 still Mitigated).* The
> file had no bound, a client sized its lines (the request path, the forwarded
> address), and on Kubernetes the volume's `sizeLimit` is enforced by evicting
> the pod, which deletes the file at the moment it is fullest. The writer now
> has a byte budget, `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES` (192 MiB by default, set
> below the 256 MiB limit in the ConfigMap): request rows fill nine tenths of
> it and are then refused, counted as not recoverable and reported as
> `dead_letter_full` on `/health/jobs`; the last tenth is kept for the GDPR
> records; and a row's path and address are cut to 512 and 64 bytes. The
> manifest and the deployment guide now say what eviction does. The entry
> cites the budget, reserve, truncation and health tests. Status and totals
> are unchanged.
>
> **Every fatal exit stops in order (`1.0.0`, #554, P23W5-A11/A12 — T-444
> amended, still Mitigated).** The full profile ended the process with
> `std::process::exit(1)` when the authz, audit-ingestion or mail consumer or the
> gRPC server stopped — the audit rows still queued, the requests in flight and
> a purge between its erasure and its audit row lost, the hazard the lost lease
> had until T23.8.2. Each now raises the lost lease's stop: the REST listener
> stops accepting, the gRPC server is told to stop and awaited (bounded at five
> seconds) before the audit queue is drained, and `serve` returns an error naming
> the component, so `main` exits non-zero; its backstop (35 s, the whole stop and
> a margin) is its own, since the lease's 15 s is shorter than the REST
> shutdown. The entry cites the gRPC-death boot test, the coordinator tests and the gRPC shutdown test; an
> AMQP consumer's death needs a broker to provoke and is covered at the
> coordinator. The stop's budget is now set and written down (#569): the REST
> listener waits at most 20 s for requests in flight, gRPC 5 s and the audit
> drain 5 s, and the shipped Compose files and Kubernetes manifest allow 40 s,
> since the platforms' defaults (10 s, 30 s) can kill the process during the
> drain. Status and totals are unchanged.
>
> **The CIBA pending-request list (`1.0.0`, #566, P23W6-07 — T-446, T-431 and
> T-447 amended, statuses unchanged).** D-74 mails the approval prompt only to an
> address something vouches for, and the approval page was reached only by the
> mail's link, so a federated account (`PendingVerification` for life, T-160)
> never learned its request's id and the client saw `expired_token`. The decision
> stands and the missing half is built: `GET /api/v1/ciba/requests?status=pending`
> lists the signed-in user's own pending requests, each with the page's
> `request_id` and `version` and never the `auth_req_id`, and the console's user
> menu carries a badge that opens the existing page. It is an approval surface
> under that surface's rules from its first commit: a console sign-in only (a
> client-minted token is `403`), a rate-limit bucket of its own in
> `ciba_approval_per_min`, and no oracle — another user's, a decided and an
> expired request are absent. The entries cite the three tests the issue asked
> for and the limiter test. T-160 is unchanged (it is the exchange path, and a
> federated account is still pending for life); T-446's residual is closed. The
> model is unchanged: **469 threats, 428 mitigated / 20 open / 21 not
> applicable**, version 2.37.0.
>
> **Every recorded sweep is registered (`1.0.0`, #535, P23W4-06 — T-129
> amended, still Mitigated).** Five sweeps the cleanup loop records — the SSO
> hand-off codes, the dynamic-client, CIMD-client and registration-token
> sweeps and the revocation-feed prune — were missing from the registered
> list, so until their first run `GET /health/jobs` showed them as absent,
> which reads as "not deployed". The first four are now registered on every
> start (DCR and CIMD are tenant settings, not a process switch); the
> revocation-feed prune is registered, and recorded, only when the feed is on.
> The rule is pinned by a source scan over every name `cleanup.rs` records and
> a snapshot test of the five before their first run; the entry cites both.
> Status and totals are unchanged.
>
> **The console shows and switches the SAML IdP and SSF surfaces (`1.0.0`,
> #536, P23W4-07 — T-406 amended, still Mitigated).** The SSF Streams page
> lists the tenant's streams and edits them; the `409` the administrators'
> `PUT` answers when a stream changed under the form (T-406) now has its
> consumer — the page closes the stale form, reloads the list and says the
> stream changed — and the page never shows the write-only push header and asks
> for it again when an edit moves the endpoint to another origin. The two
> disable-only switches (`saml_idp_enabled`, `ssf_enabled`) are controls on the
> organization's Settings tab and the tenant's Settings page, with the layered
> state shown, so an administrator can see which third parties receive security
> events and turn either surface off during an incident without the API. Status
> and totals are unchanged.
> *Correction, 2026-10-13 (`1.0.1`, #590, R1W2-03):* the `PUT` the page sent was
> conditional only on the version the server read during the request, so a
> receiver's pause or narrowing between the form's read and its save was
> reverted, and removing every narrowed event omitted `events_requested`, which
> reads as every allowed event. `SsfStreamInput` carries the optional
> `expected_updated_at` (a stale one is `409`; absent keeps the old behaviour),
> the page sends the version of the row it opened from, never omits the
> narrowing and refuses a save that would empty it. Status and totals are
> unchanged.
>
> **The SCIM target `PUT` can carry the version (`1.0.0`, #555, P23W5-09 —
> T-416 amended, still Mitigated).** The administrators' `PUT` was conditional
> on the version the server read during the request, so two administrators who
> opened the edit form at the same version both saved and the second silently
> replaced the first's scope, mapping or deprovision policy. `ScimTargetInput`
> now takes an optional `expected_updated_at`: when present the replacement
> lands only if the target still has that version, else `409`, and the console
> sends the `updated_at` it read. A body without it behaves as before — last
> writer wins — which is the residual the entry now names for SDKs and scripts
> until contract 1.60 gives them the field. Status and totals are unchanged.
>
> **The webhook deliverer follows no redirect (`1.0.0`, #555, P23W5-10 — T-112
> amended, still Mitigated).** `WebhookDelivery` sent through `guarded_fetch`,
> which follows a redirect (every hop SSRF-checked) and re-sends the signed
> request and its body to the `Location`, so a receiver's operator could forward
> deliveries — personal data in event bodies — to a host the tenant never
> registered. It now sends through `guarded_fetch_no_redirect` and a `3xx` is a
> retry, as for the SSF, SCIM and CIBA ping deliverers; a loopback receiver
> answering `307` is shown never followed and retried, and a source scan pins the
> single call. A receiver behind a redirect must be registered with its final
> URL (CHANGELOG). Status and totals are unchanged.
>
> **The boot log names the pepper variable an operator sets (`1.0.0`, #555).**
> The secret-provider branch of the boot sequence reported `AXIAM__AUTH__PEPPER
> not set` on a deployment that had set it, because only the provider's
> spelling (`AXIAM__AUTH__AUTH_PEPPER`) was consulted; it now says whether the
> provider or the configuration supplied the pepper, and names both spellings
> when neither did. No threat entry changes, and no variable is renamed.
>
> **A delivery the in-process dispatcher loses leaves a terminal row (`1.0.0`,
> #555, P23W5-A4 — T-445 amended, still Open).** In the minimal profile a
> webhook, SSF push, outbound SCIM or CIBA-ping delivery lost at stop, or
> refused at enqueue, left at most a `<kind>.delivery_attempt` row. At an
> orderly stop each kind's consumer now writes one `<kind>.delivery_abandoned`
> row (fixed reason, outcome `Failure`) per message still queued and per retry
> still waiting, before the audit drain and within a 2 s bound, and an enqueue
> the queue refuses writes one too. The action is deliberately not
> `delivery_failed`, which the `scim_delivery_failed` notification event
> matches: a restart mails nobody. A kill, an out-of-memory kill and a stop that
> overruns still lose the queue without a row, and mail has none, so the entry
> stays Open. Status and totals are unchanged.
>
> **The conformance workflow gates on a regression (`1.0.0`, #555, P23W5-11).**
> `fapi-conformance.yml` ended red on every unattended run (interactive modules
> wait for a browser), so its gate signalled nothing; it now runs
> `conformance/scripts/gate.py` against the suite's result files and
> `conformance/baseline.json`, failing on a `FAILED` module, one below its
> baseline or a missing plan, and tolerating `WAITING`/`SKIPPED`. The workflow's
> dispatch inputs reach its scripts through `env:`. CI-only; no threat entry
> changes. *Correction, 2026-10-12 (`1.0.1`, #592, R1W2-05):* `env:` alone did not
> make the `axiam_image` input safe: it was still appended to `$GITHUB_ENV`
> unchecked (a newline set any variable for later steps) and the summary printed
> "(digest-pinned)" for any value. The select step now fails the job unless the
> value is `repo[:tag]@sha256:<64 hex>`, and the summary reads the validated
> verdict, not the raw input. Still CI-only; no threat entry changes.
> *Correction, 2026-10-12 (`1.0.1`, #593, R1W2-06):* the gate tolerated `WAITING` whatever
> the baseline said, so a regression that made a module park on a browser instead of failing read green (the baseline is the
> browser-driven run, where all of them are `PASSED`). It now also reads
> `conformance/baseline-unattended.json` and tolerates `WAITING` only for the modules
> that file lists per plan; any other module that parks is a regression, and an
> unreadable or malformed file ends the step red. The committed list was a seed from the
> 2026-09-08 reports and the plan definitions; *correction, 2026-10-12:* it is now the
> list recorded from unattended run 38317560409. Still CI-only; no threat entry changes.
>
> **The RADIUS spike's threat entries (Phase 23 T23.11.1, G-11, model 2.36.0 —
> T-448 … T-468 enter, Not applicable; T-102 reopened).** G-11 was declined on
> 2026-10-06 ([`radius-eap-tls-spike-2026-10-06.md`](radius-eap-tls-spike-2026-10-06.md)):
> AXIAM does not speak RADIUS. The W5 F4 review required the threat entries to
> exist anyway, so that any build starts from them, and a tenth diagram — *RADIUS
> front end, not built* — carries twenty-one, with an eleventh trust boundary,
> **NAS ↔ AXIAM**, drawn on it. They are recorded **Not applicable**, Threat
> Dragon's third status: no control exists, so not mitigated; nothing AXIAM runs
> is exposed, so not open. They count in the total and in neither column, the
> website's generator counts them apart, and they stay out of the open risk
> register. Each names what any build must do from its first commit — the
> limiter and lockout (**T-451**), no unknown-user oracle (**T-457**), the
> per-NAS secret sealed, write-only and bound to its address (**T-466**,
> **T-467**), `Message-Authenticator` required (**T-449**), MD5-only attributes
> treated as the weakness they are (**T-450**). The same pass reopened **T-102**:
> it recorded a certificate revocation list the tree never published; AXIAM
> checks a certificate's status when it authenticates a device by it, and a
> relying party that validates AXIAM-issued certificates itself has no revocation
> channel until one is published (ilpanich/axiam#565). The model was **468
> threats, 425 mitigated / 22 open / 21 not applicable**.
>
> **The W6 F4 security review (Phase 23, model 2.36.1 — T-469 enters, Open;
> T-102 and T-30 corrected).** The review of the wave
> ([`security-review-phase23-w6-2026-10-06.md`](security-review-phase23-w6-2026-10-06.md))
> enters **T-469**: the temporary-lockout branch of the password login refuses
> before any password verification, so a locked, and therefore existing, account
> answers faster than an unknown name, and under hash-permit saturation answers
> `401` where every verifying branch answers `503`; gRPC `ValidateCredentials`
> runs no verify on any refusal. T-30's mitigation now points at it. It narrows
> T-102's text: only device authentication by certificate reads a certificate's
> status — neither listener's TLS handshake does, nor OAuth2 `tls_client_auth`,
> which matches a registered name — so a revoked AXIAM-issued leaf keeps
> authenticating its OAuth2 client too. And it corrects the count of open items
> on AXIAM's own request path below, which said three here and two on the
> website; it is seven, and three of them are not trade-offs. The model is **469
> threats, 425 mitigated / 23 open / 21 not applicable**.
>
> **The W5 F4 security review (Phase 23, model 2.35.0 — T-409, T-418, T-424,
> T-431, T-433 and T-435 closed; T-446 and T-447 enter; T-117 reopened; T-414
> amended).** The review of the whole W5 wave
> ([`security-review-phase23-w5-2026-10-05.md`](security-review-phase23-w5-2026-10-05.md))
> decided the two items outbound SCIM carried to it: a client-credentials
> target's secret is now bound to `base_url` as well as `token_url`, because
> every access token it yields is sent there (**T-409**), and a target's dead
> letters reach the notification rules at most once an hour, every dead letter
> still audited and counted (**T-418**, D-73). It verified the four CIBA controls
> T23.7.2 built (**T-424**, **T-431**, **T-433**, **T-435** — the last after
> adding the deciding session to the decision's audit row) and fixed two CIBA
> defects of its own: the approval mail now goes only to an address something
> vouches for (**T-446**, D-74), and an access token AXIAM minted for an OAuth2
> client can no longer approve a request in its user's name (**T-447**, which
> stays open for the device grant, where it is pre-existing). **T-117** is
> reopened: the batched notifications it described were never built. The model
> is **447 threats, 426 mitigated / 21 open**.
>
> **Audit durability in the minimal profile (Phase 23 T23.8.2, model 2.34.0 —
> T-444 and T-445 enter; T-405 amended; T-108 reopened).** An Opus review of
> every audit-write path with `AXIAM__AMQP__ENABLED=false` (D-59) against
> T19.27 ([`audit-durability-review-minimal-profile-2026-10-05.md`](audit-durability-review-minimal-profile-2026-10-05.md)).
> AXIAM's own audit rows never rode the broker, and T19.27's erasure
> dead-letter path is unchanged. One regression, fixed: an instance that lost
> the profile's singleton lease ended the process at once, losing the audit
> rows still queued; it now stops in order and drains them, as every orderly
> stop now does (**T-444**, mitigated). The profile's recorded trade — queued
> deliveries and mail, with the audit rows they would have written, lost on
> restart; no external audit ingestion — enters as **T-445** (accepted).
> **T-405**'s "once queued, at-least-once" is the full profile's, and
> **T-108** is reopened: its mitigation described a transactional audit write
> and a compliance notification on failure that were never built. The model is
> **445 threats, 420 mitigated / 25 open**.
>
> **Signed CIBA authentication requests (Phase 23 T23.7.1 continued, D-61
> amended, model 2.33.1 — T-440 … T-443 enter; T-421 and T-434 amended).**
> `bc-authorize` verifies a signed `request` JWT (CIBA Core §7.1.1) against
> the keys the client registered, under exactly the algorithm it registered,
> with `aud`, `iss`, `exp`, `nbf`, `iat` and a single-use `jti`, and takes the
> request from the JWT alone; a `fapi2` client may hold the CIBA grant only
> with signed requests, strong client authentication and sender-constrained
> tokens. Four threats enter, all mitigated: a forged or algorithm-confused
> request (**T-440**), a replayed or cross-server one (**T-441**), parameters
> smuggled beside it or a signing client served unsigned (**T-442**), and the
> cost of verifying (**T-443**). **T-434** now records the `fapi2` CIBA client
> served as FAPI-CIBA requires rather than refused, and **T-421** the mTLS
> alias for `bc-authorize`. The model is **443 threats, 420 mitigated /
> 23 open**.
>
> **The 2026-10-05 CIBA threat entries (Phase 23 T23.7.1, model 2.33.0 —
> T-421 … T-439 enter).** AXIAM gains OpenID Connect Client-Initiated
> Backchannel Authentication (G-7): a client that already knows whom it wants
> authenticated asks, over a direct client-authenticated call, for that user to
> be authenticated on another device. On the *OAuth2 / OIDC authorization
> server* diagram a tenth trust boundary, the **CIBA consumption device**,
> holds the **CIBA client**; the **`/oauth2/bc-authorize` + approval service**
> process and the **`ciba_request`** store join it, with flows to the end user,
> to the token endpoint and back to the client. Nineteen threats enter: client
> authentication at the new endpoint (**T-421**); the hint as a user oracle
> (**T-422**) and an `id_token_hint` naming another tenant's or client's user
> (**T-423**); the `auth_req_id` guessed, read or redeemed by another client
> (**T-425**) or twice (**T-426**); the user and the polling client overwriting
> each other (**T-427**); a limiter or a lockout that forgets the grant — the
> Keycloak 26.7.x class (**T-428**, **T-429**); an approval by the wrong user,
> with too weak an authentication or after the fact, and tokens claiming it
> (**T-430**); ping credentials at rest (**T-432**); a `fapi2` client served
> CIBA without signed requests (**T-434**); request data outliving its use
> (**T-436**); a misleading binding message (**T-437**); a self-registered
> client obtaining the grant (**T-438**); tokens wider than the approval
> (**T-439**). Fifteen are mitigated. **Four are open** until T23.7.2 builds
> the surface they guard — the approval page (**T-431**), the prompt flood it
> must defuse (**T-424**), ping delivery's address guard (**T-433**) and the
> decisions' audit rows (**T-435**). The model is **439 threats, 416
> mitigated / 23 open**.
>
> **The 2026-10-05 outbound SCIM threat entries (Phase 23 T23.6.4, model
> 2.32.0 — T-407 … T-420 enter).** AXIAM becomes a SCIM 2.0 **client** (G-6):
> a tenant registers downstream service providers and AXIAM pushes its users
> and groups to them. T23.6.1 … T23.6.3 built it under **D-57** and **D-58**,
> and this pass enters what they built, against the tests they landed. On the
> *Audit, webhooks, email & notifications* diagram: a new external entity, the
> **downstream SCIM service provider**, in a boundary of its own; the
> **outbound SCIM provisioning** process (the management routes, the
> provisioning source, the deliverer on the shared dispatcher, reconciliation);
> the **scim_target + scim_target_link + scim_target_state** store; the push
> flow and a dead-letter flow into the notification rules. Fourteen threats
> enter: the target credential at rest (**T-407**) and carried to another host
> (**T-408**) — sealed, write-only, bound to its URL, re-checked before it
> leaves, never sent through a redirect; `base_url` and `token_url` as an SSRF
> surface (**T-410**); cross-tenant and non-administrator access (**T-411**);
> over-provisioning, with the trust assumption stated — a tenant administrator
> sending the tenant's directory to an endpoint of their choosing is the
> feature (**T-412**); a lying downstream (**T-413**) and an exhausting one
> (**T-414**); erasure that must reach the downstream (**T-415**); overlapping
> writers (**T-416**); queue flooding and a loop through inbound SCIM
> (**T-417**); reconciliation run twice (**T-419**); attribution (**T-420**).
> Twelve are mitigated. **Two are open**, both carried to the W5 F4 review for
> a decision: **T-418**, one notification mail per dead letter while a target
> is down, which T23.6.3 recorded, and **T-409**, found in this pass — D-57
> binds a client-credentials secret to `token_url` only, so moving `base_url`
> needs nothing, and the next attempt presents a fresh access token at the new
> host. **T-402** is amended: the SSF push dead-letter queue is no longer the
> only one with a TTL, and the test it cited was renamed. The coverage tables
> below are recomputed from the model, and now also count **T-406**, which the
> 2.30.0 pass added to the totals but not to the area, category and severity
> tables. The model is **420 threats, 401 mitigated / 19 open**.
>
> **The 2026-10-04 D-55 entry (Phase 23 W4, P23W4-11, model 2.31.0 — no
> count changes).** The maintainer decided P23W4-11 (option (b) of
> ilpanich/axiam#539): **SSF requires per-tenant issuers in a deployment of more
> than one tenant.** With `AXIAM__AUTH__TENANT_ISSUER_PATHS` off and more than
> one tenant, counted across every organization, SSF behaves for every tenant
> exactly as with `ssf_enabled` off — discovery answers its empty `404`, the
> receiver API sees no stream, nothing is produced, held or verified, and
> `sign_set` refuses, so a queued push is dead-lettered and a poll answers
> nothing — and turning `ssf_enabled` on is `400` naming the cause. **T-390**
> (Mitigated) cites the new tests; its residual is the cross-replica delay of up
> to 60 s (the cached tenant count; a tenant created on the same instance takes
> effect at once), and a single-tenant deployment keeps the root issuer, which
> needs no gate. The model stays at **406 threats, 389 mitigated / 17 open**.
>
> **The 2026-10-04 W4 F4 security review entry (Phase 23, model 2.30.0).** One
> threat enters, Mitigated on arrival. **T-406**: every SSF stream write was
> read-modify-write, so a receiver's write that overlapped an administrator's put
> back the status, allowance, receiver binding or subject format the administrator
> had just changed — undoing a `disabled` only an administrator may lift — and the
> push deliverer could send a header supplied for a new endpoint to the old one.
> Writes are now conditional on the version they were prepared from (a receiver's
> write decides again from a fresh read, an administrator's answers `409`), and the
> deliverer reads the stream again before it sends. **T-404**'s residual closes:
> the step-up record is consumed only after the authorization request is
> validated, and never in the session that was asked to step up, so no page can
> spend it. **T-403** and **T-405** are amended: an unsignable held event is
> logged once per poll, not on every look of a long poll. **T-390**'s residual is
> corrected: where the deployment serves no per-tenant issuers, an audience a
> tenant squats before its owner registers it can reach a receiver that adopted a
> conventional audience and accepts unauthenticated pushes. The model is **406
> threats, 389 mitigated / 17 open**.
>
> **The 2026-10-04 SSF delivery threat entries (Phase 23 T23.5.4, model
> 2.29.0 — T-402 … T-405 enter).** T23.5.3 built what **D-53** decided and
> entered none of it; this pass does, against the tests T23.5.3 landed. The
> **ssf_stream + ssf_event_buffer** store takes the new step-up record and is
> renamed **ssf_stream + ssf_event_buffer + ssf_step_up**. Four threats enter:
> **T-402**, held and dead-lettered events keeping a person's subject —
> mitigated by the seven-day `x-message-ttl` on `axiam.ssf_push.dlq` (the only
> queue with one) and the buffer's seven-day expiry, with the residual stated: an
> erased person's subject can outlive the erasure in a buffer or the dead-letter
> queue for up to seven days; **T-403**, long polls held open against the poll
> endpoint — mitigated by one waiting long poll per stream per instance and the
> `ssf_poll` bucket; **T-404**, an `assurance-level-change` forged, replayed or
> suppressed through the step-up record — mitigated by a server-side record that
> is single-use, per user, ten minutes and emitted only for a new session at
> another level, with the residual that the return-leg marker lets a relying
> party spend the record early and cost one event; and **T-405**, a security
> event lost with nobody told — **open**, an accepted trade-off, because
> producing an event is best effort (D-52). **T-391** gains the redirect leg
> (`guarded_fetch_no_redirect`, D-53 (9)) and the residual that a receiver which
> logs its own header is outside AXIAM's control; **T-392**'s delivery text,
> which still described the old second-hop refusal, is corrected. The model is
> **405 threats, 388 mitigated / 17 open**.
>
> **The 2026-10-04 SSF delivery entry (Phase 23 T23.5.3, model 2.28.0 — no
> threat enters).** The delivery half of the Shared Signals Framework
> transmitter is built on the decisions T23.5.2 took — the `SsfPush` deliverer on
> the shared dispatcher (every push through `guarded_fetch` with
> `allow_private = false`, no redirect followed, the D-49 response mapping), the
> poll endpoint and its bounded, expiring buffer with the sweep on
> `/health/jobs`, the outbox, and the D-52 event sources — and the three entries
> that waited for it close, each with the test files and names its mitigation now
> carries: **T-392** (the push endpoint as an SSRF surface), **T-394** (a
> receiver flooded with events) and **T-395** (the poll buffer). **T-388** stays
> open until the SDK receiver helper that de-duplicates `jti` ships (D-35). The
> model is **401 threats, 385 mitigated / 16 open**.
>
> **The 2026-10-04 SSF transmitter entry (Phase 23 T23.5.2, model 2.27.0 —
> T-385 … T-401 enter).** AXIAM becomes a Shared Signals Framework transmitter
> (G-5): a new external entity (the **SSF receiver**, in a boundary of its own),
> the **SSF transmitter** process and the **ssf_stream + ssf_event_buffer**
> store (*ssf_stream + ssf_event_buffer + ssf_step_up* since 2.29.0), on the
> *Audit, webhooks, email & notifications* diagram. Seventeen
> threats enter: receiver impersonation (T-385), cross-tenant stream access
> (T-386), forged, replayed and confused SETs (T-387 … T-389), a SET misaddressed
> through an audience shared across tenants (T-390), the push credential (T-391),
> push-endpoint SSRF (T-392), API and event flooding (T-393, T-394), poll-buffer
> exhaustion (T-395), subject-identifier linkability (T-396), a receiver widening
> its events (T-397), delivery after a stream was disabled (T-398), attribution
> (T-399), the receiver binding (T-400) and discovery as an oracle (T-401).
> Thirteen are mitigated by the code and tests of T23.5.2; **T-392, T-394 and
> T-395** stay open until T23.5.3 builds push, poll and the event sources on the
> controls D-48, D-49 and D-52 specify, and **T-388** until the SDK receiver
> helper that de-duplicates `jti` ships (D-35). The model is **401 threats, 382
> mitigated / 19 open**.
>
> **The 2026-10-04 SAML IdP single-logout entry (Phase 23 T23.2.4, model
> 2.26.0 — no threat enters).** Sixteen threats close, each with the test files
> and names its mitigation now carries: **T-366** (the SP delete cascade now also
> removes the `saml_sp_session` rows), **T-370 … T-379** and **T-381 … T-384** —
> single logout on both bindings, the IdP-initiated trigger, the participant
> record and the logout chain that T23.2.8 specified are built — and **T-312**,
> the cross-SP correlation through a shared `SessionIndex`, which a per-SP random
> index recorded before signing closes (the residual, `AuthnInstant`, is recorded
> in its mitigation). **T-380** stays open: it is an accepted trade-off. The model
> is **384 threats, 369 mitigated / 15 open**.
>
> **The 2026-10-04 SAML IdP registry routes entry (Phase 23 T23.2.5, model
> 2.25.0 — no threat enters).** Thirteen threats close, each with the test files
> and names its mitigation now carries: **T-357 … T-365 and T-367 … T-369** — the
> registry routes, SP metadata import and the IdP metadata endpoint that T23.2.8
> specified are built — and **T-309**, the rotation window, which the promote
> verb closes. **T-366** stays open: the SP delete cascade exists, but the
> `saml_sp_session` rows it must also remove arrive with T23.2.4. The model is
> **384 threats, 353 mitigated / 31 open**.
>
> **The 2026-10-04 SAML IdP registry, metadata and single-logout entry (Phase 23
> T23.2.8, model 2.25.0).** Twenty-eight threats enter, all open, and the reason
> is new: W4 writes the SAML identity provider's normative text before its code
> (contract §29 and decisions D-37 … D-42), so the entries describe controls the
> next tasks build and each names the task that closes it — T23.2.5 for the
> registry routes, SP metadata import and the IdP metadata endpoint (**T-357 …
> T-369**), T23.2.4 for single logout (**T-370 … T-379, T-381 … T-384**). No route
> they describe exists yet. The management routes: cross-tenant or under-privileged
> registration (T-357), a registration the IdP cannot hold to its rules (T-358),
> metadata import as an SSRF surface (T-359, `guarded_fetch` only) and an XXE
> surface (T-360, any DTD refused on the bytes), trust in unsigned metadata (T-361,
> a draft an administrator submits, never a write), audit (T-362), amplification
> (T-363), a racing or half-applied credential write (T-364, promote in one
> transaction under its own permission) and the signing key on a response (T-365).
> The registry store across tenants (T-366). The metadata endpoint: a key or
> location that is not the tenant's (T-367, unsigned by decision), a tenant oracle
> (T-368, the D-20 `404` even without a credential) and a flood (T-369). Single
> logout: forged (T-370, every SP message signed and verified per node) and
> replayed (T-371) logout messages, XML attacks (T-372), the tenant key's logout
> signatures as a wrapping gadget (T-373 — signed only for a session holder or a
> verified SP, and detached on the Redirect binding), floods (T-374), redirection
> (T-375), audit (T-376), the query string in logs (T-377), logout CSRF (T-378), an
> SP reaching sessions it never joined (T-379), and the participant and chain
> stores (T-381 … T-384). **T-380** is the one that will stay open: a service
> provider's own session outlives an AXIAM session that ends any way but a logout
> chain, because SAML has no browser back channel and the SOAP binding is not
> implemented. **T-309** (rotation) and **T-312** (`SessionIndex` per SP) are
> amended to the decisions that close them. The model is **384 threats,
> 340 mitigated / 44 open**.
>
> **The 2026-10-04 W3 F4 security review entry (Phase 23, model 2.24.0;
> [`security-review-phase23-w3-2026-10-04.md`](security-review-phase23-w3-2026-10-04.md)).** One threat
> enters, Mitigated on arrival, and two close. **T-332 closes**: a sign-in for a name
> AXIAM holds no account for, which with just-in-time provisioning on reaches the
> directory, is now counted per tenant and login name under the tenant's lockout
> policy, and a locked name is answered as an unknown user without asking the
> directory. **T-325 closes**: the request tracer records query values only for a
> short list of structural parameters, so a SAML `RelayState` or sign-on handle, an
> OAuth2 `state`, a reset token or a search term no longer reaches the request log.
> **T-336** is amended: linking an account to its directory entry deletes its
> federation links as well. **T-356**: the directory management routes answer every
> refusal that depends on what a host name resolved to with one message, so they
> cannot be used to map the deployment's internal DNS. The model is **356
> threats, 340 mitigated / 16 open**.
>
> **The 2026-10-04 directory connector guards and directory threats entry (Phase 23
> T23.3.7, model 2.23.0).** Twenty-five threats enter, twenty-four Mitigated on
> arrival and one open, and one closes. **T-300 closes**: the connector resolves a
> tenant's directory host once, refuses loopback, link-local (the cloud metadata
> service), unspecified, multicast and special-purpose addresses and AXIAM's own
> listener ports, admits private ranges only inside the operator's
> `AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS`, and pins the TCP connection to the
> address it checked while the certificate is still verified against the URL's host
> — at every connection, so a re-pointed name is caught (D-19, D-32). **T-295** loses
> its residual: every message a directory sends is measured against a deployment
> cap and checked before the LDAP library reads it. **T-331** is what that check
> also stops: nesting that would overflow the LDAP parser's recursion and abort the
> process every tenant shares. The rest record what W3's directory tasks built.
> Provisioning and linking: **T-332**, open — with just-in-time provisioning on, an
> unknown login name reaches the directory and no AXIAM counter stops it (bounded
> by the per-IP limits and the directory's own lockout); **T-333** provisioning as
> a name oracle; **T-334** a directory-side takeover of a local account by name,
> refused (D-28); **T-335** attribute injection, cleaned; **T-336** linking revokes
> every credential the directory does not decide; **T-337** administrator abuse of
> linking. Group mapping (D-30): **T-338** privilege by naming or nesting a group;
> **T-339** graph-size denial of service; **T-340** stale memberships, fail closed;
> **T-341** manual and directory memberships kept apart; **T-342** cross-tenant
> mapping; **T-343** cached decisions flushed. And the sync job, a new process on the
> directory boundary (D-31): **T-344** mass vanish or disable, behind a safety
> valve; **T-345** a false "vanished"; **T-346** no path that creates, links or
> re-enables; **T-347** filter injection through stored values; **T-348** a stale
> watermark; **T-349** resource use and the missing multi-replica guard; **T-350**
> deactivation order; **T-351** a race with an administrator; **T-352** takeover by
> rename; **T-353** a temporary lockout never becomes permanent; **T-354** the state
> row holds no personal data; **T-355** every change audited. The model is **355
> threats, 337 mitigated / 18 open**.
>
> **The 2026-10-03 SAML identity provider SSO endpoint entry (Phase 23 T23.2.3,
> model 2.22.0).** Fourteen threats enter, thirteen Mitigated on arrival and one
> open, on the trust boundary T23.2.2 drew — the SAML SSO endpoint now receives a
> service provider's `AuthnRequest` across it — and one closes. **T-317** an
> impersonated SP: found by `Issuer` within the path's tenant, any signature
> verified (Redirect over the exact query octets, POST as the root's one
> enveloped signature), `Destination` checked. **T-318** ACS redirection: the
> registered ACS URL by exact match or index, checked before the hop, an error
> page that posts nowhere otherwise, `form-action` the ACS origin only. **T-319**
> replay: a request `ID` is single-use per SP for longer than the `IssueInstant`
> window, and the pending handle is consumed once on the X6 arbiter. **T-320**
> XML external entities and entity expansion: any markup declaration refused on
> the bytes, before parsing. **T-321** decompression bombs and floods: a hard
> inflate cap, body caps and rate-limit buckets of their own. **T-322** login CSRF
> and session swapping across the handle: a per-handle binding cookie the continue
> leg requires. **T-323** `ForceAuthn` bound to the request rather than to the hop
> marker. **T-324** unsolicited responses: IdP-initiated per SP and opt-in, never
> from a cross-site trigger. **T-325**, Low and open: `RelayState` and the handle
> reach the request log through the tracer's record of the query string.
> **T-326** a tenant oracle: one indistinguishable `404` (D-20). **T-327** audit
> rows for every assertion and failure sent. **T-328** a suspended account's
> session: `account_may_act` re-read. **T-329** script injection on the auto-post
> page: escaped values and a nonce policy of its own. **T-330** a database read
> yielding a handle: digests only. **T-313** closes: an email `NameID` is issued
> only for an address that was verified or whose account was activated (D-25).
> The model is **330 threats, 312 mitigated / 18 open**.
>
> **The 2026-10-03 SAML SP signature-confusion fix (Phase 23 T23.2.2, D-23,
> model 2.21.0).** No threat enters; one is amended. **T-67**, XML signature
> wrapping at AXIAM's SAML service-provider side, stays Mitigated with a dated
> note: building the IdP showed that the verifier checked only the first
> signature in a response and accepted any reference that named the assertion,
> so a document the identity provider had signed for another purpose (a logout
> message, an error response) could vouch for a forged assertion. Every
> signature is now verified on its own, a signature is accepted only as the
> enveloped child of the response or of its assertion, and the assertion must
> carry its own. The model stays at **316 threats, 298 mitigated / 18 open**.
>
> **The 2026-10-03 SAML identity provider issuer entry (Phase 23 T23.2.2,
> model 2.21.0).** Thirteen threats enter, nine Mitigated on arrival and four
> open, with a new trust boundary — **AXIAM ↔ SAML service provider** — around a
> new external entity, a service provider a tenant administrator registered. They
> are the assertion issuer of the SAML IdP (G-2), recorded in the commit that adds
> it; nothing serves SAML yet (the SSO endpoint is T23.2.3). **T-304** the
> tenant's signing key at rest: sealed under `pki_encryption_key` (D-21), read by
> one query, destroyed on retirement; no audit record per unseal. **T-305** the
> key in memory, logs and errors: zeroizing buffers, redacted `Debug`, errors with
> no values. **T-306**, Critical and open: a leaked key keeps forging at every SP
> that pinned the certificate, because SAML has no revocation channel SPs consult.
> **T-307** wrong-tenant signing: the tenant comes from the request path and every
> input must match it. **T-308** an expired, not-yet-valid or inactive credential
> never signs. **T-309**, open: the rotation window until T23.2.5's promote verb.
> **T-310** the certificate as a TLS credential: `documentSigning` only.
> **T-311** signature wrapping and injection at the signer: one escaping function,
> one assertion, references that name their parents, and every signature verified
> before the response leaves. **T-312**, open: the pairwise `NameID` (D-22) is
> unlinkable, but `SessionIndex` is the session id at every SP. **T-313**, open:
> an email `NameID` for an address AXIAM never verified, for T23.2.3 to decide.
> **T-314** an overstated authentication context: derived from the session's
> evidence only. **T-315** an encryption downgrade: an SP that asked for
> encryption is refused, never sent plaintext. **T-316** the key's signature
> harvested as a wrapping gadget: failure responses are never signed. The model
> is **316 threats, 298 mitigated / 18 open**.
>
> **The 2026-10-03 W2 security review (F4, model 2.20.0).** No threat enters;
> one is amended. **T-298**, the directory bind secret: the secret was
> write-only through every read, but an update that carried no new secret kept
> the stored one whatever else changed, so whoever may edit the configuration
> could repoint the URL at a host of their own (with their own CA as the anchor)
> and receive the secret in the next service bind. A kept secret now keeps its
> connection: without a new secret, an update that changes the URL, StartTLS,
> the bind DN or the trust anchors is refused and changes nothing
> (W2 F4 review, P23W2-01). The same entry now also records that a tenant
> delete whose transaction fails (it removes the directory row with the
> tenant) is reported as a failure, where it used to answer success and leave
> both in place (P23W2-02). The model stays at **303 threats, 289 mitigated /
> 14 open**.
>
> **The 2026-10-03 directory connector entry (Phase 23 T23.3.2, model
> 2.20.0).** Ten threats enter, nine Mitigated on arrival and one open, with a
> new trust boundary — **AXIAM ↔ tenant directory** — around a new external
> entity, the tenant's own LDAP or Active Directory server. They are the network
> path of the directory identity source (G-3), recorded in the commit that adds
> it. **T-291** filter injection: a login name enters a filter only through
> RFC 4515 escaping, no DN is ever built, exactly one match is required.
> **T-292** a password in the clear: plaintext is refused at save, at use and at
> the socket, and a refused StartTLS fails the connection before any bind.
> **T-293** an impersonated directory: verification against the tenant's own
> anchors and the URL's host, never switched off. **T-294** the empty-password
> "unauthenticated bind", refused before any packet. **T-295** a slow or
> hostile directory: a bounded per-tenant pool with connect, operation and
> end-to-end timeouts. **T-296** referrals, never followed. **T-297** one
> tenant answered by another's directory: everything keyed by the tenant being
> signed in to. **T-298** the bind secret (D-15, encrypted at rest; no
> associated data binds a ciphertext to its tenant, as for the SMTP password).
> **T-299** a missing key makes the feature unavailable, never insecure.
> **T-300**, open and accepted: a tenant-chosen directory host is not held to
> the private-address refusal the IdP and webhook fetches apply, because
> corporate directories live on private networks. The login integration that
> follows adds two more, both Mitigated: **T-301** sign-in latency (every
> refusal is the generic one and every branch runs the equalising Argon2id
> verify; a bind slower than a verify remains measurable) and **T-302** AXIAM
> used to lock users out of Active Directory (the lockout is checked before the
> directory is contacted, and a failed bind counts like a wrong password). And
> **T-303**, Critical and Mitigated: a directory account taken over through a
> local password path — a reset link, a change, a SCIM password write, an
> OPAQUE record. Every one of those doors refuses a directory account, the
> reset request answering it exactly as an unknown address, and the account
> holds only an unusable random hash. The model is **303 threats, 289
> mitigated / 14 open**.
>
> **The 2026-10-03 per-tenant browser sign-on entry (Phase 23 T23.1.8, model
> 2.19.0).** One threat enters, Mitigated on arrival, and two are amended.
> Browser sign-on now works on a per-tenant issuer path (the maintainer's D-11).
> A sign-in mints the OP-session cookie at `/t/{tenant_id}/oauth2/authorize`
> beside `/oauth2/authorize`, for the session's own tenant only, with the same
> value and attributes. Every logout clears every copy (**T-237** amended), and
> the hop's `return_to` on a tenant path no longer carries the tenant parameter
> the path scope itself refuses (**T-238** amended). **T-290**: a logout that
> carries no signed hint could clear the cookie but not end the session it
> named, because the cookie never reaches `end_session` (F4 residual
> P23W1-10). `end_session` now bounces such a logout to the `/logout` sub-path
> of the authorization endpoint, which the cookie does reach. That hop revokes
> the one session the cookie names in that tenant and continues exactly as
> `end_session` would: an allow-listed target only, the same preset rate limit,
> and no back-channel fan-out without a signed hint. Clearing also found an
> organization-level administrator's logout revoking nothing after a tenant
> switch; it now revokes in the administrator's own tenant. The model is
> **290 threats, 277 mitigated / 13 open**; nothing on the open register moves.
>
> **The 2026-10-02 RFC 7592 entry (Phase 23 T23.4.1, model 2.18.0).** One
> threat enters, Mitigated on arrival. **T-289**: a dynamically registered
> client can now read, replace and delete its own registration at
> `/oauth2/register/{client_id}`, authenticated by a registration access token
> the registration returns once — a write surface on the authorization server
> whose credential the server mints, the T-272…T-280 class. The token is 256
> random bits, stored as a SHA-256 on the client row, accepted only in the
> `Authorization` header and only for its own client in its own tenant; an
> update re-validates through the registration's own rules under the tenant's
> current policy and rotates the token as one compare-and-swap; a delete
> revokes the client's refresh tokens and frees its quota slot; the routes
> share the registration limiter's preset; and the token reaches no log and no
> audit row. The model is **289 threats, 276 mitigated / 13 open**; nothing on
> the open register moves.
>
> **The 2026-09-22 dogfooding-remediation wave (model 2.17.0).** Eight threats
> enter, all Mitigated on arrival; the wave ships in `1.0.0-beta17`. **T-288**: AXIAM can now issue a
> certificate a TLS *server* presents (DF-001), and a leaf naming a host under
> the organization root is trusted by every relying party that trusts that
> root. The new threat is therefore a tenant administrator minting one for a
> name that is not theirs. The fence is `server_cert_allowed_names`, an
> organization list of DNS suffixes and IP prefixes. It is empty by default, so
> no `Server` certificate is issued until someone lists names. It is
> tighten-only through the ordinary settings interlock, and an intersection
> applies when the baseline later shrinks. Every SAN and the common name must
> match, on both leaf paths and both custodians. A per-type usage profile
> (`clientAuth` / `serverAuth`) keeps a server certificate from ever
> authenticating as a client, and a rustls client trusting only the root
> accepts the issued leaf for its name and refuses it for any other. Embedding
> the fence in the CA as `nameConstraints` is deferred (D-7). **T-287**: no REST management route
> accepted a service-account token, so automation that provisions a tenant —
> roles, resources, groups, certificates, webhooks — was handed a human
> administrator's password instead, with all of that person's roles, revocable
> only by locking the person out, and audited as the person (DF-013). Eight
> management families now admit a service account (D-5), authorized by its
> own roles and refused with 403 without one; everything else keeps a human
> audience, and a sweep over the permission registry and the OpenAPI document
> pins both directions. Widening it closed four latent gaps in the extractor
> that would have mattered only once it carried real weight — a user token
> narrowed to the machine audience by token exchange was accepted as a
> machine with no session behind it, and the user half read the session id
> from the wrong claim — and the audit log now tells a machine's write from a
> person's. **T-286**: the gRPC listener built
> its TLS with `with_no_client_auth()` and no setting could change it — a
> deferral from T-234 — while `ReactorAdminService` joined `CheckAccess` on it,
> so a bearer token was all any caller needed, and S-3's certificate-bound
> device tokens were refused there for want of a certificate to match (DF-005).
> `AXIAM__GRPC_TLS_CLIENT_AUTH` (`off` default, `optional`, `required`) and a
> bundle path now install the REST listener's reloadable verifier on gRPC too,
> as a second instance fed by the same reload; seven misconfigurations refuse
> to boot, including client authentication on a plaintext listener, and `off`
> is proved to be the old handshake by comparing handshakes. T-234 and T-283
> are amended. **T-285**: a role assignment can now
> stop at its resource — `inherit: false`, "here and no further" (DF-021) — and
> a flag like that is only safe if every path reads it, if it is refused where
> the engine would ignore it, and if changing it is a reviewed act: `false` on a
> deny re-opens every descendant the deny covered. It is read in the one
> function both engine paths share and in both the direct and group-inherited
> SELECTs, refused with 400 on a tenant-wide assignment and on a global role,
> and changeable only by unassign-and-assign, both of which flush the cache;
> T-16 and T-87, which recorded that a parent grant could not be stopped short
> of a child, gain the flag as a clause. **T-284**: only the *hash* of the
> one-time bootstrap setup token is stored and the first-boot mint is a no-op
> once a row exists, so an operator who lost it had one documented recovery —
> wipe the volume. `axiam-server setup-token --remint` closes that cliff, and
> refuses with exit code 2, writing nothing, on any deployment that has a user
> or a redeemed token: before bootstrap there is no administrator to take over,
> after it there is an authenticated way to create accounts, so re-minting is
> never the answer. **T-283**: a device authenticates by a
> TLS handshake with a client certificate and got back a plain *bearer* token,
> so the proof of possession bought nothing past the handshake — a token read
> off the device's flash was as good as the key. The sharpest part is that the
> machinery was already there and already used for OAuth2 mTLS clients; the
> device path was the one mint site that omitted it. The token now carries
> `cnf.x5t#S256`, and **no enforcement code changed**, because both surfaces
> already refused a `cnf`-bearing token whose evidence does not match.
> **T-282**: `POST
> /api/v1/auth/device` was a bare route — no governor, no shared store — while
> every neighbouring auth resource carried both, so the one endpoint whose
> happy path makes the server complete a client-certificate TLS handshake was
> the one an unauthenticated caller could drive without limit. It now has
> `AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN`, default 60 per IP, in the machine
> family so a posture preset scales it for a fleet behind one NAT. And
> **T-281**, a tenant administrator issuing
> a leaf under another tenant's signing CA — or directly under the organization
> anchor — because `prepare_leaf_issuance` scoped the issuing CA to the
> organization and never read the `tenant_id` the CA row carries. It is the
> boundary the product is built on, crossed by an ordinary tenant administrator
> with no bug in the caller, and `axiam-domo-demo` rode one such certificate to
> a full MQTT session before filing it as DF-017 / DF-025. **T-98 is corrected
> in the same pass** rather than quietly extended: its mitigation said issuance
> for a tenant "is anchored at that tenant's path-length-zero intermediate",
> which tenant signing CAs made possible in 1.0.0-alpha44 and nothing made
> compulsory. The entry stays, with the correction attached, because a claim the
> code did not keep is worth more as a record than as a deletion.
> Three documentation claims turned out wrong in the same wave, and the body
> states each as a correction rather than quietly replacing it: that a `Device`
> certificate needs no bind to a service account (DF-002 — the dangerous
> direction, since a fleet commissioned by the guide failed every login), that
> RSA-4096 CA generation fails outside Vault custody (DF-015), and four secret
> variable names that nothing read (DF-018 / DF-022). Contracts 1.51 and 1.52
> carried the wave to the eleven SDKs; 1.52's cross-SDK review found at least
> one defect in every port, and each was fixed before the re-vendor.
>
> **A counting correction belongs with it.** This document and
> `ThreatDragonModels/Axiam/Axiam.json` both stood at 271 threats while
> [`threat-model-stride.md`](threat-model-stride.md) already carried T-272 …
> T-280 — the nine Phase 21 entries of 2026-09-17, four of them since closed.
> That wave reached one of the three artifacts and not the other two. The model
> is therefore **288 threats, 275 mitigated / 13 open**, and the counts here are
> corrected to it. The nine entries entered the Threat Dragon file on
> 2026-09-25, at model **2.17.0**, with four new elements on the OAuth2 diagram;
> the three artifacts agree at 288 / 275 / 13.
>
> **The 2026-09-17 MCP wave (Phase 21, `1.0.0-beta16`, model 2.17.0).** Nine
> threats, T-272 … T-280, from
> [`mcp-authorization-server-plan.md`](mcp-authorization-server-plan.md) and the
> T21.8 review
> [`security-review-mcp-2026-09-17.md`](security-review-mcp-2026-09-17.md). The
> phase put on the authorization server three things nothing in the model had
> carried: an **unauthenticated write endpoint** (RFC 7591 dynamic client
> registration), an **outbound fetch whose target an unauthenticated caller
> chooses** (client ID metadata documents), and a token minted for an audience
> that is not AXIAM (RFC 8707 resource indicators). Four new elements on the
> OAuth2 diagram carry them — `/oauth2/register`, the metadata-document fetch,
> the externally registered client rows, and the per-tenant path issuers. T-277,
> T-278 and T-279 are the three places the phase could have broken an existing
> guarantee and does not, the last two Critical: a loopback redirect widened by
> a port and by nothing else (review V1), and one key set signing every tenant
> without a tenant-A token verifying on tenant B's path (V2). The review fixed
> one finding in its own task — MCP-02, `013903d`, the `axiam` scheme reserved
> so AXIAM's own audiences cannot be named as resources (T-277) — and filed
> four, the first entries in this model's history to arrive filed rather than
> fixed: MCP-03, MCP-04, MCP-05 and MCP-01, recorded open as T-276, T-275, T-272
> and T-280. All four closed the same day, in
> [#475](https://github.com/ilpanich/axiam/pull/475) and
> [#476](https://github.com/ilpanich/axiam/pull/476) — `0a273ec` (no `*` in the
> trusted-publisher list), `0b216c6` (metadata-document client rows bounded and
> swept), `c4d9ea2` (a never-authorized registration reclaimed in an hour),
> `b8bc508` (an error redirected to a desktop client's ephemeral port) — so the
> open register never moved; MCP-06 is accepted and pinned by a test. The nine
> reached the STRIDE document and neither the Threat Dragon file nor this one
> until 2026-09-25 (the correction above). The OpenID Foundation suite was then
> re-run as four full plans on 2026-09-18, against a build carrying the phase:
> 165 modules, zero `FAILED`, 150 `PASSED`, the same ten `REVIEW` modules as on
> 2026-09-15 with every screenshot published and matched to its condition, 3
> `WARNING` and 2 `SKIPPED`. That sweep carries the eight modules the 2026-09-14
> pass had moved individually, and it supersedes the 2026-09-11 receipts as the
> latest run everywhere this document quotes one. Contracts 1.47 … 1.50 carried
> the SDK side: `none` in discovery, §28's MCP resource-server helpers in all
> eleven SDKs, the §28 cross-SDK review, and the initial access token as a
> redacting type.
>
> **The 2026-09-14 early-refusal pass (model 2.16.0).** Two threats enter, both
> Mitigated on arrival, and six entries gain a clause, taking the model to **271
> threats, 258 mitigated / 13 open**; nothing on the open register moves.
> `/oauth2/authorize` could not read a pushed request while answering an
> anonymous browser, because the handle is single-use and is spent in the
> handler after a principal exists — so a `request_uri` that was already spent,
> expired or another client's sent a person through a sign-in for a request that
> was dead before they started. It is now refused first, by a read that spends
> nothing (`ParService::peek`, returning `()` on purpose), and the refusal
> reaches the relying party as `invalid_request_uri` on a registered
> `redirect_uri` with the request's own `state` — RFC 6749 §4.1.2.1's rule, the
> same one the `prompt=none` arm applies — and is rendered in place otherwise; a
> wrong-client handle keeps `invalid_request`, distinguishable by design (T-270,
> with T-163, T-238, T-255 and T-256 amended). A missing or unsupported
> `response_type` is refused the same way, before the hop. And a `fapi2`
> client's `state` and `nonce` are bounded at push — 256 characters, the cap
> pinned by a `const` block against the OpenID Foundation suite's own probes,
> and deliberately not applied to the `standard` profile, where the residual is
> stated: an authenticated client reflecting text into its own registered
> redirect, under a 16 KiB body cap and a 60-second handle (T-271). Eight suite
> modules moved from `REVIEW` to `PASSED` when run individually; no plan was
> re-swept and the 2026-09-11 receipts stay the published ones. Contract 1.46
> records both forms of the refusal (§26.2 rule 3), documentation only, and
> every SDK re-vendored it. Two corrections ride along, recorded rather than
> absorbed: T-262 had said a contended write answers `503` *over REST* while
> `axiam-scim`'s own error type still answered `500` — the one surface the
> defect was found on — until f7d5ab8 on 2026-09-13; and T-127 records
> RUSTSEC-2026-0285 (rustls 0.23.43, CVSS 5.3) published and pinned to 0.23.45
> the same day, with the plain statement that the `1.0.0-beta14` artefacts carry
> the vulnerable version until the next release. **The website was not
> touched**: `gen:threat-model` was run to confirm the model yields these
> numbers, and reverted.
>
> **The 2026-09-13 MFA-and-CSR wave (model 2.15.0).** Three threats enter, all
> Mitigated on arrival, taking the model to **269 threats, 256 mitigated / 13
> open**. This document was not updated for it at the time; the paragraph is
> written now, from the same sources. The wave is
> [`mfa-first-login-and-csr-issuance-plan.md`](mfa-first-login-and-csr-issuance-plan.md):
> an administrative MFA reset that cleared the TOTP secret and left every
> WebAuthn credential in place, so the authenticator an account was reset
> *because of* came back as a live factor at the next login (M-1, T-34 amended);
> a self-service reset that let a user take their own account below a tenant's
> MFA floor, now refused with `mfa_enforced` where the tenant enforces MFA, with
> `users:admin` untouched (M-2, T-267); a passkey or a security key as the
> *first* factor at forced enrolment, from the same setup token and under the
> same attestation and user-verification policies as the profile-page ceremony,
> refused on an account that already has a factor (M-3, T-269); the login-hop
> `return_to` carried through forced setup so a new user lands back at the
> relying party (M-4, no server change); a single-use setup token assessed and
> not taken, with T-32's mitigation corrected to say what is consumed — the TOTP
> step, not the token (M-5); and `POST /api/v1/certificates/sign-csr`, an
> end-entity certificate for a key AXIAM never sees — possession proved by the
> request's own signature, the key measured rather than labelled,
> `subjectAltName`, `keyUsage` and `extendedKeyUsage` refused by name because
> Vault's `sign-verbatim` would otherwise honour them, every other requested
> extension discarded (C-1, T-268). Contract 1.45 added `certificates.sign_csr`
> and the two setup-registration operations, and the F-1 fan-out landed in all
> eleven SDK repositories the same day (rust #105, typescript #104, python #81,
> java #93, kotlin #63, csharp #88, php #68, go #78, swift #61, c #60, cplusplus
> #61). The release `1.0.0-beta14` predates this wave. The website's Docs pages
> for MFA and PKI were updated in the same PR (#447); the Security section was
> not.
>
> **The 1.0.0-beta14 wave (model 2.14.0).** No new threats; two close. The
> residual pass below left T-39 and T-143 — the fifteen-minute revocation
> window, seen from the token service and from the SDK guard — Open on
> purpose after the server began publishing the optional revocation feed,
> because a feed nobody polls narrows nothing. On 2026-09-13 the client half
> landed in all eleven SDK repositories (rust #104, typescript #103, python
> #80, java #92, kotlin #62, csharp #87, php #67, go #77, swift #60, c #59,
> cplusplus #60, each merged and released at that SDK's 1.0.0-beta14): a
> poller attached to the JWKS verifier, opt-in, never on the request path,
> never fail-closed and reject-only, with contract §10.4.1 recording the
> attachment point per SDK and no row that `declines`. The same PRs carried
> the alias handling contract 1.43 had made normative — §21.3 rule 2 with the
> §21.3.1 vectors, a malformed alias refused rather than fallen back from —
> so §21.10 reads `yes` in both columns for every SDK, and the residual T-266
> recorded (a rule implemented by nobody) is retired without a status change.
> Both entries flip to Mitigated with the poll interval stated as the
> residual, and the accepted-trade-off bullet keeps the window because the
> trade is narrowed rather than removed. That takes the model to **266
> threats, 253 mitigated / 13 open**, the authentication diagram to **no open
> item**, the SDK diagram to 3, Medium-severity open to 3 and
> elevation-of-privilege open to 1. One hygiene fix rides along under T-260:
> the two redaction tests R-5 added minted a literal fake password a secret
> scanner cannot tell from a real one; they now draw it from the workspace's
> test-password helper, and no scanner exemption was added. The release
> itself, `1.0.0-beta14`, carries the residual pass and this SDK fan-out and
> nothing else security-relevant. **The website was not touched**:
> `gen:threat-model` was run only to confirm the model parses and yields
> these numbers, and reverted.
>
> **The 2026-09-12 residual pass (model 2.13.0).** No new threats. Eight items
> from [`remediation-plan-2026-09-12.md`](remediation-plan-2026-09-12.md), six of
> them *residuals recorded inside entries the model already called Mitigated* —
> the sentence at the end of a mitigation beginning "the residual is" — and two
> open entries whose recorded remedy had never been built. Residuals of that
> kind are the most expensive thing in a model to leave alone: they are
> invisible to every count and every page, and the next reader sees a control
> that sounds whole. The personal-data column lists became one declared
> inventory with a gate on the live schema (T-261); the §5.5 claims request
> survives a refresh (T-241); an unparseable default tenant says so at boot
> (T-244); a contended write answers `503` with `Retry-After` rather than `500`
> (T-262); and audit **collection** became configurable, closing T-110 and
> taking the model to **266 threats, 251 mitigated / 15 open**.
>
> **Beta12…beta13 wave (model 2.12.0).** Thirty threats enter the model,
> bringing it to **266 threats, 250 mitigated / 16 open**, and the OAuth2 diagram
> gains a tenth element. Almost all of it is one programme: the OpenID Connect
> **Basic OP** gap closure ([`basic-op-gap-plan.md`](basic-op-gap-plan.md),
> waves W1–W9) and what the OpenID Foundation's conformance suite found when it
> was run against a live AXIAM for the first time. Four groups. **The Basic OP
> surface** (T-237…T-245, T-255…T-259): a per-client browser login hop with an
> OP session cookie whose `Secure` is unconditional and whose `Lax` is
> load-bearing (T-237), a `return_to` validated three times and a loop guard with
> a terminating argument (T-238), an honour lane on which a relying party gets
> the freshness or assurance it asked for or is told it cannot — the ACR echo
> designed out at the type level (T-239; amended 2026-10-02 and 2026-10-03,
> Phase 23 T23.1.1/T23.1.4: a `fapi2` client's `claims.id_token.acr` and its
> essential `claims.id_token.auth_time` are refused, not silently dropped),
> authentication evidence dated by the
> upstream provider and copied rather than restamped across rotation (T-240),
> the `address` and `phone` scopes behind four gates re-asked at every UserInfo
> call and never in an ID token (T-241), an ID token that carries only what was
> asked for (T-242), `POST /oauth2/userinfo` (T-243), tenant-scoped discovery
> that is not an enumeration oracle and a default tenant that is a fact in a
> document rather than a fallback in a handler (T-244), RFC 8705 §5 aliases that
> fail closed (T-245), errors delivered where RFC 6749 §4.1.2.1 says and rendered
> for a person without echoing what the attacker sent (T-255), PAR's inline
> parameters ignored rather than refused (T-256), `login_hint` looked up by
> nothing (T-257), registration gates on every posture switch (T-258) and a
> user who can finally say no (T-259). **What the suite found** (T-246…T-252):
> a sender-constrained token laundered into a bearer token through the identity
> cache — the one hole, Critical, on every route behind `AuthenticatedUser`
> (T-246); the resource-endpoint DPoP replay T-172 had carried as a known
> residual, closed (T-247) with the verify-then-record order that keeps replay
> protection from becoming a denial-of-service primitive (T-248); an access
> token that named no session, so UserInfo refused every OIDC token and a reset
> could not have revoked one (T-249); RFC 6749 §10.5's revocation after a code
> replay, unreachable until now, and FAPI's 60-second code cap (T-250); the
> authorization code bound to a DPoP key (T-251); and the three strong
> client-authentication methods — `tls_client_auth`, `private_key_jwt`, an
> assertion without `client_id` — that were registrable and unusable (T-252).
> Those three are the new element's reason to exist: they are about what the
> server does with a token it did not just mint. **Two decisions**:
> `client_secret_basic`, accepted because 37 of the plan's 38 modules use it,
> with its three failure modes each tested and the residual — what an ingress
> logs — named (T-253; amended 2026-10-03, Phase 23 T23.1.5: a client naming
> itself in the Basic header alone now selects the same per-client rate-limit
> bucket as one naming itself in the form, and the request-time FAPI
> client-authentication rule also runs at PAR, introspection and revocation,
> D-17); and the refresh-rotation grace window FAPI 2.0
> §5.3.2.1-9 requires, applied at beta13 to every profile, which on `standard`
> gave a bearer refresh token a 60-second replay window the server could not
> distinguish from an honest retry — recorded **open** (T-254), and T-37 amended
> to say so. **T-254 was then closed by a second decision** (2026-09-12): the
> window is confined to the `fapi2` profile, which both requires it and
> sender-constrains every token, every other client is back to the predecessor
> being revoked at rotation, and a rotated token presented again is now marked
> on its session and audited as `oauth2.refresh_token_replayed` whatever the
> window. T-37 says both halves.
> **The rest** (T-260…T-266): three CodeQL alerts of one class, a credential in
> a panic message (T-260); the explicit column lists that would have left an
> erased subject holding a telephone number and a postal address, and a SCIM
> patch that erased nothing (T-261 — and, since the 2026-09-12 residual pass,
> the lists themselves are gone: one declared inventory of what each `user`
> column means, both erasure statements rendered from it, and a gate that
> introspects the live schema and fails on a column classified nowhere); the datastore's own write-conflict phrasing
> going unrecognised by the single-use guard — fail-closed, and now one marker
> set, with the contended write answering `503` and `Retry-After: 1` since the
> 2026-09-12 residual pass rather than the `500` an IdP reads as a failed sync
> (T-262); RFC 8705 §2.2 self-signed client certificates admitted under an
> opt-in listener policy, with the trust level carried to every consumer so
> device authentication refuses one and `tls_client_auth` demands a chain
> (T-263); a Vault CA bundle that parsed to nothing and silently fell back to
> the public trust store (T-264); the admin UI's redaction missing a prefixed
> key and an Axios error path (T-265); and contract 1.40–1.42's alias and
> Basic-authentication rules (T-266). Seven existing entries gained clauses:
> T-37, T-58, T-163, T-164, T-166, T-172 and T-236. The open register neither
> gains nor loses: T-254 entered it and left it in the same release, closed by
> the decision above, so AXIAM's own request path carries **no open finding at
> all** and the sentence below says so. The OAuth2/OIDC compliance
> row changes substance for the first time: the suite has now been run, four
> plans, 165 modules, zero `FAILED` on 2026-09-11, with the receipts published
> green and red alike — a self-run against a working-tree build, not a
> certification, and `REVIEW`/`WARNING` are not counted as passes. **The
> website was not touched in this pass**: `gen:threat-model` was run only to
> confirm the model parses and yields these numbers, and reverted.
>
> **Beta12 remediation pass (`remediation-plan-2026-09-04.md`).** The wave below
> wrote down, in the model's own words, what it could not close. This pass is
> those residuals plus three small hardenings the same review found. **The whole
> plan — R-1 through R-7 — has landed.** Only R-1 moves a count; every other
> threat these touch was already Mitigated, except T-216, which stays **Open** on
> purpose:
>
> - **R-1**: the gRPC listener no longer asks tonic to terminate TLS — it
>   completes each handshake with `tokio-rustls` and hands tonic an
>   already-encrypted stream — which lets it resolve its leaf through the *same*
>   `ReloadableCertResolver` the REST listener serves from, and lets the
>   configuration pin TLS 1.3. That closes **T-234** (the only *open* threat the
>   wave added) and removes the TLS-version caveat T-233 and T-214 both carried,
>   taking the model to **236 threats, 220 mitigated / 16 open**; the deployment
>   diagram goes from 6 open to 5. The open register below loses T-234
>   accordingly.
> - **R-2** closes the residual T-235 recorded, in all eleven SDK repositories:
>   the §27 drift-check runs on tag pushes and the publish job depends on it, so
>   a stale management surface fails before a version number is spent.
> - **R-3**: the deployment-origin rule on a federated `redirect_uri` now applies
>   to all four start operations rather than the two cross-site ones, so on the
>   OIDC and plain-OAuth2 flows the identity provider's registered-redirect
>   comparison is a second, independent layer instead of the only server-side
>   check — narrowing **T-219** and retiring `TODO(T19.14)`, whose per-config
>   allowlist is superseded rather than deferred. Contract §12.1 rule 12a widened
>   to match (1.39), additive and restrictive server-side only, with no SDK code
>   changes. It asks one thing of one class of deployment: an SPA on an origin
>   other than the issuer's, signing in through OIDC or OAuth2, must set
>   `AXIAM__AUTH__SSO_SPA_ORIGINS` — the requirement the other two flows have
>   imposed since beta08.
> - **R-4** makes a `TRUSTED_HOPS` misconfiguration observable. The fallback to
>   the connection peer was correct and *silent*, and silence is how the
>   off-by-one T-212 describes went unnoticed. Both listeners now warn once per
>   process and count every discard
>   (`axiam_rate_limit_xff_discarded_total`), and the boot log states the value
>   and its derivation rule together. Narrows T-212 and T-233.
> - **R-5** moves `ReactorAdminService` out of the authorization rate-limit
>   family and into the administrative one, so an admin surface is no longer
>   sized like — or raised with — the hot path. Closes the follow-up T-233
>   named.
> - **R-6** puts `/health/jobs` in the OpenAPI document. It is the endpoint an
>   operator alerts on to learn a background sweep has stopped, and it existed
>   in the server and in no generated document. Deliberately still not §27 SDK
>   surface. Completes what T-213 relies on.
> - **R-7** makes the Vault seal type checkable. AXIAM cannot configure
>   auto-unseal; `just vault-status` can now say, in one line, that this
>   deployment does not have it. **T-216 stays Open — the control is a check,
>   not a seal.**
>
> **Beta08…beta11 wave (model 2.11.0).** Twenty-five threats enter the model,
> bringing it to **236 threats, 219 mitigated / 17 open**, in three groups. Two of
> them had been written into the STRIDE document at beta08 but never into the
> Threat Dragon JSON, so the website has been rendering a model its own source
> document had outgrown. The first is the public login-provider surface — the
> unauthenticated providers listing that cannot distinguish an unknown organization
> from an unconfigured one, the 60-second single-use handoff codes confined to the
> deployment's own SPA origin, the plain-OAuth2 variant with its downgrade stated,
> provider emails adopted only when affirmatively verified, Entra's templated
> issuer, organization→tenant inheritance and the uploaded button icons
> (T-218…T-225, on four new federation-diagram elements). The second is the
> publicly exposed backend terminating its own TLS — the `TRUSTED_HOPS`
> off-by-one, the unrouted health endpoints, the hot-reloaded leaf, the
> forwarded-client-certificate header now off by default, the Vault seal, and the
> cleartext container hop (T-212…T-217, on a new device actor and the renamed
> proxy → server flow). The login-provider threats had been numbered T-163…T-170,
> continuing the federation section's own sequence, which collided with numbers the
> model already held for the OAuth2 single-use credentials and the SDK `cnf`
> threats; they were renumbered T-218…T-225 on entering the model, and the four
> code comments that cite them moved with them. The third group is new for
> beta09…beta11 (T-226…T-236): an assignment naming no resource is tenant-wide
> rather than inert, with the upgrade hazard that creates written down (T-226);
> scoped grants inherit down the resource lineage without widening sideways or to
> unrelated resources (T-227); the authorization-check endpoints resolve the acting
> tenant through the same reach check as every other route, in one implementation
> rather than two (T-228); WebAuthn user verification is a tightening-only security
> setting, defaulting to `preferred`, that the usernameless path ignores and that
> never weakens a credential enrolled under `required` (T-229, T-230); the Vault
> seeder can no longer mistake a refused read for an empty Vault and mint fresh
> keys over the live ones — a password reset for every user, caused by a restart
> (T-231); the server's Vault policy is one checked file, and the token holds
> read plus CA-key writes rather than read-only, which T-180 and T-216 now say
> (T-232); gRPC may be published, but only through the same edge as REST and only
> as a service allowlist, because a bare port-forward lets a client mint its own
> rate-limit buckets (T-233); the gRPC certificate could not be hot-reloaded, recorded
> **open** with the restart the runbook used to bridge it — closed since, by R-1
> above (T-234); a
> release regenerates each SDK's §27 surface from the spec it vendors (T-235); and
> the dependency-audit gate tells a registry outage apart from a clean audit and
> fails on a stale suppression (T-236). Nine existing entries gained
> cross-referencing clauses (T-43, T-127, T-180, T-193, T-199, T-201, T-212,
> T-214, T-216). The open register below loses T-118 — closed at beta03 but still
> listed here — and gains T-216 and T-234; AXIAM's own request path still carries
> no open Critical or High finding. The coverage tables are refreshed from the
> model, and the prose under *How AXIAM defends each layer* gains the matching
> paragraphs. **The website was not touched in this pass**: `npm run
> gen:threat-model` was run only to confirm the model parses and yields these
> numbers, and reverted. `src/security.ts`, `src/version.ts`, the generated files
> and the Docs pages the same releases changed are the plan's job.
>
> **Beta05…beta06 wave (model 2.10.0).** Twelve new mitigated threats,
> T-200…T-211, bring the model to **211 threats, 196 mitigated / 15 open** —
> most of them found by the E2E permission matrix run against the production
> image rather than the preview proxy. On the authorization diagram: the
> organization-principal guard (B-04 — a tenant super-admin could flip a CA's
> mTLS trust-anchor flag and mint sibling-tenant identities; T-202, which also
> records B-08's MDS-refresh gap and B-09's `/auth/me` wildcard), the single
> `ORGANIZATION_LEVEL_ACTIONS` list that makes the seeded grant data agree with
> the guard (T-203), tenant-scoped role assignments — `tenant_scope`, schema 51
> — enforced at all four doors (T-204), and reach-filtered organization and
> tenant rosters (T-205). Enrolling a passkey now turns the second-factor
> requirement on (T-201); a bearer-only machine caller is exempt from the CSRF
> cookie while bearer-plus-cookie deliberately is not (T-200); device
> authentication requires the chain to reach a CA enabled as an mTLS trust
> anchor on the proxy-terminated path exactly as on the native one (T-206); a
> rolling deployment no longer logs the surviving replicas out of SurrealDB
> (T-207); the shipped nginx config is now the artifact CI measures (T-208);
> the admin UI namespaces its query cache by acting tenant so a switch cannot
> keep rendering the previous tenant's rows (T-209); the contract names the
> acting-tenant header the server actually reads — `X-Axiam-Tenant`, contract
> 1.36 (T-210); and the assignment dialogs offer the same scope pickers
> everywhere roles are assigned (T-211). `npm run gen:threat-model` has been
> re-run, `src/version.ts` stamps `1.0.0-beta06` / 2026-08-30, and the prose is
> mirrored in `src/security.ts` in the same change: the passkey-is-a-factor
> clause under *Authentication & sessions*, the organization-principal-guard
> and tenant-scope bullets under *Authorization & tenant isolation*, the
> trust-anchor chain-walk clause under *PKI*, and the tenant ↔ tenant boundary
> row.
>
> **Not affected by the beta07 docs pass (2026-08-30).** The Docs, News and
> Roadmap sections were brought to `1.0.0-beta07` in a separate pass
> ([`website-docs-beta06-improvement-plan.md`](website-docs-beta06-improvement-plan.md),
> which carries its execution record). That pass did not touch `security.ts`,
> `threatModel.ts`, `threatModelSummary.ts` or the Threat Dragon model, and
> `SECURITY_VERIFIED_RELEASE` deliberately stays at `1.0.0-beta06`: beta07
> changed nothing security-relevant, and the constant records when someone last
> re-derived these claims rather than the newest tag. `npm run
> gen:threat-model` was re-run to confirm the generated files are in sync with
> the model; it produced no diff.
>
> **Beta03 hardening pass (model 2.9.0).** Three mitigations changed after the
> wave below, and one threat closed. T-118 (audit trail deleted along with the
> tenant) is **Mitigated**: deleting a tenant now requires its audit trail to
> have been exported in the previous six hours, and the deletion is recorded in
> the system audit log naming the export that authorised it. T-180 (Vault
> concentrates every long-lived secret) and T-148 (compromised release pipeline)
> stay Open with narrower residuals — `just vault-status` now reports the token's
> real capabilities rather than only which secrets exist, and every release
> workflow in the fleet pins its actions by digest and attests the artifacts it
> publishes. T-148's residual narrowed once more when the two Maven Central
> pipelines — the only two of eleven that still hold a stored registry
> credential — began publishing keyless Sigstore bundles alongside their PGP
> signatures, so the artifact set Central itself serves carries a statement of
> build origin the Portal token cannot forge. The model is **199 threats, 184
> mitigated / 15 open**; `npm run gen:threat-model` has been re-run.
>
> The 1.0.0-beta03 pass records the beta01…beta03 wave as thirteen new mitigated
> threats, T-187…T-199, bringing the model to **199 threats, 183 mitigated / 16
> open** (model 2.8.0 — see the beta03 hardening note above for the three
> mitigations that moved after it): organization-level principals and the explicit
> `SubjectScope` cross-tenant claim on the authorization diagram (T-190…T-193);
> tenant signing CAs, per-CA Vault key custody with inheritance, the
> custody-migration key-destruction fix, CSR constraint enforcement and the mTLS
> trust-anchor bundle with hot reload on the PKI diagram (T-194…T-198); the
> organization-threshold lockout fix and the logout removal-cookie fix on the
> authentication diagram (T-188, T-189); the user-deletion erasure/identifier-release
> fix on the system diagram (T-187); and the OpenAPI content digest that keeps the
> eleven vendored SDK specs honest (T-199). T-95…T-98 gained the matching custody,
> RSA-keygen, issuer-bound-validity and tenant-CA clauses, and the tenant ↔ tenant
> trust-boundary row now names the organization-scope claim. `npm run
> gen:threat-model` has been re-run, `src/version.ts` stamps `1.0.0-beta03` /
> 2026-08-28, and the prose changes are mirrored in `src/security.ts` in the same
> change: the cross-tenant-claim bullet and decision-cache sweep under
> *Authorization & tenant isolation*, the tenant-signing-CA / custody /
> mTLS-anchor bullets under *PKI*, the lockout-threshold and removal-cookie
> clauses under *Authentication & sessions*, and the boundary and asset-table
> rows. The Docs section (not Security) has its own pending pass, planned in
> [`website-docs-beta03-improvement-plan.md`](website-docs-beta03-improvement-plan.md).
>
> Before that: the alpha38 change to the section was presentational and added no claim: the
> threat-model explorer now renders each threat's `T-nnn` identifier as a
> copyable anchor and keeps the diagram, element and threat selection in the URL
> (`#/security/diagram/8/T-186`), so a threat cited in a commit message, the
> STRIDE model or the SDK contract can be linked to; it filters by severity,
> STRIDE category and free text as well as by open-only. Coverage by STRIDE
> category and by severity, and the open risk register, are now on the page —
> all three emitted by `scripts/gen-threat-model.mjs` into
> `src/threatModelSummary.ts` rather than typed in, so they cannot drift from the
> model. Compliance rows link to the evidence file behind each status, and the
> release the claims were verified against is stamped on the page from one
> constant, `website/src/version.ts`. The corresponding tables and the stamp are
> mirrored in this document.
>
> The alpha38 pass records the contract 1.28 SDK surface —
> WebAuthn (§24), account lifecycle and MFA enrolment (§25) and PAR (§26) in all
> eleven SDKs, plus the §22 reactor protocol core in Swift, C and C++ over a
> caller-supplied transport — as four new mitigated threats on the SDK diagram
> (T-183…T-186), and notes on T-182 that the passkey `finish` handlers now emit
> the same cookie triple and CSRF header as the password path (the alpha38
> server fix). That brings the model to 186 threats, 170 mitigated / 16 open;
> `npm run gen:threat-model` has been re-run and the SDK bullets below extended
> in the same change. Before that: the alpha37 pass closed six threats the remediation work
> shipped — NetworkPolicies applied (T-125), a jobs-health endpoint (T-129), the
> broker vhost (T-131), the file/Vault secret providers in the manifests (T-132),
> the MDS staleness bound (T-153) and the default audit-retention window
> (T-119) — and added T-182 for the usernameless passkey sign-in path, with
> `src/security.ts` and the generated model files updated in the same change. Before that, the page
> first went live from a version of this document verified against `3ede4d19`
> (2026-08-04). Both were then brought up to `1.0.0-alpha34`:
> OPAQUE (RFC 9807) replacing SRP, HashiCorp Vault as the production secret
> provider, TLS-only AMQP, SCIM provisioning tokens, deny-override shipping
> (SEC-040 closed — it is no longer listed as an accepted trade-off),
> sender-constrained OAuth2 clients and tokens, the WebAuthn MDS3 attestation
> policy, the SurrealDB persistent-storage-engine requirement, and the
> SEC-096…SEC-107 remediation wave. `npm run gen:threat-model` has been re-run
> (the Threat Dragon model gained threats T-176…T-181 and closed T-16/T-87, and
> `src/threatModel.ts` / `src/threatModelSummary.ts` are regenerated from it),
> and the prose blocks in `src/security.ts` now match the sections below. The
> alpha34 claims were written against the shipped code and its design documents
> (`opaque-design.md`, `docs/deployment/vault.md`,
> `scim-provisioning-token-design.md`, `remediation-plan-2026-08-15.md`); the
> older claims retain their 2026-08-04 file-and-line verification in the analysis
> document.
>
> **Keeping the two in step.** When this document changes, mirror the change into
> `src/security.ts` in the same commit. Three bullets there deliberately place
> their emphasis differently from the Markdown here — the `redirect_uri` bullet,
> the mounted-Secret-files clause, and the SurrealDB storage-engine bullet. The
> site's inline renderer splits on backticks before it handles `**`, so a bold
> span that encloses a code span leaves the rest of the sentence bold; in each
> case the claim is identical and only the bold markers moved.
>
> **Where it lives.** A top-level **Security** nav entry, alongside Docs, SDKs,
> Benchmarks and Roadmap. In `website/`:
>
> 1. `src/types.ts` — `"security"` is part of the `Page` union.
> 2. `src/components/Header.tsx` — the `Security` nav item; `src/App.tsx` routes it.
> 3. `src/security.ts` — this document as `DocBlock` content, one entry per section.
> 4. `src/pages/Security.tsx` — the page: hero, sticky section index, article.
> 5. `src/components/ThreatModelExplorer.tsx` — the interactive diagram browser.
> 6. `src/threatModel.ts` / `src/threatModelSummary.ts` — **generated**, do not edit.
>    Run `npm run gen:threat-model` after changing the Threat Dragon model; the
>    generator (`website/scripts/gen-threat-model.mjs`) reads
>    `ThreatDragonModels/Axiam/Axiam.json` and re-emits both.
> 7. `src/version.ts` — the release and date the claims were last verified
>    against, quoted by the page's stamp. Hand-maintained on purpose: it records
>    when someone re-derived the claims, which no version file can tell us.
>
> All ten diagrams render from that model, and every number on the page — the
> headline stats, the coverage tables by area, STRIDE category and severity, and
> the open risk register — is interpolated from the generated summary rather than
> typed in, so the page cannot drift from the model. Prose numbers quoted in this
> document are the only ones maintained by hand.
>
> **Content mapping.** The structure here maps onto the existing `DocBlock` model
> in `src/docs.ts`: `##`→`h`, paragraphs→`p`, bullet lists→`list`, tables→`table`,
> and the blockquote marked **Caution**→`warn`. The eight subsections under
> *"How AXIAM defends each layer"* are the sidebar entries under that group.
>
> **Three things not to change when adapting the prose:**
>
> - **Do not upgrade the hedges.** "No open Critical or High finding *in AXIAM's
>   own request path*", "self-assessment, not a certified audit", and the alpha
>   caution are all load-bearing and deliberately scoped. Removing a qualifier
>   turns an accurate statement into a false one.
> - **Do not add claims.** Everything here is backed by verified code. A plausible
>   extra bullet is the one thing on the page that would not be.
> - **Keep the shared-responsibility section.** It is the part that makes the rest
>   credible, and it is where a real deployment gets its hardening checklist.
>
> **Resolved TODO:** the closing line used to carry a placeholder security
> contact. [`SECURITY.md`](../SECURITY.md) now exists at the repository root —
> supported versions, what to include in a report, the response and disclosure
> timeline, and what is out of scope — and the page links to it alongside GitHub's
> private advisory form. Keep the two in step if either changes.

---

## Security at a glance

AXIAM is an identity and access-management platform, so it is itself a piece of
security infrastructure: a weakness here is a weakness in every application that
trusts it. The project treats that seriously. Security is not a feature bolted on
at the end — it is designed in, verified continuously, and documented honestly,
including the risks AXIAM cannot close on its own.

Three principles run through the whole system:

- **Secure by default.** The safe configuration is the one you get out of the box.
  Authorization is default-deny, TLS 1.3 is the floor for external traffic, tokens
  live in `HttpOnly` cookies, secrets are encrypted at rest, and a missing
  encryption key fails startup rather than silently substituting a weak one.
- **Defense in depth.** No single control is load-bearing. Tenant isolation is
  enforced at the handler, the query and the graph-traversal layers; a stolen
  token is short-lived, signature-pinned and revocable; a forged message must pass
  transport, signature and freshness checks before it is acted on.
- **Honest about the boundary.** A threat AXIAM cannot close from inside the
  application — backup encryption, cluster RBAC, per-service broker credentials —
  is written down as an open item with guidance, not quietly assumed away.

The system is verified against a **STRIDE threat model of 578 threats** and a
compliance self-assessment covering **OWASP ASVS Level 2, ISO/IEC 27001:2022,
the EU Cyber Resilience Act and GDPR**, with its OAuth2/OIDC surface checked
against the relevant RFC and OpenID conformance matrices and run against the
OpenID Foundation's conformance suite, with the receipts published green and
red alike.

---

## The threat model

AXIAM maintains a formal threat model in **[OWASP Threat Dragon](https://www.threatdragon.com)**
format, built with the **STRIDE** methodology (Spoofing, Tampering, Repudiation,
Information disclosure, Denial of service, Elevation of privilege). It is a
design-level model: it reasons about the system's data flows and trust boundaries,
and records the specific control that answers each threat — or marks the threat
open and says why.

| | |
|---|---|
| Methodology | STRIDE, per-element |
| Tool | OWASP Threat Dragon (model schema v2) |
| Diagrams | 10 |
| Threats identified | 578 |
| Mitigated / Open | 543 / 25 |
| Not applicable (specified, not built) | 10 |

Every threat is examined against the STRIDE categories that apply to its element
type (actor, process, data store or data flow). A threat is marked **mitigated**
only where a control exists in the codebase and can be pointed at; where the
residual risk is accepted, deferred, or belongs to whoever deploys AXIAM, it stays
**open** and explains itself. An honest open item is more useful than an
optimistic closed one. A third status, **not applicable**, is used for one thing
only: entries written for a surface AXIAM does not have, so that a build would
start from them. They count in the total and in neither of the other two, and
each becomes mitigated or open in the commit that builds what it describes. It
is never a way to park a threat against something that exists: where a recipe
AXIAM ships stands in for part of that surface (the operator-run FreeRADIUS
recipe of `1.0.1`), the entries it answers are judged for the recipe, and are
mitigated or open like any other; and where AXIAM builds part of it (the
decision route and network management API of `1.1.0`), the entries of what it
built are judged for that code.

### Coverage by area

| Area | Threats | Open | Not built |
|---|---|---|---|
| System context | 42 | 3 | 0 |
| Authentication & session management | 50 | 0 | 0 |
| OAuth2 / OIDC authorization server | 101 | 0 | 0 |
| Federation (SAML SP and IdP, OIDC RP & directory) | 139 | 3 | 0 |
| Authorization engine (RBAC, hierarchy, scopes) | 33 | 0 | 0 |
| PKI, certificates & IoT device identity | 39 | 2 | 0 |
| Audit, webhooks, email & notifications | 60 | 3 | 0 |
| Deployment & platform (Kubernetes) | 38 | 7 | 0 |
| Client SDKs & admin-UI integration surface | 45 | 3 | 0 |
| RADIUS front end (native listener not built — G-11, declined; FreeRADIUS recipe, 1.0.1; decision route, 1.1.0) | 31 | 4 | 10 |

The concentration of open items in *Deployment* and *Client SDKs* is deliberate
and expected: those are the two areas where security is a shared responsibility
between AXIAM and the people who run and integrate it. The five diagrams of
AXIAM's own request path — authentication, OAuth2 and tokens, federation,
authorization, PKI — carry **five** open items at model 2.51.0. One is a gap in
AXIAM itself, on the audit-signing key (T-103, see *Audit & accountability*); the
other four are residuals that land at least partly outside AXIAM: a key extracted from a
device (T-94), a partner's IdP populating the user table under opt-in
just-in-time provisioning (T-161), a leaked SAML signing key that service
providers pinned (T-306) and a service provider's own session outliving the
AXIAM session (T-380). Four more closed at model 2.38.0: a relying party's
access token approving a device authorization (T-447, #549), a locked account
told apart from an unknown name (T-469, #564), no published certificate
revocation list (T-102, #565) — each issuing CA whose key AXIAM holds now
publishes one, and the OAuth2 mTLS client methods read a certificate's status
as device sign-in does — and a revocation that never reached Vault's own list
for a CA whose key Vault's PKI engine holds (T-470), now forwarded there. The directory identity source carries none:
its last open item — with just-in-time provisioning on, a sign-in for a name
AXIAM holds no account for reached the directory with no AXIAM counter in front
of it (T-332) — closed with a failure counter per tenant and login name, as the
trade-off before it, a tenant's directory host held to no address policy
(T-300), closed with the connector's address guard. Three entered with the SAML
identity provider's issuer: a leaked signing key outlives its retirement at
service providers that pinned the certificate (T-306), credential rotation waits
for a promote verb (T-309), and a `SessionIndex` shared by every SP of one
sign-on lets colluding SPs correlate it (T-312); a fourth that entered with it —
whether an email `NameID` may carry an address AXIAM never verified — was
decided by the SSO endpoint, which asserts an address only when it was verified
or the account activated (T-313). The Low item the SSO endpoint added — a
`RelayState` and the pending sign-on handle reaching the request log through the
request tracer's record of the query string (T-325) — closed when the tracer
began redacting query values, which also took `/oauth2/authorize`'s `state`,
reset tokens and search terms out of the log. The one it briefly carried, the
60-second grace a rotated refresh token keeps, was recorded open at 1.0.0-beta13
rather than absorbed and then closed by a decision: the grace now applies only
to the FAPI 2.0 profile that requires it and sender-constrains every token, and
a rotated token presented again is marked and audited whichever way it is
answered (T-254). And the two Medium items that had sat on the token service and
on the SDK route guard since the first version of the model — the fifteen-minute
revocation window, seen from each side — closed together at 1.0.0-beta14, when
the optional revocation feed the server publishes gained a poller in all eleven
SDKs (T-39, T-143). The twenty-eight SAML identity provider entries of model
2.25.0 (T-357 … T-384) were open for a reason none of these had: they were
written before the code they describe, so they close as the registry routes,
the metadata endpoint and single logout land — all but T-380, a service
provider's own session outliving the AXIAM session, which is accepted. The
registry routes, SP metadata import and the metadata endpoint have landed
(T23.2.5): T-357 … T-365 and T-367 … T-369 are mitigated, and so is the rotation
window, T-309. Single logout has landed too (T23.2.4): T-366, T-370 … T-379,
T-381 … T-384 and the per-SP `SessionIndex`, T-312, are mitigated, leaving only the
accepted T-380. The seventeen Shared Signals Framework entries of model 2.27.0
(T-385 … T-401) entered with the transmitter's security core: thirteen mitigated
with their tests, and four open — the push endpoint at delivery time, event
flooding and the poll buffer until the delivery task lands (T-392, T-394, T-395),
and SET replay until the SDK receiver helper that de-duplicates `jti` ships
(T-388). The delivery task has landed (T23.5.3, model 2.28.0): T-392, T-394 and
T-395 are mitigated, leaving only T-388 — which closed at model 2.37.0, when
the receiver helper shipped in all eleven SDKs with its replay test (contract
1.58, 2026-10-09). The four delivery entries of model
2.29.0 (T-402 … T-405) add one open item, and it is accepted rather than
deferred: an SSF event that cannot be produced or queued is lost with a log line
and nothing else, because a logout must not fail when a receiver's queue is
down (T-405). The fourteen outbound SCIM entries of model 2.32.0 (T-407 …
T-420) add two open items of another kind: decisions carried to the next
security review rather than trade-offs. A dead-lettered SCIM delivery mails
every recipient of a matching notification rule once per dead letter, so a
downstream that is down or refuses AXIAM's credential floods them (T-418); and
a client-credentials target's `base_url` may be moved without its secret, so
the next attempt presents a fresh access token at the new host (T-409). Both
sit in background delivery, not on the request path. The nineteen CIBA entries
of model 2.33.0 (T-421 … T-439) add four open items of the specified-ahead
kind: the approval page (T-431), the flood of sign-in prompts it must defuse
(T-424), ping delivery's address guard (T-433) and the audit row of each
decision (T-435) close when T23.7.2 builds what they describe — no route
approves a request or delivers a ping before then. The T23.8.2 review of the
minimal profile's audit path (model 2.34.0) adds two open items: the profile's
accepted trade — queued deliveries and mail, and the audit rows they would have
written, lost on restart, with no external audit ingestion (T-445) — and T-108,
reopened because the control it described, a compliance notification when an
audit write fails, was never built. The W5 F4 review (model 2.35.0) closes six:
T-409 and T-418, decided, and the four CIBA controls, built by T23.7.2. It adds
two open items — T-117, reopened because the batched notifications it described
do not exist, so a request-path event an attacker can produce in volume mails
each recipient of a rule once per event; and T-447, an access token minted for
an OAuth2 client that can approve a device authorization in its user's name,
which the review closed for CIBA, and the 1.0.0 release wave for the device
grant (model 2.38.0) — and one mitigated entry, T-446. Model 2.36.0
adds a tenth diagram of a different kind: the RADIUS front end the G-11 spike
declined, drawn so that a future build starts from its twenty-one entries
(T-448 … T-468) — among them the limiter and lockout it must carry from its
first commit, an Access-Reject that is no user oracle, a per-NAS secret sealed,
write-only and bound to its address, a required `Message-Authenticator`, and
the MD5-only attributes treated as the weakness they are. The native front end
is not built, so most of its threats are recorded **not applicable** rather than
open or mitigated; since `1.0.1` an operator-run FreeRADIUS recipe
(`docs/pki/freeradius.md`, with an `eapol_test` end-to-end) stands in for it,
and the entries it answers are judged for the recipe: four are mitigated for it
(T-449, `Message-Authenticator` required; T-454, an upstream image referenced by
digest and nothing vendored; T-456, EAP-TLS only and TLS 1.3 only; T-459, one
tenant's signing CA as the only anchor) and two are open for it, with their
bounds stated in the guide (T-450, the EAP-TLS keys under MD5 obfuscation on
plain UDP, where RadSec is the operator's choice; T-462, the revocation lag of a
fetch interval plus 300 s plus `Session-Timeout`, with no way to end a session
already admitted). Fifteen stayed not applicable at `1.0.1`, each saying why.
Since `1.1.0` (the Live profile, formerly D4) AXIAM decides for the recipe once per authentication
and manages network segments and their reply profiles itself, and the entries
of what it built are judged for that code: five more of the diagram's entries
are mitigated for the decision route (T-457, T-461, T-463, T-464, T-468), and
ten enter (T-478 … T-487) — at `1.1.0` six mitigated and four open: three Low
residuals of the network write gate (T-481, T-483, T-484) and the price of a check
per authentication, AXIAM's availability being the network's (T-486); `1.1.1`
closed two of the residuals (T-483, T-484), so two stay open (T-481, T-486). Ten stay not
applicable: the native listener, EAP state machine and NAS registry, and three
decision entries the Live profile does not build. The same pass re-judged T-102 and reopened it: AXIAM publishes no
certificate revocation list, so a relying party that validates AXIAM-issued
certificates itself cannot learn of a revocation, and inside AXIAM only device
authentication by certificate reads a certificate's status (not the TLS
handshake, nor OAuth2 `tls_client_auth`) — closed at model 2.38.0, when each
issuing CA began publishing a list and `tls_client_auth` began reading status
(#565). The W6 F4 review (model 2.36.1)
corrects that last point and adds T-469: the lockout branch of the password
login answers without the equalising verify, so a locked account is told apart
from an unknown name — closed at model 2.38.0, when that branch and every gRPC
`ValidateCredentials` refusal began costing one verify under the same permit
(#564).
The 1.0.0 release wave also closes T-117 (#551): each rule
mails one event type at most once per window and counts the rest, the next mail
carrying the count, off the audit worker's path and with one datastore write per
replica and window rather than one per event (R1W2-01); and T-108 (#553): a request-audit row that is dropped or
fails to append is counted, shown on `/health/jobs` and, where a dead-letter
file is configured, kept in it, within a byte budget that keeps a reserve for
the GDPR records (R1W2-02).

### Coverage by STRIDE category

Each element is examined against the STRIDE categories that apply to its type — an
actor can be spoofed or repudiate an action, a data flow can be tampered with,
disclosed or flooded, a process can be all six — so the distribution below follows
the shape of the system rather than a quota. Every threat is counted once, under
the category recorded against it in the model.

| Category | Threats | Open | Not built |
|---|---|---|---|
| Spoofing | 136 | 5 | 2 |
| Tampering | 104 | 4 | 2 |
| Repudiation | 18 | 1 | 0 |
| Information disclosure | 128 | 7 | 1 |
| Denial of service | 66 | 4 | 4 |
| Elevation of privilege | 126 | 4 | 1 |

### Coverage by severity

| Severity | Threats | Open | Not built |
|---|---|---|---|
| Critical | 43 | 2 | 0 |
| High | 217 | 12 | 6 |
| Medium | 258 | 9 | 3 |
| Low | 60 | 2 | 1 |

Severity records the impact if the threat were realised, so it does not change
when the threat is mitigated: a closed Critical stays Critical, because that is
the weight the control carries. The 25 still-open items are listed one by one in
the open risk register under [Shared responsibility](#shared-responsibility), each
with the element it sits on and where responsibility for it lands.

---

## Trust boundaries

Ten trust boundaries recur across the system as built, and the table closes with
an eleventh that is drawn but whose native side is not built: the RADIUS front
end the G-11 spike declined, for which an operator-run FreeRADIUS recipe has
stood in since `1.0.1`, and which since `1.1.0` asks AXIAM's own decision route
once per authentication. A data flow that crosses one is a
place where authentication, authorization, validation and transport protection all
have to be re-established — nothing is assumed across a boundary.

| Boundary | Separates | What must hold on every crossing |
|---|---|---|
| **Public Internet ↔ AXIAM** | Browsers, SDK callers, IoT devices, external IdPs | TLS 1.3 — terminated by the server itself on the documented topology — authentication, rate limiting keyed on a peer address derived by a stated rule, CSRF on cookie requests, input validation; no cross-origin answer unless the operator lists the origin, and the browser session given only to listed `https` and loopback origins; forwarded headers (`X-Forwarded-For`, `X-Client-Certificate`) trusted only from a proxy the deployment runs; the authorization endpoint's own `SameSite=Lax` session cookie read only for a client that opted into browser sign-on, and `Secure` whatever the deployment says |
| **AXIAM ↔ data tier** | Application pods ↔ SurrealDB, RabbitMQ, Vault / Secrets | Private network, credentialed connections, TLS-only AMQP, parameterised queries, tenant scoping at the repository layer |
| **Tenant ↔ tenant** | Every tenant's data from every other's | Tenant context derived from the verified session or JWT — never from request input — and enforced on every query and graph traversal; a check about a subject that may not act (a user that is inactive, locked, deleted or anonymized; a disabled or deleted service account) is denied; cross-tenant reach only as an explicit organization-scope claim — narrowable to named tenants per role assignment — verified to stay inside the caller's organization and reach |
| **AXIAM ↔ third parties** | Outbound to IdPs, email providers, webhook receivers | SSRF guard with resolve-and-pin, HTTPS enforcement, response-size caps, HMAC signatures on webhook deliveries (`v1` SHA-256, `v2` SHA-512) |
| **AXIAM ↔ tenant directory** | AXIAM ↔ a tenant's own LDAP or Active Directory server | TLS before any bind or search — `ldaps://`, or StartTLS that fails closed — verified against the tenant's own anchors and the URL's host; referrals never followed; login names enter filters only through RFC 4515 escaping; a bounded per-tenant pool; a read-only bind account; the host resolved once and held to the deployment's address rule, the connection pinned to the vetted address; every message from the directory measured and checked before it is parsed |
| **AXIAM ↔ SAML service provider** | AXIAM's SAML identity provider ↔ the applications a tenant registered to receive assertions | Assertions always signed with the tenant's own credential, inside its validity window, under the `Issuer` of the tenant in the request path; delivered only to a registered ACS URL; five-minute validity; a pairwise `NameID` by default; failure responses never signed; an SP's logout messages accepted only signed by its registered certificate and verified per node, and AXIAM's own signed only for a session holder or a verified SP (D-38) |
| **AXIAM ↔ SSF receiver** | AXIAM's Shared Signals Framework transmitter ↔ the relying parties a tenant registered a stream for | Every SET signed with the deployment key, explicitly typed, under the tenant issuer and an audience unique across the deployment; signed only when delivered, for an enabled stream that carries the event; pushed only to an endpoint held to the outbound address policy, with a sealed credential that never follows the endpoint to another origin; stream management and polling only with the receiver's own client-credentials token carrying `ssf.manage`, for its own streams |
| **AXIAM ↔ SCIM downstream** | AXIAM's outbound SCIM client ↔ the SCIM 2.0 service providers a tenant registered as targets | Every request — the OAuth2 token request too — only to an `https` host resolved fresh to public addresses and pinned, with no redirect followed; a sealed credential bound to the URL it was registered for and opened only after the target is read again unchanged; only references on the queue and a fixed attribute set on the wire; nothing a downstream answers written into AXIAM's directory, and no downstream account touched unless its `externalId` is an id of this tenant |
| **CIBA consumption device ↔ authentication device** | The device a CIBA client runs on ↔ the user's own device, where AXIAM authenticates them | The client authenticated as at the token endpoint and never standing in for the user: only the request's own user, after a full sign-in, approves it; the hint resolves silently; the binding message bounded and printable; the request identifier stored hashed and redeemable once, by the client that started it; prompts throttled per user; a ping only to a registered `https` endpoint under the outbound address policy |
| **Server ↔ SDK / admin UI** | The server contract from its client implementations | One cross-language contract — TLS policy, secret redaction, CSRF, AMQP HMAC — enforced by CI drift and protobuf gates |
| **NAS ↔ AXIAM — native side not built** | The switches, access points and VPN gateways a tenant would register ↔ a RADIUS front end AXIAM does not have (G-11, declined 2026-10-06); the operator-run FreeRADIUS recipe of `1.0.1` terminates RADIUS in its place, and since `1.1.0` asks AXIAM's decision route per authentication | Specified for any native build, from its first commit: `Message-Authenticator` required on every profile with a shared secret and verified before anything else; the per-NAS secret sealed, write-only and bound to the address it was registered for; the tenant the authenticated NAS's alone; one Access-Reject for every failure; the listener's own limiter and the console's lockout. Built for the decision route (`1.1.0`): mutual TLS that ends at AXIAM and a certificate-bound FreeRADIUS service account as the only caller; the caller's tenant the only tenant; one negative answer whatever the cause; a reply rendered from a closed dictionary and clamped to the tenant's cap; the listener exposed to the FreeRADIUS servers alone |

### The assets worth protecting

| Asset | Protection | Compromise would mean |
|---|---|---|
| JWT signing key (Ed25519) | Secret provider — Vault in production — never in the image; the server refuses to start on key halves that are not one pair | Any identity in any tenant forged |
| Organization CA private key | Per-CA custody: AES-256-GCM at rest, or held in Vault | Any user/service/device certificate minted |
| Tenant signing CA private key | Same per-CA custody; path-length-zero intermediate | One tenant's certificates minted; revocation scoped to that tenant |
| Password hashes | Argon2id, per-user salt, pepper | Offline cracking of credentials |
| OPAQUE setup key & per-tenant OPRF seeds | Secret provider; seeds AES-256-GCM encrypted at rest | Stolen OPAQUE records become dictionary-attackable |
| MFA secrets | AES-256-GCM encrypted at rest | Second factor defeated |
| Refresh tokens & sessions | Stored hashed, single-use rotation; a 60-second grace after rotation for FAPI 2.0 clients only, and any presentation after rotation is marked and audited; a token that names a deleted OAuth2 client, or a service account whose secret was rotated after it was issued, is no longer admitted | Sustained impersonation |
| Client & webhook secrets | Hashed / encrypted, redacted from logs | Service-account impersonation; forged events |
| Directory bind secret | AES-256-GCM at rest under an optional key; write-only, never returned or logged | The tenant's directory readable by whoever holds it |
| SCIM target credentials | AES-256-GCM at rest; write-only, never returned or logged; sent only to the URL it was registered for | The tenant's downstream directory writable as AXIAM |
| CIBA request identifiers | Stored as SHA-256 only; a ping request's identifier and notification token AES-256-GCM at rest; redeemable once, by the client that started the request | A user's approval turned into tokens by someone else |
| SAML IdP signing key | RSA-4096, AES-256-GCM at rest under `pki_encryption_key`; one credential per tenant, rotated by a promote verb | Assertions for any user of the tenant, accepted by every service provider that pinned the certificate |
| SSF push credentials | AES-256-GCM at rest under `pki_encryption_key`; never sent to another origin than the endpoint's | Forged event deliveries accepted by a receiver's push endpoint |
| Network policy — segments, reply profiles, the `Session-Timeout` cap | A reserved resource subtree and permission namespace; every write through one gate that bounds it to what the writer may grant, conditional on the version read and audited with the values before and after | Devices re-placed onto other VLANs: a quarantine lifted, a fleet moved onto a privileged segment |
| FreeRADIUS decision credential | A `Service` certificate whose key lives on the FreeRADIUS host, never in AXIAM; its token bound to that certificate and accepted only over mutual TLS that ends at AXIAM; `network:decide` granted per site | Placement answers for that server's sites, and audit volume up to its allowance, until the certificate is revoked |
| Authorization graph | Private data tier, API-only mutation, audited | Silent privilege escalation |
| Audit log | Append-only: no update path, and rows are deleted only by retention and by the purge of a deleted tenant. OpenPGP signing of chosen entries on request; **gap (T-19, T-111):** nothing signs automatically, no signature is stored, and whoever can write to the database can change entries unnoticed | Loss of accountability |

---

## How AXIAM defends each layer

### Authentication & sessions

- **Passwords** are hashed with **Argon2id** at OWASP-recommended parameters
  (~19 MiB memory cost, per-user salt, server-side pepper). Plaintext passwords are
  never stored or logged.
- **Login is enumeration-safe and brute-force-resistant**: an unknown user, a
  bad password and an account serving a lockout return the same uniform failure,
  and each costs one Argon2id verify (two while a previous pepper is configured) under the same bounded hash permit — against
  a dummy hash when there is no real one to check, never the locked account's own
  — so neither timing nor, under load, the `503` status distinguishes them, and
  gRPC `ValidateCredentials` equalises every refusal the same way; failed
  attempts drive an atomic, exponential-backoff lockout that is shared
  by every credential-checking path — REST, OPAQUE and gRPC alike — and metered
  against the organization's own effective threshold (org baseline, tenant
  override), with the deployment default only as a fail-safe floor when settings
  cannot be resolved.
- **Rate limits are sized by what an operation costs, not by one global
  number.** A password verification is thousands of times more expensive than a
  permission check, so it gets its own much tighter ceiling — and that ceiling
  is deliberately *not* derived from the throughput knobs, so tuning a cluster
  for authorization volume cannot widen credential guessing as a side effect.
  The internet-facing human endpoints (login, registration, password reset, MFA)
  keep strict per-IP limits under every deployment profile, enforced
  structurally: the tuning presets are prevented from touching them at all.
  Every request path is bounded, including infrastructure endpoints like health
  and reflection — there is no unmetered route. That last sentence was not true
  of one route until `1.0.0-beta17`: the device login, `POST
  /api/v1/auth/device`, was registered with no limiter at all while every
  neighbouring auth resource carried both layers — although its happy path makes
  the server complete a TLS handshake with a client certificate, the most
  expensive work an unauthenticated caller can ask of it. It now carries both,
  as `/auth/login` does, under `AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN` — 60
  per minute per IP by default, which holds nine hundred devices
  re-authenticating once per token lifetime behind one address — and it sits in
  the machine family rather than the human one, so the `gateway` and `mesh`
  presets scale it to 300 and 3 000 for a fleet behind one NAT.
- **MFA** is built in — TOTP today, WebAuthn/passkeys for phishing-resistant,
  origin-bound second factors. TOTP codes are single-use within their window
  (replay is rejected with an atomic compare-and-set), and the MFA challenge is
  a distinct, single-use, no-authority token so the second factor can never be
  skipped by replaying it. Passkeys also work as a **usernameless, one-step
  sign-in** (discoverable credentials), and that path re-establishes every gate
  the password step would have run: account status and lockout are checked, the
  operator's login-veto hook still fires, and the anonymous start endpoint
  touches no storage — so it cannot be used to probe which workspaces or
  accounts exist. A completed passkey ceremony also leaves the browser in the
  same session posture as a password login — the same `HttpOnly` cookie triple
  and CSRF token — while non-browser clients adopt the token pair from the
  response body, as the SDK contract has them do. And enrolling a passkey is
  enrolling a *factor*: from the moment a WebAuthn credential exists, the next
  sign-in demands a second factor — an abandoned, unconfirmed TOTP enrollment is
  dropped rather than silently promoted alongside it — and removing the last
  credential turns the requirement back off. A passkey or a security key can
  also be the *first* factor: forced first-login enrolment under a tenant that
  requires MFA runs the same WebAuthn registration ceremony from the same setup
  token as the TOTP path, under the attestation and user-verification policies
  the tenant already applies, and a setup token adds an account's first factor
  and never a second — an account that already has one is refused, on both
  paths. Resetting MFA evicts every factor, the WebAuthn credentials as well as
  the TOTP secret, in the same call that revokes the sessions; and a user cannot
  reset their own account below a tenant's MFA floor — where the tenant enforces
  MFA, the self-service reset is refused with its own error code,
  `mfa_enforced`, and an administrator does it for them.
- **User verification on a WebAuthn ceremony is a policy, not a library
  constant.** `webauthn_user_verification` is an organization baseline every
  tenant inherits and may only tighten — `required` > `preferred` >
  `discouraged` — and it defaults to `preferred`, so a security key with no PIN
  can be enrolled as a *second* factor and the server records whether
  verification happened. Two ceremonies ignore the setting on purpose:
  usernameless passkey sign-in keeps `required`, because there the credential is
  the only factor and possession alone must never be a complete login, and
  attested registration keeps the `required` the library imposes. A relaxed
  setting weakens no existing credential — the policy a credential was enrolled
  under is recorded and honoured for the rest of its life — and the setting is a
  required field on the settings write, so a client cannot relax it by omission.
- **Tokens**: access tokens are **EdDSA (Ed25519) JWTs**, 15 minutes long. The
  verifier pins the algorithm and never reads it from the token header, so
  `alg:none` and HMAC-key-confusion attacks are rejected outright. Refresh
  tokens are opaque, server-stored and **single-use with rotation**: the rotated
  token is revoked and a second presentation is refused. A client registered on
  the FAPI 2.0 profile is the exception — there the rotated token is retired on
  a 60-second grace clock rather than destroyed, which is §5.3.2.1-9's recovery
  for a client whose rotation response was lost, and is affordable there because
  that profile binds every token to a key the client must also hold. Two
  genuinely concurrent rotations still cannot both find a live row. And a
  refresh token presented **after** it was rotated is never silent, inside the
  window or outside it: it is counted on the session it belongs to and written
  to the audit log as `oauth2.refresh_token_replayed`, saying how it was
  answered, and never carrying the token itself. Since `1.2.0` a replay outside
  the grace also **revokes the session it belongs to** and every refresh token
  issued under it, the successor included. Only the token's own client, passing
  the token's sender constraint, triggers that, so a thief presenting a stolen
  token cannot use it to sign its owner out; an organization that needs the
  older refuse-and-audit answer sets `oauth2.refresh_reuse_response` to `refuse`
  (T-37, T-254). In the browser, tokens live only in `Secure` / `HttpOnly` /
  `SameSite=Strict` cookies — never in `localStorage`, never in a URL — and
  logout's removal cookies are built from the same setters they clear, so the
  protective attributes are mirrored by construction rather than restated.
- **Sign-out can reach a token before it expires, without a round trip per
  request.** An access token is self-contained, so a logout, a role removal or
  an account disable does not reach a token already in a caller's hands until
  it expires — up to fifteen minutes, and the documented answer has been gRPC
  introspection, at a network round trip per request. Since 1.0.0-beta14 a
  deployment can instead publish an optional revocation feed
  (`GET /oauth2/revocations`, off by default): the base64url SHA-256 of each
  session id revoked within the last token lifetime — never an id, a subject, a
  tenant or a timestamp — bounded by the revocation rate over fifteen minutes
  rather than by history, and cacheable like the JWKS beside it. Every SDK
  route guard can poll it and refuse a revoked session within one poll interval.
  It narrows the window and is deliberately not a control: a guard that cannot
  fetch the feed behaves exactly as it does without it, the feed can only ever
  turn an accept into a reject, and local verification still decides.
- **Logging out ends the sign-in, not only the cookie.** Since `1.2.0` a
  single-session logout — `/auth/logout`, RP-initiated logout and SAML single
  logout — revokes every OAuth2 refresh token issued under the session, for
  every client and grant bound to it. It revokes them before it deletes the
  session, so a logout whose writes fail is reported as failed, never as signed
  out, and repeating it with the same credential completes it. Since `1.2.1`
  every session carries a **lineage** key, minted at sign-in and copied by every
  console refresh, so the logout also reaches the grants authorized before a
  refresh, an `id_token_hint` from before a refresh ends the live console
  session, and back-channel logout reaches every client that joined (T-249). An
  administrator's MFA reset revokes the user's refresh tokens as a password
  reset does.
- **Password reset** uses CSPRNG-generated, single-use, short-lived tokens
  (never time-ordered UUIDs), delivered over an authenticated POST, and consuming a
  reset invalidates every existing session. An optional **Have I Been Pwned**
  k-anonymity check (only a five-character hash prefix leaves the server, behind a
  circuit breaker) blocks known-breached passwords.
- **OPAQUE (RFC 9807) is available as an augmented PAKE** — off by default,
  enabled per organization or tenant, with a tenant able to tighten but never
  relax the organization baseline. With it enabled, the plaintext password never
  reaches the server at all: not a TLS-terminating proxy, not a request-body log,
  not a heap dump. Stolen OPAQUE records are not offline-attackable at KDF cost
  the way a hash corpus is — recovering a password additionally requires the
  tenant's OPRF seed, which is AES-256-GCM encrypted at rest under a key held in
  the secret provider. Unknown identities receive a stable, well-formed decoy
  response so the flow is enumeration-safe, and a failed exchange accrues toward
  the same lockout as a failed password. One audited implementation
  (`axiam-opaque`, with C-ABI and WebAssembly builds) serves all eleven SDKs and
  the admin UI, instead of eleven hand-written PAKEs.
- **SCIM provisioning uses purpose-bound long-lived tokens.** Okta and Entra can
  only present one static bearer string, so AXIAM mints one that is accepted on
  `/scim/v2/*` and nowhere else, carries no permissions of its own (the resolved
  tenant user's RBAC still decides), is stored hashed with the plaintext
  returned exactly once, and is expiring, revocable and audited. Deprovisioning
  a user through SCIM also revokes their live sessions and refresh tokens. A
  provisioning write that loses a datastore race is retried, and one that stays
  lost answers `503` with `Retry-After: 1` rather than `500` — which an identity
  provider reads as a failed sync and answers by re-sending the whole record.
  That answer is rendered by the SCIM endpoint's own error type, which for a day
  after the rest of the change still fell through to `500`; it has carried the
  `503` since 2026-09-13, with a test over the wire.

### Authorization & tenant isolation

Tenant isolation is the core guarantee of a multi-tenant IAM, so it is enforced
redundantly rather than at one chokepoint:

- **Tenant context comes from the verified session or JWT, never from request
  input.** A caller cannot name a tenant it does not belong to. The organization
  claim in a token is derived server-side from the tenant record on both login and
  refresh — it is never accepted from the client.
- **Cross-tenant reach is an explicit claim, never an inference.** Organizations
  hold their estate-wide principals in one reserved organization scope — itself a
  tenant, so every isolation control applies to it. The engine reads a subject's
  grants across a tenant boundary only under an explicit organization-scope claim
  (`SubjectScope`), which an ordinary tenant principal cannot express at all, and
  only *global* grants carry across: a resource-scoped grant names a resource in
  the organization scope, and a same-named resource in another tenant is a
  different thing. The claim is produced in exactly one place, after resolving the
  tenant record and checking it is the organization's reserved scope, and the
  `X-Axiam-Tenant` header an organization-level principal switches tenants with is
  verified to stay inside its own organization — failing closed when it cannot be
  verified. Revoking an organization-level role sweeps the decision cache in every
  tenant, not just the one the revocation happened in.
- **Organization-level actions require an organization-scoped principal, not
  merely the permission.** Creating organizations or tenants, every CA operation
  and the FIDO metadata refresh are refused to any caller whose record does not
  live in the organization's reserved scope — keyed on where the principal lives,
  not on what its roles carry, and failing closed when that cannot be resolved.
  The grant data agrees with the guard: tenant roles are seeded *without* the
  organization-level actions, a boot-time reconciler revokes ones seeded earlier,
  and a consistency test reads the handler sources to prove every withheld action
  is scope-guarded. Deployment-wide rosters honour the same boundary — an
  organization sees only itself in the organization listing, and the tenant
  roster answers each administrator with exactly the tenants it reaches.
- **Cross-tenant reach can be narrowed to named tenants.** A role assignment can
  carry a `tenant_scope` confining an organization-level account to particular
  tenants of its organization. The rule is written once and enforced at every
  door: the engine's single and batch paths filter per decision, organization-wide
  actions are refused to a confined account, the `X-Axiam-Tenant` switch refuses
  tenants outside the account's reach, and `/auth/me` reports
  `reachable_tenant_ids` and withholds the `*` wildcard so the admin UI never
  offers a control the server would refuse. Existing assignments are untouched by
  the migration — an unrestricted grant stays unrestricted until an administrator
  narrows it.
- **What a grant reaches is what the model says it reaches.** An assignment that
  names no resource is tenant-wide — the meaning the field has always been
  documented to carry, and one the engine had failed to honour, leaving such
  grants silently inert and nudging administrators toward wider ones.
  Tenant-wide, not organization-wide: an unscoped assignment in an organization's
  own tenant does not reach its member tenants. A grant on a scope constrains the
  resource that scope lives on and is inherited whole by everything beneath it,
  with denies inheriting by the same rule — and it never widens sideways (a grant
  on `billing` does not reach `payroll`) or to a scope on an unrelated resource,
  both pinned by tests. Because the first of these turns previously dormant
  assignments into live grants at upgrade, the upgrade note says how to find them
  first.
- **One acting-tenant resolution, for every extractor.** The organization-reach
  check that lets an organization-level principal act on one of its tenants is
  implemented once and shared by both request extractors, including the one the
  authorization-check endpoints bind — a second copy of that check, or a path
  without it, is exactly how a guard drifts on one route and not the others.
- **Repository queries are tenant-scoped and parameterised.** Every SurrealQL
  statement uses bind parameters — no query is assembled by string concatenation of
  user input — and carries a `tenant_id` predicate. Cross-tenant graph edges are
  stripped during permission resolution rather than followed. The isolation is
  enforced twice over: an edge that would cross tenants cannot be *written* in the
  first place, and every traversal that reads one — including group membership,
  the indirect path by which roles are inherited — re-checks the tenant at read
  time rather than trusting the write-time guard.
- **The authorization engine is RBAC, default-deny, with explicit
  deny-override.** A route with no declared permission is refused, not allowed.
  Roles cascade down a resource hierarchy with bounded, cycle-safe traversal —
  unless the assignment was made with `inherit: false`, which stops it at the
  resource it names, for allows and denies alike — and a grant carries `effect:
  "allow" | "deny"` — an explicit deny overrides every allow, at any depth of
  the hierarchy and at equal specificity, so adding a deny rule can never widen
  access and can never be undone by adding allows (asserted by an exhaustive
  property test). The `inherit` flag, new in `1.0.0-beta17`, is only safe if
  every path reads it, so it is read in the one function the single and the
  batch evaluation paths share and in both the direct and the group-inherited
  queries — a flag honoured on one path would leave a non-inheritable allow
  cascading on the other. It is refused with `400` where the engine would ignore
  it, on a tenant-wide assignment and on a global role, and it can be changed
  only by unassigning and assigning again, each of which flushes the subject's
  cached decisions. That matters in one direction especially: `false` on an
  allow narrows access, but `false` on a deny re-opens every descendant the deny
  covered, so the admin console makes the change a confirmed act rather than a
  toggle. An absent flag reads as `true`, so every existing assignment keeps its
  meaning; and making a role global after assigning it non-inheritably widens
  that assignment to everywhere, as it widens every assignment of the role — the
  console names those assignments and asks first.
- **The performance caches are off by default and never change an answer.** AXIAM
  offers two optional caches — one for authorization decisions, one for session
  validation. Both ship disabled, both are keyed per tenant, and both are invalidated
  by the mutations that could change their answer, so revoking a role or a session
  takes effect immediately on the replica that handled it. Enabling one is an
  explicit, logged decision that trades a few seconds of worst-case staleness for
  throughput — never correctness.
- **Revocation propagates across replicas, and a cache that cannot hear it switches
  itself off.** The decision cache can broadcast invalidations to every replica over
  the message broker. Those messages are signed with the same per-tenant authenticated
  envelope as the rest of AXIAM's messaging — nonce, timestamp and constant-time
  verification — so a party with broker access but no signing key cannot forge one,
  and a forged message could in any case only *drop* cache entries, never grant
  access. The design fails safe in both directions: a replica starts out not trusting
  its cache and only begins using it once it is successfully subscribed, and if a
  privilege-narrowing change cannot be broadcast, the change itself fails rather than
  leaving other replicas stale.
- **Three protocols, one engine.** REST middleware, gRPC `CheckAccess` and the
  async AMQP path all evaluate the same policy. The gRPC interceptor authenticates
  the caller and derives the tenant from its verified identity, so a service account
  cannot ask about a subject outside its own tenant.
- **Automation authenticates as itself on the management API.** Until
  `1.0.0-beta17` no management route accepted a service-account token: a service
  account could authenticate and then reach only the authorization checks, so
  automation that provisions a tenant was handed a human administrator's
  password instead — every role that person holds, revocable only by locking the
  person out, and audited as the person. Eight permission families now admit a
  service account: resources, scopes, permissions, roles and their assignments,
  groups, service accounts, certificates and webhooks. Admitted is not allowed —
  each route is authorized by the roles assigned to the account, and an account
  with no role is refused every one of them with `403`. Every other management
  route keeps a human audience and still refuses a machine token, each family to
  be argued on its own; a sweep over the permission registry and the OpenAPI
  document drives every route with real service-account tokens and pins both
  directions. Widening the surface closed four latent gaps in the extractor that
  would have mattered only once it carried real weight: a user's token narrowed
  to the machine audience by token exchange was accepted as a machine, with no
  session behind it; the user half was a copy that read the session id from the
  wrong claim; the per-tenant path binding now applies to both kinds; and
  `X-Axiam-Tenant` resolves for a service account through the same function as
  for a user, while no service account counts as an organization principal for
  issuance, so the organization CA stays human-only. The audit log now tells a
  machine's write from a person's.

### OAuth2 & OpenID Connect

AXIAM is a full OAuth2 authorization server and OIDC provider, checked against
the RFC 6749 / 7636 / 7009 / 7662 MUST matrices and OIDC Core/Discovery
conformance, and — since `1.0.0-beta13` — run against the OpenID Foundation's
conformance suite itself: the OIDC Core Basic OP plan and the three FAPI 2.0
Security Profile (Final) variants, 165 modules with zero `FAILED` in the latest
full sweep of all four plans, on 2026-09-25 — 150 `PASSED`, 10 `REVIEW` with the
screenshot each module uploaded published beside the receipts, 3 `WARNING`, 2
`SKIPPED` — receipts published green and red alike. That is a self-run, not a
certification, and the `REVIEW` and `WARNING` verdicts
are published rather than counted as passes.

- **Authorization Code with PKCE (S256 only)** — the `plain` method is rejected;
  public clients prove possession with the verifier rather than a secret. The
  implicit grant is not offered.
- **Exact `redirect_uri` matching** — no wildcards, no prefix matching, no
  normalisation that could widen the match, closing the open-redirect class. The
  one relaxation is the port of a loopback redirect, which RFC 8252 requires —
  below.
- **Single-use authorization codes** bound to client and redirect URI; **refresh
  rotation** that can only narrow scope, never widen it, and that revokes the
  predecessor — except on the FAPI 2.0 profile, where §5.3.2.1-9's 60-second
  grace applies and every token is sender-constrained. A rotated refresh token
  presented again is audited either way, and outside the grace revokes its
  session (see *Authentication & sessions*); since `1.2.0` a replayed code
  revokes the refresh tokens issued under its session as well as the session
  itself. `state` and `nonce` required and verified.
- **Introspection and revocation require client authentication** and are scoped
  to the caller's own tenant; unknown tokens return the uniform inactive response.
- **userinfo is scope-filtered**; JWKS publishes the active key plus a bounded
  rotation-overlap window.
- **Clients can authenticate without a copyable secret, and tokens can be bound
  to their holder.** Mutual-TLS client authentication (RFC 8705) and
  `private_key_jwt` assertions (with a single-use `jti` and a hard lifetime cap)
  replace the shared `client_secret`; certificate-bound and DPoP (RFC 9449)
  access tokens make a leaked token useless without the private key that
  presented it — and a token obtained through token exchange inherits the
  sender-constraint the exchanging client proved, so the exchange path cannot be
  used to launder a bound token into a bearer one. Every authorization response
  carries the RFC 9207 `iss` parameter, closing the authorization-server mix-up
  class. Assertion and proof verification derives the algorithm from the key
  material, never from the token header. The authorization code itself can be
  bound to a DPoP key (`dpop_jkt`, from either carrier RFC 9449 §10.1 names),
  and a code whose key the caller cannot demonstrate is refused *before* it is
  consumed, so a wrong caller cannot burn it. A self-signed client certificate
  (RFC 8705 §2.2) can be admitted under an opt-in listener policy, and the trust
  level it earned — chained to an anchor, or self-asserted — travels with it to
  every consumer, so it can authenticate exactly one thing: the client whose
  thumbprint an administrator registered. An mTLS host separate from the issuer
  is published as RFC 8705 §5 aliases — absent by default, never covering the
  front channel, and failing closed rather than silently dropped when
  misconfigured.
- **A bound token is checked against *this* request, every time.** Signature
  and expiry are facts about a token and are cached; which certificate the
  connection presented and which proof accompanied it are facts about the
  request, and the extractors every protected route runs re-derive them even
  when the cached identity is used — the cache had once let a bound token pass
  as a bearer one, which the conformance suite found and the model records as
  the Critical it was. A DPoP proof is single-use at the resource endpoints as
  well as at the token endpoint, recorded through the same store *after* it
  verifies so that forged proofs cannot burn a victim's key, and refused when
  it cannot be recorded. Every OAuth2 access token names its session in `sid`,
  so a password or MFA reset revokes the tokens in flight — and so a replayed
  authorization code revokes the session it minted, as RFC 6749 §10.5 asks,
  with the cost stated: a legitimate client retrying after a lost response is
  signed out exactly as an attacker would be.
- **Relying parties reach a sign-in page, and only the ones that opted in.**
  `/oauth2/authorize` can answer an anonymous browser — a relying party's
  redirect is a cross-site navigation on which the `Strict` API cookie never
  travels — through a per-client `browser_sso` switch, off by default, and an OP
  session cookie scoped to that one path, `HttpOnly`, `Secure` whatever the
  deployment flag says, and `SameSite=Lax` because it must be: it travels on a
  top-level navigation and not inside a frame, so hidden-iframe probing fails
  closed. The `return_to` is exactly the authorization endpoint plus a query,
  validated by the builder, by the deployment-origin rule and by the SPA before
  it navigates; a hop carries a marker so a chain is at most two authorization
  requests and one sign-in page; and with the switch off the answer is the same
  `401` object it always was, byte for byte.
- **A parameter AXIAM will not honour is refused, never silently dropped.**
  `prompt`, `max_age`, `acr_values` and `id_token_hint` change what a token
  *means*; a server that accepts them and acts on none has told the relying
  party it got a guarantee it did not get. A per-client honour lane makes them
  mean what they say — the `acr` claim is computed from the session's own
  authentication evidence through a function no request parameter can reach,
  `max_age` allows no leeway in the relying party's disfavour, and `prompt=none`
  from an anonymous browser is refused — while a FAPI 2.0 client is refused
  them outright, and request objects are rejected rather than half-implemented.
  Authentication evidence is dated by the upstream provider for a federated
  login and copied, never restamped, across refresh. The cosmetic parameters
  are honoured without becoming an oracle: `login_hint` is carried and looked
  up by nothing, `ui_locales` is matched on the server against the five shipped
  locales, `display` is allow-listed.
- **Sensitive claims sit behind four gates, re-asked on every call.** The
  `address` and `phone` scopes release data AXIAM holds for no purpose of its
  own, so an organization must enable them (a tenant may only disable), the
  operator must register them on the client, the end user must consent per
  client and per exact scope set, and the client must not be on the FAPI
  profile that collects no consent — all four checked at every UserInfo call,
  so withdrawal takes effect on the relying party's *next* request with the
  token it already holds. They are returned from UserInfo only, never in an ID
  token; the `claims` parameter cannot name them into release; and a release is
  audited by claim name, never by value. Withdrawal is one call, with no
  confirmation step (Art. 7(3)). Erasure and export now name every
  personal-data column explicitly — the alternative was an erased subject
  holding a telephone number indefinitely — and the compliance document warns
  whoever adds the next column.
- **Discovery describes a tenant without enumerating tenants.** The document
  can name the tenant it describes in its endpoint URLs — from the caller, or
  from a configured default that states a fact in a document and is not a
  fallback in a handler, so no endpoint's behaviour changed — and an unknown
  tenant is answered identically to a known one apart from the value it
  echoes. Errors reach the relying party by redirect when the target is
  registered, are rendered as a page for a person only on an explicit
  `Accept: text/html`, and that page echoes nothing the request carried.
- **A request that cannot succeed is refused before anyone is asked to sign in
  for it.** The authorization endpoint could not look at a pushed request while
  answering an anonymous browser — a `request_uri` is single-use and is spent
  only once there is a principal to spend it for — so a handle that was already
  used, expired, or issued to a different client sent a person through a sign-in
  and was refused on the way back. It is now read first, by a read that spends
  nothing: a handle that is merely unfinished still reaches the sign-in page, so
  a `request_uri` may still be presented twice before the first authorization
  completes, and the single-use decision stays exactly where it was. A missing
  or unsupported `response_type` is decided the same way, before the hop, and
  only when no `request_uri` is present, because with PAR the pushed value is
  the authoritative one. Both refusals reach the relying party — as
  `invalid_request_uri`, the code it can act on by pushing again — only on a
  `redirect_uri` that client registered, compared exactly, with the request's
  own `state`; anything else is answered in place, and a handle issued to a
  different client keeps `invalid_request`, so the two failures stay
  distinguishable. On the FAPI 2.0 profile a pushed `state` or `nonce` is
  bounded at 256 characters, six times what a 32-byte value needs, because an
  unbounded opaque value is a payload channel; the `standard` profile is
  deliberately left alone, since a cap is a breaking change for a client that
  packs data into `state`, and there the exposure is an authenticated client
  reflecting text into its own registered redirect under a 16 KiB body cap.
  Measured per module against the OpenID Foundation suite, eight modules moved
  from `REVIEW` to `PASSED`, and the 2026-09-18 full sweep carries all eight as
  passes.
- **Basic client authentication is accepted, and not recommended.** The OpenID
  Foundation's Basic OP plan runs 37 of its 38 modules with
  `client_secret_basic`, so AXIAM accepts it — decoded as RFC 6749 §2.3.1
  actually specifies, kept out of every log AXIAM writes, and never a second
  way in for a client registered for the body channel. AXIAM's own SDKs never
  send it, the operator guide says to audit what your ingress logs first, and
  the strong methods remain the recommendation.
- **Machine tokens and user tokens are not interchangeable.** Every machine
  credential — a service account's client secret, or an IoT device's client
  certificate — yields a token with a machine audience, while a human login
  yields a user audience; each is rejected where the other is expected, in both
  directions. Without that split, one device certificate would silently unlock
  every endpoint built for people. It is enforced at the request-extraction
  layer rather than left to individual handlers, so a new route inherits it by
  default, and the endpoints machines legitimately need — the authorization
  checks and, since `1.0.0-beta17`, the eight management families described
  under authorization — accept either principal while still recording which kind
  it was, so a device is never written into the audit trail as a person.
- **Public clients hold no secret, and a loopback redirect is widened by a port
  and by nothing else.** Since `1.0.0-beta16` a client can be registered with no
  credential at all (`token_endpoint_auth_method: "none"`, RFC 6749 §2.1) — the
  shape a desktop or command-line tool, a single-page application or a mobile
  app actually has. No secret is minted, the creation response carries no
  `client_secret` member rather than an empty one, PKCE is what proves
  possession, and a public client is refused the credential-bearing grants, the
  FAPI 2.0 profile, any mTLS or `private_key_jwt` binding and token
  introspection, and cannot be moved across the public/confidential line by an
  update. RFC 8252 §7.3 requires a loopback redirect to accept whatever port the
  operating system hands the client, and that is the one relaxation of exact
  matching: it applies only when the *registered* URI is `http` on `127.0.0.1`,
  `[::1]` or `localhost`, each of the three matches only itself, and scheme,
  host, path, query, fragment and any userinfo must still be identical. Every
  `https` registration keeps byte-for-byte matching, and one function serves the
  authorization endpoint, PAR and code redemption, so the rule cannot be applied
  at one and forgotten at another. The T21.8 security review drove seven host,
  path, encoding and scheme spellings against the live endpoint and found no
  widening (V1). It did find six refusal paths that still compared exactly, so
  an error raised before the matcher was rendered as a page nobody was reading
  instead of reaching the desktop client's ephemeral port; that was filed and
  fixed the same day (MCP-01, `b8bc508`), and `http://[::1]/…`, which a
  validator comparing the host without its brackets had refused at registration,
  can now be registered.
- **A token is addressed at the resource that will receive it.** RFC 8707
  resource indicators work end to end since `1.0.0-beta16`: a `resource` on the
  authorization, PAR, device and token endpoints names the service a token is
  for, and the access token carries that URI as its `aud` — which is what lets
  an MCP server, a partner API or one service in a mesh check that a token was
  issued for *it*. A client may name only resources registered in its
  `allowed_resources`, compared after normalisation and never by prefix; the
  resource travels with the grant — onto the code, the device grant and the
  refresh token — so a refresh re-mints the same audience and can never widen
  it; introspection reports `aud`; and token exchange reads the same list.
  AXIAM's own endpoints still accept only AXIAM's two audiences, so a token
  minted for another resource server is refused there. The T21.8 review found
  the one way through that boundary, and it was closed in the task: `axiam:user`
  and `axiam:m2m` are well-formed absolute URIs, so they could be registered and
  requested as resources, and `client_credentials` could thereby mint a token
  carrying the *user* audience from a grant with no user in it. The whole
  `axiam` scheme is now reserved, checked after parsing so a change of case
  cannot slip past it, and every door answers `invalid_target` (MCP-02,
  `013903d`).
- **Clients nobody registered in advance are admitted on the tenant's terms.**
  Dynamic client registration (RFC 7591, `POST /oauth2/register`, since
  `1.0.0-beta16`) is the first endpoint in AXIAM that writes for a caller
  holding no credential, so it is off by default: a tenant on `disabled` answers
  `403` shaped like every other refusal and advertises no registration endpoint.
  A tenant can open it in `initial_access_token` mode — the caller presents a
  single-use token an administrator minted, single-use under concurrent
  redemption (review V3), so the quota cannot be spent by somebody with no
  credential — or in `anonymous` mode. Either way the request is narrowed on
  every axis a caller can influence: redirect URIs pass the same validator the
  admin API uses and then the tenant's host allow-list, a glob anchored on label
  boundaries whose `*` matches only a whole leftmost label; grants are narrowed
  to the authorization code and refresh, so a self-registered client never
  reaches `client_credentials` or token exchange; scopes are narrowed to the
  tenant's list, which may not include `address` or `phone`; the profile is
  forced to `standard`; a self-registered client cannot choose its own audiences
  but inherits the tenant's list, and `anonymous` mode is refused while that
  list is empty; and the first authorization always goes through the consent
  screen, so an end user always sees a client no administrator created. Every
  client records how it came to exist (`managed_by`: `admin`, `dcr` or `cimd`).
  Registrations are rate-limited per IP at 5 a minute — the smallest limit in
  AXIAM — bounded per tenant, swept when unused, and audited attempt by attempt.
  The review found the quota was also an availability budget: in `anonymous`
  mode a stranger could fill it in about four minutes and hold it for the 30-day
  unused-client window. That was filed and fixed the same day (MCP-05,
  `c4d9ea2`): a registration nobody has authorized, in a tenant in `anonymous`
  mode, is reclaimed an hour after it was created. Two residuals are stated
  rather than closed: the quota has no per-address share, and concurrent
  registrations can overshoot the ceiling by the number in flight — cheap to
  recover from now, rather than cheap to cause.
- **A client ID that is a URL is fetched only from a publisher the tenant
  trusts.** With client ID metadata documents enabled — off by default, since
  `1.0.0-beta16` — a `client_id` that is an `https` URL is resolved by fetching
  the JSON document published there, so an unauthenticated request chooses the
  fetch target, which is the whole exposure. The fetch goes through the same
  SSRF guard as every other outbound fetch — every resolved address classified,
  IPv4-in-IPv6 embeddings folded before classification (the canonicalisation gap
  SEC-094 recorded, re-verified on this path by the review), the validated
  address pinned into a client built for that one fetch, redirects re-checked
  hop by hop, a size cap, a content-type check and a timeout — and it goes only
  to a host on the tenant's trusted-publisher list, checked before the fetch so
  an untrusted host is never contacted. Enabling the feature is refused while
  that list is empty. The review found the list admitted `*`, which means the
  same as empty; that was filed and fixed the same day (MCP-03, `0a273ec`), and
  a wildcard over a whole top-level domain is refused with it — a floor, not a
  public-suffix check, so trusting shared hosting stays an operator's decision.
  It also found that the client rows a document creates were bounded by no quota
  and swept by nothing (MCP-04, `0b216c6`): they now count against the
  registration ceiling separately, checked before the fetch so a tenant at its
  ceiling is not an outbound amplifier either, and are swept once nobody has
  presented the document for the unused-client window. A client materialised
  from a document is always consent-gated, never on the FAPI profile, holds no
  secret, and never overwrites a registration an administrator created.
- **A tenant can have an issuer of its own, and one key set still cannot cross
  tenants.** An issuer may not carry a query string (RFC 8414 §2), so AXIAM's
  `?tenant_id=` convention could not be published as one tenant's issuer, and an
  MCP client deriving discovery from a protected-resource document always landed
  on the deployment's default tenant. Since `1.0.0-beta16` a deployment can opt
  into per-tenant path issuers, `{root}/t/{tenant_id}`
  (`AXIAM__AUTH__TENANT_ISSUER_PATHS`, off by default; with it off nothing is
  mounted and every existing document is byte-identical), with discovery served
  at all three conventional forms — and the RFC 8414
  `/.well-known/oauth-authorization-server` path is always served beside the
  OIDC one. One key set signs every tenant, which RFC 8414 permits, so the
  signature alone no longer distinguishes tenant A's token from tenant B's, and
  two checks carry the isolation instead: a token whose `iss` names a different
  tenant from its `tenant_id` claim is refused, and a principal whose tenant is
  not the one the path names is refused in the extractor every route passes
  through, with the same `401` an uncredentialed request gets, so the holder of
  a tenant-A token is not told tenant B exists. A `tenant_id` query parameter on
  a tenant path is refused outright, so the two selectors can never both be
  present, and introspection is tenant-scoped independently. The review
  confirmed both checks against live routes (V2); its one informational finding
  — the query guard compares the raw query string where the extractor decodes it
  — is accepted because the request is refused either way, and that refusal is
  pinned by a test (MCP-06). Browser sign-on reaches a tenant issuer too
  (T23.1.8, D-11). The OP-session cookie is minted at
  `/t/{tenant_id}/oauth2/authorize` for the session's own tenant, beside the
  deployment-wide path, and a copy presented on another tenant's path names no
  session there.
- **A backchannel sign-in is the user's decision, and nothing else's.** Since
  Phase 23 (G-7) AXIAM serves OpenID Connect CIBA, poll and ping: a client that
  knows whom it wants authenticated calls `POST /oauth2/bc-authorize`,
  authenticating exactly as at the token endpoint, and the user approves on
  their own device after a full sign-in. A hint that names nobody — or a user
  who may not sign in, or one under brute-force lockout — is answered exactly
  like a real one and simply expires, so the endpoint is not a user oracle; an
  `id_token_hint` must be one this deployment issued to this very client. The
  request identifier is stored hashed and redeemed once, on the same two-layer
  single-use arbiter authorization codes use, only by the client that started
  it; every transition between the user deciding and the client polling is
  conditional on what each read. The endpoint has its own rate-limit bucket,
  the grant is counted by the token endpoint's, each request carries its own
  polling interval, and a user is sent at most three prompts a minute. A client
  that registers a signing algorithm sends every request as a signed JWT,
  verified against the keys it registered under exactly that algorithm, with
  its audience, lifetime and single-use `jti` checked and nothing outside the
  JWT read; a `fapi2` client may hold the grant only that way, with strong
  client authentication and sender-constrained tokens, as the FAPI-CIBA
  profile requires. A self-registered client can obtain the grant only with
  an administrator's initial access token.
- **A native app's provider ID token is accepted once, for the app it was issued
  to, and only where an operator said so.** Since `1.2.0` a mobile app that
  signed its user in with the provider's own SDK can exchange that ID token at
  the token endpoint (`urn:axiam:params:oauth:grant-type:provider-id-token`).
  The grant is off per OIDC provider until an operator enables `native_login`
  and lists the app's client IDs, and a client must list it among its grant
  types. The token's audience must be a listed client ID (its `azp` where it has
  one); its `nonce` claim must be the SHA-256 of the raw nonce the app presents,
  and a claim equal to the raw value is refused; and each token is accepted once
  in the whole deployment, keyed on the bytes its signature covers, so a second
  encoding of an ECDSA signature is the same token. Every refusal is one
  `invalid_grant`, every interactive-sign-in gate applies, and the grant is rate
  limited at the login ceiling. It is not token exchange, which still refuses ID
  tokens. Trust is per tenant rather than per client — a residual recorded, not
  closed (T-489 … T-492).
- **A provider hint steers the sign-in page and cannot probe it.**
  `axiam_idp_hint` on `/oauth2/authorize` and `/oauth2/par`, and a client's
  registered `default_idp`, are resolved on the server against the tenant's own
  enabled providers, and the sign-in page receives only the matched provider's
  id. A hint that names nothing — unknown, disabled or another tenant's — is
  ignored and the response is byte-identical to one without it, so the parameter
  tells a caller nothing about which providers a tenant has; a `default_idp` the
  tenant cannot see is refused at write time. It changes nothing that is issued,
  the page's automatic start never loops, and on a re-authentication hop it only
  highlights the provider (T-493, T-494).
- **An exchanged token names who exchanged it.** Since `1.2.0` a token issued by
  token exchange carries the RFC 9068 `client_id` of the client that ran the
  exchange and an `axiam_exchanged` marker no other token carries, and an
  exchanged token is never accepted as an `actor_token` — so a foreign token
  cannot be laundered through one exchange into the actor of the next (T-471).

### Federation (SAML & OIDC)

Inbound federation is a deliberate delegation of trust to an external IdP, hardened
against the classic federation attacks:

- **SAML** verifies the signature over the *exact* element it then consumes (XML
  Signature Wrapping defence) — **every** signature in the response, each on its
  own, with a signature accepted only as the enveloped child of the response or
  of its single assertion and the assertion required to carry its own (D-23) —
  rejects unsigned or multiply-signed responses, checks `Conditions`,
  `NotBefore`/`NotOnOrAfter`, `Audience`, `Destination` and `InResponseTo`, and
  refuses replayed assertion IDs. Every received signature — at the assertion
  consumer, at AXIAM's own SSO and logout endpoints and on IdP metadata — may
  name only the `enveloped-signature` transform and the c14n canonicalisations
  without comments, checked before any signature is evaluated (no XSLT, XPath or
  XPointer, which the XML-security library would otherwise run before checking
  the signature), and verification runs off the request workers under the crypto
  gate (T-477).
- **OIDC federation** requires `state` and `nonce` from server-side flow state
  (never from the request body), binds the federation-config id into `state` to
  stop IdP mix-up, and validates the issuer. The authentication instant a
  federated login reports is the provider's own `auth_time` or `AuthnInstant`,
  never AXIAM's clock, so a provider replaying a session it established hours
  ago is not recorded as a fresh login. Since `1.2.1` a request for a fresh
  sign-in is forwarded upstream — `prompt=login` to an OIDC provider (with
  `max_age=0` for Google and Apple), `ForceAuthn="true"` to a SAML IdP,
  `auth_type=reauthenticate` to Facebook — and an upstream `auth_time` or
  `AuthnInstant` from before the start is refused; a provider that asserts no
  instant is accepted on the request alone (T-493).
- **Every outbound IdP fetch** — discovery, token exchange, JWKS, SAML metadata —
  goes through one **SSRF guard** that resolves DNS fresh, rejects private,
  loopback, link-local and ULA addresses, **pins the validated IP for the actual
  connection** (closing the DNS-rebind window), enforces HTTPS on every hop
  including redirects, and caps the response body.
- **AXIAM's SAML SSO endpoint decides everything it can before anyone signs
  in.** A service provider's `AuthnRequest` (HTTP-Redirect or HTTP-POST) is
  refused before the sign-in page — with an error page that posts nowhere — if
  it declares a DTD (so no external entity or entity expansion ever reaches the
  parser), inflates past 64 KiB, is stale, replays a request `ID` the SP already
  used, comes from an SP the tenant did not register, carries a signature that
  does not verify (over the exact query octets on Redirect; as the root's one
  enveloped signature on POST), or names an ACS URL or index the SP did not
  register. What it decided is held server-side under an opaque handle bound to
  the browser by a cookie, so a copied link is useless in another browser; the
  same login hop and OP-session cookie as OpenID Connect sign the user in, a
  `ForceAuthn` request is satisfied only by a sign-in newer than the request,
  and the handle is spent exactly once before the signed response is posted by a
  page whose own content-security policy lets it submit to that ACS origin and
  nowhere else. A tenant with the IdP switched off answers the same empty `404`
  as a path that does not exist.
- **AXIAM as a SAML identity provider signs one shape of document.** The
  issuer (G-2) signs every assertion with the tenant's own RSA-4096 credential —
  never an expired, retired or other tenant's one — and the response too when
  the service provider asks, then re-reads its own output and verifies every
  signature before it leaves: one assertion, references that name the element
  they sit in, values escaped so no display name or group name can become markup.
  The default `NameID` is a pairwise identifier (an HMAC under a dedicated key),
  different at every service provider and not reversible to the account; the
  authentication context comes from the session's own evidence, never from the
  request; failure responses carry a status code and nothing else, and are never
  signed, so the key cannot be harvested as a wrapping gadget.
- **Registry management, metadata and single logout follow the same rules.**
  They were specified before the code (contract §29, D-37 … D-42) and have
  landed since (T23.2.5, T23.2.4), each control with its tests; this item said
  "specified next" until the 2026-10-09 close-out corrected it. Service
  providers are registered by a human administrator through validated writes; an
  SP's metadata is imported as a draft the administrator reviews — fetched only
  through the SSRF guard, refused if it declares a DTD, and never trusted
  because it was signed or because it came from a URL; the IdP's metadata is
  unsigned and publishes the next signing certificate before it is promoted;
  single logout accepts only signed logout messages from a registered SP,
  revokes the AXIAM session before telling the other service providers, and
  signs its own logout messages only for the session's holder or a verified SP —
  detached from the XML on the Redirect binding, so they cannot serve as a
  wrapping gadget. A service provider's own session can still outlive the AXIAM
  session, because SAML has no back channel through the browser; that is
  accepted and recorded (T-380).
- **Attribute-to-role mapping is an explicit, tenant-scoped allow-list** set by an
  AXIAM administrator; unmapped IdP attributes are discarded, so an IdP cannot
  self-assign privileged roles.
- **The public login surface is designed for the fact that it is public.** The
  providers listing a login page renders its buttons from is unauthenticated, and
  it answers `200` with an empty list for an unknown organization exactly as for
  a known one with nothing configured, so it cannot be used to enumerate which
  organizations a deployment hosts; it returns only what a button needs, under
  the same per-IP budget as the sign-in endpoints.
- **Cross-site returns get a session through a handoff code that can only be
  delivered home.** SAML and Apple return cross-site, where `SameSite=Strict`
  cookies would not travel, so the return carries a 256-bit, single-use,
  60-second code stored only as a hash and exchanged same-origin for the session.
  Where that code may be delivered is not the caller's choice: the redirect is
  confined to the deployment's own issuer origin plus any operator-named SPA
  origin, compared as origins so a path, port or scheme cannot smuggle a second
  host past it, and enforced at login start, at the mint and on the error
  redirect — because on these two flows the identity provider never sees the SPA
  URL, so nothing else would have checked it. The **same rule governs the OIDC
  and plain-OAuth2 flows**, where the provider does see the URL and does compare
  it against its registered set: that comparison is only as strict as each
  provider's registration hygiene, and it is not a control this deployment owns,
  so it sits behind AXIAM's own rule as a second layer rather than in place of
  it.
- **A federated sign-in completes only in the browser that started it.** Login
  CSRF — an attacker starting a sign-in with their own provider account and
  getting the victim's browser to finish it — is closed since `1.2.1`. Every
  public start operation sets a `__Host-axiam_fed_bind` cookie (`HttpOnly`,
  `Secure`, `SameSite=Strict`, 256 random bits) and records only its digest on
  the login state, and the OIDC, OAuth2 and SAML callbacks and the handoff
  redemption refuse a request that does not carry it, with the uniform `401` and
  before any code is redeemed or assertion used. On the SAML and Apple
  cross-site returns the binding rides on the handoff code to its same-origin
  redemption (T-495).
- **The plain-OAuth2 variant states its downgrade instead of hiding it.**
  Providers that issue no ID token (GitHub, Facebook) authenticate by a userinfo
  call with no signature, `nonce` or `aud`. AXIAM refuses that protocol for every
  provider that supports OIDC properly, makes server-side PKCE mandatory on it,
  takes its three endpoints only from operator configuration — never from
  anything the provider says at runtime — through the same SSRF guard as every
  other fetch, and adopts an email address only when the provider affirmatively
  marks it verified. A templated issuer such as Entra's `common` authority
  requires an explicit list of accepted tenants, refused at write time and again
  at sign-in without one, so "every Microsoft account on earth" can never be the
  accidental default. An organization's provider inherited by its tenants
  provisions the user in the *requesting* tenant, and an uploaded button icon is
  raster-only and size-bounded before it is served to every visitor.

### Directory (LDAP & Active Directory)

A tenant can point AXIAM at its own LDAP or Active Directory server, so its
people sign in with their directory password. AXIAM reads the directory and never
writes to it, and the directory, not AXIAM, decides whether a password is right:

- **Nothing crosses the boundary in the clear.** The URL must be `ldaps://`, or
  `ldap://` with StartTLS; plaintext is refused when the configuration is saved,
  again when it is used, and again at the one place a socket is opened. With
  StartTLS, a server that refuses the upgrade gets no bind at all. Verification
  is never switched off: the tenant's own CA certificates are the whole trust
  store (only an empty list means the public roots), and the certificate must
  name the URL's host. TLS 1.2 is the floor, because Active Directory on older
  Windows Server releases has no TLS 1.3 on LDAPS.
- **A login name is data, never filter syntax.** It reaches the search only
  through RFC 4515 escaping into the tenant's single `{username}` placeholder;
  AXIAM never builds a distinguished name, binding as the one the directory
  returned; and exactly one entry must match, zero and two being the same
  failure.
- **The password is checked by the directory, on a connection of its own.** An
  empty password, which many servers accept as an anonymous "success", is
  refused before any packet. The connection bound as the user is closed
  afterwards and never pooled, and referrals are never followed.
- **AXIAM's own brakes sit in front of the directory.** A locked or suspended
  account is refused before the directory hears anything, so AXIAM cannot be
  used to lock a user out of Active Directory; a failed bind counts toward
  AXIAM's lockout exactly as a wrong password does; and a directory that is
  down or misconfigured fails closed — a directory account never falls back to
  a local password, and every refusal is the same generic answer.
- **A tenant's directory cannot be aimed at AXIAM's own network.** The host is
  resolved once and every address must pass a rule the operator sets: loopback,
  link-local (the cloud metadata service), unspecified, multicast and
  special-purpose addresses are always refused, as is AXIAM's own listener port
  on this host, and a private address only inside the networks the operator
  listed. The connection is pinned to the address that was checked, the
  certificate is still verified against the URL's host, and the check repeats at
  every connection, so re-pointing the name later buys nothing.
- **A slow or hostile directory cannot take AXIAM down.** Connections are pooled
  per tenant with a hard cap, a fast refusal instead of a queue, and connect,
  per-operation and end-to-end timeouts. Every message a directory sends is
  measured against a deployment cap and checked — well-formed, at most sixteen
  levels deep — before the LDAP library parses it, so a server cannot make the
  shared connector buffer without limit or crash its parser.
- **A directory administrator cannot take over an AXIAM account or grant AXIAM
  roles.** A first sign-in creates an account only for a name and address no
  existing account holds — never linking one — and linking an existing account
  is an explicit administrator act that revokes every session, passkey and
  certificate it held. Directory groups reach AXIAM groups only through a table a
  tenant administrator writes, by exact distinguished name, never by a matching
  name; a membership the mapping did not create is never touched, and a lookup
  that cannot be completed refuses the sign-in rather than keeping memberships
  the directory may have removed.
- **The sync job only ever takes access away.** Accounts whose entry vanished or
  was disabled become `Inactive` with their sessions and directory memberships
  revoked; nothing re-enables, creates, links or deletes. A run that would
  deactivate more than a tenth of a tenant's directory accounts applies nothing
  and reports itself failed, and only a completed full lookup by the entry's
  immutable identifier can conclude that an entry is gone.
- **No local password can open a directory account.** A password change, a
  reset (the request answers a directory account exactly as an unknown
  address), a SCIM provisioner's password write and an OPAQUE registration or
  login are all refused for it, and the account holds only an unusable random
  hash — so disabling the person in the directory is not undone by a
  credential AXIAM kept.
- **The bind secret is write-only.** It is encrypted at rest under an optional
  key; without the key the feature is unavailable rather than insecure.

### PKI, certificates & device identity

- Certificates are **per-tenant, issued beneath the organization CA** —
  optionally through a **tenant signing CA**, a path-length-zero intermediate
  signed by the organization CA whose revocation is scoped to exactly that
  tenant, so one tenant's compromised issuance no longer burns the estate-wide
  trust anchor. Keys are RSA-4096, Ed25519, ECDSA P-384 or ECDSA P-521 from the platform CSPRNG. **Private
  keys are never stored server-side** — returned exactly once at issuance,
  delivered only over TLS 1.3 — and issuance **refuses a certificate that would
  outlive its issuer**, quoting the achievable validity instead of silently
  truncating. A tenant CA minted from a customer's own CSR keeps only the CSR's
  subject: the constraints (CA:TRUE, path length zero, certificate-signing key
  usage) are stated by AXIAM, and the request's self-signature is verified as
  proof of possession. A leaf certificate can be issued from a CSR too — for a
  key born in an HSM, an offline ceremony or a device's own secure element and
  never seen by AXIAM: the request's signature is verified as proof of
  possession, the key must be Ed25519, ECDSA P-384/P-521 or RSA with a *measured* modulus of at
  least 4096 bits rather than the algorithm the caller states, a request asking
  for `subjectAltName`, `keyUsage` or `extendedKeyUsage` is refused by name
  rather than silently rewritten (Vault's `sign-verbatim` would otherwise honour
  them, so a silent strip would hold on one custodian and not the other), every
  other requested extension is discarded, and a CSR asking to be a CA comes back
  a leaf. The response carries no key field, because there is no key to carry.
- **A signing CA issues only for the tenant it signs for.** Both leaf paths
  resolved the issuing CA by organization alone and never read the `tenant_id`
  the CA row carries, so until `1.0.0-beta17` a tenant administrator holding
  `certificates:generate` could issue under a sibling tenant's signing CA, or
  directly under the organization anchor, and the leaf chained to the root every
  relying party in the organization trusts — the boundary the product is built
  on, crossed with no bug in the caller. The first external integration,
  `axiam-domo-demo`, rode one such certificate to a full MQTT session. The CA is
  now matched against the tenant being acted on and against where the caller's
  own record lives, immediately after the lookup and ahead of the status and
  validity checks, so a CA the caller may not use answers `404` exactly as one
  that does not exist, and a refusal cannot be used to learn that a CA exists,
  is revoked or has expired. The organization administrator minting under its
  own anchor is unchanged. Certificates already issued across the boundary are
  not revoked on upgrade — revocation is an operator's act, and the PKI guide
  carries the reach table. The model had claimed this binding since
  `1.0.0-alpha44`, which is when tenant signing CAs made it possible; nothing
  made it compulsory, and the entry that said so (T-98) is corrected in place
  rather than deleted, because a claim the code did not keep is worth more as a
  record than as a deletion.
- **A certificate says what it is for, and a server certificate names only what
  the tenant may name.** In `1.0.0-beta17` AXIAM issues certificates a TLS
  *server* can present: a `Server` type, the only one that carries subject
  alternative names, requested through an explicit `subject_alt_names` field — a
  CSR that asks for a `subjectAltName` is still refused, so nothing a caller's
  CSR says reaches the name list. A leaf naming a host under the organization
  root is trusted by every relying party that trusts that root, so the new
  threat is a tenant administrator minting one for a name that is not theirs.
  The fence is `server_cert_allowed_names`, an organization list of DNS
  suffixes, exact hosts and IP prefixes: empty by default, which refuses every
  `Server` request until someone lists names; tighten-only for a tenant, through
  the same settings interlock as every other override; and computed as the
  intersection on every read when the organization later shrinks its list, so a
  tenant never keeps a withdrawn name. Every SAN and the common name must be
  admitted, on both leaf paths and both custodians, and trailing dots, Unicode
  labels, partial wildcards and IPv4-mapped IPv6 are refused. Every leaf now
  also carries a per-type usage profile — `clientAuth` for user, service and
  device certificates, `serverAuth` for server ones — so a server certificate
  fails the client-certificate verifiers, cannot be bound to a service account
  and cannot log a device in, and a rustls client trusting only the organization
  root accepts the issued leaf for its name and refuses it for any other. Leaves
  issued before carry neither extension and behave as before until rotated. Two
  limits are stated rather than implied: the fence is AXIAM's and is not yet
  embedded in the tenant CA as X.509 `nameConstraints` (deferred, D-7), so it
  does not bound a compromised AXIAM or a Vault token used outside it; and under
  Vault custody a `Server` certificate is issued by `POST /certificates` only,
  because `sign-verbatim` offers no channel for the names of a caller's CSR, so
  that request is refused. The `subject` a caller sends is a common name: one
  `CN=` prefix is understood and stripped, and a full distinguished name is
  refused rather than silently reduced.
- **CA signing keys live where you choose, and the choice is recorded per CA**:
  sealed AES-256-GCM into a separate, access-controlled table with the key held
  outside the datastore, held in HashiCorp Vault, or generated inside Vault's
  PKI engine and never exported at all. A deployment that configured Vault
  inherits it for CA custody rather than silently falling back to database rows;
  an explicit database choice beside a working Vault is called out at startup;
  and an existing key can be moved between custodians without re-issuing
  anything beneath it, in a copy-record-release order that can never leave the
  CA without its key. RSA-4096 CA keys generate under every custodian: the PKI
  guide said, until `1.0.0-beta17`, that generating one fails outside Vault
  custody, and the code disagreed. The real cost is time — RSA-4096 key
  generation is a probabilistic prime search, seconds on a server and tens of
  seconds on small ARM hardware — so a client timeout sized for Ed25519 will
  fire. Every Vault client carries its token in an `X-Vault-Token` header and
  refuses redirects, so a Vault address that answers `3xx` is an error naming
  the host rather than a hop that takes the token elsewhere (T-476).
- **mTLS device authentication verifies the full chain** to the tenant/org CA
  after the fingerprint lookup, checks the issuing CA is active and within its
  validity window, and enforces the certificate's own validity period and live
  revocation status on every connection — a fingerprint match alone is never
  enough. The chain must also reach a CA an administrator has **enabled as an
  mTLS trust anchor** — on the proxy-terminated path exactly as on the native
  listener, where the client-CA bundle is built from the flagged anchors. The
  walk climbs the issuing chain (a tenant signing CA is deliberately an
  unflagged intermediate), requires every CA on the way to be active and in
  date, and is depth-bounded, so un-flagging a CA — the documented way to stop
  trusting it — takes effect everywhere. A certificate the listener admitted
  *without* a chain — possible only under the opt-in policy the OAuth2
  self-signed client method needs — is refused here outright: device identity is
  chaining to a flagged anchor, and nothing else. The certificate must also be
  bound to a service account, `Device` certificates included — and the device
  guide said, through `1.0.0-beta16`, that a `Device` certificate needed no
  bind, which was wrong in the expensive direction: a fleet commissioned by the
  guide failed every login with no obvious cause. It now gives the order:
  service account, certificate, bind, login. Every refusal on the device login —
  an unknown, untrusted, self-asserted or unbound certificate — is a `401`; the
  unbound case had been a `403`, reached by matching the text of an error
  message, and the bodies stay distinct.
- **A revocation reaches every place AXIAM authenticates by a certificate, and
  every relying party that fetches the list.** Device sign-in and both OAuth2
  mTLS client methods (`tls_client_auth`, `self_signed_tls_client_auth`) look
  the presented certificate up by fingerprint and refuse one AXIAM issued that
  is revoked or expired, or whose issuing CA is (#565); a certificate AXIAM did
  not issue is decided by its thumbprint under `self_signed_tls_client_auth`,
  and under `tls_client_auth` only when the chain the listener verified ends at
  a CA of the client's own organization — a leaf AXIAM issued must come from the
  client's own tenant (T-475). Each issuing CA whose key AXIAM holds publishes a
  signed RFC 5280 certificate revocation list at the unauthenticated,
  rate-limited `GET /pki/v1/{org_id}/ca/{ca_id}/crl`, with `nextUpdate` a
  configured interval ahead (a day by default), the same bytes, CRL number and
  `ETag` from every replica, and caching headers to the next scheduled re-sign
  (at most half that interval — so a shared cache on a relying party's fetch
  path may serve the list from before a revocation for that long, and the
  FreeRADIUS recipe fetches directly or through a cache told `no-cache`; #645,
  T-462), and every certificate AXIAM signs from then
  on names that list in a CRL distribution point — so a FreeRADIUS server, a VPN
  gateway or a peer service learns of a revocation at its next fetch (T-102,
  mitigated). Two things are deferred to `1.0.x`: neither listener's TLS
  handshake consults the list (the handshake alone authenticates nothing, but a
  token bound to the certificate before the revocation lives out its fifteen
  minutes), and there is no OCSP responder. A CA whose key Vault's PKI engine
  holds publishes no list AXIAM signs: Vault publishes it, and a revocation in
  AXIAM is forwarded there, retried by the cleanup job until Vault accepts
  (T-470, mitigated). Deleting a tenant revokes its certificates and signing
  CAs, and the purge keeps each revoked one until eight days after it expires,
  so they stay on their issuers' lists for as long as a list names them
  (R1W1-01, #608). Earlier revisions of the threat model described a CRL before
  one existed.
- **A device's token is as strong as its handshake.** A device authenticates by
  a TLS handshake with a client certificate — the strongest thing it can prove —
  and until `1.0.0-beta17` got back a plain bearer token, so a token read off
  the device's flash, out of a log or at an egress proxy authenticated as that
  device for its whole lifetime, with no key required. The machinery to close it
  was already in use: OAuth2 mTLS clients' tokens carry the RFC 8705
  `cnf.x5t#S256` confirmation, and the device path was the one mint site that
  omitted it. The device token now carries the thumbprint of the certificate
  rustls verified for the connection, and no enforcement code changed, because
  both the REST extractors and the gRPC interceptor already refused a
  `cnf`-bearing token whose evidence does not match. The claim is made only
  where AXIAM itself verified the certificate: behind a proxy that forwards
  `X-Client-Certificate` the certificate is absent from every later request, so
  a bound token would be one AXIAM refuses on first use, and the device token
  stays a bearer token there — the PKI guide says so and names the remedy,
  terminating mTLS at AXIAM. Over gRPC the certificate reaches the interceptor
  only when that listener verifies client certificates (under transport, below).
  A token minted before the change carries no `cnf` and is accepted as before
  until it expires.
- **An organization CA can anchor mTLS directly.** Flagging it exports only the
  public certificate into the client-verification bundle — the signing key is never
  copied — and the bundle is rewritten as the whole flagged set on every change and
  hot-reloaded into the live verifier, so unflagging or revoking a CA removes its
  anchor instead of leaving one a restart would still trust. Client verification
  stays optional, and an operator's own explicitly configured bundle is never
  overridden.
- **OpenPGP keys** can sign chosen audit entries and encrypt data for a
  recipient, both on request. A GDPR export job encrypts its file with
  AES-256-GCM under a server key, not with OpenPGP.
- **WebAuthn attestation policy (X3)** verifies the FIDO Alliance's MDS3 metadata
  BLOB against a **digest-pinned vendored trust anchor** — chaining to the public
  GlobalSign root alone would only prove "some GlobalSign EV customer", so the
  leaf's SAN DNS identity and the CA/`basicConstraints` status of every issuer in
  the chain are checked too. Ingestion rejects a rollback to an older BLOB serial
  and never hard-fails on a stale one (logged, not blocking) — but an operator can
  now bound how stale is acceptable: past `AXIAM__PKI__MDS_MAX_STALE_DAYS` beyond
  the BLOB's own `nextUpdate`, attested registration is refused rather than decided
  on metadata too old to trust (off by default, because the right bound is a
  property of the deployment). This is opt-in (`AXIAM__PKI__MDS_ENABLED=false` by
  default, zero outbound calls) and enforced only at registration — existing
  credentials are never auto-revoked on a policy change.

### Network access (802.1X & RADIUS)

AXIAM does not speak RADIUS. An operator-run FreeRADIUS terminates RADIUS and
EAP-TLS against one tenant's signing CA (the recipe of `1.0.1`), and since
`1.1.0` asks AXIAM, once per authentication, where a device belongs. What AXIAM
runs for that is one decision route and a network management API; what
FreeRADIUS runs is configuration this repository ships and tests end to end
against the pinned upstream image.

- **The decision answers one kind of caller.** `POST /api/v1/network/decide`
  accepts only a service account's token bound to a certificate (RFC 8705
  `cnf.x5t#S256`), presented over a mutual TLS connection that AXIAM's own
  listener verified with that same certificate — a proxy that terminates TLS
  cannot stand in. The certificate must still resolve to the same active account
  on every request, so a revoked FreeRADIUS certificate stops at its next
  request, not at its token's expiry. `network:decide` is checked on both nodes
  of the site, and a credential for one site answers nothing about another (a
  `403`, audited); the site key comes from FreeRADIUS's own client
  configuration, never from the packet (T-468).
- **A refusal is one answer.** Exactly `{"allow":false}`, whatever the cause —
  unknown, revoked, expired, unbound or another tenant's certificate, an inactive
  account, no candidate segment — after the same reads and one batch check. Three
  timing residuals are stated, each visible only to the authenticated caller,
  never to a device at a NAS (T-457). The certificate is resolved in the caller's
  tenant only; on the recipe's side FreeRADIUS trusts one tenant's signing CA and
  nothing above it (T-459).
- **A reply is rendered from a closed dictionary.** A reply profile is a typed
  record of `axiam-radius-reply/1` — eight attributes, no vendor attribute, no
  free-form string, the administrative `Service-Type` values refused — and the
  VLAN is the segment's, never a profile field. Every profile is re-validated
  before it is rendered and clamped to the tenant's current `Session-Timeout`
  cap; one that no longer validates makes its segment no candidate and is
  audited. FreeRADIUS, in turn, never copies an attribute because AXIAM named it:
  the shipped mapping sets each dictionary attribute by name, number and shape,
  and refuses anything malformed (T-461, T-487).
- **Placement is RBAC, and quarantine is a deny.** A device's service account
  holds `network:join` on a segment of a reserved `/network` resource subtree;
  quarantine is a deny of it on the access branch, which deny-override makes beat
  every allow, so granting more cannot release a device and the device can never
  release itself. No candidate is an Access-Reject, never a default VLAN.
- **Network policy is bounded by what its writer may grant.** Every write — a
  segment, a profile, the cap, and every role assignment, permission grant or
  certificate binding that touches the `network:` namespace — passes one gate in
  `axiam-authz`: you confer `network:join` only where you hold `network:grant`,
  delegate only the meta permissions you hold, and never widen your own
  placement. Network roles are never global and never assigned to a group, the
  generic resource routes cannot reach the reserved subtree, and every write is
  conditional on the version read and audited before and after (T-478 … T-480,
  T-482, T-485). One Low residual of the gate is open and filed for `1.1.x` (T-481);
  `1.1.1` closed two more (T-483, T-484).
- **The audit trail carries no personal data from the network.** One append-only
  row per decision, with the certificate's fingerprint, the site and the internal
  reason — never its subject — and the request body is closed, so a MAC address
  or a RADIUS `User-Name` cannot reach AXIAM. Volume is bounded by the caller's
  own allowance, 6 000 decisions a minute by default (T-463, T-464).
- **What the recipe's configuration carries.** `Message-Authenticator` required
  on every client and globally, against Blast-RADIUS (T-449); EAP-TLS only and
  TLS 1.3 only, with no TLS session cache (T-456); a missing or expired
  revocation list refuses every device; nothing of FreeRADIUS vendored (T-454).
  Three residuals are the operator's and are in the register below: the
  EAP-TLS keys under MD5 obfuscation on plain UDP, for which RadSec is the answer
  (T-450); a session already admitted lasts until `Session-Timeout`, with no CoA
  (T-462); and in the Live profile AXIAM's availability is the network's, with its listener
  exposed to the FreeRADIUS servers alone (T-486).

### Audit & accountability

- The audit log is **append-only** — the application has no UPDATE path, and
  deletes only by retention and by the purge of a deleted tenant. An
  administrator can have chosen entries **OpenPGP-signed**
  (`POST /api/v1/pgp-keys/sign-audit-batch`). The server signs nothing on its
  own and does not store the signature, so tampering is detectable only for
  entries somebody signed and kept the signature of. The database permissions on
  the table do not bind the root sign-in the server uses. Until automatic
  signing exists (ilpanich/axiam#1142; T-19, T-103, T-111 are open), request
  signatures on your own schedule, keep the responses and the signing public key
  outside AXIAM, and ship the audit log to a write-once store.
- Every state-changing and authorization action is recorded with actor, actor
  type, IP, outcome and timestamp; **both allow and deny decisions** are
  captured, so probing shows up in the trail. Records are structured fields, not
  formatted strings, so log-injection cannot forge a synthetic entry. Actor type
  means what it says: until `1.0.0-beta17` every authenticated entry read
  `user`, and now that service accounts reach the management API a service
  account's request is recorded as `service_account`, from the signed `sub_kind`
  claim, so the trail tells a machine's write from a person's.
- **Retention is bounded by default**: a background sweep prunes audit records
  older than 730 days — deployment-wide (the only other deletion is the purge of
  a deleted tenant), never reachable from any HTTP handler, so "prune old records" cannot become
  "delete the evidence". Set the window to match your lawful basis, or `0` to
  disable; either state is logged at startup.
- **Collection is bounded too, where a lawful basis needs it.**
  `AXIAM__AUDIT__MINIMISE` (off by default) truncates a client address to its
  `/24` or `/48` prefix and reduces a user-agent to a coarse family immediately
  before the append — the only moment that can happen in an append-only table —
  and drops an address that does not parse rather than writing it through,
  since a value that cannot be parsed cannot be shown to have been minimised.
  The structured metadata producers write for accountability — the client and
  disposition on a refresh-token replay, the names of released claims, a
  federated subject — is never touched, because dropping it would weaken the
  controls that depend on it. The switch is deployment-wide and deliberately
  not per tenant: audit is the evidence a deployment relies on including
  against a tenant administrator. Both states are logged at startup.

### Webhooks, email & messaging

- **Webhook deliveries are signed with a Stripe-style signed-timestamp HMAC** —
  HMAC-SHA256 over `<timestamp>.<body>`, so a stale or body-only forgery cannot be
  produced; since contract 1.75 a second `v2` HMAC-SHA-512 signature also covers
  the delivery id and the event type — and use the same resolve-and-pin SSRF guard as federation, so a webhook
  URL cannot be used to scan internal services.
- **AMQP messages** (async authz, audit ingestion, mail) carry an **HMAC-SHA256
  signature over the canonical body with a per-tenant HKDF-derived subkey**,
  verified in constant time before processing; a bad signature is rejected without
  requeue. The v2 message format binds a **per-message nonce and timestamp** so a
  captured, validly-signed message cannot be replayed. Signing is mandatory in
  production builds — and the **broker connection is TLS-only**: `amqps://` is the
  only accepted scheme, refused before a socket is opened in every build profile,
  with no plaintext escape hatch left in the configuration surface.
- **Email** is built through a typed API that rejects header injection, renders
  templates with user values as escaped data (never as template source), and
  encrypts provider credentials at rest.

### Transport, secrets & the SDKs

- **TLS 1.3 is the minimum** for all external communication; HSTS is emitted; the
  optional in-process TLS listener is TLS 1.3-only and fails fast rather than
  falling back to plaintext.
- **Post-quantum key exchange where AXIAM terminates or originates TLS.** The
  REST and gRPC listeners and the outbound clients (Vault, identity providers,
  the broker, LDAP, SMTP) support the hybrid groups `X25519MLKEM768`,
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` on TLS 1.3
  through rustls' `aws-lc-rs` provider, before X25519, P-256 and P-384 (the
  outbound clients list `SecP384r1MLKEM1024` behind X25519, so an OpenSSL 3.5
  peer with no other hybrid group can choose X25519). The
  listeners pick any hybrid group the client lists before a classical one, in the
  client's order among the hybrid ones; AXIAM's clients offer `X25519MLKEM768`
  first, and a client without any falls back to X25519; nothing requires them. Contract §6.2
  (1.70) requires the SDKs to offer it too; all eleven implement it from their
  first release carrying §6.2, with the per-SDK runtime floor recorded in the
  §6.2 posture table, and older SDK releases negotiate X25519. Only key exchange is post-quantum: certificates,
  handshake signatures, Ed25519 JWTs and the PKI stay classical.
- **The backend can sit on the public origin, terminating its own TLS.** The
  documented topology routes by path at the edge — the SPA at `/`, and `/api`,
  `/oauth2` and `/.well-known` to the server over TLS 1.3 the server terminates —
  which removed a proxy hop and the cleartext container-network leg that every
  password and token used to cross. The leaf certificate is hot-reloaded on
  `SIGHUP` and by an hourly poll, validated before it is swapped, so an ACME
  renewal needs no restart; the health endpoints are deliberately not routed at
  the edge; the rate-limit key follows a stated rule — `TRUSTED_HOPS` is proxies
  *minus one*, with a per-topology table and tests — rather than the off-by-one
  advice the documentation used to give; and a forwarded `X-Client-Certificate`
  header is trusted **only** when an operator asserts that a proxy they run
  performs the mTLS handshake — off by default, and stripped by the shipped edge
  configurations either way, because a certificate is public data and a header
  cannot prove possession of the key. gRPC may be published through the same
  edge, as an allowlist of services, and never by a bare port-forward: without a
  proxy appending the real peer, a client keys its own rate-limit bucket. The
  gRPC listener terminates its own TLS rather than delegating to tonic, which is
  what lets it share the REST listener's reloadable certificate — one `SIGHUP`
  renews both — and pin TLS 1.3 exclusively, as REST has always done.
- **The gRPC listener can verify client certificates.** Its TLS was built with
  no client authentication and no setting could change it — a deliberate
  deferral when the listener took over its own TLS — which was defensible while
  it answered `CheckAccess` and stopped being so as the surface grew: reactor
  administration sits on the same listener, and gRPC skips session revocation by
  default, so a bearer token was all any caller needed, and a certificate-bound
  device token was refused on every gRPC call for want of a certificate to
  match. In `1.0.0-beta17`, `AXIAM__GRPC_TLS_CLIENT_AUTH` — `off` by default,
  `optional` or `required` — with `AXIAM__GRPC_TLS_CLIENT_CA_PATH` installs the
  REST listener's reloadable verifier on gRPC as a second instance fed by the
  same reload, so flagging a CA reaches both listeners without a restart;
  `required` is enforced in the handshake, ahead of every RPC; and seven
  misconfigurations refuse to boot rather than warn, client authentication on a
  plaintext listener among them. `off` is proved to be the old handshake by
  comparing handshakes, not structs. The certificate is proof of possession and
  a network gate, never an identity: every call still needs a token, and a
  deployment that sets nothing keeps a bearer-only listener.
- **The health probe verifies what it probes, and the console finds its backend
  when it needs it.** The container healthcheck probes a TLS listener over TLS
  in `1.0.0-beta17` — the scheme and port follow the listener, and the trust
  anchors come from a named CA file or the server's own certificate chain — and
  has no switch that skips verification, because a probe that accepted any
  certificate would report healthy for anything listening on the port. The
  console's nginx resolves its backend per request, with a 30-second cache,
  rather than once at startup, so a console started before the server, or one
  whose backend moved, recovers without a restart; an `https` backend is still
  verified against its configured name.
- **Vault is run as the production secret store it is.** Both shipped Vault
  deployments use Raft storage; the server holds a scoped, periodic token whose
  policy is one checked file — read on the startup secrets, writes confined to
  the CA-key prefix — rather than the root token, and `just vault-status` reports
  the capabilities the token lacks as well as the ones it should not have, and
  names the **seal type**: `OK` for any auto-unseal, and for Shamir a plain "no
  auto-unseal; every restart needs *t* of *n* key shares, not production". AXIAM
  cannot configure auto-unseal — every Vault OSS seal needs a cloud KMS or a
  second Vault elsewhere — so what this buys is that a deployment cannot drift
  into believing it has one. The
  seeder waits for an *active* node, treats only `200` and `404` as statements
  about what the Vault holds, pins every write to the version it read, and
  refuses any payload that would replace a stored secret — closing a path by
  which a restart could silently rotate the OPAQUE setup key and reset every
  password in every tenant. Auto-unseal remains the one production step AXIAM
  cannot take for you.
- **Secrets at rest** — MFA seeds, CA keys, OPAQUE OPRF seeds, federation and
  webhook and email secrets — are AES-256-GCM encrypted; passwords are
  Argon2id-hashed and client secrets are hashed under a **server-held key**, so
  a database disclosure alone does not yield an offline-crackable corpus.
  Secret-bearing types carry redacting `Debug`/`toString` implementations so a
  credential never reaches a log line — including the three types the beta13
  wave added, the datastore and broker configuration (whose derived `Debug`
  would have printed a password in every log line that renders a configuration),
  and the test assertions static analysis caught formatting a credential into a
  panic message, because a CI log outlives the run. A **missing encryption key
  or pepper fails startup**; no code path substitutes an all-zero, constant or
  unkeyed fallback, and a Vault CA bundle that parses to no certificates fails
  startup naming the file rather than silently falling back to the public trust
  store. The one-time bootstrap setup token is stored only as a hash, so a lost
  token cannot be read back; `axiam-server setup-token --remint` mints a fresh
  one, printed to stdout only, and refuses with exit code 2, writing nothing, on
  any deployment that has a user or a redeemed token — before bootstrap there is
  no administrator to take over, and after it there is an authenticated way to
  create accounts, so re-minting is never the answer.
- **Long-lived secrets come from a pluggable secret provider — HashiCorp Vault
  by default in production.** All ten of them — the JWT signing key, the OPAQUE
  setup and session keys, the PKI, MFA, federation and email encryption keys,
  the password and pseudonym peppers, and the AMQP signing key — are fetched
  from Vault rather than the container spec, so none needs to exist as an
  environment variable or Kubernetes manifest at all. The seeder mints what is
  missing from a CSPRNG and **never regenerates a secret that already exists**
  (regenerating the OPAQUE setup key would mean a password reset for every user;
  regenerating the pepper would invalidate every stored hash), and the status
  tooling reports presence only, never values. Since 1.0.0-beta14 the datastore
  username and password and the broker URL come through the same provider, in
  the same round trip, so the Vault token — or the `file` provider's mount — is
  the only credential a container spec has to carry. The environment variables
  stay as a permanent, supported fallback (`env` is a provider kind, not a
  legacy path), and a deployment that configured a different provider and still
  supplies one of the three through the environment is told so at boot. The
  seeder carries them forward and never invents them: an invented datastore
  password gives a Vault that looks configured and a server that cannot connect.
  Under the default `env` provider every secret is read from
  `AXIAM__AUTH__<NAME>`, and four names the documentation, a dozen error
  messages and the repository's own development, benchmark and conformance
  recipes gave until `1.0.0-beta17` were read by nothing:
  `AXIAM__PKI__ENCRYPTION_KEY`, `AXIAM__EMAIL_ENCRYPTION_KEY`,
  `AXIAM__GDPR_PSEUDONYM_PEPPER` and `AXIAM__FEDERATION_ENCRYPTION_KEY`. An
  operator who set one left the feature that needed it off, and the fault looked
  like the feature. Every message and document now names the variable that is
  read; the old spellings are deliberately not accepted as aliases, since two
  names for one secret is the same trap seen from the other side, and a
  deployment that still sets one while the real variable is absent gets a
  startup warning naming both.
- **The eleven client SDKs conform to one cross-language contract.** Strict TLS
  verification is unconditional and TLS-bypass APIs are prohibited (CI greps for
  them); a plaintext `http://` base URL is refused at construction, with a
  loopback-only development exception matched on literal hostnames rather than
  resolved DNS; secrets are wrapped in redacting types; the browser flow keeps
  tokens in cookies with single-flight refresh; JWKS relying-party helpers pin
  the key set to the configured issuer's origin. The server is the single source
  of truth: a CI drift gate fails the build if an SDK's vendored
  OpenAPI/protobuf copy diverges. An SDK calling over mTLS prefers the discovery
  document's RFC 8705 §5 alias for that endpoint, reads an absent alias as "no
  separate host" rather than "unsupported", never synthesises one for the front
  channel, preserves the alias's query component rather than appending to it,
  and refuses a malformed alias outright rather than falling back to the
  front-channel host — since 1.0.0-beta14 in all eleven SDKs, against three test
  vectors the contract itself publishes so that eleven repositories pin the same
  bytes; and no SDK sends a client secret in the `Authorization` header,
  whatever the client is registered for, because that is the channel
  intermediaries log. The SDK surface follows the server within the day:
  contract 1.45 — the CSR-signed certificate and the two setup-token WebAuthn
  operations — landed in all eleven repositories on 2026-09-13, and contract
  1.46, documentation only, recording both forms a spent-`request_uri` refusal
  can take and why a conformant SDK reaches only the direct one, is vendored by
  all eleven. Contracts 1.47 to 1.52 followed the two releases since. 1.47
  records `none` in the discovery document as a capability an SDK observes and
  never acts on; 1.48 adds the helpers an MCP resource server needs to publish
  its RFC 9728 document and its `WWW-Authenticate` challenge, ported to all
  eleven SDKs and reviewed across them in 1.49; and 1.50 makes the
  dynamic-registration initial access token a redacting type in every SDK. 1.51
  carries the `1.0.0-beta17` server wave into all eleven —
  `authenticate_device()` with its certificate-bound token, the acting-tenant
  helper promoted to a SHOULD, and gRPC token-service wrappers that read `cnf`.
  1.52 is the cross-SDK review of those eleven ports, and it is the honest half:
  every SDK had at least one defect against the rules it then wrote, and four
  recurred across unrelated codebases — a device credential that outlived a
  later login, a refresh guard that reached the device token on gRPC or on
  re-authentication, tenant identifiers compared as strings rather than as
  UUIDs, and a malformed `200` on the device login adopted as an empty
  credential. Each SDK fixed its own in one pull request before re-vendoring the
  contract. Contracts 1.53 to 1.58 carried Phase 23 to the SDKs: 1.53 adds RFC
  7592's three client-configuration operations, with the registration access
  token a redacting type; 1.54, 1.55, 1.56 and 1.57 add four management
  namespaces — the directory, SAML service providers, SSF streams and outbound
  SCIM targets, which bring the registry to 190 operations across 28 namespaces
  — every write-only credential among them a redacting type from the first
  version; 1.56 also adds the SSF receiver helper, which verifies a SET and
  refuses one it has already seen within a replay window that cannot be set
  below seven days; and 1.58 adds the CIBA client helper, with the signed
  request form. All eleven repositories merged the six on 2026-10-09, the four
  REST-only SDKs taking the receiver and CIBA helpers as well, each with the
  replay test the contract requires; they are merged on each default branch, not
  yet in a tagged SDK release. The drift check reports every repository at 1.58.
  The cross-SDK review of those ports, contract 1.59 — the third such review
  after 1.49 and 1.52 — found every section implemented in all eleven and
  defects in every port that the required tests had let through: in all eleven,
  a `poll` interrupted mid-batch could lose security events; in five, the CIBA
  loop ended on the server's own `500`; and in TypeScript, a failed management
  write printed its write-only secret from the error. It writes twelve
  clarifications into the contract and names one follow-up per SDK, and each SDK
  re-vendors 1.59 with its fixes.
- **The admin UI redacts what a gateway echoes.** An error body is not always
  written by AXIAM — a proxy or gateway can answer instead, and those echo the
  request — so the UI redacts credential-shaped keys before rendering, including
  prefixed ones such as `smtp_password`, and every error path on the one panel
  that handles mail credentials goes through that redaction.
- **Local token verification in the SDK route guards is strict by default, and the
  standard is written down.** A guard that only checked a signature would accept an
  expired token, and — because the JWKS is organization-wide — one minted for a
  different tenant. The SDK contract therefore defines a **normative minimum
  verification set** that every guard must enforce: algorithm pinned before key
  lookup, expiry required (not merely checked when present), not-before honoured,
  tenant asserted against the configured tenant and failing closed when there is
  nothing to compare against, issuer and audience checked when configured, and a
  named, bounded clock skew. Stating it once rather than leaving each language to
  infer it is deliberate — auditing eleven implementations against the written set
  found real gaps that per-SDK review had missed. Where a raw signature-only
  primitive still exists it is named to make accidental use hard.
- **A guard decides on the caller's credential and no other.** The rules above ask
  *"is this token good?"*; one more asks *"is this the token the decision is
  about?"* — because a guard can satisfy every claim rule and still be a bypass if a
  failed verification quietly routes into a second, successful one. So a guard must
  reject when the presented credential fails: never retry, never refresh, and never
  fall back to the application's own session, which would admit the caller under a
  service account's identity. Where an SDK offers a refresh-on-failure helper for its
  own outbound calls, that helper is a separate method that guards do not use.
- **Every SDK route guard can poll the revocation feed** (contract §10.4).
  Attached to the JWKS verifier and off unless the caller attaches it, the
  poller never runs on the request path — a verification reads a cached set —
  and never fails closed: an unreachable feed, a non-`200`, an unparseable body
  or an unknown `alg` verifies exactly as with no feed at all, and specifically
  not as an empty list, which would be a guard silently honouring no
  revocations while appearing to honour them. It only ever rejects, every
  local rule still runs first, and a token that names no session is never
  matched. All eleven SDKs implement it, each with tests pinning those cases;
  the contract records the attachment point per SDK, and an unrecorded row is
  not a supported answer.
- **Every SDK ships a webhook-signature verifier** (contract §13). Receivers no longer
  hand-roll the check: `verify_webhook(...)` implements one canonical spec across all
  eleven languages — HMAC-SHA256 over `<timestamp>.<raw_body>`, constant-time
  comparison on decoded signature bytes, a signature header with no `v1` value always
  failing rather than silently passing, multiple `v1` values accepted so secrets can be
  rotated without downtime, and a two-sided freshness window (default 300 seconds) that
  rejects future-dated timestamps as firmly as stale ones.
- **WebAuthn ceremonies pass through the SDKs unchanged.** Contract §24 gives every
  SDK the relying-party half of a passkey ceremony — four JSON round trips — while
  the server keeps all of the crypto and all of the policy. The rules are written for
  the failure that would be invisible: an SDK must not default, fill in, reorder or
  re-encode any field of the server's ceremony options, and must not refuse options
  it parsed — every field is a security parameter, and an assertion produced under
  locally "improved" options is one the server cannot tell from a correct one. The
  authenticator's response goes back verbatim, and the required tests pin
  byte-identical pass-through.
- **Account-lifecycle helpers keep the server's enumeration safety, and their new
  secrets are redacted.** Contract §25 brings MFA enrolment, email verification and
  password reset into every SDK. The credential-bearing fields it introduces — the
  TOTP secret, the `otpauth://` URI that *contains* it, the forced-enrolment setup
  token, the single-use reset and verification tokens — are all wrapped in redacting
  types, with tests that scan serialized output for the secret value rather than the
  field name. And the deliberately uniform server responses stay uniform in the SDK:
  no "no such user" state on a reset request, no distinguishing an unknown reset
  token from an expired one, no displaying the account a token belongs to.
- **Pushed authorization requests (RFC 9126) take the authorization request out of
  the browser.** Contract §26 has the SDKs POST the scope, redirect URI, `state` and
  PKCE challenge over an authenticated back channel and put only an opaque,
  single-use `request_uri` in the redirect — what travels through the user agent is
  a random string that cannot be edited into meaning something else. It is required
  for any SDK claiming the FAPI 2.0 client profile.
- **The reactor signing protocol is library code in all eleven SDKs.** The eight
  managed-runtime SDKs already shipped it; contract §22.11 brings the protocol core —
  v2 HMAC over the canonical serialization, freshness in both directions, nonce and
  correlation binding, the mutable-field allow-lists — to Swift, C and C++ over a
  transport the caller supplies, so no integrator re-implements the sharp half from
  prose. Because that runtime never sees a broker URL, each of the three exposes the
  §8b transport guard — `amqps://` only, no loopback exception, no plaintext
  fallback, no verification-skip switch — as a public, tested function and calls it
  in its own example transport.
- **A release ships the surface it derives from the spec it vendors.** Tagging an
  SDK re-vendors the contract, the OpenAPI document and the management registry
  and then regenerates that SDK's §27 management surface from them, staging
  exactly what the generator wrote; a missing generator stops the release rather
  than tagging a tree the SDK's own drift-check would reject.

---

## Compliance posture

AXIAM keeps an internal compliance self-assessment mapping its controls to
recognised frameworks. This is a control-family self-assessment appropriate to a
beta-stage product — **not** a certified ISO 27001 ISMS audit or a formal Cyber
Resilience Act conformity assessment, and it says so plainly.

| Framework | Scope | Status | Evidence |
|---|---|---|---|
| **OWASP ASVS v4.0.3 Level 2** | 106 controls across authentication, session, access control, cryptography, error handling, data protection, communications, malicious code, configuration | 101 Pass, 5 N/A, 0 Deferred — **no control is Deferred** | [ASVS L2 checklist](../docs/compliance/asvs-l2-checklist.md) |
| **ISO/IEC 27001:2022 Annex A** | Access control, secure authentication, cryptography, logging, network security, secure development | Interpretive control-family mapping; code-level themes Pass | [Annex A mapping](security-audit.md#3-iso-27001-annex-a--control-family-mapping) |
| **EU Cyber Resilience Act (Annex I)** | Secure-by-design, no known exploitable vulnerabilities, confidentiality, data minimisation, access control, vulnerability handling, security updates | Themes Pass; CycloneDX SBOMs generated by the release workflow (the mapping document still says deferred) | [Essential-requirement mapping](security-audit.md#4-cybersecurity-act--essential-requirement-theme-mapping) |
| **GDPR** | Data-subject export (Art. 15), erasure (Art. 17), consent (Art. 7), pseudonymisation, data minimisation | Export excludes secrets; erasure is durable and re-selectable on failure; audit actor identities are pseudonymised; OIDC scope-release consent is per client, withdrawable in one call and re-checked on every release; every personal-data column of the user record is classified in one declared inventory that both erasure statements and the export render from, and a test introspects the live schema after migrations and fails on any column the inventory does not classify | [GDPR compliance](../docs/compliance/gdpr-compliance.md) |
| **OAuth2 / OIDC** | RFC 6749 / 7636 / 7009 / 7662 + OIDC Core/Discovery MUST matrices; the OpenID Foundation conformance suite (OIDC Core Basic OP; FAPI 2.0 Security Profile Final — mTLS, self-signed, `private_key_jwt`) | All tracked MUSTs pass; 165 suite modules, zero `FAILED` in the full sweep of all four plans on 2026-09-25 — 150 `PASSED`, 10 `REVIEW` with each module's screenshot evidence published, 3 `WARNING`, 2 `SKIPPED` — a self-run, not a certification; the final runs on a digest-pinned image are pending; `REVIEW` and `WARNING` verdicts are published, not counted as passes | [OAuth2 RFC matrix](../docs/compliance/oauth2-rfc-compliance.md) · [OIDC conformance](../docs/compliance/oidc-conformance.md) · [conformance receipts](../docs/conformance/README.md) · [latest run](../docs/conformance/index.md) |

Each matrix is checked in per control, with the test or source location that
satisfies it, so a status here can be read back to the line that earns it rather
than taken on trust.

Dependency and supply-chain security is gated in CI — `cargo audit`, `cargo
deny`, Trivy filesystem/config scans and `npm audit` at a high threshold, with
Dependabot across the workspace's ecosystems and each SDK repository, SHA-pinned
GitHub Actions, and signed release provenance — and the gate tells a registry
outage apart from a clean audit and fails on a suppression that no longer
matches anything, so it cannot quietly be told what to ignore. The gate has been
exercised for real: on 2026-09-14 RUSTSEC-2026-0285 — rustls 0.23.43 accepting
TLS 1.3 handshake messages across encryption-level boundaries, CVSS 5.3 — was
published, the scan went red the same day, and the fix was pinned to 0.23.45 and
verified by re-running the FAPI 2.0 mTLS conformance plan against the rebuilt
binary. The `1.0.0-beta14` release artefacts predate it and carry the vulnerable
version; the fix ships in `1.0.0-beta15`. The same sentence has a limit the gate
itself taught: on 2026-09-18 a lockfile update removed `rkyv` altogether and
left an audit-only suppression matching nothing — the one kind the
stale-suppression check does not see, because it polices `cargo deny`'s own list
and `cargo audit` tolerates an extra ID — so it was found by reading and removed
(`d30c1df`) before it could silently re-suppress the advisory if a dependency
ever pulled `rkyv` back in.

---

## Shared responsibility

Some risks cannot be closed from inside the application. AXIAM records them openly
and tells you what to do about them. Treat the following as a deployment hardening
checklist — most of the threat model's open items live here.

**The open risk register**

Every threat the model records as open, most severe first — 25 of 578. The 10
entries recorded *not applicable*, for the native RADIUS front end that is not
built, are not risks anyone carries and are not listed. On the website this table is generated from the Threat Dragon model, so it
cannot fall behind the diagrams; the full text of each entry, with the element it
sits on, is in [§6 of the STRIDE model](threat-model-stride.md#6-open-risk-register),
which also groups them by who owns them and carries the review history behind
each.

| Threat | Severity | Where it sits |
|---|---|---|
| T-148 — Compromised release pipeline publishes a backdoored SDK | Critical | Public package registries · *Client SDKs & admin UI integration surface* |
| T-306 — A leaked signing key keeps forging assertions after the credential is retired | Critical | SAML service provider (registered per tenant) · *Federation — SAML SP & OIDC relying party* |
| T-18 — Backup or snapshot exfiltration | High | SurrealDB cluster (all tenant data) · *System diagram* |
| T-19 — Audit record tampering or selective deletion | High | Audit log (append-only) · *System diagram* |
| T-94 — Key extracted from device firmware or flash | High | IoT device · *PKI, certificates & IoT device identity* |
| T-103 — Substituted PGP key invalidates audit tamper-evidence | High | OpenPGP key service · *PKI, certificates & IoT device identity* |
| T-124 — Operator credentials grant unaudited data access | High | Cluster operator / SRE · *Deployment & platform (Kubernetes)* |
| T-133 — Backup media accessible outside the cluster | High | Backups / volume snapshots · *Deployment & platform (Kubernetes)* |
| T-135 — Dependency-confusion or typosquatted SDK package | High | Integrator / developer · *Client SDKs & admin UI integration surface* |
| T-146 — Long-lived client secret committed to a repository | High | SDK configuration (client secrets, CA bundles) · *Client SDKs & admin UI integration surface* |
| T-180 — Vault concentrates every long-lived secret behind one credential | High | Secrets (Vault / K8s Secrets / ConfigMap) · *Deployment & platform (Kubernetes)* |
| T-216 — The unseal key sits on the same disk as the sealed data | High | Secrets (Vault / K8s Secrets / ConfigMap) · *Deployment & platform (Kubernetes)* |
| T-450 — MD5-only attribute hiding gives up the Wi-Fi session key or a password to whoever holds the shared secret | High | Access-Request / Accept / Reject / Challenge · *RADIUS front end — native listener not built; FreeRADIUS recipe (1.0.1); decision route (1.1.0)* |
| T-557 — The release signing identity is not bound to a protected ref, and the documented verification accepts `release.yml` at any ref | High | AXIAM deployment (N replicas, HPA) · *Deployment & platform (Kubernetes)* |
| T-9 — Connection flood exhausts ingress capacity | Medium | Ingress / TLS 1.3 termination · *System diagram* |
| T-111 — Signing gap leaves a batch unattested | Medium | Audit batch signing (on request) · *Audit, webhooks, email & notifications* |
| T-123 — Final mail hop is not confidential | Medium | deliver mail · *Audit, webhooks, email & notifications* |
| T-134 — Backup stream unencrypted in transit | Medium | scheduled backup · *Deployment & platform (Kubernetes)* |
| T-380 — SP sessions outlive the AXIAM session they came from | Medium | SAML SLO endpoint (/saml/v2/{tenant}/slo) · *Federation — SAML SP & OIDC relying party* |
| T-405 — A security event is lost and nobody is told | Medium | SET push / poll response · *Audit, webhooks, email & notifications* |
| T-445 — The minimal profile loses queued deliveries and mail, and the audit rows they would have written, on restart | Medium | AXIAM deployment (N replicas, HPA) · *Deployment & platform (Kubernetes)* |
| T-462 — A revoked certificate or disabled account keeps its network port until the session re-authenticates | Medium | RADIUS decision (tenant, authN, reply attributes) · *RADIUS front end — native listener not built; FreeRADIUS recipe (1.0.1); decision route (1.1.0)* |
| T-486 — AXIAM unavailable, or reached through a proxy that ends TLS, refuses every device's authentication | Medium | authorize (rlm_rest) · *RADIUS front end — native listener not built; FreeRADIUS recipe (1.0.1); decision route (1.1.0)* |
| T-161 — A partner's IdP silently populates the AXIAM user table (X4) | Low | Attribute mapping & JIT provisioning · *Federation — SAML SP & OIDC relying party* |
| T-481 — The network gate clears a write on a state that changes before the write lands | Low | Network management API and write gate · *RADIUS front end — native listener not built; FreeRADIUS recipe (1.0.1); decision route (1.1.0)* |

Three of these are gaps in AXIAM itself, on the audit trail (T-19, T-103,
T-111; automatic signing is planned, ilpanich/axiam#1142). None of the others is
an unhandled defect in AXIAM's own request path, save one Low residual of the
network write gate that `1.1.0` entered and its W6 review kept open for `1.1.x`
(T-481): they are accepted design
trade-offs, responsibilities that land on whoever deploys AXIAM, and gaps on
the SDK and distribution side. That holds for twelve of the fourteen open at
High or Critical severity (the other two are T-19 and T-103) — T-148 and T-306 (Critical), T-18, T-94, T-124,
T-133, T-135, T-146, T-180, T-216, T-450 and T-557 (High) — with no exception: T-102
and T-108, the two High entries open when the 1.0.0 work began, are mitigated,
and T-450 is the operator-run RADIUS recipe's, on plain UDP. T-557 waits on
hosted settings of the release repository (the `production` environment and a
tag ruleset) that only its maintainer can set. The rest of this
section is the same list read as a checklist — what to do about each, grouped
by who does it.

**Platform & operations**

- **Keep your own evidence for the audit trail** (T-19, T-103, T-111). AXIAM
  signs nothing by itself. Create an audit-signing key, keep its public key and
  fingerprint elsewhere, request signatures on a schedule
  (`POST /api/v1/pgp-keys/sign-audit-batch`), keep the responses outside AXIAM
  and ship the audit log to a write-once store.
- Apply the shipped NetworkPolicies (`k8s/network-policy/` — a namespace-wide
  default-deny on ingress *and* egress, plus the minimum allows a working
  deployment needs) and replace their two deliberate placeholders: the cluster
  pod/service CIDRs in the HTTPS egress exception, and the SMTP relay range, which
  ships as an unroutable value so mail egress is denied until you configure it.
  Keep the data tier off any public route, and check with `kubectl kustomize k8s/`
  that every policy is actually applied — the SurrealDB and RabbitMQ ingress
  policies once existed as files but were missing from the kustomization, which
  enforces nothing.
- Give RabbitMQ **per-service credentials** — the manifests now ship a dedicated
  `axiam` vhost as AXIAM's own authorization boundary and carry the AMQP URL in a
  Secret rather than the ConfigMap, where it previously sat without credentials at
  all; AXIAM verifies message signatures and refuses any non-TLS broker URL, but
  splitting one credential per
  service is still yours.
- **Run Vault in production mode, and treat its posture as your secret posture.**
  The production stacks default to Vault for every long-lived secret, which
  concentrates all of them behind one KV path: give AXIAM a token carrying the
  shipped policy and nothing more (`docker/vault/axiam-policy.hcl` — read on the
  startup path, writes confined to the CA-key prefix — applied with `just
  vault-policy` and checked with `just vault-status`), keep unseal keys and the
  root token offline, enable Vault's audit device, and never run a dev-mode (in-memory, unsealed) Vault in production. For
  deployments without Vault, the manifests' `file` provider mounts every
  cryptographic secret as a file — prefer it over `AXIAM_*` environment variables,
  since a signing key in a ConfigMap or plain env var is effectively public within
  the namespace. Since 1.0.0-beta14 the datastore and broker credentials come
  through the same provider, so the Vault token — or the `file` mount — is the
  only credential the manifest has to carry: on such a deployment leave
  `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL` blank (the
  server warns at boot when a non-`env` provider is configured and a value still
  arrives from the environment), and enable etcd encryption at rest either way.
- **Encrypt backups and volume snapshots** with a key separate from the cluster,
  restrict snapshot IAM, and include backup media in the same access review as the
  live data tier — a snapshot carries the same data under weaker controls.
- Restrict `kubectl exec` and Secret-read RBAC and enable Kubernetes audit logging;
  **cluster-admin is equivalent to full AXIAM compromise** and is outside the
  application's audit trail.
- Add edge protection (WAF, connection limits, autoscaling) for volumetric floods,
  and wire monitoring to **`GET /health/jobs`**, which reports every background
  sweep's last success, last failure and a computed `stalled` flag — alert on
  `status == "degraded"` so a silently stopped GDPR-erasure or certificate-expiry
  sweep is noticed, not only one that errors.
- **Configure auto-unseal on Vault before you go live.** Without it every
  restart leaves Vault sealed and the server crash-looping until a human with
  enough shares arrives. A cloud KMS seal is the cheap answer; a transit seal
  against a Vault you already run elsewhere is the other. A script that unseals
  from shares kept on the same machine is not auto-unseal — it removes the seal
  rather than automating it.
- **Derive `AXIAM__RATE_LIMIT__TRUSTED_HOPS` for your own topology** — the
  number of proxies in front of the server *minus one*. Too high and too low
  both collapse every client into one rate-limit bucket, including on
  `/auth/login`, which is keyed per IP precisely so an attacker cannot lock a
  victim out. The shipped values are right for the shipped topologies and stop
  being right the moment you add a load balancer or a CDN.
- **Strip `X-Forwarded-For` and `X-Client-Certificate` at the edge**, and at
  the firewall on any route that reaches the server without a proxy. Leave
  `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` off unless a proxy you run performs
  the mTLS handshake and overwrites that header on every request; devices that
  need real mTLS get a route the edge does not terminate.
- **Publish gRPC only through the edge, as an allowlist, or not at all.** A port
  forwarded straight at the listener lets a client mint its own rate-limit bucket
  per call, and no setting repairs that. If you enable the gRPC listener's TLS,
  point it at the *same* certificate and key the REST listener uses — there is no
  second certificate and there must not be — and your existing `SIGHUP` deploy
  hook renews both. A hook carrying the container restart earlier releases needed
  is now redundant; deleting it saves the downtime.
- **If you run the FreeRADIUS recipe, use RadSec where the NAS supports it, and
  plan for its revocation lag.** On plain UDP the EAP-TLS keys travel under an
  MD5 obfuscation keyed with the shared secret, so anyone who captures the
  traffic and learns or guesses the secret recovers the Wi-Fi session key
  (T-450): set a long random secret per client yourself, since FreeRADIUS
  enforces no minimum, and use the RadSec block the guide documents. A revoked
  device is admitted until your fetch job has brought the list to FreeRADIUS and
  FreeRADIUS has read it (`ca_path_reload_interval`, 300 s at the smallest), and
  a connected device keeps its port until `Session-Timeout`; nothing in AXIAM or
  the recipe ends a session (T-462). The fetch interval, `Session-Timeout` and a
  shorter `validity_days` are the levers, and a fetch that stops refuses every
  device of the tenant. In the recipe's Live profile (`1.1.0`) a revoked device is
  refused at its next authentication, and AXIAM's availability is the network's:
  every authentication asks it and fails closed (T-486). Its mutual TLS must end
  at AXIAM's own listener, which serves every route; expose that listener to the
  FreeRADIUS servers alone, since a caller reaching it without the appending
  proxy chooses its own rate-limit bucket (T-212, #711).
- **Run SurrealDB on a persistent storage engine — `surrealkv:` or `rocksdb:`,
  never `memory:`.** This is a correctness control, not a durability preference.
  AXIAM's three single-use credentials — UMA permission tickets, RFC 8628 device
  grants and RFC 9126 PAR `request_uri`s — are redeemed by a guarded `UPDATE`
  inside an explicit transaction, so a second concurrent redemption is a
  write-write conflict the engine must abort. Measured
  (`tools/surreal-race-probe`), `surrealkv` and `rocksdb` abort every one; the
  in-memory engine arbitrates at the same rate and then silently misses,
  admitting two winners in roughly 1% of contended rounds. A double redemption
  there yields two RPTs from one authorization decision, two token sets from one
  user approval, or a replayable authorization request
  ([ilpanich/axiam#302](https://github.com/ilpanich/axiam/issues/302)). The
  shipped compose files and k8s StatefulSet already pin `surrealkv:`; **the
  server cannot verify this for you** — SurrealDB exposes no datastore identity
  over the wire, so `axiam-server` logs a startup WARN that the engine could not
  be attested and the requirement lands here. A per-attempt redemption nonce,
  read back after the transaction commits, is the second layer that catches a
  missed conflict, so this is a defence-in-depth requirement rather than a
  single point of failure — but do not spend the second layer to save the first.

**Integration & SDKs**

- **Call the webhook verifier.** Every SDK now ships `verify_webhook(...)`, so the
  hard part is done — but a helper you never invoke protects nothing, and an
  unverified receiver acts on any POST that reaches its URL. Verify before you act on
  a delivery, and deduplicate on the delivery id. The same applies to AMQP: the
  contract requires HMAC verification on every consumed message.
- **Configure the tenant on any SDK route guard.** The guards bind each token to your
  configured tenant, which means they need to know it — a guard given no tenant to
  compare against fails closed and rejects every token, by design.
- **Attach the revocation-feed poller where sign-out has to take effect faster
  than a token lifetime**, and turn the feed on server-side
  (`AXIAM__AUTH__REVOCATION_FEED_ENABLED`): both halves are opt-in, and a feed
  nobody polls narrows nothing. Attaching it cannot admit anything local
  verification would have refused — it only ever rejects — and a guard that
  cannot reach it behaves exactly as one without it.
- **Point every relying party that validates AXIAM-issued certificates at the
  revocation list.** A FreeRADIUS server, a VPN gateway or a peer service learns
  of a revocation only by fetching its issuer's CRL — the URL is in every
  certificate AXIAM signs once `AXIAM__PKI__CRL_BASE_URL` or the issuer URL is
  set — and only as often as it fetches, at most `nextUpdate` apart (T-102).
  Leaves of a CA whose key Vault's PKI engine holds are on Vault's list, not
  AXIAM's, and so is a revoked tenant signing CA its root signed (T-470): point
  their relying parties at Vault's per-issuer CRL, configure the distribution
  point on the mount (`config/urls`), and watch the `vault_revocation` job in
  `GET /health/jobs`, which fails while a revocation has not yet reached Vault,
  and the `vault_revocation_failing` job, which is unhealthy while one has been
  refused for about a day.
- Prefer **mTLS or short-lived workload identity** over static client secrets;
  rotate secrets through the rotation endpoint and enable secret scanning on your
  own repositories.
- Install SDKs under their **canonical package names**, commit lockfiles, and keep
  dependency scanning on — eleven public registries are eleven chances for a
  typosquat or a hijacked release.
- **Audit what your ingress logs before registering a client for
  `client_secret_basic`.** AXIAM keeps the `Authorization` header out of every
  log it writes and its SDKs never send one, but a proxy in front of it may log
  headers by default, and a client secret in an access log is the same exposure
  as one in a repository. Prefer `client_secret_post` for a shared secret, and
  a strong method for anything that matters.

**Accepted, documented trade-offs**

- **Access tokens survive revocation for up to 15 minutes — or one poll
  interval.** The price of stateless verification. The revocation feed and the
  SDK pollers narrow the window to one poll interval for one cacheable fetch
  per interval; they do not remove it, and both sides are opt-in. Where
  immediate revocation matters, verify through the gRPC introspection path
  instead of locally.
- **Audit records cannot be erased on demand, only aged out** — append-only by
  design, which is in tension with GDPR Art. 17; erasure anonymises the subject
  instead. Retention defaults to a 730-day pruning window applied by the
  background sweep, and collection can be minimised deployment-wide with
  `AXIAM__AUDIT__MINIMISE` (off by default — a client address truncated to its
  network prefix, a user-agent reduced to its family, before the append). Tune
  both to match your lawful basis; a deployment that leaves minimisation off
  collects what it collected before.
- **A rotated refresh token stays redeemable for 60 seconds — but only for a
  FAPI 2.0 client.** FAPI 2.0 §5.3.2.1-9 requires it: it is the only recovery
  for a client whose rotation response was lost in transit. The profile that
  requires it also sender-constrains every token, so a replay inside the window
  needs the client's private key as well. Between 1.0.0-beta13 and the T-254
  decision of 2026-09-12 AXIAM applied the same grace on the standard profile,
  where a bearer refresh token has no such second factor; it no longer does.
  Every client that is not registered `profile: fapi2` has its previous refresh
  token revoked at rotation, and a second presentation is refused. Either way,
  a refresh token presented after it was rotated is recorded on its session and
  written to the audit log as `oauth2.refresh_token_replayed`, saying whether it
  was served under the grace or refused — and a password or MFA reset still
  revokes the whole family.

> **Caution — this is beta software.** AXIAM is in active development and has not
> reached a stable release. It has not undergone an independent third-party
> penetration test or security certification. Do not use it to protect production
> systems until it reaches a stable, audited release. The controls described here
> are real and verified in the codebase, but a beta is a starting point for
> evaluation, not a guarantee.

---

## How security is maintained

- **Continuous review.** AXIAM has been through repeated full security-review rounds
  — an initial audit, targeted remediation waves, and independent re-verification
  passes — each re-checking every prior finding against current code with
  file-and-line evidence, not trusting a checklist. Findings carry stable IDs so a
  fix can be traced back to the review that raised it.
- **A fix is not trusted until someone else checks it.** Remediation and verification
  are deliberately separated: after a round of fixes lands, an independent pass
  re-derives every claim from source. That discipline earns its keep — the most recent
  pass confirmed the fixes but also caught one that was only half complete, and found
  that a *performance* change had quietly raised a brute-force ceiling. Both are
  recorded as new findings rather than absorbed silently.
- **The threat model is living.** It is revisited when a new API surface, protocol
  or integration lands, when a trust boundary moves, when a review raises something
  with no corresponding threat, or when a deferred item ships. The Threat Dragon
  JSON is the source of truth and this section is generated from it.
- **Gates, not vibes.** Every commit runs formatting, lints (`-D warnings`), the
  test suite against real SurrealDB and RabbitMQ, dependency and container
  scans, and cross-language SDK contract-drift checks. Security-relevant fixes
  land with a regression or negative test. A release does not publish a server
  image in which its image scan finds a fixable High or Critical vulnerability —
  from `1.1.3` to `1.2.2` that held back three tags, until `1.2.3` replaced the
  base image's `libssl3` — and every ignored dependency advisory carries its
  reason and a review date in `deny.toml`, and says so when it is reachable.
- **External suites are run, and their receipts kept.** The OpenID Foundation's
  conformance suite is run against a live server and every report is committed
  alongside the earlier ones, green and red alike; its first runs found a hole
  no internal review had, and the model records it as the Critical it was
  rather than as a conformance detail.

Everything in this document was last re-derived from source at the
**`1.0.1`** release branch (model 2.41.0) on 2026-10-14, and reconciled with the
**`1.1.0`** release branch's model (2.42.0) on 2026-10-16, and with the
**`1.1.1`** release branch's model (2.43.0) on 2026-10-19, and with the **`1.1.2`** release branch's model (2.44.0) on 2026-10-23 (no status changed), and with the **`1.2.0`** release branch's model (2.45.0) on 2026-11-01 (no status changed; six entries enter, three are amended), and with the **`1.2.1`** release's model (2.46.0) on 2026-11-04 (T-495 enters, two entries are amended); the tables were checked against model 2.50.0 on 2026-12-28; the sections were brought up to the **`1.3.0`** tag on 2026-11-08 (no model change); the handoff block at
the top of this file says what each pass covered and what it changed. The website carries its own stamp,
from a single constant in `website/src/version.ts`, recording the release *its*
Security section was last re-derived against; it moves when that section does.

**Reporting a vulnerability.** If you find a security issue, please report it
privately to the maintainers rather than opening a public issue, and give us a
reasonable window to remediate before disclosure. Use
[GitHub's private advisory form](https://github.com/ilpanich/axiam/security/advisories/new);
[`SECURITY.md`](../SECURITY.md) sets out what to include, what to expect and the
disclosure window.

---

*References — [STRIDE threat model](threat-model-stride.md) · [security analysis](security-analysis-2026-08-02.md) · [compliance audit](security-audit.md) · [`sdks/CONTRACT.md`](../sdks/CONTRACT.md) · [`docs/compliance/`](../docs/compliance/) · [OWASP Threat Dragon](https://www.threatdragon.com)*
