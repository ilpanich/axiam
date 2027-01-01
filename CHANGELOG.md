# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Breaking.** **SDK contract 1.77 (TA-40).** What the eleven SDKs owe after this release's security work:
  `ES384` beside `EdDSA`, each algorithm bound to its key type; `https` only, loopback excepted, with no opt-out;
  a reactor's size and depth limits before the signature, which covers the received bytes; drift of a grant's
  effect and scopes in a management manifest; guards on a type are inherited; ids that are not UUIDs refused
  without a request; and the rest of CONTRACT §34.21. New: `sdks/conformance-vectors.json`, test vectors for
  these clauses, with `scripts/gen-conformance-vectors.py`. The OpenAPI file now declares the limits and the
  `400`, `403`, `404`, `409` and `503` answers it lacked. The server's behaviour does not change; an
  application has to act when it takes the SDK release that implements 1.77.
- **The device and CIBA approval pages name the requested service (TA-76).** When a request carries an RFC 8707
  `resource`, `GET /api/v1/device/verify` and the CIBA request and pending-list answers return it (a new optional
  field) and the approval page shows it, so a person sees what the token will be for before approving.
- **Breaking.** **Tokens out of mailed links' query strings and out of the console's access log (TA-56).** Password
  reset and email verification links carry the token in the URL fragment (`?tenant_id=…#token=…`); links already
  sent still work. The pages remove it from the address bar on load, as the email-change report and forced MFA setup
  links now do. The console's nginx logs no query string and no `Referer`. A page of your own that reads `?token=`
  has to read the fragment.
- **Console: settings saves and OPAQUE refusals (TA-55).** A save on the **Settings** page or of a tenant's
  security overrides starts from the stored override, so a value the form does not show is no longer dropped, and
  it is refused while that override is loading or could not be read. An OPAQUE `suite`, `ksf` or cost the console
  cannot perform is refused in every mode and the password is not sent to `/auth/login` (CONTRACT §23.4 rules 3
  and 4).
- **The audit pipeline under load (TA-32).** Anonymous `401` and `404` rows that record no decision have a
  queue of their own, which the writer reads only when no other row waits, so a flood of them no longer costs
  other rows their place. Those it drops are counted (`request_audit.anonymous_dropped` on `GET /health/jobs`)
  and logged, not dead-lettered. With `AXIAM__AUDIT__MINIMISE`, request rows are minimised before they are
  queued, so a dead-letter line no longer holds the full client address.
- **Certificates and attestation (TA-33).** A tenant signing CA issues nothing, and what it issued no longer
  authenticates at the token endpoint, once the organization CA above it is revoked or has expired. Every leaf is
  compared with what was asked for before it is stored (signature, subject, key, validity, extensions; #957), and
  one that Vault signed otherwise is revoked there. RSA with SHA-1 is refused in device chains and certificate
  requests. New organization roots state their key usage and a path length of one. An organization may have 32 CAs
  in force flagged as mTLS trust anchors; one more is `409`, and those flagged already stay. The FIDO metadata
  signer's chain must be one a TLS client would accept for a server, and its common name is not read. With
  `CLIENT_AUTH=off` and a `CLIENT_CA_PATH`, flagging a CA now reads that bundle, as the next start does.
- **Rate limiter (TA-80).** `actix-governor` is replaced by our own middleware; same limits and answers.
- **Licence notices (TA-80).** [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) names the components under other
  than permissive licences. Both images (`/usr/share/licenses/`) and the release tarballs carry it with the licence
  texts and a list of all other dependencies, written when the artifact is built; a build with an unknown licence or a
  missing text fails. The image label `org.opencontainers.image.licenses` names every licence in the image.
- **Stored keys and secrets (TA-34).** A database that this release creates stores encrypted values only in the
  row-bound form (`AXIAM__AUTH__AT_REST_FORMAT=envelope_only` when unset); an upgraded installation is unchanged,
  and a configured value always wins. The shipped Compose files pass the variable empty. Such a new installation
  cannot go back to a release before 1.9. The axiam.tech installer records the form for a new VM. Past `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` a previous JWT key is no
  longer read for ID token hints either, and its tokens that claim a later issue time are refused before it.
  Request models and the `axiam-opaque` outcomes no longer print their secrets through `Debug`. The Vault seeder
  writes nothing when nothing is missing and stops, instead of minting new keys, after `vault kv delete`. A key
  stored at a CA key custodian is logged before its row is written. The CRL documentation no longer promises
  identical bytes from every replica for ECDSA CAs, and the SAML test fixtures are no longer built into the server.
- **Mail templates and address classes (TA-35).** A save of a mail template that carries a link now
  refuses event handler attributes, links other than `https`, `http` and `mailto`, and `{{action_url}}`
  in text that a comment or an inline tag joins to something else; stored templates are still sent.
  `5f00::/16` is no longer treated as a global address, and a webhook URL is checked at the save by the
  delivery guard's own address rule, which also lets a host in `AXIAM__PKI__SSRF_ALLOWED_HOSTS` be saved.
- **Breaking.** Build, release and deployment (H-031, H-033). The release moves `latest` and `major.minor`
  only forward, checks the CBOM against its schema, adds the generation context and author to the SBOMs, and
  smoke-tests the published OPAQUE WebAssembly build; `cargo publish` runs with `--no-verify`, so no build
  script runs beside the registry token; SonarQube runs no code of a pull request beside an identity token.
  The axiam.tech VM installer deploys only cosign-verified images, by digest, and refuses a renamed tag.
  Compose mounts single TLS files instead of the directories that held the CA keys, and trusts two pinned
  proxy addresses instead of the whole network. The Kubernetes broker starts with its TLS listener, the egress
  policy excludes loopback and link-local, the Raspberry Pi overlay deploys the current versions instead of
  `1.0.0-beta15`, and the OpenTofu state encryption can be enabled. See
  [the upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100) for what to change.

- **Breaking.** A new password needs at least 15 characters unless the tenant enforces MFA (NIST SP 800-63B-4),
  and the tenant's whole policy (length, character classes, breach list, history) now also judges the passwords
  written by `POST /api/v1/users`, SCIM and bootstrap. Passwords already set keep working. 100 failed password
  attempts in a row now disable the password until it is reset or an administrator unlocks the account (schema v171). Lifting a `Locked` status through
  `PUT /api/v1/users/{id}` needs `users:admin`, as `/unlock` does.
- An Art. 17 erasure left the erased account's id in the `action` of request rows, where the path names it, so the
  rows stayed linked to each other and to the pseudonym. Such a path segment is now made the nil UUID, and the
  upgrade does so once for accounts erased before (schema v167). Signatures over the audit log stay valid.
- Low entries of the earlier audits (#1165). A role assignment or a scope that names a resource the tenant does
  not have is answered `404` and not stored. Organization-level routes refuse a token whose `org_id` is not the
  organization of the caller's own record. Directory identifiers that are free text are compared byte for byte at
  sign-in and linking, as the sync job does, and group DNs no longer fold non-ASCII spaces or letters into ASCII.
  An entry of `AXIAM__PKI__SSRF_ALLOWED_HOSTS` may name a port (`host:port`). A REST request is now bounded with
  the HTTP database engine too (`AXIAM__DB__HTTP_REQUEST_DEADLINE_SECS`, 300 s). The plaintext gRPC listener waits
  instead of spinning when no file descriptor is free. The audit row of a client ID metadata document holds at
  most 256 bytes of its URL.
- **Breaking.** The exchange of a partner's token reads the person's subject through the provider's `attribute_map`, as
  sign-in does (#1163). Until now it ignored an `external_subject` mapping and used the raw `sub`, so one person could
  have two accounts, and disabling one left the other usable. A token without the mapped claim is refused. Accounts
  that the exchange made under the raw `sub` are no longer used; each is reported in the audit log
  (`federation.duplicate_account`) and none is merged. A token addressed to a login client of the provider is refused
  as an ID token unless it says that it is an access token, also where that client is in `accepted_audiences`.
  Providers without a mapping, with an audience of their own, are not affected.
- Notification rules were silent for four acts: a password refused over gRPC `ValidateCredentials` now raises
  `login_failure`; a user created, changed or deleted over SCIM raises `user_created`, `user_updated` or
  `user_deleted`; and a passkey or security key registered on an account, a factor removed and an
  administrator's MFA reset raise `mfa_enrollment_changed`. A failed `client_credentials` request concerns a
  client, not a person, and raises none.
- **Breaking.** Nobody's username is another account's email address, and the other way round (ignoring case): a
  self or administrator update, `POST /api/v1/users` and SCIM now answer `409` for such a write. Accounts that
  already collide keep working. A username that contains `@` is no longer passed to connected services (OIDC and gRPC `preferred_username`, the SAML `username` attribute, outbound SCIM `userName`)
  unless it is the account's own verified or assigned address, or the directory or SCIM manages the account; a
  downstream SCIM account that has to be created gets the AXIAM user id as `userName` instead.
- **Breaking.** Low findings on sessions and OAuth2. Deleting an organization needs a console sign-in. A user
  token narrowed to `axiam:m2m` is refused by gRPC `GetUser` and `ReactorAdminService`. Nobody can send a
  federation link invitation to themself. A suspended tenant takes no dynamic registration. A provider's
  `allowed_algorithms` with an unknown name is `400`, and the first administrator's password must meet the
  default password policy. A self-registered client's consent now names the RFC 8707 `resource`, so it asks again
  for a target it was never shown. A synced passkey signs in with `amr` `swk`, not `hwk`. Also: a DPoP `jti` is
  at most 256 bytes and a proof is spent across tenants, a DPoP call without cookies is not refused as CSRF,
  `end_session` answers `400` for an ID token of another tenant, and `private_key_jwt` cannot be registered
  without a usable issuer. Two new options, off by default: `AXIAM__AUTH__PRIVATE_KEY_JWT_ISSUER_AUDIENCE_ONLY`
  and `AXIAM__AUTH__REQUIRE_NATIVE_LINK_STATE`.
- Two more acts raise `mfa_enrollment_changed` if they take a factor from an account: the "this wasn't me" link
  after an address change, and linking an account to the directory, which deletes its passkeys. The administrator
  guide names three changes of accounts that still raise no event.
- **Breaking.** A CIBA `login_hint` identifies a person by an email address only where somebody vouches for it. A
  hint with an `@` is now looked up as an address and no longer as a username first, and names an account only if
  the address is verified or was assigned by an administrator, SCIM or the directory. Until now a person who had
  entered somebody else's address, or taken it as username, got the sign-in request meant for that person. Any
  other address is answered like an unknown one. gRPC `GetUserInfo` and `GetUser` now return `email_verified`
  beside `email`.
- The CIBA limit on requests for one hint now counts an email address in `login_hint` without regard to letter
  case, as it is looked up. Until now `a@x` and `A@x` had an allowance each, though both reached one person.
- **Breaking.** The organization and tenant settings that were stored and never read now apply (#1166):
  `access_token_lifetime_secs`, `refresh_token_lifetime_secs`, `mfa_challenge_lifetime_secs` and the email
  verification grace period can shorten the deployment's values (never lengthen them). An organization that has
  saved no settings gets the deployment's values, and the settings API and console show them; the first-run
  bootstrap now stores them too. Once, at the upgrade (schema v168), an organization whose settings were never
  saved again and hold exactly the built-in lifetimes and grace period takes the deployment's higher values.
  `email_verification_required = false` and `admin_notifications_enabled = false` take effect (both are set to
  `true` once at upgrade, schema migration v164); `default_cert_validity_days` and `max_cert_validity_days`
  apply to leaf certificates and SAML IdP credentials, and `validity_days` is now optional when a certificate
  is requested.
- Per-address rate limits did not hold everywhere (#1164, #1175). An IPv6 client is now counted by its /64, on REST
  and gRPC; audit rows keep the full address. `verify-email`, `resend-verification`, `reset/confirm`,
  `/admin/bootstrap` and `/oauth2/userinfo` are now limited, `/oauth2/par` is limited across replicas, and under
  `AXIAM__RATE_LIMIT__KEY=client_id` or `ip_client_id` an address backstop stops a caller that invents client ids.
  `/ready` and `/oauth2/revocations` read the database at most once a second; a revocation is listed at most that
  much later.
- An Art. 17 erasure left identifiers of the erased person in the audit log: `metadata.user_id` and the
  provider's subject or address in federated sign-in, link and link-offer rows, the directory entry id, the
  account id in further rows others wrote, and the address of sign-in attempts nobody was signed in for. They
  are cleared now, and once for accounts erased earlier (schema migration v159). Downloading another account's
  GDPR export is decided by the caller's grants in the tenant the export is in, not in the tenant selected with
  `X-Axiam-Tenant`.
- Notification rules hear of sign-ins and grants through more routes. `login_failure` is raised by a failed OPAQUE,
  MFA, passkey, certificate, federated and native sign-in, not only by a failed password; `role_assigned` and
  `role_unassigned` by grants to groups and service accounts and by group membership, over REST and SCIM. Events
  are decided on the route the server matched, so another spelling of a path or id (`%6cogin`, `urn:uuid:<id>`)
  raises the same event; the recorded `action` is unchanged. The audit rows of those sign-ins, and of SCIM group
  writes made with a provisioning token, are now in the tenant's log. **Check** your rules: expect more mail.
- The SAML service provider checks who issued a response. It verified the signature, but never read the
  `Issuer`, so where one key signs for several identity provider entities (a multi-tenant SaaS IdP), the
  administrator of another entity could assert any `NameID`. The `Issuer` of the signed assertion, and of the
  response when present, must now equal the provider's `idp_entity_id`, taken from the metadata or set by the
  operator. A provider created before this release only logs and audits a difference
  (`federation.saml_issuer_mismatch`) until `enforce_idp_issuer` is turned on. Every `AudienceRestriction`
  of an assertion must name AXIAM, and a transient `NameID` is no longer linked. Adds a schema migration.
- **Breaking.** `POST /api/v1/federation/saml/authn-request` accepts only the server's own SAML ACS URL or
  one listed in the provider's new `extra_acs_urls`, and answers `400` otherwise. It took any URL, so an
  assertion another person's sign-in had been sent to could be linked to the caller's account.
- Withdrawing the consent given to an application that registered itself (DCR, CIMD) ends its access. Until
  now only the record went: the application kept refreshing, and a code it held could still be redeemed. The
  withdrawal now revokes its refresh tokens from that person and deletes its codes, device grants and CIBA
  requests not redeemed yet, and its code and refresh grants need a consent on record, looked up again after the
  refresh token is written. An access token already issued works until it expires. A withdrawal that did not
  get through answers `503`, and repeating it completes it. *Privacy & Data* in the console lists the
  applications a person allowed, each with a button to withdraw; until now only the API could. For a client an
  administrator created nothing changes.
- **Breaking.** A directory (LDAP / Active Directory) account must send its directory password as
  `current_password` to register a passkey or security key or to confirm a TOTP authenticator, the first
  factor included. Until now its first factor was enrolled on the session alone, so whoever held a hijacked
  session could plant a passkey that signs in by itself. A wrong password counts toward the lockout, and an
  unreachable directory refuses the enrolment.
- An audit row is in the log of the tenant the request was about. A failed sign-in to tenant B that still carried
  a browser token of tenant A was recorded in A's log, with A's user as the actor, and B's `login_failure` rule
  did not fire. What an organization administrator did in a tenant with `X-Axiam-Tenant` was in the
  organization tenant's log only, so the tenant saw neither the row nor its notification. Such rows are now in the
  tenant's own log, with the administrator's home tenant as `metadata.actor_tenant_id`; an unrelated token
  is mentioned in `metadata.unrelated_token` and is never the actor. An Art. 15 export of an organization-level user
  reads the logs of all the organization's tenants. **Check** your notification rules and log exports: see the
  upgrade notes in the deployment guide.
- Reporting an email change ("this was not me") now pushes the locked account to outbound SCIM targets at once;
  before, they kept it active until the daily reconciliation. The reviewer's unlock writes the account and
  resolves the report in one step: of two reviewers only one changes anything and the other gets `409`, and a
  failure part-way leaves the account locked and the report open.
- The four-eyes hook `grant.pre_assign` is asked at more doors. Only the three role-assignment routes asked
  it, so a permission granted to a role, or a new member of a group that holds a role (REST, SCIM, directory
  mapping), passed without the second approval. So did making a role global and removing a deny. All are now
  asked about before anything is written, once per request. In the directory mapping a refusal leaves out the
  membership, not the sign-in, and is audited as `directory.groups_refused`. The new values of `grantee_kind`
  and their fields are in `docs/admin/reactors.md`; a reactor that exists must refuse those it does not know.
  Without a reactor on the event nothing changes.
- The four-eyes hook `grant.pre_assign` is also asked before a change of what existing grants mean: a new
  `action` of a permission, a new parent of a resource and a new name of a scope. The new values of
  `grantee_kind` are `permission_action`, `resource_parent` and `scope_name`, each with the old and the new
  value; a value that changed while the reactor decided makes the request a `409`. Without a reactor on the
  event nothing changes.
- The four-eyes hook `grant.pre_assign` is also asked before a scope is deleted that a role denies something for:
  on its own, with its resource or network segment, or by a UMA resource server that leaves it out of its resource
  set or deletes the set. Without the scope the deny no longer held, and a scope of the same name on a resource
  further up, or an allow on a resource below, could grant what was denied. The question is a `deny_removal` with
  `removed: "scope"`. The resource server gets a `403` if the approver refuses, and its set stays as it was; a deny
  written meanwhile makes the request a `409`. Without a reactor on the event nothing changes.
- **Breaking.** What one request can cost is bounded. An authorization check with an action or scope longer
  than 256 bytes, and a batch check of more than 100 items, is refused (REST `400`, gRPC `INVALID_ARGUMENT`,
  AMQP a signed refusal). Permissions and scopes can no longer be created or renamed with a longer name; the
  server logs a warning at start for each one already stored. The decision cache does not keep over-long keys
  and releases expired entries once a minute; until now any signed-in user could make it hold gigabytes. An
  AMQP authorization request or audit event above 64 KiB is dead-lettered unread. A sign-in name above
  256 bytes is answered as an unknown user and is not remembered.
- A person can no longer preset the attributes SCIM matches on. On the own account,
  `PUT /api/v1/users/{id}` ignores the `metadata` keys a provisioning source writes (`scim`, `oidc`,
  `federation_config_id`, `external_subject`, `provisioned_by`) and refuses a `username` change (`400`) in a
  tenant served by SCIM or a directory. `metadata` is now merged inside the write for every caller (an absent
  key stays, `null` removes), so an administrator's edit, a reactor's patch and concurrent writers no longer
  drop `externalId` or each other's keys. SCIM treats `userName` without letter case and refuses one that is
  another account's username or address; a federated sign-in takes a variant instead
  ([upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100)).
- A client that hung up freed its password-hashing permit while the hash still ran, so aborted requests could run
  more hashes at once than `AXIAM__AUTH__MAX_CONCURRENT_HASHES` allows. The permit now ends with the work, at every
  password verify and hash and at CA, certificate, CRL and OpenPGP key work.
- A password sign-in no longer holds one of the process-wide password-hashing permits while a tenant's reactor
  answers. A few sign-ins of one tenant with a slow or absent reactor took every permit, so password sign-ins,
  changes and resets of all tenants answered `503`. A password change or reset, gRPC `ValidateCredentials` and CA
  and OpenPGP key generation likewise release the permit before they wait for the database, the key store or the
  breached-password service.
- An authorization code or a CIBA approval is refused with `invalid_grant` once the session it was given in has
  ended: by a logout, an MFA reset, an administrator or a suspension of the tenant. Until now it could still be
  redeemed and gave the application a refresh token that outlived the logout. An approved device grant is void
  after an MFA reset or any other revocation of its user, and device grants and sign-in handoff codes are void
  after a suspension. A session that the console refreshed in the meantime counts as the same one. Adds
  a schema migration; see the [upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100).
- Every password hash a request causes now takes one of the process-wide hashing permits and runs off the request
  threads. Account creation (API, SCIM, federation and directory provisioning), directory linking, a SCIM password
  write, the completion of a password reset, the account-lock report and unlock, and bootstrap could hash beside that
  bound. When every permit is held these now answer `503`, and a reset keeps its link; the public account-lock report
  waits for a permit instead.
- A refresh token of a device grant that is used a second time now ends that device's grant. Until now it was only
  refused, so whoever had rotated a stolen token first kept a working one. The audit row
  `oauth2.refresh_token_replayed` says `revoked_family`. Two overlapping refreshes with one token count as such a
  second use for every client, and a revocation no longer gives up when it collides with a rotation. Adds a schema
  migration; see the [upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100).
- The gRPC listener no longer collects the body of a refused call in memory. It read that body to its end, for
  callers without a token and over their rate limit too, so whoever reached the port could fill the server's
  memory. It now discards at most 64 KiB of it, for at most one second, answers and resets the stream. A client
  that is still sending gets the same `grpc-status` as before. The shipped manifests keep the port closed to
  the public; an installation that opens it, to a service mesh or to the internet, should update.
- With TLS on, the gRPC listener survives running out of file descriptors or memory for a new connection. It
  took this for the end of the listener, so one connection at the process's limit stopped the whole server, or
  left it running without gRPC. New connections now wait until descriptors are free, and a warning names the
  open-file limit. A gRPC server that ends without being asked to always stops the instance in order, with a
  non-zero exit.
- The REST listener no longer decodes compressed request bodies. A request whose `Content-Encoding` is
  anything but `identity` (gzip, deflate, br, zstd or any other) is answered `415` with
  `Accept-Encoding: identity`, before the body is read. A small compressed body could expand far beyond the
  size limits before sign-in. The `compress-brotli`, `compress-gzip` and `compress-zstd` features of
  actix-web are removed. A client or gateway that compresses request bodies (SCIM included) has to stop.
- Relying parties get a back-channel logout wherever a session ends. It was sent only after
  `/oauth2/end_session` with a signed hint and SAML logout, so an application kept its own session when an
  administrator disabled, locked or deleted the user, after a password or MFA reset, a logout through the API, a
  SCIM or directory deactivation, an erasure request and the suspension or deletion of a tenant. Still silent: a
  sign-out confirmed on AXIAM's page without a signed hint, and the replay of a used refresh token. Delivery is
  queued per application. Adds a schema migration; see the
  [upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100).
- SSF `session-revoked` events and the revocation feed name every `sid` that applications hold of an ended session.
  After a console refresh they named only the session's new id, which no application knew. The suspension of a
  tenant now sends the events, and those of an erasure request say who asked for it.
- The consent page of a self-registered or metadata-document application now says that allowing it lets it
  use AXIAM itself in the person's name, with their permissions, whatever scopes are listed. The
  documentation of the audience interlock (D3) says the same: a client that sends no `resource` gets an
  `axiam:user` token. No behaviour changes.
- A tenant's mail server can no longer hold back other tenants' mail. A server that accepted the connection and
  then stayed silent held the one mail sender without end. One SMTP exchange now lasts at most 60 seconds, a few
  sends run at a time and at most one per tenant, and the wait before a retry holds up no other mail. The broker
  gets one new queue, `axiam.mail.outbound.deferred`
  ([upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100)).
- Importing SAML service-provider metadata no longer takes seconds of CPU for a document with many
  `AssertionConsumerService` elements without an `index`: the time grew with the square of their number. The
  indexes assigned are unchanged, and the import now runs off the request workers.
- **Breaking.** An address that the holder of an account changed is no longer passed on as theirs until they
  verify it. Until now an active account was enough: a user could enter somebody else's address and sign in
  as that person at a SAML service provider that identifies people by email. It is now left out of the SAML
  `NameID` and `email` attribute, of security events (SSF), of the CIBA approval mail and of outbound SCIM,
  whose other attributes are still sent. An address written by an administrator, by SCIM or by the directory
  counts at once, as before; administrators who change their own address verify it like anybody else. The
  upgrade looks in the audit log for addresses changed this way and asks for their verification. Schema
  migrations v153 and v154; see the
  [upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100).
- **Breaking.** Two accounts of a tenant can no longer have addresses that differ only in letter case or
  surrounding spaces, and an account is found by its address in any letter case. Existing pairs stay and are
  named in the server log. A changed address is checked when it is written, over REST and SCIM: a malformed
  one, or one with spaces around it, is answered with `400`.
- A client certificate that has expired is no longer accepted on a resumed TLS session, by the REST or the
  gRPC listener. Both read the validity dates only in a full handshake, so a client that kept resuming stayed
  recognised. A resumed connection is now refused, as a full handshake refuses it, and a request on a
  connection that outlived its certificate gets 401 or `UNAUTHENTICATED`.
- **Breaking.** The same now holds for the CAs above a client certificate. An expired intermediate was noticed in
  a full handshake only, and an expired CA in the client trust bundle went on vouching for its clients. Both
  listeners now refuse a connection, new or resumed, whose certificate reaches no trust anchor that is in date,
  and a request on a connection whose path has expired since. A cross-signed CA, or one renewed with its key,
  keeps its clients as long as one path is valid
  ([upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100)).
- A sign-in code is redeemed only at the identity provider that sent the browser back. A hostile provider among
  several could pass a person on to another one with its own `state`, and AXIAM then sent the other provider's
  code to the hostile one. Every OIDC and OAuth2 provider now has a callback URL of its own
  (`…/auth/sso/callback/<id>`, Apple `…/oidc/callback/form/<id>`), and the `iss` parameter of the answer
  (RFC 9207) is compared, and required where the provider announces it. All of this happens before any request
  to a token endpoint, for sign-in, linking and step-up. Providers from before this release keep the shared URL
  until their `shared_callback_url` is turned off
  ([steps](docs/admin/federation-providers.md#moving-a-provider-from-before-1100-to-its-own-url)). A refused
  answer is audited (`federation.callback_refused`).
- The browser callback refuses an ID token for several audiences unless its `azp` is this client. Keys cached
  from a provider's former `jwks_uri` are no longer trusted after the provider is moved. Changes that decide
  whose subject a link means (`metadata_url`, endpoints, client id, subject mapping) are audited
  (`federation.identity_source_changed`). `POST /api/v1/federation/oidc/callback` finishes a link that the
  console started only in the browser that started it.
- A revocation can no longer be undone by a cache. A cross-replica invalidation from a replica whose clock differs
  by more than 30 seconds was dropped, and the revoked access lasted until the cached decision expired; it is now
  applied. One that cannot be verified empties the receiving replica's cache, at most once a second, and is logged
  as an error. Invalidations have a signing key that a tenant's producers do not hold. A session or reactor read
  that began before a revocation is no longer cached after it. A new FIDO metadata BLOB takes effect on every
  replica; until now the others kept the old attestation roots until they restarted. The queue of the session
  cache no longer grows with every sign-in
  ([upgrade notes](docs/deployment/README.md#upgrading-from-190-to-1100)).
- A SAML document may have at most 256 attributes, namespace declarations included, on one element. libxml2
  compares them all with one another, so one metadata document within the size cap could hold a CPU for tens of
  seconds. The refusal comes before any parser, for service-provider and identity-provider metadata, SAML
  responses, `AuthnRequest`s and logout messages. Identity-provider metadata without a signing certificate is
  now also refused when it has an unquoted attribute value, a `<` inside a tag or a control character, which
  was never well-formed XML.
- A SAML document may have at most 128 namespace declarations in scope at once, which is the sum over all
  elements open at one point. libxml2 searches them for the prefix of every name, so nested elements that each
  kept to the limit above could still hold a CPU for several seconds. The refusal comes before any parser, at
  the same places. Real metadata and messages have about ten.
- AXIAM can sign its tokens with ES384. A P-384 key pair in place of the Ed25519 one is enough, and a second pair
  (`AXIAM__AUTH__JWT_SECOND_PRIVATE_KEY_PEM`, `AXIAM__AUTH__JWT_SECOND_PUBLIC_KEY_PEM`) signs beside it for the
  clients that register `id_token_signed_response_alg` (admin API, DCR, CIMD; DCR and CIMD ignore a value no
  configured key signs, such as `RS256`, and register the client without it). **EdDSA stays the default** and
  nothing changes for a deployment that configures nothing. The key decides the algorithm, never the token's header. The
  key set, discovery and the change from one algorithm to the other without a refused token are in the deployment
  guide. ES384 is also accepted for client assertions, DPoP proofs and signed CIBA requests. A registered key whose
  `use` is not `sig`, or whose `key_ops` lack `verify`, no longer verifies anything; a key registered for
  encryption used to. `key_algorithm` of a new certificate and `algorithm` of a new OpenPGP key may be left out and default
  to P-384 and RSA-4096, and Ed25519 shows a warning: NIST ends new signatures with it after 2027-12-31. Adds schema
  migration v163 (#1109).
- The last gaps in ending grants are closed. A native sign-in (provider ID token) whose session was ended while it
  was still being answered kept a working refresh token; it is now refused. A device approval under way while an
  MFA reset or another revocation ended all of the user's sessions could land after it; it is now recorded only
  while the session it was given in is live, and answered `401` otherwise. The replay of an authorization code also
  ends a session that the console refreshed since, and tells its relying parties and SSF streams; it missed that
  one. A device code presented again after it was redeemed is written to the tenant's audit log
  (`oauth2.device_code_replayed`), once per device code and without it. Schema migration v165.
- A silent cut of the connection to RabbitMQ no longer stops all AMQP work for good. The client library (lapin, up to
  and including 4.13.1, which is now used) can lock up while it restores the connection: authorization over AMQP, audit
  ingestion, mail, webhooks and reactors stood still, and the process stayed up and looked healthy (#1167). A watchdog
  now ends the process in that case, so that it is started again; an unreachable or blocked broker does not set it
  off. A panic inside an AMQP consumer stops the server too. The reactors' reply queue has a name of the server's
  own, `axiam.reactor.replies.<uuid>`, so an outage costs one reconnect instead of two, and a broker account that
  lacks a right is told which one. **Check** the rights of a narrowed broker account.
- The audit log is signed (#1142). Somebody with access to the database could change, delete or insert audit rows
  and nothing noticed. With a P-384 key in `audit_signing_key_pem` (`just vault-seed` makes it; also
  `AXIAM__AUTH__AUDIT_SIGNING_KEY_PEM`), one replica at a time signs the log in chained batches (schema v166).
  `GET /api/v1/audit-logs/verify`, `GET /api/v1/audit-logs/system/verify` and `axiam-server verify-audit` name the
  rows that differ; an erasure and a retention run are not reported. The notification event `audit_signing_failed`
  tells when signing has stopped. Without a key nothing is signed.
- Single use and check-then-write (H-018, H-021, H-062, #1123): two deletions sent together can no longer remove
  both of a user's last two second factors and switch MFA off; one of them is refused. A DPoP proof at the token
  endpoint is recorded as used only after the client has authenticated, so a stranger can neither use it up nor fill
  the replay store. An initial access token is claimed like every other single-use value. Two updates of a reactor
  can no longer leave an enabled `listen` registration together. An audit event from `axiam.audit.events` whose row
  could not be written can be replayed while it is fresh, and one that the broker delivers twice is recorded once.
- MFA is no longer switched on for an account without a factor, when a passkey or security key is deleted while its
  enrolment ends (TA-74). A forced enrolment whose key is gone answers `401` and opens no session.
- Linking an account to the directory switches MFA off when a deleted passkey or security key was its only second
  factor. MFA stayed on, and the person could not sign in until an administrator reset it. Linking such an account
  again repairs it. A tenant that requires MFA asks for a new factor at the next sign-in.
- **Rate limits (TA-81).** The in-memory limiter of each REST route is shared by all HTTP worker threads. Each thread
  counted for itself, which multiplied a limit by their number wherever only this layer counts: the per-address
  backstops, `AXIAM__RATE_LIMIT__SHARED=off`, and while the shared counter cannot read its store.
- **Breaking.** A session and the password no longer add, replace or remove a second factor, or link or unlink a
  provider, on an account that has one: the request also proves that factor (`factor_proof`: a code of the
  authenticator app, or a passkey through the new `POST /api/v1/auth/webauthn/step-up/start`). Without it the answer
  is `403` `step_up_required` with `reason_code` `second_factor`. First factors and the administrator's reset are
  unchanged. Accounts without a password confirm with a new sign-in at their provider, and directory accounts with
  the directory password; both can now manage their factors themselves. The account is mailed when a factor is added
  or removed (`sign_in_factor_changed`, schema v170), and its other sessions and refresh tokens end. They also end
  when a provider link is removed, by the person or by an administrator.

## [1.9.0] - 2026-12-31

### Documentation

- The organization and tenant settings `access_token_lifetime_secs`, `refresh_token_lifetime_secs`,
  `mfa_challenge_lifetime_secs`, `email_verification_required`,
  `email_verification_grace_period_hours` and `admin_notifications_enabled` are stored and returned
  but not read by the server. The admin console, the website, the admin guide and the schema
  descriptions now say so and name what applies instead: the deployment's `AXIAM__AUTH__*`
  settings, and for mail the tenant's notification rules. No behaviour changes.

### Security

- The OPAQUE C library (`axiam-opaque-ffi`), which eight SDKs use, wipes its copies of protocol messages and
  keys before it releases them, in `axiam_opaque_string_free` too. The interface is unchanged.
- **Breaking.** The server refuses to start when `AXIAM__AUTH__JWT_PRIVATE_KEY_PEM` and
  `AXIAM__AUTH__JWT_PUBLIC_KEY_PEM` are not two halves of one key pair. Until now it started, signed tokens
  and refused every one of them itself. An error about a JWT key names the setting and shows nothing of its
  content ([#1104](https://github.com/ilpanich/axiam/issues/1104)).
- A token whose header names a signing key (`kid`) is verified with that key only, and refused when the
  server does not know the key. Until now the name was not looked at. Every access and ID token of 1.8
  carries the right one; the short-lived internal tokens still carry none
  ([#1104](https://github.com/ilpanich/axiam/issues/1104)).
- **Breaking.** The `https` origins of `AXIAM__SERVER__CORS_ALLOWED_ORIGINS`, and `http` ones on the
  loopback, now get credentialed access: they may send the session cookies, name a tenant (`X-Tenant-ID`,
  `X-Axiam-Tenant`) and read `X-CSRF-Token` and `Retry-After`, so the list must hold trusted origins only.
  Other `http` origins are answered as before. The list is still empty by default, and nothing changes
  without it. `null` in the list is ignored. A browser keeps a preflight answer for 5 minutes instead of
  an hour. `GET /api/v1/auth/me` returns `X-CSRF-Token` to a
  cookie session and is `Cache-Control: no-store`
  ([axiam-rust-sdk#180](https://github.com/ilpanich/axiam-rust-sdk/issues/180)).
- **Breaking.** A permission check about a user who is locked, inactive, deleted or anonymized, or about a
  service account that is not active, is denied on REST, gRPC, AMQP and UMA, whatever roles the account
  holds. The temporary lockout after wrong passwords changes nothing. Every change of such a status, by the
  directory sync, an unlock and an erasure request too, now drops the account's cached decisions
  ([#1113](https://github.com/ilpanich/axiam/issues/1113)).
- **Breaking.** An access token that names an OAuth2 client ends with the client: deleting the client, by an
  administrator, by itself (RFC 7592) or by the unused-client sweep, ends users' tokens issued through it on
  REST and gRPC, at userinfo, introspection, token exchange and as a UMA `claim_token`, within about five
  seconds. Rotating a service account's secret ends every token the account held before, in the same places;
  the new optional field `tokens_valid_after` of a service account shows from when. A UMA permission token
  (RPT) now carries the `client_id` of the client that redeemed the ticket, and ends with it too.
  gRPC `ValidateToken` still checks the token alone. Schema migration v146
  ([#1112](https://github.com/ilpanich/axiam/issues/1112)).
- **Breaking.** A request with a body is judged by its caller first: on every route of `/api/v1`, `/scim/v2`,
  `/uma2` and `/ssf/v1` that authenticates its caller, a session that is over is `401` and a missing
  permission is `403` before the body is read. Until now an unreadable body (malformed, too large, not JSON)
  was answered with `400`, `413` or `415` first, which named the schema to a caller without the permission.
  Creating a network segment or a reply profile still reads the body first, because it names the node the
  permission is asked on. A caller who holds the permission gets the same answers as before.
- On the same routes the body must arrive within 30 seconds of the permission check, or the answer is
  `408 Request Timeout` and the connection is closed. Otherwise a caller could hold a body back, lose the
  permission and complete the write later. On `/scim/v2` the `408` is a SCIM error.
- The password in `AXIAM__AMQP__URL` no longer appears in the log or in an error when the connection to the
  broker times out, when the URL is refused because it is not `amqps://`, or when it contains an unencoded
  `/` or `#`. If one of these happened with an earlier release, change the password.
- `POST /api/v1/auth/resend-verification` answers before it mints the link and queues the mail, as
  `POST /api/v1/auth/reset` does. Only an address with an unverified account caused that work, so with a
  slow broker the time of the answer told it from an unknown address. A database error while the link is
  minted is logged and no longer answered with `500`.
- A log line or a panic message that prints the server's or the authentication configuration no longer shows
  the JWT private key, the peppers and the encryption keys. No such line is known in AXIAM itself
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- The Vault seeder (`scripts/vault-seed.sh`, so also `just prod-up`) writes nothing when only one of
  `JWT_PRIVATE_KEY_PEM` and `JWT_PUBLIC_KEY_PEM` is set, or when the supplied public key is listed in
  `jwt_previous_public_keys_pem`; it prints both key ids when it replaces the stored pair
  ([#1104](https://github.com/ilpanich/axiam/issues/1104)).
- Deployment scripts no longer pass Vault tokens, unseal keys, secret bodies or passwords as command
  arguments, and the seeder keeps no temporary file.
- Documentation: a leaked JWT signing key is enough to take over accounts. The runbook now ends every
  session, refresh token and pending grant and lists what to review.
- Documentation: audit entries are signed only on request and no signature is stored; threat model 2.51.0
  reopens T-19, T-103 and T-111 ([#1142](https://github.com/ilpanich/axiam/issues/1142)).
- Documentation: corrected the JWT key rollover steps and the format each `axiam-server rekey` mode needs.

### Added

- Each release publishes a cryptographic bill of materials, `axiam.cbom.cdx.json` (CycloneDX 1.6), beside the
  SBOMs and attested like them: the algorithms `axiam-server` uses, for what, which are deprecated, the names of
  the secrets that key them and the versions of the crates behind them. It covers the server only.
  `axiam-server --dump-crypto-policy` prints the registry it is made from
  ([#1107](https://github.com/ilpanich/axiam/issues/1107)).
- A runbook for the break of a cryptographic algorithm, `docs/security/algorithm-break.md`: what is affected,
  what an operator can do by configuration, what needs a new release, and what cannot be repaired
  ([#1108](https://github.com/ilpanich/axiam/issues/1108)).
- For contributors: `crates/axiam-core/src/crypto_policy.rs` lists every cryptographic algorithm the server
  uses, with its key and the files that use it. Tests and a CI gate keep the list true. No algorithm changed
  ([#1107](https://github.com/ilpanich/axiam/issues/1107)).
- Mail templates of an organization and of a tenant can be read, replaced and reset, over REST
  (`/api/v1/organizations/{org_id}/email-templates`, `/api/v1/tenants/{tenant_id}/email-templates`) and in the
  admin UI, under `email_config:read` and `email_config:write`. All twelve kinds can be stored; the database
  refused five of them (schema migration v152). A save is refused when it uses a placeholder its mail is not
  given, or drops or misplaces the link its mail needs. A mail with a link may not contain forms, or styles
  that load something (`url()`, `@font-face`)
  ([#1110](https://github.com/ilpanich/axiam/issues/1110)).
- The signature algorithm of each passkey and security key is recorded and shown: an optional `algorithm`
  (`ES256`, `EdDSA`, `RS256`, …) on the MFA method list, the registration response and the attestation
  compliance report, and in the admin UI. Existing credentials are filled in the background at start. Schema
  migration v151 ([#1106](https://github.com/ilpanich/axiam/issues/1106)).
- An account-lock report lists the address changes of the seven days before it (`address_history`: time, old
  and new address), oldest first, at most 50, in the API and in the admin console, so a reviewer sees an
  earlier step of a chain and not only the reported change. It is for reading only; the unlock is unchanged.
  A change away from an unverified address is not recorded. Reports filed before have an empty list
  (schema v148) ([#1102](https://github.com/ilpanich/axiam/issues/1102)).
- The key that signs JWTs can be replaced without signing anybody out. Two optional settings hold public
  keys that are published and accepted beside it: `AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM` before the switch
  and `AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM` after it, the latter until
  `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` if that is set. `/oauth2/jwks` then lists several keys, the signing
  one first. Without the settings nothing changes, the bytes of `/oauth2/jwks` included. The deployment
  guide has the procedure ([#1104](https://github.com/ilpanich/axiam/issues/1104)).
- Every secret AXIAM encrypts in the database can be stored in a new encrypted form: MFA secrets, passkeys,
  OPAQUE server setups, CA, SAML and OpenPGP private keys, webhook, federation, mail, directory, SCIM and SSF
  credentials, CIBA ping data and data exports. It names its key, so that the key can be changed, and is bound
  to the row and column it belongs to, so that a value copied elsewhere in the database does not open. AXIAM
  reads the old and the new form and writes the old one unless `AXIAM__AUTH__AT_REST_FORMAT` is set to
  `envelope` or `envelope_only`; 1.8 cannot read the new form. `envelope_only` also refuses values in the old
  form and federation client secrets that were never encrypted
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- A key that encrypts these values can be changed without losing them: `mfa_encryption_key_previous`,
  `pki_encryption_key_previous`, `federation_encryption_key_previous`, `email_encryption_key_previous`,
  `directory_encryption_key_previous`, `opaque_setup_key_previous` and `opaque_session_key_previous` name the
  other key while a change lasts. A blank one counts as unset
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- `axiam-server rekey` re-encrypts the stored values beside a running server: into the new form under the
  current key, or with `--to-legacy` back into the form 1.8 reads. `--status` counts the values per table and
  names the rows that no configured key opens; `--dry-run` writes nothing; `--table` limits it to one table. A
  row it cannot do is named and does not stop the others. Under `envelope_only` it refuses values in the old
  form, as the servers do. Exit code 3 means that rows kept changing: run it again
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- `infra/axiam-tech-vm`: `./run.sh upgrade --encrypt-new-format [<version>]` switches the VM to the new at-rest
  encryption format during an upgrade or later (checks, backup, upgrade, switch, `rekey`, status);
  `./run.sh upgrade --encrypt-old-format` (which takes a backup first) is the way back. A plain upgrade leaves
  the format as it is. `rollback --keep-data` and `install` refuse a release before 1.9 while values in the new
  format may be left. New `install.env` setting `AT_REST_FORMAT`
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- Schema migration v147 fills required columns that rows from early releases lack in the tables of users,
  passkeys, CA certificates, mail settings and federation configurations, with the value AXIAM has assumed for
  them. The database refused every update of such a row, `axiam-server rekey` included
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- The server warns at start when a next or previous JWT public key is set in the environment only, while
  another secret provider is configured ([#1104](https://github.com/ilpanich/axiam/issues/1104)).
- `infra/axiam-tech-vm`: `./run.sh upgrade-stack` replaces SurrealDB, RabbitMQ and Vault on the running VM without a
  new AXIAM release, and `rollback-stack` puts the earlier versions back with their data. See
  [UPGRADE-STACK.md](infra/axiam-tech-vm/UPGRADE-STACK.md).
- `just conformance-register-logout` and `conformance-run-logout`: the OpenID Connect RP-Initiated Logout and
  Back-Channel Logout certification plans.

- Verify that the VM's edge prefers post-quantum key exchange

- Publish a cryptographic bill of materials with each release

- Registry of cryptographic algorithms, with a gate (CA-05)

- Edit mail templates beside the mail configuration

- Replace mail templates of organizations and tenants

- Record each passkey's signature algorithm

- Name the client and its return origin on the consent screen

- List every organization to a deployment operator, and search the list

- Show the earlier address changes on an account-lock report

- Warn when a JWT rollover key comes only from the environment

- Add axiam-server rekey

- Seal every stored secret through the at-rest keyring

- Seal CA, SAML and OpenPGP private keys with the keyring

- Seal MFA secrets, passkeys and OPAQUE setups with the keyring

- Add one encryption envelope with previous keys for stored secrets

- Let the VM upgrade switch the at-rest encryption format

- Publish every usable JWT key and read old hints

- Sign and verify every token through the key ring

- Carry the at-rest format and key change through deployment files

- Load and check the JWT keys as a ring

- Carry the JWT signing-key rollover through deployment files

- Let listed CORS origins use the browser session

- Name the client in a permission token

- Upgrade SurrealDB, RabbitMQ and Vault without an AXIAM release

- Register where OPAQUE is required

### Changed

- The shipped Compose files, the Kubernetes StatefulSet and CI run SurrealDB 4.1.5 instead of 4.0.0. See the
  [upgrade notes](docs/deployment/README.md#upgrading-from-180-to-190).
- An uncached authorization check follows graph edges to a subject's roles, groups and grants instead of looking
  them up in an index. On SurrealDB 4.1.5 with a warm `surrealkv` datastore it took 9–14% less time for a subject
  with 8 roles and 26–37% less with 41. Decisions are the same.
- **Breaking.** The provider links of a directory account whose entry vanished are no longer deleted at the
  next full sync run but after a grace period, 7 days by default, set per directory with the new optional field
  `link_deletion_grace_days` (0 to 365; `0` keeps the old behaviour). The account is deactivated at once, as
  before. The period is counted from the first full run that did not find the entry, and starts anew after the
  entry was seen again. Schema migration v150 ([#1121](https://github.com/ilpanich/axiam/issues/1121)).
- The consent screen shows the application's name and the origin the sign-in returns to, beside its
  `client_id`. The name of a self-registered application is marked as unchecked. Both come from the
  registration, through the new `GET /api/v1/account/consents/oidc-client`. For a pushed request every
  registered origin is listed, whatever `redirect_uri` stands beside the `request_uri`, and a `scope` there
  is not asked about. The user can allow once the server has answered
  ([#1114](https://github.com/ilpanich/axiam/issues/1114)).
- `GET /api/v1/organizations` lists every organization to a deployment operator signed in to AXIAM itself
  (the conditions of creating one); everyone else still gets their own only. It is a list: another
  organization cannot be opened or changed. `search` now works, by name, slug or ID, and `total` counts the
  matches. The admin console shows other organizations without a link or controls
  ([#1116](https://github.com/ilpanich/axiam/issues/1116)).
- `/oauth2/end_session` asks "Do you want to sign out?" when the `id_token_hint` is missing, invalid or for another
  session and the browser still holds a live one, as RP-Initiated Logout 1.0 §2 requires. It used to sign the
  browser out without asking. Send a valid `id_token_hint` for a logout with no question. See
  [logout.md](docs/api/logout.md#when-the-person-is-asked) and the
  [upgrade notes](docs/deployment/README.md#upgrading-from-180-to-190).
- `/oauth2/end_session` always answers an accepted request with a `302` to `/oauth2/authorize/logout`, also with a
  valid `id_token_hint`; the redirect to the application, or the signed-out page, comes from there.
- The signed-out page says when the `post_logout_redirect_uri` was not registered.
- An authorization request that a `require_par` client did not push is refused at the client's own `redirect_uri`
  (`error=invalid_request`), if that URI is registered. Any other URI still gets the error page.

- Fix two races in the passkey log test and the rekey test

- Note the broker tests that the coverage run leaves out

- Measure the coverage of the Python gates and generators

- Keep literal credentials and account values out of the new tests

- Follow graph edges in authorization reads, pin SurrealDB 4.1.5

- Compare index lookups with graph arrows for authz reads

- Follow the amqps guard of the Go and C# SDKs under its new names

- List the mail templates page in the frontend coverage matrix

- Record the end gate

- Record the SDK work, the live runs and the issues

- Residuals of the last server review

- Name the C++ library version

- Upgrade notes for the SDKs and a known broker limit

- The lapin deadlock is for the next round

- Residuals of the three trial defects

- cancel_delete is never retried; secrets in URLs stay out of errors

- A read follows a redirect only within its origin

- The export token stays out of errors; note the timeout

- download_export is never retried

- API index of the 1.9.0 spec, with the mail template routes

- The two exports return their content; internal links resolve

- Add what the live test of 1.9.0 found missing

- Correct what the 1.9.0 upgrade rehearsal found

- Leave the conformance tools out of the coverage figure

- Residuals from the trials with real services

- Record the decision on three defects from the trials

- Plan and apply of one client wait for each other; no exception text in a callback

- One residual from the SDK review

- A failed sign-in callback repeats no query text; an apply waits for a detached pair

- Residuals recorded during the 1.9.0 round

- A cancellation does not abort an unassign that has been sent

- Three path parameters are text, not UUIDs

- The refused unpushed request goes to the client; three 1.9.0 notes on the site

- Follow the logout and PAR changes, add missing 1.9.0 notes to the site

- Record the test infrastructure, the rebased server and the Rust SDK

- 1.9.0 has migrations, settings and a new contract version

- Name the sign-out confirmation among the public handlers

- Say what a close or a sign-out does to a cancelled role rebind

- Regenerate the OpenAPI document and the management registry

- Run the federation suite in the build without SAML

- Record the audit entries fixed in the SDKs

- Drop every mock server outside the test runtime

- Leave the version bump to mass-tag.sh; changelog back to Unreleased

- Say which organization and tenant settings are not read yet

- Check the 33 low server entries of the audit against today's code

- Follow the rebase onto main in plan, changelog and upgrade notes

- An event consumer refuses a body of another tenant

- Leave crate examples out of the coverage figure

- Age the audit cache's entries instead of waiting for them

- Record the P-521 fix, follow the renamed registry entry

- Record the algorithm runbook, correct the reset route

- Add the runbook for the break of an algorithm

- Record the algorithm registry, add D4

- Record the follow-ups of the wave 3 review

- Record the security review of wave 3 and the contract text

- Describe AXIAM 1.9.0 as contract 1.76

- Review the advisory exceptions that were due

- Record the permission check before the request body

- Record the mail template work

- Declare the consent page's client query

- Record the directory grace period and passkey algorithm work

- Give the user row its own comment back

- Record the consent and organization-list work, drop a route that does not exist

- Record discovery, health check, shutdown and CA key work in the plan

- Correct the comments about which crates hold the old crypto versions

- Record the lock-report and credential-event work in the plan

- Describe the repeated cache broadcast and record it in the plan

- Record the approval of migration v147 and the end of wave 2

- Say what rekey's exit codes and failure lines mean now

- Describe rekey, envelope_only and migration v147 as built

- How to clear rows that rekey cannot rewrite, and destroy an old key

- Run the real VM scripts in the encryption-format test

- Record the second part of B2

- Collect the key-management texts for 1.9.0

- Prove the end date of a JWT key, and find every reader of one

- Find the replay recipe by its heading

- Record the first part of the at-rest encryption

- Describe the at-rest format, the previous keys and the Vault seeder fix

- Record the encryption-format option of the VM upgrade

- Record the review of the JWT key ring

- Make the leaked-key procedure end every session

- Correct the key rollover steps and the rekey format rule

- Say that audit entries are signed only on request

- Record the JWT key ring and the audit-signing decision

- Refresh the coverage tables to model 2.50.0

- Close the role restore item

- Record the role restore fixes in the SDKs

- Record the key rollover files and the Vault seeder fix

- Close wave 1

- State the listener refusal and what a listed origin is trusted with

- Record the second queue fixes and the CORS review

- Record the provider, listener and CORS items

- Record the message queue review fixes

- Run the reply queue test against the broker

- Record the token review fixes

- An exchanged user token ends with its session

- Record the review of the message queue corrections

- Record two decisions made during execution

- Record the message queue corrections

- Record the Java and Kotlin corrections and a review

- Record the subject status, token admission and restore errors

- Cache the allow of an active account in the erasure test

- Record the browser package and two SDK corrections

- Record what Vault sign-verbatim puts into a leaf

- Plan and decisions for the 1.9.0 round

- Lead the logout hop with what it does; regenerate the website index

- The logout hop asks when no valid hint names the session

- Judgements for the RP-initiated logout plan

- The logout hop's question and its answer

- The logout hop asks before ending a live session

- WIP feat(oauth2)!: ask before a logout no valid hint identifies

- Add the Config, RP-initiated and back-channel logout plans

- re-pin surreal-race-probe to surrealdb 4.1.5, record results

- Publish the 2026-12-29 runs and judge their logs

- Register the private_key_jwt clients with PS256 keys

- Bump pgp from 0.22.1 to 0.23.1

- Bump rust in /docker in the base-images group

- Bump the minor-patch group with 6 updates

- Bump the minor-patch group in /frontend with 8 updates

- Bump softprops/action-gh-release from 3.0.6 to 3.1.1

- Bump taiki-e/install-action from 2.91.4 to 2.91.9

### Fixed

- A notification rule for "Account locked" (`account_locked`) sends a mail when failed attempts lock an account:
  once per lockout, for the password, OPAQUE, the second factor and gRPC `ValidateCredentials`. Until now it
  matched a sign-in answered `403`, which a locked account never is, so it stayed silent for a lockout and
  could send one for a suspended tenant. Each lockout is a new row of the audit trail,
  `login.account_locked_out`. The answer to the attempt is unchanged. **Rules configured earlier start to send.**
- After a broker restart the authorization decision cache is used again. With
  `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED` it stayed off until AXIAM itself was restarted: decisions were
  correct, but each went to the database. A replica now subscribes again after a lost connection or missing
  heartbeats and starts from an empty cache. An interruption too short for the heartbeat empties the cache as
  well; until now it kept entries whose invalidation it may have missed.
- The activation link and the request for a new one (`POST /api/v1/auth/verify-email`,
  `POST /api/v1/auth/resend-verification`) work in a browser that is not signed in. The server answered `403` for
  want of a CSRF token, which only a session has.
- The OpenAPI document declares the bodies of `GET /api/v1/account/export/{token}` (JSON) and
  `POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export` (NDJSON) as binary. It named none, so the
  SDKs' `privacy.download_export` and `tenants.export_audit` returned nothing, and a personal export was lost
  with its single-use link. In `sdks/management-registry.json` both have the new response kind `bytes`; the
  generator now stops at a success body it cannot classify. The server's answers are unchanged.
- A webhook delivery that failed after the host had resolved (refused connection, TLS, timeout) is logged as
  "the request failed" with that kind, not as "failed to resolve host".
- The server warns at start when `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` is set and no previous JWT key is
  configured. A date left over from an earlier change ends every old token at the next one.
- The text of a failed outbound request no longer holds the URL. The back-channel logout log printed it, query
  included.
- Benchmarks: `grpc_admin_validate.js` measured a refusal. It signed in as a user, which
  `ValidateCredentials` does not answer. It now calls as a seeded service account holding
  `users:validate_credentials` and requires `valid: true`; the gRPC `CheckAccess` and
  `BatchCheckAccess` cells require an allow decision. Earlier figures of the
  `grpc_admin_validate` cell are not comparable ([#1128](https://github.com/ilpanich/axiam/issues/1128)).
- A device whose certificate was issued by an `EcdsaP521` CA can sign in. Every such sign-in was refused with
  "certificate chain verify failed", behind a proxy and on the native mTLS listener, because the library used
  for the check knows no P-521. The same holds for a certificate a P-384 CA signed with SHA-512.
- Discovery lists `private_key_jwt`, and the signing algorithms of its assertions, only when the deployment
  has an absolute `http(s)` issuer URL. Without one every such assertion was already refused. The same now
  holds for `backchannel_authentication_request_signing_alg_values_supported`, the algorithms of signed CIBA
  requests ([#1115](https://github.com/ilpanich/axiam/issues/1115)).
- `axiam-server healthcheck` uses AXIAM's TLS provider, so it offers the post-quantum key exchange, and it
  accepts TLS 1.3 only. It no longer panics in a build with debug assertions
  ([#1127](https://github.com/ilpanich/axiam/issues/1127)).
- A server that stops waits, within the same stop budget, for the address-change notices a directory sync
  has not sent yet. Until now they were dropped, and the next run had nothing to report.
- Moving a CA's signing key to another custodian no longer deletes the new copy when the database reports an
  error that does not say whether the row was written (a timeout, a lost connection). The row could still come
  to name that copy, and the CA then had no key. The copy is kept and named in the log; run the move again.
- A CA whose database row is refused no longer leaves its private key at Vault. The key is deleted only
  when a read confirms there is no row; otherwise it is kept and named in the log
  ([#1125](https://github.com/ilpanich/axiam/issues/1125)).
- A forced first-factor enrolment sends the SSF `credential-change` as soon as the factor is stored. Until now a
  TOTP setup whose sign-in then failed, and a passkey setup whose account could not be marked as requiring
  MFA, stored the factor and told no receiver ([#1122](https://github.com/ilpanich/axiam/issues/1122)).
- Activating an account that was already `Locked` when its account-lock report was filed now sends the SSF
  `account-enabled` that answers the report's `account-disabled`, once, whether the user routes or SCIM
  activate it (schema v149) ([#1111](https://github.com/ilpanich/axiam/issues/1111)).
- `jwks_uri` in `/.well-known/uma2-configuration` names `/oauth2/jwks`, where the keys are, as the OpenID
  document does. It named `/.well-known/jwks.json`, which does not exist.
- A message the broker could not route is no longer counted as sent. Publishes to AXIAM's queues are
  `mandatory`; until now the broker acknowledged and dropped a message for a missing queue, so a webhook
  (or SSF, SCIM, CIBA) retry, a queued mail or an authorization answer on `axiam.authz.response` could be
  lost without a trace. A delivery whose retry copy cannot be queued now stays queued and is tried again,
  with a wait that grows to 30 seconds; a mail retry is acked only once its copy is confirmed.
- gRPC `CreateReactor` and `UpdateReactor` refuse an enabled `listen` reactor with `UNAVAILABLE`, as REST
  does with `503`. Nothing dispatches to listeners, so such a registration received nothing. Stored rows
  are read as before and can be disabled or deleted
  ([#1123](https://github.com/ilpanich/axiam/issues/1123)).
- Creating a federation provider stores it and its encrypted client secret in one write. A failure between
  the two writes used to leave a provider that existed and could not work
  ([#1117](https://github.com/ilpanich/axiam/issues/1117)).
- The two origin lists (`AXIAM__SERVER__CORS_ALLOWED_ORIGINS`, `AXIAM__AUTH__SSO_SPA_ORIGINS`) are checked
  when the configuration is loaded. An entry that cannot work (a trailing slash, a path, a default port, upper
  case, no scheme) is named in a warning with the form to write. `*` and unparsable CORS entries, which
  stopped the listener already, now stop the start before any consumer or job runs.
- A datastore failure while a federation request reads the caller's tenant is answered `500`, not `401`.
- `GET /api/v1/federation/saml/metadata` answers for a SAML provider a tenant inherits from its
  organization, instead of `404`. It is resolved as at sign-in
  ([#1118](https://github.com/ilpanich/axiam/issues/1118)).
- A queue deleted while the server runs is declared again
  ([#1124](https://github.com/ilpanich/axiam/issues/1124)): the outbound queues and their dead-letter
  queues, `axiam.mail.outbound` on publish, `axiam.authz.response` and reactor queues, with the same
  arguments as at start. See the deployment guide for what each deletion does.
- A consumer of the message queues whose channel the broker closes no longer waits forever: it starts again
  or, for authorization requests, audit events and mail, stops the server as any lost consumer does
  ([#1124](https://github.com/ilpanich/axiam/issues/1124)). The same happens now when the broker stays away
  longer than the reconnect attempts last, or refuses the server's queues after a restart.
- Audit events and authorization requests the server refuses are kept in `axiam.audit.events.dlq` and
  `axiam.authz.request.dlq`, as documented; the broker dropped them, because the exchange their queues
  name was never declared. Both queues grow until an operator empties them. Failed mail is still dropped,
  because it holds addresses and live links, and the documentation now says so.
- An authorization request or audit event that the broker delivers again after a lost connection is
  processed, not refused as a replay of itself. An audit event can therefore be recorded twice.
- A failed webhook, SSF, SCIM or CIBA delivery stays queued while its dead-letter queue is missing and
  cannot be declared; it was dropped.
- A publish to the broker on behalf of a request ends after 10 seconds at the latest. With a broker that
  kept the connection open and answered nothing, as it does with a memory or disk alarm, a password reset,
  a resent verification mail, an account deletion request, linking, unlinking or inviting to link a
  provider, and a change of roles or permissions waited without a limit
  ([#1124](https://github.com/ilpanich/axiam/issues/1124)). An authorization answer to a requester's own
  queue that never confirms no longer stops authorization over AMQP for everybody.
- A cache invalidation the broker does not confirm is kept and sent again until it does. After a directory
  sync or an account erasure a failed one was only logged, so the other replicas could answer from their
  decision cache until its time to live ended. A change that answered `503` still does. This concerns
  deployments with `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true` only
  ([#1120](https://github.com/ilpanich/axiam/issues/1120)).
- A SCIM group `PUT` drops the cached decisions of the members it adds or removes, and none when it changes
  no membership. It emptied the tenant's decision cache every time. It still does so when more than 64 members
  change, and for the first `PUT` after one that failed with a datastore error. A client that
  disconnects no longer keeps the changed members' decisions in the cache. After a `503` over an
  unconfirmed broadcast, a repeated `PUT` can answer `200` while the server is still repeating the
  broadcast ([#1119](https://github.com/ilpanich/axiam/issues/1119)).
- Broker outages no longer use up channel numbers, and one reactor queue the server may not declare no
  longer fails the round trips of other reactors.
- The Kubernetes Vault StatefulSet (`k8s/vault/statefulset.yml`) starts
  ([#1133](https://github.com/ilpanich/axiam/issues/1133)). It runs `vault` directly: the image's
  entrypoint needs a capability the pod drops, and loaded the configuration twice. CI now starts the
  container as the manifest describes it. Applying the change replaces the pod, so Vault has to be
  unsealed again.
- A stored passkey that cannot be decrypted is reported in the server log, with the tenant, the user and the
  credential id. It still is not offered at sign-in, but until now it vanished without a trace
  ([#1105](https://github.com/ilpanich/axiam/issues/1105)).
- `scripts/vault-seed.sh` no longer deletes fields from the KV v2 secret. Each run wrote back only the fields it
  listed, so `directory_encryption_key`, `saml_pairwise_key` and any field an operator added were removed from
  the current version. Every field is now carried over, and the seeder refuses a write that would drop one.
  `vault-status` knows both keys. If you use the seeder, see the upgrade notes
  ([#1104](https://github.com/ilpanich/axiam/issues/1104)).
- `infra/axiam-tech-vm`: `axiam-tech-up` and `axiam-tech-data` refuse to run at the same time on the VM.
- `infra/axiam-tech-vm`: `rollback-stack surrealdb` respects the encryption format of the copy it puts back: AXIAM can read
  its values, and 1.8 is not started on new ones.
- `infra/axiam-tech-vm`: the checks count the server's warnings since its last start only, as they say.
- `just conformance-register` and `conformance-register-basic` work for an administrator with MFA: they ask
  for a TOTP code instead of reporting a failed login.
- The conformance registrars sign in with OPAQUE where the organization offers or requires it, and give the
  test user an OPAQUE record. They never send a password to an organization that requires OPAQUE.
- `just conformance-register-basic` reports why AXIAM refused to save `sensitive_scopes_enabled`, and leaves the
  settings alone when it is on already.
- Expired conformance client certificates are renewed: `gen-certs.sh` kept them for good, and AXIAM refused them
  with `certificate_expired`. `just conformance-renew-certs` also updates the registered thumbprint.
- `run-plan.sh` says when a module is waiting for `just conformance-drive`.
- The conformance registrars trust a publicly issued certificate when `AXIAM_ADMIN_BASE_URL` names a deployed
  AXIAM rather than the local rig.
- The conformance registrars create the clients and the test user in the tenant `AXIAM_TENANT_ID` names, instead
  of replacing it with the administrator's own.
- The conformance `private_key_jwt` clients are registered with PS256 keys instead of ES256, so the suite runs
  its RS256 refusal module instead of skipping it. Run `just conformance-register` again to get them.

- Notify "account locked" rules when failed attempts lock an account

- Use the decision cache again after a broker restart

- Let the activation link work without a session

- Declare the bodies of the two exports, registry kind "bytes"

- Warn about an end date that no previous JWT key uses

- Do not report a failed send as a failed name lookup

- Wipe messages and keys before the C library releases them

- Correct the findings of the wave 4/5 review

- Let rollback-stack follow the encryption format of its copy

- Measure a successful ValidateCredentials check

- Let devices under a P-521 CA sign in

- Refuse http-equiv other than Content-Type in linked mails

- Ask for consent to the pushed scope only

- Pass over passkey rows the algorithm fill cannot decode

- Close the ways a mail template could give its link away

- Show the pushed return address on the consent screen

- Keep a migrated CA key while its row may still move

- Limit how long a request body may be held back

- Check the permission before reading the request body

- Keep a vanished entry's sign-in links for a grace period

- Omit the signed CIBA request algorithms without a usable issuer

- Delete the stored CA key when its row is refused

- Wait for the directory address notices at shutdown

- Run the healthcheck outside the runtime with AXIAM's TLS

- List private_key_jwt in discovery only with a usable issuer

- Announce a setup factor once it is stored, whatever the sign-in does

- Send account-enabled for an account locked before its report

- Flush only the members a group PUT changed

- Repeat a cache invalidation the broker did not confirm

- Make rekey go on, come back, and not launder old values

- Refuse plain-text client secrets under envelope_only

- Keep mail settings and MFA enrolments right beside rekey

- Fill required columns that old rows lack (v147)

- Keep the bootstrap password and token out of jq's arguments

- Keep old and new stored values apart on every way of the VM

- Show no key when AppConfig is printed

- Keep keys and peppers out of the Debug output of AuthConfig

- Back up before the way back, keep the format after a failed rollback

- Keep a stale key from coming back and secrets out of argv

- Name the existing key set in the discovery document

- Keep every field when the Vault seeder rewrites the secret

- Check the two origin lists when the configuration is loaded

- Report a datastore failure as one, not as a refusal

- Give the browser session to https and loopback origins only

- Limit the wait for a requester's own reply queue

- Answer a resend request before the mail is queued

- Let the consumers wait for a late confirm

- Refuse an enabled listen reactor, as REST does

- Serve SP metadata of an inherited SAML provider

- Store a provider and its secret in one write

- Keep refused audit events and authorization requests

- Limit how long a publish waits for the broker

- End consumers on a closed channel and keep what the broker refuses

- Keep the broker password out of errors and logs

- Close the gaps in ending tokens with their client or secret

- Declare a queue deleted at run time again

- Treat a message no queue takes as not sent

- End tokens with their client and with a rotated secret

- Deny checks about an account that may not act

- Start vault directly so the StatefulSet runs

- Report each visit when it starts, as the suite's page does

- Drive the URL after a reported visit, drop the Config OP plan

- Count the server's warnings since its last start only

- Use rand 0.10's OS generator with pgp 0.23

- Renew expired client certificates

- Report a refused organization settings write

- Name the reason when AXIAM refuses the registrar's login

- Register in the tenant AXIAM_TENANT_ID names

- Register against a deployed AXIAM, not the local rig

- Sign the registrars in when the administrator has MFA

## [1.8.0] - 2026-12-28

The items marked **Breaking** can turn a request or a configuration that works on 1.7.1 into a refusal.
What to do about each, in which order, is in the
[upgrade notes](docs/deployment/README.md#upgrading-from-171-to-180). Schema migrations v129 to v145 run
at the first start.

### Security

**Accounts, sessions and recovery**

- Disabling or locking an account ends its sessions and refresh tokens over REST too, also for a sign-in
  or refresh that is under way, and drops its pending reset link; a directory deactivation does the same
  ([#971](https://github.com/ilpanich/axiam/issues/971), [#972](https://github.com/ilpanich/axiam/issues/972),
  [#992](https://github.com/ilpanich/axiam/issues/992), [#993](https://github.com/ilpanich/axiam/issues/993),
  [#994](https://github.com/ilpanich/axiam/issues/994)). Completing a setup token checks the account again
  ([#969](https://github.com/ilpanich/axiam/issues/969)).
- **Breaking.** The token of a service account that is disabled or deleted, and of an OAuth2 client that is
  deleted, is refused at the next request instead of living until it expires
  ([#975](https://github.com/ilpanich/axiam/issues/975)). A session must belong to the token's subject
  ([#976](https://github.com/ilpanich/axiam/issues/976)).
- **Breaking.** `max_failed_login_attempts: 0` is refused with `400`; a stored `0` counts as 1. It told known
  names from unknown ones ([#970](https://github.com/ilpanich/axiam/issues/970)).
- Wrong current passwords count towards the lockout, and a lock that begins during the check is noticed
  ([#1070](https://github.com/ilpanich/axiam/issues/1070), [#1077](https://github.com/ilpanich/axiam/issues/1077)).
  An account without a password of its own can no longer be locked by guessing
  ([#1038](https://github.com/ilpanich/axiam/issues/1038), [#1058](https://github.com/ilpanich/axiam/issues/1058),
  [#1103](https://github.com/ilpanich/axiam/issues/1103)).
- **Breaking.** Only an administrator lifts a lock: SCIM and the directory sync neither unlock an account nor
  change the name, address or password of a locked one ([#1014](https://github.com/ilpanich/axiam/issues/1014),
  [#1024](https://github.com/ilpanich/axiam/issues/1024), [#1025](https://github.com/ilpanich/axiam/issues/1025),
  [#1039](https://github.com/ilpanich/axiam/issues/1039), [#1059](https://github.com/ilpanich/axiam/issues/1059)).
  Unlocking after a lock report returns the account to its earlier status
  ([#1101](https://github.com/ilpanich/axiam/issues/1101)).
- The password pepper can be rotated without locking everybody out. It is now Argon2id's secret input, in a
  stored form that 1.7 cannot read; `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT` keeps the way back open
  ([#1076](https://github.com/ilpanich/axiam/issues/1076)).
- OPAQUE: every start answer has the same size, and a finished sign-in takes back only its own failed attempt
  ([#1074](https://github.com/ilpanich/axiam/issues/1074), [#1071](https://github.com/ilpanich/axiam/issues/1071)).
  The C library consumes its state on every failure and clears its output pointers
  ([#978](https://github.com/ilpanich/axiam/issues/978)).
- User writes and removals of access drop cached accounts and decisions everywhere; some of them can now
  answer `503` until that is confirmed ([#973](https://github.com/ilpanich/axiam/issues/973),
  [#1054](https://github.com/ilpanich/axiam/issues/1054), [#1061](https://github.com/ilpanich/axiam/issues/1061)).

**Organizations, roles and provisioning**

- **Breaking.** Only a deployment operator creates organizations: the bootstrap account, or a user ID listed in
  `AXIAM__DEPLOYMENT_OPERATORS`, with their own sign-in to AXIAM. Before, any organization's `super-admin`
  could ([#1078](https://github.com/ilpanich/axiam/issues/1078), [#1088](https://github.com/ilpanich/axiam/issues/1088)).
- **Breaking.** Removing a role that the subject does not hold on the named scope answers `404`, no longer `204`
  ([#1050](https://github.com/ilpanich/axiam/issues/1050)). A tenant outside the organization in the path is
  `404` ([#974](https://github.com/ilpanich/axiam/issues/974)).
- SCIM: a changed address must be verified again; `PUT` and "remove all" reach every member of a large group;
  `externalId` searches the whole tenant ([#1067](https://github.com/ilpanich/axiam/issues/1067),
  [#1069](https://github.com/ilpanich/axiam/issues/1069), [#1075](https://github.com/ilpanich/axiam/issues/1075)).
- The previous address gets the notice with the lock link also after a change by SCIM or by the directory sync,
  and an address the sync changes is no longer marked as verified
  ([#1096](https://github.com/ilpanich/axiam/issues/1096)).
- **Breaking** for new configurations: a directory's `external_id` cannot be mapped to an attribute users write
  themselves ([#1015](https://github.com/ilpanich/axiam/issues/1015)). The links of an account whose directory
  entry has vanished are deleted ([#1017](https://github.com/ilpanich/axiam/issues/1017)).

**Federation**

- A provider sign-in and a token exchange respect the failed-login lockout and leave an audit row when refused
  ([#1032](https://github.com/ilpanich/axiam/issues/1032), [#1037](https://github.com/ilpanich/axiam/issues/1037),
  [#1042](https://github.com/ilpanich/axiam/issues/1042), [#1043](https://github.com/ilpanich/axiam/issues/1043)).
  `nbf` is honoured, and time claims are bounded ([#1031](https://github.com/ilpanich/axiam/issues/1031),
  [#1041](https://github.com/ilpanich/axiam/issues/1041)).
- A provider's stored secret is never reused for another host or purpose
  ([#1022](https://github.com/ilpanich/axiam/issues/1022), [#1023](https://github.com/ilpanich/axiam/issues/1023)).
  Apple's unsigned user field gives a display name and nothing else
  ([#1016](https://github.com/ilpanich/axiam/issues/1016)). A tenant is resolved only inside the named
  organization ([#1034](https://github.com/ilpanich/axiam/issues/1034)).
- A native link can be bound to a start on the server ([#1091](https://github.com/ilpanich/axiam/issues/1091)).
  Whether an account has a password of its own no longer depends on metadata its owner can write
  ([#1018](https://github.com/ilpanich/axiam/issues/1018)).
- **Breaking.** `user.pre_create` runs before every account made at a first sign-in and before SCIM creates one,
  and `login.post_auth` runs before anything is written
  ([#1000](https://github.com/ilpanich/axiam/issues/1000)).

**OAuth2, OpenID Connect and UMA**

- **Breaking.** A UMA permission token (RPT) is refused on gRPC, as `claim_token` and in a token exchange
  ([#999](https://github.com/ilpanich/axiam/issues/999)). Exchange scopes count only grants that reach the
  tenant ([#1033](https://github.com/ilpanich/axiam/issues/1033)).
- **Breaking.** Reactors on `token.pre_issue` are asked about console sign-ins, refreshes and device sign-ins,
  and `login.post_auth` about devices ([#1094](https://github.com/ilpanich/axiam/issues/1094)).
- `prompt=login`, `prompt=consent`, `prompt=select_account` and `max_age=0` need a real sign-in after the
  request, in the same browser ([#1035](https://github.com/ilpanich/axiam/issues/1035),
  [#1046](https://github.com/ilpanich/axiam/issues/1046), [#1049](https://github.com/ilpanich/axiam/issues/1049)).
- A client that registered itself always gets the consent question, and the page can answer it
  ([#1055](https://github.com/ilpanich/axiam/issues/1055), [#1056](https://github.com/ilpanich/axiam/issues/1056)).
- **Breaking.** `private_key_jwt` needs an absolute `AXIAM__AUTH__OAUTH2_ISSUER_URL`, and accepts as audience
  what discovery publishes ([#984](https://github.com/ilpanich/axiam/issues/984)).
- **Breaking.** Client metadata over plain `http` needs `AXIAM__OAUTH2__CIMD_ALLOW_HTTP` besides the tenant's
  setting ([#989](https://github.com/ilpanich/axiam/issues/989)). An update cannot give a public client a grant
  that its creation would refuse ([#985](https://github.com/ilpanich/axiam/issues/985)).
- An error before the redirect URI is validated is never redirected, and server errors no longer show internal text
  ([#979](https://github.com/ilpanich/axiam/issues/979), [#998](https://github.com/ilpanich/axiam/issues/998)).
  Replays of codes, DPoP proofs, client assertions and CIBA requests are recognised over their whole window
  ([#981](https://github.com/ilpanich/axiam/issues/981), [#982](https://github.com/ilpanich/axiam/issues/982),
  [#983](https://github.com/ilpanich/axiam/issues/983), [#997](https://github.com/ilpanich/axiam/issues/997)).
- An initial access token that has not been used can be revoked
  ([#1099](https://github.com/ilpanich/axiam/issues/1099)).
- `network/decide` judges the caller before the body ([#1001](https://github.com/ilpanich/axiam/issues/1001)).

**PKI, mTLS and network**

- A change of the mTLS trust anchors reaches every replica, ends TLS session resumption, and holds even when
  the bundle file cannot be written; the last CA leaves the gRPC listener too
  ([#1079](https://github.com/ilpanich/axiam/issues/1079), [#1080](https://github.com/ilpanich/axiam/issues/1080),
  [#1084](https://github.com/ilpanich/axiam/issues/1084), [#1085](https://github.com/ilpanich/axiam/issues/1085)),
  and the answers say what happened ([#1081](https://github.com/ilpanich/axiam/issues/1081),
  [#1086](https://github.com/ilpanich/axiam/issues/1086)).
- **Breaking.** A CA import takes exactly one certificate, and only the certificate AXIAM shows is trusted
  ([#1083](https://github.com/ilpanich/axiam/issues/1083)).
- **Breaking.** Certificate requests: O and OU only when they equal the organization's and the tenant's name, no
  unverified identity attributes under Vault, no `system:` common name, no `=` in a name, RSA of at least
  4096 bits for an intermediate ([#987](https://github.com/ilpanich/axiam/issues/987),
  [#990](https://github.com/ilpanich/axiam/issues/990), [#995](https://github.com/ilpanich/axiam/issues/995),
  [#1044](https://github.com/ilpanich/axiam/issues/1044)). `tls_client_auth` compares the parsed name.
- Moving a CA's key to another custodian is refused for a CA that may not sign, happens once at a time, and
  leaves no issuer behind ([#986](https://github.com/ilpanich/axiam/issues/986),
  [#996](https://github.com/ilpanich/axiam/issues/996), [#1051](https://github.com/ilpanich/axiam/issues/1051)).
- The guard for outgoing requests also refuses the Azure platform address, IPv6 metadata addresses, and private
  IPv4 addresses embedded in IPv6 ([#988](https://github.com/ilpanich/axiam/issues/988)).

**AMQP and webhooks**

- **Breaking.** An authorization answer goes to the request's `reply_to` only if the broker named that queue or
  `AXIAM__AMQP__AUTHZ_REPLY_QUEUES` lists it ([#1098](https://github.com/ilpanich/axiam/issues/1098)).
- **Breaking** for a receiver that compares the whole header: webhook deliveries carry a second signature, `v2`,
  which also covers the event type and the delivery id. A replaced secret keeps signing for 24 hours
  ([#1097](https://github.com/ilpanich/axiam/issues/1097)).
- Audit events for a suspended or deleted tenant are dead-lettered
  ([#977](https://github.com/ilpanich/axiam/issues/977)). Consumers that the broker refuses wait longer between
  attempts ([#1087](https://github.com/ilpanich/axiam/issues/1087),
  [#1089](https://github.com/ilpanich/axiam/issues/1089)).

**Personal data**

- Erasure also removes export jobs, session participations, and the address and browser of consents it keeps;
  expired sessions and mailed links are swept; replaying the audit dead-letter file no longer restores an erased
  person ([#1062](https://github.com/ilpanich/axiam/issues/1062), [#1063](https://github.com/ilpanich/axiam/issues/1063),
  [#1064](https://github.com/ilpanich/axiam/issues/1064), [#1065](https://github.com/ilpanich/axiam/issues/1065),
  [#1072](https://github.com/ilpanich/axiam/issues/1072), [#1073](https://github.com/ilpanich/axiam/issues/1073)).

**Release pipeline**

- The published image is the one that was scanned, moving tags change only after the signature is verified, and
  the OPAQUE C libraries carry build provenance (`gh attestation verify`)
  ([#968](https://github.com/ilpanich/axiam/issues/968)).

### Added

- **One role on several scopes**: a user, group or service account can hold the same role on several resources, and
  the admin UI assigns and removes each by itself. Making a role global asks for confirmation and says how many
  assignments widen.
- **Linking a provider while signing in**: when the address already has an account, AXIAM offers to link the
  provider after a sign-in to that account. Nothing is joined by address alone
  ([#1092](https://github.com/ilpanich/axiam/issues/1092)).
- **Provider changes without a password**: an account without one confirms a change by a new sign-in at a linked
  provider; an account linked only to plain OAuth2 providers can set a first password by reset mail
  ([#1090](https://github.com/ilpanich/axiam/issues/1090)).
- **Accounts managed by a provider**: `manages_accounts` on a provider, off by default, keeps its people from
  changing their sign-in providers ([#1100](https://github.com/ilpanich/axiam/issues/1100)).
- A mail tells the owner of an account that its password changed
  ([#1093](https://github.com/ilpanich/axiam/issues/1093)).
- `axiam_client_ip` on a token exchange records the end user's address as the backend states it, marked as
  unverified ([#1095](https://github.com/ilpanich/axiam/issues/1095)). `token_exchange.allowed_client_ids` and
  `single_use` restrict who exchanges a provider's tokens, and how often.
- Two more hybrid key-exchange groups, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and
  `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX` for outgoing connections
  ([#1082](https://github.com/ilpanich/axiam/issues/1082)).
- The admin UI shows the current tenant when there is no other to pick (`tenant_name` in the sign-in answer).
- SDK contract **1.75** (`sdks/CONTRACT.md` §34.19): webhook signature `v2` and the grace window of a
  changed secret, provider step-up, native link attempts, link offers and accounts managed by their
  provider (§38), one role on several scopes in the manifest (§27.6.1), guards that state their
  audience, and `oauth2_clients.revoke_registration_token` (registry 206 → 207 operations, §27.1). The
  SDKs vendor one more file, `sdks/webhook-signature-vectors.json`.

- Accounts managed by a provider, and texts from the review (LINK-MANAGED)

- Grace period for a webhook secret and revoking registration tokens (H-131, H-063)

- Record the end user's address a backend states on a token exchange (H-149)

- Tell the account's owner that the password changed (PWD-NOTICE)

- Confirm a link offer with the account's password (LINK-AT-SIGN-IN)

- Offer to link a provider to the existing account at sign-in (LINK-AT-SIGN-IN)

- Offer the link after a SAML or Apple sign-in too (LINK-AT-SIGN-IN)

- Link a provider to the existing account at sign-in (LINK-AT-SIGN-IN)

- Store offers to link a provider at sign-in (LINK-AT-SIGN-IN)

- Confirm provider changes by a new sign-in at a linked provider (H-134)

- Let outgoing TLS prefer the strongest key exchange (PQ-1)

- Offer the two NIST-curve hybrid groups (PQ-1)

- A setting keeps password hashes readable for 1.7 (CA-02)

- Ask user.pre_create before SCIM creates an account

- Ask user.pre_create before every just-in-time account (PC-1)

- Confirm how many assignments a global role widens (RS-2)

- Allow one role on several scopes (RS-1)

- Assign one role on several scopes (RS-1)

- Bind a provider's exchange to clients, and to one use (H-092)

- Name the current tenant on login and /auth/me (UI-1)

- Show the current tenant when there is no other to pick (UI-1)

### Changed

- SCIM accepts bodies of 256 KiB and 1,000 operations; at most 1,000 members per request, now also for `POST`
  and `PUT` ([#1068](https://github.com/ilpanich/axiam/issues/1068)).
- **Breaking.** `PUT` on a user refuses the statuses `Deleted` and `Anonymized` with `400`; delete an account with
  `DELETE`. On a service account they answered `500` and are now `400`
  ([#1040](https://github.com/ilpanich/axiam/issues/1040)).
- SAML providers and Sign in with Apple return to the application's callback page with `error=account_exists`
  when the address is taken, instead of showing JSON.

- The checks of the pull request, second pass

- The pepper version cache needs no digest of the pepper

- Generated nonces, keys, secrets and peppers in this branch's tests (CodeQL)

- No zeroed key buffer in the directory notice test (CodeQL)

- Generated fixture passwords in two SCIM tests (CodeQL)

- No certificate text in a CA text assertion message (CodeQL)

- No username in a SAML assertion message (CodeQL)

- Generated passwords and no result values in messages, axiam-auth (CodeQL)

- No row values in assertion messages, no literal password, axiam-db (CodeQL)

- Generated passwords and nonces, no response values in messages, api-rest (CodeQL)

- Record the SDK fan-out, the live run and the pull request checks

- Run jq without blocking the runtime, from one helper

- axiam-opaque-wasm's lock names the current crate versions

- Satisfy two lints of clippy 1.101.0

- Format with rustfmt 1.101.0

- An empty tenant scope the caller passed is refused, not dropped (1.75)

- Record the last fixes and the issues of the residuals

- Check the vendored webhook signature vectors in every SDK repo

- Name both webhook signatures and all vendored files in CLAUDE.md

- The missing deployment operator is logged at INFO (H-105)

- Finish the upgrade guide and add a rebuild (VM-UPGRADE)

- Residuals for the next round

- The MCP example needs the server to allow plain http

- What the hardening round changed

- The hardening round enters the model (2.50.0)

- One upgrade section from 1.7.1 to 1.8.0

- Record the full server tier of wave S5

- The id of a registration token is not a bearer value (H-063)

- Record the second S5 review and the contract bump

- Regenerate the spec and the registry for 1.75

- Correct 1.75 after its review

- More signature vectors for the edges of the header

- Webhook signature v2 (H-131, CA-08)

- Verify webhook signature v2 in the samples

- List the mail types the server writes

- SDK contract 1.75

- Say when a refresh, an unlock and a sign-in handoff answer what

- An account's open questions are limited under fail_open too (S5g2-R4, S5g2-R5)

- The account event a report on a locked account leaves open (S5g2-R1)

- Record batch S5g

- Describe what an unlock does to a pending erasure (S5g-L2)

- Say when an unread answer on the shared queue is dropped (S5g-N6)

- What to know before a move to a new mail domain (S5-F4, F5, F6, N1, N2)

- Compare the webhook vectors with their generator (S5-B11)

- Upgrade a running 1.7.1 deployment (VM-UPGRADE)

- Record the decision on accounts managed by a provider

- Record batch S5b

- Record batch S5f

- Record batch S5a and the address-change notice decision

- Record batch S5e

- Record batch S5d and the password notice decision

- Record batch S5c

- Record batch S4h and close the S4 gate

- Record the second S4 review and batches S4f and S4g

- Record batch S4e, the outgoing key-exchange order (PQ-1)

- Record the retry rule for the outbound consumers (S4-AB8)

- Record batch S4d, findings of the first S4 review

- See every user and group repository in the provisioning-sink scan

- Record the outgoing key-exchange order (PQ-1)

- State two accepted limits of the trust-anchor and address changes (S4-AB7, S4-AB12)

- Record batch S4c, hybrid key-exchange groups (PQ-1)

- Record the review of S4a and S4b and the decisions on it

- Record the decision on the last CA of the gRPC listener (H-140)

- Record batch S4b, trust anchors on every replica (H-140, H-142)

- Plan the upgrade path of the axiam.tech VM

- Record batch S4a, deployment operators (H-105)

- Look for user repositories without the peppers; three guide notes (S3-N2, N4, N5)

- Close the S3 gate

- Record batch S3g

- Drop the mock IdP off the test task so it cannot hang

- Record batch S3f and the review of S3c

- Record the pepper rollback decision (CA-02)

- Record batch S3c and the S3 review

- Record batches S3d and S3e

- Record the LINK-AT-SIGN-IN decisions

- Plan account linking during a provider sign-in (LINK-AT-SIGN-IN)

- Say that a typo counts twice under optional OPAQUE (H-148)

- Record batch S3b and three decisions

- Record batch S3a and two decisions

- Record who may set a first password by reset mail

- Record the S5 design decisions

- Close the S2 gate

- Record the S2h follow-up and the decisions of 2026-12-25

- Record the S2 re-check and batch S2h

- Record batch S2g

- Say how young auth_time can look after a re-authentication (N2)

- A refused unassign keeps its reason in the dialog (S2-R6, #1050)

- Record the S2 review and batch S2f

- Record that the Go and TypeScript issues are open

- Logout ends only a session the client's sign-in created (1.75 draft)

- The session rules from the SDK re-check (1.75 draft)

- Record the decisions from the S2 review

- Match the tenant name exactly in the tenants list spec

- Record S2e

- Record when the last two SDK issues are opened

- The final session rules (1.75 draft)

- Record the federation lockout and browser build decisions

- Record the organization list decision

- Record S2d

- Abandon waiting retries on a session change, late 401 rule (1.75 draft)

- The session matrix as required tests (1.75 draft)

- Record the standing approval for older SDK defects

- Bind requests to their session, clear credentials on logout (1.75 draft)

- Record the SCIM hook and older SDK defect decisions

- user.pre_create covers just-in-time accounts (1.75 draft)

- Record S2c

- Add the rules from the third SDK review (1.75 draft)

- A permission entry's exp follows the time-claim rule (1.75 draft)

- Allow fractional time claims, keep the resolved tenant (1.75 draft)

- Add the rules found by the SDK reviews (1.75 draft)

- Record the decisions on older SDK defects

- Record two approved SDK fixes outside the plan

- Record the decision on the PHP gate and voter

- Close the gaps found by the first SDK port (1.75 draft)

- Require updated examples and benchmarks in every repository

- Strict audience and RPT rules for every SDK guard (1.75 draft)

- Drop the mock identity provider outside the test runtime

- Record S2b, the SDK decisions and the early SDK items

- Draft contract 1.75, decided items

- Record RS-1, RS-2 and the early SDK items

- Postpone the key-rotation step S6 and record the test cadence

- Record the make-global confirmation and pre_create decisions (RS-2, PC-1)

- Record S2a and the RS-1 frontend

- Record the decision on one role over several scopes (RS-1)

- Record part B of the S1 gate

- Exchanged tokens carry the session of their subject (S1 gate B)

- Record part A of the S1 gate

- Record the S1 gate decisions and the strongest-group opt-in

- Record S1e

- State the current sign-csr refusals in the API text (H-111)

- Record S1d

- Record S1c

- Record S1b

- Set a throwaway MFA key and fail CI on a broken matrix setup (E2E-2)

- Set a throwaway PKI encryption key so the PKI specs run (E2E-1)

- Record S1a, E2E-1, E2E-2 and the PQ-1 decision

- Record step 0, B6, CA-01 and UI-1 as executed

- SCIM keeps a lockout; say what the pepper keys (CA-01)

- Pepper rotation invalidates every password hash (CA-01)

- Record the RPT examination and the SCIM limit decision

- Record the UI-1 decision

- Record the next-round decisions and open the execution record

- crypto-agility assessment and next-round batch B11

### Fixed

- `GET /api/v1/organizations` honours `offset` ([#1036](https://github.com/ilpanich/axiam/issues/1036)).
- A pushed authorization request that demands a sign-in or consent works while the user is signed in
  ([#1048](https://github.com/ilpanich/axiam/issues/1048)), and so does one through a provider whose clock runs
  up to a minute behind ([#1047](https://github.com/ilpanich/axiam/issues/1047)).
- gRPC strict revocation accepts valid tokens that name their session elsewhere than in `jti`, such as those of
  the code grant and of machines ([#991](https://github.com/ilpanich/axiam/issues/991)).
- An organization-level user can redeem the code of an authorization request
  ([#980](https://github.com/ilpanich/axiam/issues/980)); linking works with a SAML provider inherited from the
  organization ([#1021](https://github.com/ilpanich/axiam/issues/1021)); a first SAML sign-in answers `409` when
  the address is taken ([#1057](https://github.com/ilpanich/axiam/issues/1057)).
- An organization whose deletion was interrupted can create tenants again
  ([#1066](https://github.com/ilpanich/axiam/issues/1066)).
- The admin UI names the action when a role is unassigned
  ([#1052](https://github.com/ilpanich/axiam/issues/1052)), and a build without SAML works again
  ([#1060](https://github.com/ilpanich/axiam/issues/1060)).
- `AXIAM__AUTH__SSO_SPA_ORIGINS` and `AXIAM__SERVER__CORS_ALLOWED_ORIGINS` take origins separated by commas;
  either variable used to stop the server at start ([#1134](https://github.com/ilpanich/axiam/issues/1134)).

- Ammonia 4.2.7 in surreal-race-probe's lock (RUSTSEC-2026-0716)

- Read the trust anchor bundle asynchronously at boot

- Move focus in a layout effect, with the commit that shows the text

- db-query-bench builds again

- The webhook vector generator writes its file, does not print it

- Ammonia 4.2.7 for RUSTSEC-2026-0716

- Renew the session before a single-use completion

- Consent buttons and breadcrumb, and no replay of single-use completions

- Keep the session across a reload or a new tab (#1130)

- Refresh the session one tab at a time (#1131)

- Make the Pi backup save the database, and fail when it does not (#1132)

- Read the origin lists from their environment variables (#1134)

- The end of a provider's management is read from the deleted row (S5g2-R3)

- A failed read is not audited as a changed certificate (S5g2-R2)

- A cancelled erasure that opens a reported account says so (S5g2-R1)

- Audit the end of the management when its provider is deleted (S5g-L5)

- A lock and an unlock give an account no password of its own (S5g-M2, S5g-L2)

- Audit a device refused after the wait, and name no client as an account (S5g-N1, S5g-N2)

- Clear the account of reactor audit rows at an erasure (S5g-L3)

- Let a second refresh wait for the first, and count sign-ins and refreshes apart (S5g-M1, S5g-L1)

- Let an invitation work for a managed account (LINK-MANAGED)

- Wait at most five seconds for a verification mail (SCIM-NOTICE)

- Shorten the stated client address in the log as well (S5-B10)

- Say truthfully what a used registration token means (S5-B8)

- Let unread authorization answers expire (S5-B5, B6, B9)

- End a webhook secret's grace window without another secret (S5-B4)

- Return an unlocked account to its status before the report (S5-F2)

- Name the account in the audit rows of a reactor (S5-B7)

- Read the device certificate again after a reactor answered (S5-B2)

- Bound the open reactor questions of one account (S5-B1, B3)

- Keep step-up and native link rows from release 1.7.1 (S5-F1)

- Let a provider manage its accounts' links (LINK-MANAGED)

- Let an unused initial access token be revoked (H-063)

- Answer an AMQP authorization request only on a broker-named or listed reply queue (H-034)

- Sign a webhook's event type and delivery id, and keep a replaced secret for a grace window (H-131)

- Tell the previous address about address changes made by the directory sync (SCIM-NOTICE)

- Tell the previous address about address changes made by SCIM (SCIM-NOTICE)

- Ask the reactors about first-party tokens and devices (H-152)

- Keep a link offer through an aged session or a bad step-up token (LINK-AT-SIGN-IN)

- Keep a link offer that is still valid (LINK-AT-SIGN-IN)

- Tell an expired link offer from a wrong password (LINK-AT-SIGN-IN)

- Start a native provider link on the server (H-136)

- Take a SAML or Apple answer as the proof for a link change (H-134)

- Confirm a link change by a new sign-in at a linked provider (H-134)

- Let accounts of plain OAuth2 providers set a password by reset mail (H-134)

- Judge the client-CA bundle by one read, and never lose the replaced file (CD-11, CD-12)

- Truthful texts on trust anchors that cannot be read or are missing (S4-AB6)

- Keep a copy of a bundle AXIAM did not mark, and warn of a detached gRPC listener (S4-AB2, S4-AB5)

- A bundle of unknown ownership never reaches the gRPC listener (H-140, S4-AB4)

- Outbound consumers wait longer until they are subscribed (S4-AB8)

- Offer SecP384r1MLKEM1024 behind X25519 on outgoing connections (PQ-1)

- Do not refuse a file operation because the last one has only just ended (S4-AB2)

- Take the operator's own sign-in to create an organization (H-105, S4-AB9)

- Wait longer between broker attempts until a consumer is subscribed (S4-AB8)

- Say what a trust-anchor change did on each listener (S4-AB6)

- Let the last trusted CA leave the gRPC listener, live and at start (H-140, S4-AB3, S4-AB4)

- Change the trust anchors in memory before any file is touched (S4-AB2, S4-AB5)

- Take exactly one certificate per CA import and trust only that one (S4-AB1)

- Say what flagging a CA changes under an own bundle (H-142)

- End TLS session resumption when a trust anchor is removed (H-140)

- Make every replica follow a change of the mTLS trust anchors (H-140)

- Only a deployment operator may create an organization (H-105)

- PUT /users decides inside the write whether an address changed (S3-N1)

- A directory step-up notices a lock set during the bind (S3-L2)

- The pepper rotation guide says which accounts it leaves behind (CA-02)

- SCIM decides inside the write whether an address changed (S3-L6)

- The audit replay recipe scrubs what the erasure scrubs (S3-L3)

- The check of the current password notices a lock set meanwhile (S3-L1, S3-L2)

- The session sweep reads each table by key range and settles before deleting participations (S3-M1, S3-L4)

- Let the password pepper be rotated (CA-02)

- Clear consent client data of accounts deleted earlier (CONSENT-IP)

- Search every user and group by externalId (SCIM-SEARCH)

- Give every OPAQUE start answer the same size and cost (OPAQUE-LEN)

- The cleanup job deletes expired sessions (SESSION-SWEEP)

- Erasure clears the consent address and user agent (CONSENT-IP)

- OPAQUE refunds only its own failed attempt (H-148)

- Password change counts wrong passwords (H-003)

- SCIM address changes must be verified again (H-085)

- SCIM accepts 256 KiB and 1,000 operations (H-145)

- SCIM removes every member of a large group (SCIM-1000)

- Clear the delete mark a crashed organization delete left (H-139)

- Keep a replayed audit line from restoring an erased user (H-073)

- Drop the reset link on a directory deactivation (H-147)

- Sweep dead password-reset and verification tokens (H-143)

- Erase session participations and declare address stores (H-074)

- Let a finished export job go, and erase export jobs (H-072)

- Flush cached decisions on the revoking writes #1054 missed (N1)

- Build the login hop without the saml feature

- Keep an administrator's lock in the directory sync (N4)

- Count failed logins once an account has shown its own password (N3)

- Give a first SAML sign-in the OIDC answers for a taken name or address (A-O4)

- Ask for consent when a client cannot be read (N6)

- Ask for consent to a client that registered itself (N5)

- Repeat the cache invalidation when a revocation is retried (N1)

- Date an accepted re-authentication no earlier than its start (S2-B L2, #1047)

- Finish a pushed request that sends a signed-in user away (S2-R3, #1048)

- Keep at most ten login-hop cookies (S2-B L4, #1049)

- Bind a login-hop record to its request (S2-B L1, #1046)

- 404 when no role assignment was removed (S2-R6, #1050)

- Say what unassign and inherit changes do (S2-B L5, L6, #1052)

- One custody migration per CA at a time (S2-B answer 5, #1051)

- Drop the fake Vault outside the test's task (#1053)

- Certify no system: common name and no = in a name (S2-R4, O2, Q6)

- Record an exchange refused for the account's status (S2 L2, L3)

- Honour nbf and fractional dates in every ID token check (S2 L1, Q1)

- Refuse an erased status in a service account update (S2-R5)

- Treat a SCIM account created without a password as such (S2-R1)

- Let only an administrator lift an account lock, never SCIM (S2-R2)

- Count no failed attempt for an account without a password (S2-R1)

- Refuse a locked-out account at browser federation sign-in

- Honour the offset when listing organizations

- Bind the login hop to a server-side record (H-009)

- Count only grants that reach the tenant in the exchange (H-087)

- Refuse a locked-out account on exchange and native grants (H-091)

- Honour nbf and bound the time claims of presented tokens (H-089)

- Resolve a tenant only inside the named organization (H-065)

- Keep a locked account's identity and status from SCIM and PUT /users (H-144 follow-up)

- Never reuse a stored provider secret for another purpose or host (H-155 follow-up)

- Link an inherited SAML provider as the sign-in path resolves it (H-138)

- Stop reading the user-writable federation marker (H-137)

- Delete the links of a vanished directory account (H-135)

- Take only a display name from Apple's unsigned user field (H-066)

- Refuse a user-writable directory external_id (H-083)

- Directory sync leaves the identity of a locked account alone (H-144)

- Ask about every widening at organization scope (RS-2)

- Judge the caller before the body on network/decide (RS-1 batch)

- Correct two false texts about roles

- Do not send an inactive unlocked account to password reset

- Ask login.post_auth before an exchange creates an account (H-153)

- Refuse a UMA requesting-party token as a sign-in (RPT, F1)

- re-check the account after a native sign-in (S1 gate B native sign-in)

- Refuse Deleted and Anonymized in a user update (S1 gate B PUT status)

- Refuse a plain-HTTP metadata client while HTTP is off (S1 gate B F13)

- Never reach the IPv6 metadata services (S1 gate B F12)

- Accept in client assertions the issuer discovery publishes (S1 gate B F11)

- JWKS error text, external times, CIBA replay and audience (S1 gate B F7-F10, F14)

- Recognise a late replay of an authorization code (S1 gate B F5, F6)

- Leave no live issuer behind a custody migration (S1 gate B F3, F4)

- Certify and match one subject, not one that reads as another (S1 gate B F1, F2)

- Correct the documented revocation limits (S1 gate M, G)

- Make the gRPC machine check mandatory (S1 gate H, I)

- Write NULL to every OPAQUE FFI out-parameter first (S1 gate L)

- Check an audit event's tenant before spending its nonce (S1 gate J)

- Read a stored lockout threshold of 0 as 1 (S1 gate 1)

- Ask the account status when a password is reset (S1 gate D, E)

- Announce a disable whose revocation failed, and fail SCIM's (S1 gate B, C)

- re-check the account after its session commits (S1 gate A, N)

- Check the session a token names on strict gRPC (S1 gate F, M)

- Hold a CSR's O and OU to the organization and tenant names (H-056)

- Require an operator flag for plaintext metadata fetches (H-099, H-098)

- Refuse embedded and Azure platform addresses outbound (H-097, H-101)

- Apply the RSA modulus floor to intermediate CSRs (H-109)

- Refuse custody migration of a CA that may not sign (H-055)

- Apply the public-client grant rule on client update (H-121)

- Refuse client assertions when no issuer URL is configured (H-014)

- Bound DPoP iat arithmetic and keep replay rows past the window (H-016, H-019)

- Prove a public client's binding before a code replay revokes (H-013)

- Issue the authorization code in the principal's own tenant (H-010)

- Never redirect a server error before the redirect_uri is validated (H-008)

- Consume the OPAQUE state when ksf is NULL (H-053)

- Never decide a batch item without its ancestors (H-042)

- Refuse audit events of suspended and deleted tenants (H-036)

- Bind the session check to the token's subject (H-041)

- Refuse the token of a disabled or deleted machine principal (H-026)

- Bind the path tenant to the caller's organization (H-102)

- Drop the cached account on every user-row write (H-040)

- Drop reset links of locked or inactive accounts (H-147)

- End sessions when REST disables or locks a user (H-025)

- Refuse a lockout threshold of 0 and close its oracle (H-104)

- re-check the account before a setup token completes (H-001)

- Move image tags only when verified, and survive re-runs (H-028, H-029, H-030)

- Pin checkout by commit in the website link check (H-027)

- Move Docker Hub tags only after signature verification (H-030)

- Carry the index digest from the job that created it (H-029)

- Attest build provenance for the OPAQUE C ABI assets (H-032)

- Publish the image that was scanned, not a second build (H-028)

## [1.7.1] - 2026-12-22

### Changed

- Monthly dependency refresh (2026-12): `Cargo.lock` semver-compatible updates (among them
  actix-web 4.24, tonic 0.14.11, tracing 0.1.45); frontend, website and example lockfiles (Vite 8.4.5,
  TypeScript 7.1.2, React Router 8.5.5). SurrealDB crates move to 4.1.2 (surrealkv stays 1.4.0), with the
  race probe re-pinned and re-measured. MSRV unchanged (1.95; `axiam-opaque` 1.89).

- Record surreal-race-probe results for surrealdb 4.1.2

- re-pin surreal-race-probe to surrealdb 4.1.2

- Monthly dependency and toolchain update (2026-12)

- Bump the minor-patch group in /frontend with 12 updates

- Bump the minor-patch group with 12 updates

- Bump node in /docker in the base-images group

- Bump taiki-e/install-action from 2.91.0 to 2.91.4

- Bump softprops/action-gh-release from 3.0.5 to 3.0.6

- Bump oras-project/setup-oras from 2.0.4 to 2.0.5

- Bump github/codeql-action/upload-sarif

## [1.7.0] - 2026-12-21

### Security

- **uma-ticket grant checks the `claim_token`'s session and account (N3).** `/oauth2/token` with
  the `uma-ticket` grant refuses (`invalid_grant`) a `claim_token` that is not a user token, whose
  session is revoked or expired, or whose account is locked, inactive or deleted, and the RPT now
  carries that session as `sid`, so a logout or session revocation ends it at once (introspection
  reports it inactive) instead of at its `exp`. A `claim_token` must name a live session: a
  device-grant user token and a token minted by a token exchange before this release are refused. Every `claim_token` refusal answers one `error_description` (locked, revoked and
  "not a user token" are indistinguishable to the client) and is audited (`uma.rpt_refused`); a
  datastore failure answers a generic `server_error` and logs the detail.
- **An RPT is not a REST user credential (wave-5 review).** Since it carries `sid`, an RPT was
  admitted as its user on `/api/v1` and on console-sign-in-only routes for up to 300 s. Any token
  carrying UMA `permissions` is now refused (`401`) by the REST user extractors and keyed on its
  address by the principal rate limiter. Introspection is unchanged.
- **Same-domain token exchange checks the subject's session and account (wave-5 review, N3
  pattern).** `/oauth2/token` with the token-exchange grant refuses (`invalid_grant`) a user
  `subject_token` (or user `actor_token`) whose session is revoked or expired or that names no
  session (device-grant user tokens, exchanged tokens minted before this release), or whose
  account is locked, inactive or deleted. The exchanged token now carries the subject's session
  as `sid`, so it ends with that session; it still carries `client_id`, so console-sign-in-only
  routes refuse it (`403`). Service-account and client subjects are unchanged.
- **`sign-csr` extension allow-list and issued-leaf profile check (SB-21, N7).**
  `POST /api/v1/certificates/sign-csr` answers `400` for a CSR requesting any extension other than
  `basicConstraints` and a `subjectKeyIdentifier` whose value is the key's own identifier (SHA-1,
  or SHA-256 truncated to 160 bits, of the public key) — the SKI OpenSSL and Windows `certreq`
  add by default. Microsoft template extensions, CRL distribution points, AIA, policies and any
  private OID are refused. Every issued leaf, on both custodians and both issuance paths, is
  checked against AXIAM's leaf profile (basicConstraints, keyUsage, extendedKeyUsage,
  subjectAltName, SKI, AKI, CRL distribution points, Freshest CRL, AIA, certificate policies; not
  a CA) before it is stored; under `vault_pki`, a leaf that fails the check is revoked in Vault and
  the request fails. One unexpected extension in Vault's output stops issuance under that CA.
- **SCIM request bounds (SB-22, N25).** `/scim/v2` refuses a JSON body over 64 KiB with `413` in
  the SCIM error envelope (no `scimType`; RFC 7644 defines none for 413). A Group `PATCH` with
  more than 100 operations or 1,000 member changes is `400` `scimType: tooMany` and applies
  nothing.
- **Moving a federation endpoint needs the client secret (SB-19, N18).**
  `PUT /api/v1/federation-configs/{id}` answers `400` when a non-SAML config's `metadata_url`,
  `token_endpoint` or `userinfo_endpoint` moves to a new value without `client_secret` in the same
  request (the userinfo endpoint receives every signing-in user's upstream access token). The 400
  is now in the OpenAPI document.
- **mTLS trust-anchor reload keeps an operator's bundle and fails closed (SB-20, N19).** A REST
  listener whose `client_ca_path` the operator set — including one naming the default bundle
  path beside the server certificate — re-reads that file on a CA flag change instead of
  installing the flagged set, and boot never writes over it. Under `client_auth = required` on the
  flagged-CA bundle, un-flagging the last CA installs a verifier that still requests a client
  certificate and refuses every one (every client is refused until a CA is flagged again); the
  next boot in that state refuses to start, as before. A REST-side reload failure no longer skips
  the gRPC listener's reload.
- **Account-linking review follow-ups (U-1, U-2a, U-2b).** Linking or unlinking a sign-in
  provider now always proves the caller's password: a directory account's by a bind to its
  directory (the exemption for a directory account without a second factor is gone), and an
  account provisioned by a federated sign-in that never set a password is refused (`403`) until it
  sets one. The legacy authenticated `POST /api/v1/federation/oidc/authorize` + `/callback` take a
  console sign-in only (a token minted for an OAuth2 client gets `403`), require a redirect on the
  deployment's own origin and ignore the caller's `state`: the server generates it and returns it
  in the new response field `state`. Links ask the provider to authenticate again and refuse an
  answer from an earlier provider session; the result names the linked account
  (`external_account`), as do the `federation_linked` mail and audit row. Unlinking needs the
  password and mails the owner (new `federation_unlinked` template); "federated-only" is read from
  a marker the owner cannot write (`user.federation_provisioned_at`, schema v128, additive);
  an administrator's unlink is audited with `last_way_in_rule: "not_applied"`. The signed-in
  SAML `authn-request` + `acs` now link the asserted identity to the caller only, for a request
  issued to that caller, single use, never provisioning. Invitations are spent only after the
  start succeeds, a new one revokes the earlier unused one, and a user is sent at most five a day
  (`429`). A first federated sign-in whose mapped username (not email) is taken is provisioned
  under a unique variant instead of being told to sign in with a password. A user's role list
  keeps direct and group-inherited assignments apart at the source, and names the group only to a
  caller holding `groups:get`. SDK contract §38 updated (made binding in contract 1.74).

- **One generic answer for every refused account status at sign-in (U-5).** A correct
  credential for a locked, inactive, deleted, anonymised or pending-verification account
  used to be answered `account is locked` / `account is inactive` / `account is pending
  verification`, text reachable only after the password verified: a credential-stuffing
  oracle (ASVS 5.0 V6.3.8). Password, OPAQUE, passkey (discoverable and second factor),
  MFA verify and federated sign-in now answer exactly as a wrong credential does
  (`401`, `authentication_failed`, `invalid credentials`), and a refresh of a session whose
  account became unusable answers the same. The real status is recorded in the audit
  trail as `login.refused_account_status` (`metadata.status`, `metadata.path`; no
  credential, no address) and in the log. A refused status no longer clears the failed-login
  counter. A pending account is quietly sent a fresh verification mail to its own address,
  at most one per 15 minutes per instance and inside the resend endpoint's two a day; the
  answer is the same whether or not a mail went out. `tenant_suspended` is unchanged (SA-13).

- **Organization-level acts check the permission where they land (SB-01, C1, #929).** Organization
  handlers answered their permission in the tenant `X-Axiam-Tenant` named and then tested only the
  union reach of the caller's assignments, so a grant restricted to tenant A, beside any
  assignment reaching B, authorized acts on B (audit export, signing CA), and beside an unscoped
  one, organization acts (tenant create, organization settings, organization CA and email config).
  Both guards now ask the handler's own action again in the organization scope or in the path
  tenant. An operator whose grant was only ever valid in another tenant now gets `403`: see the
  [upgrade
  notes](docs/deployment/README.md#upgrading-to-the-release-with-the-2026-12-security-audit-fixes).

- **The organization CA list and get show only what the caller reaches (SB-02, C2, #930).** A
  tenant principal no longer sees sibling tenants' signing CAs on `GET
  /organizations/{org}/ca-certificates`; a CA outside the caller's visibility answers `404` on
  get.

- **A deleted tenant's credentials are refused (SB-03, C3, #931).** A tombstoned tenant's
  service-account and user tokens were admitted until they expired (REST, gRPC, UMA PAT, SSF
  receiver) and the AMQP authorization consumer answered `allowed`. A tenant that no longer exists
  now admits nobody: REST `401`, gRPC `UNAUTHENTICATED`, a signed AMQP denial, and `401` for a
  federated sign-in whose tenant was deleted mid-login ([upgrade
  notes](docs/deployment/README.md#upgrading-to-the-release-with-the-2026-12-security-audit-fixes)).

- **An RFC 7592 update cannot add CIBA to a client registered without an initial access token
  (SB-04, C6, #932).** New `oauth2_client.registered_with_initial_access_token` (schema v123,
  additive); clients registered through an IAT before v123 are recorded as not, so an
  administrator grants them CIBA through the admin API.

- **Own-account step-up and verified recovery addresses (SB-08, N1, #939).** A self email change,
  TOTP confirm and WebAuthn registration finish (the first factor included), a self MFA-method
  delete and a self MFA reset require `current_password` (`400` missing, `401` wrong, counted
  toward lockout). A self email change sends a verification mail to the new address, and a
  password reset is no longer mailed to an unverified address. Directory and federated-only
  accounts change factors through an administrator ([upgrade
  notes](docs/deployment/README.md#upgrading-to-the-release-with-the-2026-12-security-audit-fixes)).

- **The old address hears about an email change and can lock the account (O-7, O-7b, O-7c;
  #939).** Every email change through `PUT /users/{id}` mails the previous verified address a
  single-use, 7-day "this wasn't me" link. Redeeming it locks the account, replaces its password,
  removes its TOTP and WebAuthn factors, revokes its sessions, restores the old address and files
  an account-lock report, which reviewers holding the new `users:review_lock_reports` resolve
  through `/api/v1/account-lock-reports` (restore or reject). While a report is open, the legacy
  unlock, a `PUT` setting `status: Active` and SCIM `active: true` answer `409`. An
  administrator's email change clears verification and mails a verification link. Schema v124 and
  v125, additive.

- **Enforced MFA holds for a linked account's local sign-in (SB-09, N4, #940).** A password,
  OPAQUE or directory sign-in of a federation-linked account was waived past enforced MFA; it is
  now held at MFA setup or challenged like any local account. Federated sign-ins are unchanged.

- **OPAQUE `login/start` is metered per account (SB-10, N5, #941).** Each exchange against a real
  record counts as a failed attempt until a valid KE3 refunds it, and a locked account is served a
  decoy record keeping its credential identifier, so abandoned exchanges no longer test passwords
  outside the lockout.

- **Variant spellings of a locked name never reach the directory (SB-11, N23, #942).** On the
  directory just-in-time path, case and edge-space spellings of a locked account are refused
  before any bind, and a refused variant spelling of an unlocked account counts toward its
  lockout. Spellings equal only under the directory's matching rule are not covered (owner-side
  check pending).

- **Password-reset timing no longer tells real accounts apart (SB-12, N24, #943).**
  `initiate_reset` runs the equalising dummy Argon2id verify on every outcome, the branch that
  mints a token included.

- **Deleting an organization refuses while tenants exist and ends its scope (SB-13, N2, #947).**
  `DELETE /organizations/{org_id}` answers `409` while a tenant other than the organization's
  scope tenant is live; otherwise it ends the scope tenant's credentials, revokes every
  organization CA, removes them from the mTLS trust store and deletes the organization's email
  config. The scope tenant cannot be deleted through the tenant route (`409`), tenant creation is
  `404` under a missing organization and `409` during its delete, and CA revocations and tenant
  deletes reload the trust store (schema v126, additive; [upgrade
  notes](docs/deployment/README.md#upgrading-to-the-release-with-the-2026-12-security-audit-fixes)).

- **Every deletion path ends every credential (SB-14, N12, N13, N14; #948, #949, #950).** An
  administrator's user delete, SCIM `DELETE /Users/{id}` and the Art. 17 purge run one routine
  that ends sessions, refresh tokens, federation links, passkeys, password history, the OPAQUE
  record, SCIM tokens, group and role edges and `User` certificates before the tombstone; the
  purge writes its erasure proof only after that succeeds. A credential failure now fails the
  delete. Every write to a Deleted or Anonymized account answers `409`, so a status write can no
  longer re-enable a tombstone.

- **The Art. 17 audit scrub covers the whole organization (SB-15, N15, #951).**
  `pseudonymize_actor` scrubs every tenant of the subject's organization, tombstoned and purged
  ones and its system rows included, and none of another organization's.

- **A DPoP proof is single-use on the UMA Protection API and the SSF receiver (SB-17, N16,
  #953).** Both extractors record the proof's `jti` through the replay guard, failing closed when
  none is registered.

- **Reactor gates on every OAuth2 grant that mints an access token (SB-18, N17, #954).**
  `token.pre_issue` now runs on token exchange (both paths), the device grant and the UMA ticket
  grant, and `login.post_auth` on the external token exchange, where a `require_mfa` verdict is a
  refusal. A veto answers `invalid_grant` and is audited
  (`oauth2.token_exchange.reactor_refused`); review vetoing reactors before upgrading ([upgrade
  notes](docs/deployment/README.md#upgrading-to-the-release-with-the-2026-12-security-audit-fixes)).

- **Account linking is bound to the signed-in account (U-2b, from the 2026-12-18 UI report).** The
  authenticated `POST /api/v1/federation/oidc/authorize` + `/callback` pair ignored the caller and
  provisioned or linked whichever account the provider vouched for. Linking now has three flows
  bound to the caller — browser link (`/api/v1/users/me/federation-links`), administrator
  invitation (`POST /api/v1/users/{id}/federation-link-invitations`) and native ID-token link —
  each with a step-up, single-use state and `409` if linked elsewhere; the legacy pair links the
  caller only (schema v127, additive; SDK contract §38). The review follow-ups are the
  "Account-linking review follow-ups" entry above.

- **Release workflows (SB-23, SB-24; #933, #934).** Every `verify-tag-on-main` gate resolves
  `refs/remotes/origin/main` explicitly, so a tag named `origin/main` no longer lets an off-main
  release tag pass. The signing and publishing jobs of `release.yml` run in the `production`
  environment, the write-scope Docker Hub token lives there, and the documented `cosign verify`
  identity is exact (`release.yml@refs/tags/v<version>`).

- **The Windows OPAQUE FFI DLL links the C runtime statically (O-2).** The release build sets the
  static CRT for the Windows MSVC target only, and a CI step fails the build if the DLL imports
  the VC++ runtime.

### Changed

- SDK contract **1.72** (`sdks/CONTRACT.md` §34.16): §12.8 now binds the Go SDK, which
  ships login glue; no new rule.
- SDK contract **1.74** (`sdks/CONTRACT.md` §34.18): this round's SDK-facing changes become
  binding. Own-account step-up (`current_password` on `users.update`, `delete_mfa_method`,
  `reset_mfa`, `mfa_confirm`, `webauthn_register_finish`; §5.2 rule 4); account-lock reports and
  `invite_provider_link` join the `users` namespace (registry 202 → 206 operations, §27.1);
  `users.list_roles` answers `UserRoleAssignment` with `source`, `group_id`, `group_name`; the
  legacy OIDC link pair carries `current_password`, the server's `state` and `external_account`
  (§27.16); linking a sign-in provider to an existing account (§38) is no longer pending, with a
  naming map, required tests and a per-SDK posture table. UMA, token-exchange, reactor and
  sign-in-refusal notes are informative (§20.4, §15.3, §22.5). The registry marks
  `current_password` sensitive on `UpdateUserRequest` and `OidcAuthorizeRequest`. The eleven SDK
  repositories must re-sync `CONTRACT.md`, `openapi.json` and `management-registry.json`
  (`proto/` is unchanged).

- Cover this round's lock-report, linking and override pages

- Record the lock-report and account-linking surfaces in the frontend coverage matrix

- Complete the round's changelog, SDK-lead threat entries and hardening triage

- Wrap up the 2026-12-16 audit remediation round

- Contract 1.74 — this round's SDK-facing security changes

- Record the end-of-round gate in the fix plan

- Record the wave-5 review gate in the fix plan

- Record SB-22 in the fix plan (SB-22, N25)

- Record SB-21 in the fix plan (SB-21, N7)

- Record SB-20 in the fix plan (SB-20, N19)

- Record SB-19 in the fix plan (SB-19, N18)

- Record SB-18 in the fix plan (SB-18, N17)

- Record SB-17 in the fix plan (SB-17, N16)

- Record SB-16 in the fix plan (SB-16, N3)

- Record the U-bundle review gate (U-1, U-2a, U-2b)

- Record the U-bundle test tier (U-2b, U-5)

- Record U-2b in the fix plan

- Record U-2a in the fix plan

- Record U-1 in the fix plan

- Record U-4 in the fix plan

- Record the wave 4 review gate in the fix plan

- Record U-5 in the fix plan

- Record SB-15 execution in the fix plan

- Record SB-14 execution in the fix plan

- Record O-7c in the fix plan

- Record SB-13 execution in the fix plan

- Record O-7b in the fix plan

- Fold the duplicated network write prelude and audit wrappers

- Extract the REST handlers' repeated guards and steps

- Share the purge units' point-of-no-return tail

- Write clean, fenced coverage tables to the run summary

- Record the axiam-server test alignment in the fix plan

- Record O-7 in the fix plan

- Leave declarative content out of duplication detection

- Record the wave-3 review gate in the fix plan

- Record SB-12 execution in the fix plan

- Record SB-11 execution in the fix plan

- Record SB-10 execution in the fix plan

- Record SB-09 execution in the fix plan

- Record SB-08 execution in the fix plan

- Pass coverage reports by absolute path

- Import Rust and frontend coverage into the SonarQube analysis

- Record the wave-1 review gate in the fix plan

- Contract 1.73: renumber the TLS 1.3 minimum; adopt the downstream 1.72

- Contract 1.72: TLS 1.3 minimum on every SDK transport (§6.3)

- Record SB-02..SB-04 execution and session decisions in the fix plan

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- EXECUTED blocks for SB-01, SB-05 to SB-07, SB-23 to SB-31 and out-of-plan items

- Scope the static-CRT flag to the Windows MSVC target variable (O-2)

- §8b PHP row names the amqps-enforcing consumer and authz transport (SB-05, SB-30)

- Record the maintainer's answers to D-1…D-5 in the 2026-12-16 fix plan

- Add the 27 needs-validation leads to the 2026-12-16 fix plan

- Fix plan for the confirmed findings of the 2026-12-16 audit

- Second security audit of the server and eleven SDKs

- Sign in to Docker Hub with the release account where secrets exist

- Pull Docker Hub images through mirror.gcr.io

- drive-browser no longer disables TLS checks process-wide

- axiam-tech: ./run.sh upgrade <version>, refused until the images exist

- axiam-tech: HSTS on every response, no Server banner, CAA forbids wildcards

- axiam-tech: the Cloudflare WAF question, and a wrong claim about port 8443

- axiam-tech-up: recognise a Vault it did not initialise, and offer a clean reset

- axiam-tech-vm: the operator could not see the certificate after the key fix

- axiam-tech-vm: Caddy could not read the TLS key, so the dry-run renewal failed

- infra/axiam-tech-vm: OpenTofu stages, Cloudflare DNS and a one-command installer

- Runbook for the axiam.tech VM (OIDF certification target and showcase)

### Added

- `GET /api/v1/users/{user_id}/roles` says whether each assignment is direct or inherited through
  a group (`source`, and `group_id`/`group_name` for callers holding `groups:get`); the user page
  lists both kinds (U-1).
- `GET /api/v1/federation-configs/callback-urls` returns the server-built callback URLs for OIDC,
  OAuth2, Apple and SAML providers, and the provider form shows the matching one, before save and
  on edit (U-2a).
- A user can link a sign-in provider to their account from the profile page, and an administrator
  can invite a user to link one (U-2b); see the security entry above.

- Link a federated identity to an existing account (U-2b)

- Drive the hosted OIDF suite with an API token

- prod-up takes a deployment override file (AXIAM_COMPOSE_OVERRIDE)

### Fixed

- A first federated sign-in whose verified email belongs to an existing local account answers
  `409` with a fixed message instead of `500` (U-2a).
- The organization administrator's tenant override panels act on the tenant they show instead of
  answering `403` (U-3).
- Editing a saved OIDC federation provider no longer fails with `500` when the token-exchange max
  lifetime is empty (U-4).

- Mock the profile's linked-providers GET in the auth-contract e2e; cover new routes in the e2e nav matrix (#959 E2E)

- end-of-round regression gate fixes

- wave-5 review follow-ups (SB-16, SB-18, SB-19, SB-20, SB-21, SB-22)

- Bound SCIM request bodies and Group PATCH member work (SB-22, N25)

- allow-list CSR extensions and check the issued leaf's profile (SB-21, N7)

- Keep the operator's curated client-CA bundle and required policy across a trust-anchor reload (SB-20, N19)

- Refuse a moved metadata_url or token_endpoint unless client_secret is re-supplied (SB-19, N18)

- Gate every access-token grant on token.pre_issue and the external exchange on login.post_auth (SB-18, N17)

- Record the DPoP proof jti in the UMA PAT and SSF receiver extractors (SB-17, N16)

- uma-ticket grant checks claim_token session and account; RPT carries sid (SB-16, N3)

- U-bundle review follow-ups (U-1, U-2a, U-2b)

- Complete the U-2b test tier and repoint the verification mail publisher (U-2b, U-5)

- Show the provider callback URL and answer an unlinked existing account clearly (U-2a)

- Show the user's direct and inherited roles on the user page (U-1)

- Editing a saved federation provider no longer fails (U-4)

- wave-4 review follow-ups for SB-13, SB-14, SB-15 and O-7c (N2, N12-N15)

- One generic answer for every refused account status at sign-in (U-5)

- Scrub the erased actor in every tenant of the organization (SB-15, N15)

- Register the account-lock-reports cache root (O-7)

- Tenant override panels act on the tenant they show (U-3)

- End every credential of a removed account in one routine (SB-14, N12, N13, N14)

- SCIM refuses to reactivate an account with an open lock report (O-7, N1)

- Refuse an organization delete while tenants exist; end its scope and CAs (SB-13, N2)

- O-7 review follow-ups for account-lock reports (O-7, N1)

- Box the attributable-client refusal

- Align axiam-server integration tests with the remediation (SB-03, SB-08)

- Notify the old address of an email change and let its owner lock the account (O-7, N1)

- wave-3 review follow-ups for SB-08, SB-10 and SB-11 (N1, N5, N23)

- Run the dummy Argon2id verify on every initiate_reset outcome (SB-12, N24)

- Honour a locked account's lock for case and edge-space spellings of its name on the JIT path (SB-11, N23)

- Meter OPAQUE login/start per account; withhold the record from a locked account (SB-10, N5)

- Hold a local sign-in of a federation-linked account at enforced MFA (SB-09, N4)

- step-up for self-service recovery and MFA changes; no reset mail to an unverified address (SB-08, N1)

- Resolve the remaining valid SonarQube findings outside shell scripts

- wave-1 review follow-ups for SB-02 and SB-03 (C2, C3)

- SonarQube shell findings (S7688, S6505, S6506)

- Bound an RFC 7592 update by the registration's provenance (SB-04, C6)

- Refuse credentials of a tenant that no longer exists (SB-03, C3)

- Bind the organization CA list and get to the caller's tenant (SB-02, C2)

- Static CRT for the Windows OPAQUE FFI DLL (O-2, N26/N27 follow-up)

- wave-6 review follow-ups: split Docker Hub credential, environment scope, identity docs (SB-23/SB-24/SB-26, N8/N9/N11)

- Bind release signing to a protected environment and exact identity (SB-24, N8)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

- §12.8 binds the Go SDK's login glue; contract 1.72 (SB-05, C4/C5 prerequisite)

- Check the org-scope permission in the tenant the act lands on (SB-01, C1)

## [1.6.0] - 2026-12-16

### Changed

- Mirror to Docker Hub with oras copy -r so the cosign signature travels

- Accept DOCKERHUB_USERNAME as a secret as well as a variable

## [1.5.7] - 2026-12-15

### Changed

- rustls 0.23.49: AXIAM's REST and gRPC listeners now choose `X25519MLKEM768`
  whenever the client lists it, even after X25519, sending a HelloRetryRequest
  if the client sent no key share for it; before, the client's order decided.
  Clients without ML-KEM are unaffected. `ServerConfig::builder()` is
  deprecated upstream; the test that relied on it now passes the provider
  explicitly.

- Bump the minor-patch group across 1 directory with 3 updates

- Bump the minor-patch group in /frontend with 14 updates

- Bump pgp from 0.21.1 to 0.22.1

- Bump the base-images group in /docker with 2 updates

- Bump tikv-jemallocator from 0.7.0 to 0.8.0

- Bump taiki-e/install-action from 2.90.14 to 2.91.0

- Bump dtolnay/rust-toolchain

- Bump github/codeql-action/upload-sarif

### Fixed

- A write that loses a race now waits up to one second, rather than eight
  attempts (about 190 ms), for the winner's commit to land before giving up.
  SurrealKV keeps conflicting a retry with a commit that is still in flight,
  and a slow fsync could outlast the old budget, so a network-role write
  racing another answered `503 WriteContention` instead of its `409`
  (`stale_role`). The `503` already told the client to wait one second.

- Bound write-conflict retries by time, not attempts

- Adapt to rustls 0.23.49 post-quantum group preference and builder deprecation

- MFA removal, Network access for org admins, absolute mail links; publish images to Docker Hub

## [1.5.6] - 2026-12-10

### Fixed

- Overlay patched libc6 and fix overlay directory modes

## [1.5.5] - 2026-12-10

### Changed

- Allow BUSL-1.1 for surrealdb-cbor, drop stale exceptions

## [1.5.4] - 2026-12-10

### Changed

- Updated dependencies

## [1.5.3] - 2026-12-10

### Changed

- Record surreal-race-probe results for surrealdb 4.0.2

- re-pin surreal-race-probe to surrealdb 4.0.2

- Bump the minor-patch group with 9 updates

- Bump Swatinem/rust-cache from 2.9.2 to 2.9.3

- Bump actions/setup-node from 7.1.0 to 7.2.0

### Fixed

- Reconcile Cargo.lock after merging main

- Track rustls 0.23.48's new aws-lc-rs key-exchange order

- Bump serde_json to 1.0.157 (RUSTSEC-2026-0649, -0650, -0659)

- Allow rustls 0.23.48's deprecated ring provider where it is the baseline

## [1.5.2] - 2026-12-09

### Changed

- Bump jsonwebtoken from 11.1.0 to 12.0.0

- Bump node in /docker in the base-images group

- Bump the minor-patch group in /frontend with 11 updates

- Bump taiki-e/install-action from 2.85.13 to 2.90.14

- Bump softprops/action-gh-release from 3.0.4 to 3.0.5

- Bump actions/upload-artifact from 7.0.1 to 7.0.2

### Fixed

- Bump serde_json to 1.0.157 (RUSTSEC-2026-0649, -0650, -0659)

- Adapt tests to jsonwebtoken 12's fallible HMAC key constructors

## [1.5.1] - 2026-12-07

### Changed

- Bump the contract version line to 1.71

- Fill in the §6.2 posture table for all eleven SDKs

- post-quantum key exchange in 1.5.0 — SDK status stated correctly

### Fixed

- Documentation of the 1.5.0 post-quantum key exchange: the website's Security
  section, the Deployment Guide and the security notes said the client SDKs
  offer `X25519MLKEM768`, while no SDK release did. All eleven SDKs now
  implement contract §6.2 in their next release; the pages say so, name the
  per-SDK floor (`sdks/CONTRACT.md` §6.2 posture table, now filled in for every
  SDK) and say that older SDK releases negotiate X25519. §6.2 now dates the
  server side to `1.5.0` instead of "releases after 1.4.2".
  `docs/security-profiles.md` still named `ring` as the native listener's
  provider; it now names `aws-lc-rs` and lists the key exchange groups and the
  (classical) signature set.
- `sdks/CONTRACT.md`'s version line still read `1.69` after contracts 1.70
  (§6.2, post-quantum key exchange) and 1.71 (ECDSA P-384 / P-521 keys) were
  added, so an SDK could not state conformance to either: §34.4 ties a README's
  conformance statement to that line. It now reads `1.71` and summarises both,
  and the website's generated contract anchors (`CONTRACT_VERSION`, §6.2,
  §34.14, §34.15) are regenerated from it.

## [1.5.0] - 2026-12-06

### Security

- **Post-quantum key exchange on AXIAM's own TLS endpoints.** The native REST
  listener and the gRPC listener (both TLS 1.3-only, device mTLS included) and
  the outbound AMQP, LDAP, SMTP and HTTP (Vault, identity providers) clients
  moved from rustls' `ring` provider to `aws-lc-rs`, through one constructor,
  `axiam_core::tls::crypto_provider()` (new `tls` feature of `axiam-core`), which
  `axiam-server` also installs as the process default at startup. Key exchange
  groups are `X25519MLKEM768`, X25519, P-256, P-384. rustls servers follow the
  client's group preference, so a connection is post-quantum when its client
  offers the hybrid group first; a client without ML-KEM negotiates X25519 or
  P-256/P-384 as before, and nothing requires it (there is no "require
  post-quantum" setting). The LDAP client keeps TLS 1.3 + 1.2; a directory on
  TLS 1.2 stays classical.
- The frontend's nginx pins `proxy_ssl_conf_command Groups
  X25519MLKEM768:X25519:prime256v1` towards the server
  (`docker/nginx.conf.template`), so the frontend-to-server hop of
  `just prod-up-security` is post-quantum. The shipped image runs OpenSSL 3.5;
  a custom frontend base image must provide OpenSSL ≥ 3.5, or nginx will not
  start (in every profile).
- **What stays classical:** certificates and their signatures (including the
  handshake's `CertificateVerify`), the Ed25519 JWTs and the PKI. No
  post-quantum signature (ML-DSA) is generated or accepted; `proto/` is
  unchanged.
- **TLS peers may present ECDSA P-521 certificates and signatures.** The
  signature algorithms every AXIAM TLS endpoint accepts are aws-lc-rs' set
  without ML-DSA: the `ring` set plus ECDSA P-521 (SHA-256/384/512) and
  SHA-512 over P-256/P-384. Device mTLS therefore accepts P-521 device keys
  and chains under P-521 CAs, and the outbound clients accept P-521 servers.

### Added

- **ECDSA P-384 and P-521 keys: `KeyAlgorithm` gains `EcdsaP384` and
  `EcdsaP521`.** CAs (generated, intermediate, imported with their key) sign
  with SHA-384 and SHA-512 respectively; leaves of either curve are issued
  `digitalSignature`-only; CSRs on either curve are signed (their
  self-signature is verified with aws-lc, whatever SHA-2 hash signed them —
  x509-parser alone verifies no P-521). Under `vault_pki` custody they map to
  Vault's `ec`/384 and `ec`/521. `EcdsaP384` is the algorithm for a `Server`
  certificate a browser validates: Chrome (158, tested) refuses Ed25519 and
  P-521 TLS leaves and cannot import an Ed25519 root, and accepts P-384
  leaves and P-384 or P-521 roots installed locally. P-256 stays unsupported
  and is refused by name on import and in a CSR (the Chrome Root Program
  refuses P-256 CA keys from Chrome 164, 2027-03-15). See
  `docs/pki/README.md#choosing-a-key-algorithm`.
- Schema **v122** restates `ca_certificate.key_algorithm` and
  `certificate.key_algorithm` with the four values. It is an `OVERWRITE`, the
  first non-additive migration since 1.1.0 (#729): it rewrites no row, and
  the gap refusal applies to it if a datastore records a later version
  without it.
- `sdks/openapi.json`: the `KeyAlgorithm` enum lists the two new values (the
  management registry is regenerated with the new digest). Admin console: the
  four algorithms in the CA, tenant signing CA and certificate forms.
- SDK contract **1.71** (`sdks/CONTRACT.md` §34.15): `KeyAlgorithm` is an open
  enumeration to every SDK, and the two values are sent and decoded.

- ECDSA P-384 and P-521 keys; accept P-521 in TLS

- post-quantum key exchange from the frontend's nginx to the server

- post-quantum key exchange (X25519MLKEM768) on AXIAM's TLS endpoints

### Changed

- rcgen runs on its `aws_lc_rs` backend workspace-wide (ring has no P-521
  signer). RSA-4096 keys are still generated by the `rsa` crate.
- Cargo features: tonic `tls-ring` → `tls-aws-lc`; tokio-rustls `ring` →
  `aws_lc_rs`; ldap3 `tls-rustls-ring` → `tls-rustls-aws-lc-rs`; lettre
  `tokio1-rustls-tls` → `tokio1-rustls` + `webpki-roots` + `aws-lc-rs`; the
  explicit rustls `ring` feature is dropped from `axiam-server`, `axiam-amqp`
  and `axiam-directory`. reqwest 0.12 keeps `rustls-tls` (it has no aws-lc-rs
  feature) and uses the installed process default. `ring` stays for non-TLS
  crypto (the Apple ES256 signer in `axiam-federation`, `axiam-auth`'s test
  authenticator).
- SDK contract **1.70**: new `sdks/CONTRACT.md` §6.2 *Post-quantum key
  exchange* — every SDK offers `X25519MLKEM768` first on every TLS transport
  where its stack can, keeps X25519 (and P-256) as fallbacks, never requires
  it by default, never changes process-global TLS settings, exposes the
  `post_quantum_kex_available` capability query and documents its floor. The
  eleven SDK repositories must re-sync `CONTRACT.md`.
- Benchmarks: TLS figures (`p2-tls13`, `p3-mtls`) from earlier runs were taken
  on `ring` with classical key exchange and are re-measured on the next run.

- No P-521 leaf on the gRPC listener (BoringSSL gRPC clients cannot verify it)

- ECDSA P-384/P-521, browser reach of each key algorithm; contract 1.71

- post-quantum key exchange on AXIAM's own endpoints, stated precisely

- §6.2 post-quantum key exchange (contract 1.70)

- don't fail the run on a refused Coveralls upload

- Drop the config-coverage exemption for DECISION_CACHE_BROADCAST_ENABLED

## [1.4.2] - 2026-12-05

### Added

- Production profiles for the Docker Compose stack: `just prod-up-performance`
  and `just prod-up-security`, selected through `AXIAM_PROD_PROFILE` and
  `docker/profiles/prod-{default,performance,security}.env`. The security
  profile turns every read cache off, enables strict gRPC revocation, shortens
  access tokens to 5 minutes and serves REST and gRPC over the server's own
  TLS 1.3 listener, with the frontend proxying over https to it;
  `scripts/gen-server-tls.sh` creates the internal Ed25519 CA and server
  certificate it needs (only the CA is mounted into the frontend). Both start
  Vault. `docs/deployment/README.md` documents the two profiles, their measured
  cost and a post-quantum TLS 1.3 edge (hybrid `X25519MLKEM768` on Caddy ≥ 2.10
  or nginx with OpenSSL ≥ 3.5); AXIAM's own rustls endpoints do not offer
  ML-KEM.
- The production compose network has a pinned subnet (`AXIAM_NETWORK_SUBNET`,
  default `172.28.80.0/24`), and `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` is wired
  through `AXIAM_TRUSTED_PROXIES` (empty by default, as before).
  `just prod-up-security` sets it to that subnet, so with native TLS on only
  the frontend and the edge are read for `X-Forwarded-For` and the boot
  warning (T-212) is gone.

### Changed

- The production Vault listener requires TLS 1.3 (`tls_min_version = "tls13"`,
  was TLS 1.2).
- Benchmark run 8 (2026-12-05, same VM as run 7) is published in
  `benchmarks/PUBLIC_BENCH_ANALYSIS.md` §0b, the runbook (§16.5), the website and
  the Keycloak and Zitadel comparisons: token issuance 25,308/s and
  introspection 17,594/s at 2 CPUs with the harness's rate limit raised (no
  longer lower bounds); Keycloak with AXIAM's Argon2id parameters logs in 46/s
  against AXIAM's 52 (94 against 98 at 4 CPUs), so the login gap was the hash
  parameters; SurrealDB 4.0.2 changes nothing measurable against a same-day
  4.0.1 control; the SurrealDB 3.3.5 login failure did not reproduce in
  isolation.
- The website's Security page is re-verified against 1.4.1: the 1.4.0 fixes
  (suspended-tenant enforcement, PKCE downgrade refusal, introspection and
  audit-read scoping, the caches on by default and their cross-replica
  revocation window, contracts 1.68–1.69), and the post-quantum edge.

- Pin the prod compose subnet and set TRUSTED_PROXIES in the security profile

- Publish benchmark run 8; add high-performance and high-security prod profiles

- Drop the RUSTSEC-2026-0594 ignore; restate RUSTSEC-2023-0071

### Fixed

- Rsa 0.10 (Marvin) and actix-web cookie 0.18 (nonce reuse)

## [1.4.1] - 2026-12-05

### Changed

- Benchmark run 7 (AXIAM 1.4.0, 2026-12-03/05) is published: the eighth draft of
  `benchmarks/PUBLIC_BENCH_ANALYSIS.md`, the website's Benchmarks page and
  sizing table, and the performance passages of the three competitor
  comparisons. AXIAM leads every read path against the same pinned
  competitors (token issuance and introspection as lower bounds capped by the
  harness); Keycloak leads password login and the OAuth2 refresh grant.
- Benchmark harness: the neutralized AXIAM REST rate limits are
  100,000,000/min (were 1,000,000, which run 7's token issuance and
  introspection reached); `run7.sh` pauses 10 s between cells instead of 60.
- Benchmark run 8 is prepared (`infra/bench-vm/scripts/run8.sh`, runbook §16):
  run 7's follow-ups on the same VM — token issuance and introspection with the
  raised limit, AXIAM on SurrealDB 4.0.2 beside 4.0.1, Keycloak login with
  AXIAM's Argon2id parameters, and a SurrealDB 3.3.5 login diagnosis. The
  Keycloak target takes extra startup options (`BENCH_KC_EXTRA_ARGS`); the seed
  reads the bench user's stored hash parameters back, refuses a mismatch with
  `BENCH_KC_EXPECT_ARGON2`, and every cell's `meta.json` records them as
  `credential_hash`. The website and the analysis state both products' Argon2id
  parameters (OWASP-equivalent, AXIAM's the more memory-hard) and that
  surrealdb/surrealdb#7667 was closed without a linked fix.

- bench-vm: let run 8 accept product drift on main, recorded

- Prepare run 8 on the run-7 VM; state both Argon2id configurations

- Publish benchmark run 7 (AXIAM 1.4.0) — website, analysis, comparisons

- A write aborted on contention lost the cancel/purge race

- Bump actix-http

- Bump the minor-patch group in /frontend with 10 updates

- Bump softprops/action-gh-release from 3.0.2 to 3.0.4

- Bump actions/download-artifact from 8.0.1 to 8.0.2

- Bump EmbarkStudios/cargo-deny-action from 2.1.3 to 2.1.5

- Bump github/codeql-action/upload-sarif

- Bump sigstore/cosign-installer from 4.1.3 to 4.1.4

- Run 6c — queries checked over the whole 3.x-to-1.3.1 range; 3.3.4 fallback

- Run 6c — AXIAM 1.3.1 on a SurrealDB 3.3.5 server

- Run 6b — the comparison with every role's cap raised, on AXIAM 1.3.1

- Put SDK_BENCH_CONCURRENCY before just in the SDK-pass command

- Target the VM comparison round at v1.3.0 (SurrealDB 4.0)

- Runbook for the comparison round on a dedicated Infomaniak VM

### Added

- `infra/bench-vm/`: the benchmark VM as code. An OpenTofu module provisions an
  OpenStack instance (Infomaniak Public Cloud) with SSH as its only inbound port
  and refuses, at plan time, a flavor too small for a fair comparison (fewer
  than 12 vCPUs or 60 GB of disk); five idempotent scripts prepare the host,
  install Docker, Compose, k6 and the eleven SDK toolchains at pinned versions,
  check out the release and its SDKs, verify the result and qualify the VM's
  CPU (consistency and steal time). `claude_dev/bench-vm-runbook.md` is the
  operator guide; the comparison round itself stays by hand.
- `infra/bench-vm/scripts/run7.sh`: benchmark run 7 (AXIAM 1.4.0) end to end and
  unattended, from a VM booted from the provisioned snapshot: checkouts, verify,
  qualify, pinned pulls (`run7-pins.env`, run 6's digests for every image but
  AXIAM's), a gating dry run, the run of record and the passes that separate the
  query work, the caches and the WebSocket engine, the SDK pass, report and pack.
  Restart-safe; an optional pass that fails its own dry run is skipped with the
  reason recorded. `03-checkouts.sh` accepts a harness ref after the tag
  (`AXIAM_REF`) only when no product source differs (runbook §15).
- `benchmarks/scenarios/oauth2_refresh_grant.js`: the OAuth2 refresh-token grant,
  like for like on every target; AXIAM's first refresh token comes from the
  authorization-code flow with PKCE.

- run7.sh — benchmark run 7 (AXIAM 1.4.0) end to end, unattended

- oauth2_refresh_grant — the OAuth2 refresh grant, like for like

- Provision the benchmark VM with OpenTofu and five host scripts

### Fixed

- The C# SDK bench targets `net10.0`, as the SDK does; the per-run retarget of
  runbook §5.1 is no longer needed.

- Record a leaf's validity window at whole seconds

- Bump cross-spawn to 7.1.2 in b7-mcp-server

- Suppress RUSTSEC-2026-0620 and satisfy oxlint 1.95 set-state-in-effect

- Build the Java SDK with its own Maven, and verify the PATH the benches see

- Install a just that can parse the benchmark justfile

- Install Go from the module proxy when go.dev fails

- Say where a host script stopped, and find swiftly's env wherever it is

## [1.4.0] - 2026-11-28

### Security

This section collects the fixes of the 2026-11-14 security audit
(`claude_dev/security-audit-2026-11-14-fix-plan.md`) and of the open-issues plan
of 2026-11-26 (`claude_dev/open-issues-fix-plan-2026-11-26.md`). Upgrade notes
for the changes that need an action are in `docs/deployment/README.md`.

- Bootstrap always requires the setup token. `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is
  now only an additional restriction (a mismatch is refused with 403) and no
  longer replaces the token (SA-01, C1).
- System audit, organization settings and organization email configuration, and
  the tenant audit export are organization-level actions. A tenant admin of a
  Standard tenant can no longer read the system audit partition, read or rewrite
  the organization baseline, or export a sibling tenant's audit trail; the four
  actions are revoked from existing Standard tenants' default roles at the next
  boot (SA-02, N1, N8, N9).
- Typed access tokens. Every access token is signed with `typ: at+jwt` and a
  `kid`; MFA challenge, MFA setup and WebAuthn state tokens use purpose-specific
  types and are refused wherever an access token is expected, on REST, gRPC and
  introspection. `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP` defaults to `true` and
  `allow_missing_aud_as_user` to `false` (SA-03, N10).
- `/oauth2/authorize` no longer treats a token minted for another client as the
  signed-in user; the request falls through to the login page (SA-04, N6).
- mTLS device login checks that the bound service account is active and writes
  its audit row under the proven tenant (SA-05, N5).
- Resetting or changing a password, and a SCIM password patch, delete the
  user's stale OPAQUE credential in the same transaction (SA-06, N7).
- The dummy Argon2 hash that equalises login timing uses the production
  parameters (SA-07, C3).
- Group member counts carry the tenant predicate, so a count no longer reveals
  another tenant's membership (SA-08, N20).
- Cancelling an erasure request restores the account's prior status instead of
  setting it active, so an administrator's suspension or lock survives. The
  request records `account_deletion.prior_status` (schema v120, additive;
  requests written before v120 restore active as before) (SA-09, N11).
- The SSRF-pinned HTTP client never uses an environment proxy; the validated IP
  pin decides the destination (SA-10, N13). The guard also refuses metadata
  addresses in every position, handles non-ASCII hosts in the dynamic client
  registration host glob without panicking, and treats `::ffff:0:0/96` as
  special-purpose (SA-42).
- SAML assertions are bound to this service provider: the audience is mandatory
  and must name the SP entity ID, and the form ACS compares `Destination` and
  `Recipient` with the ACS URL stored at sign-in start (SA-11, N21).
- gRPC `UserService`: `GetUser` requires `users:get` unless the caller reads
  itself, and `ValidateCredentials` is restricted to service accounts holding
  the new `users:validate_credentials` permission (seeded to no role) and
  audits every answer as `auth.credentials_validated` (SA-12, N4).
- A suspended tenant no longer issues or accepts credentials on REST, OAuth2,
  SCIM, gRPC or AMQP, and suspension revokes sessions and refresh tokens
  atomically. The organization's own tenant cannot be suspended (SA-13, N16).
- Messages on the server-internal mail, webhook and outbound queues are sealed
  in an HMAC envelope under a server-only HKDF key; consumers refuse unsigned,
  stale and replayed messages and audit the refusal. Mail no longer falls back
  to the message's address (SA-14, N3).
- AMQP authorization responses carry the tenant, echo the request nonce and are
  signed with HMAC-SHA256 under the tenant subkey; they are published to the
  request's `reply_to` when it is set. The change is additive on the wire
  (SA-15, N2).
- Release workflow actions are pinned, the dev image is fixed and SurrealDB
  passwords are kept off command lines (SA-16, N17, N18, N19).
- REST edge matchers are exact: a segment that percent-decodes to `.` or `..`
  (decoded up to three rounds, failing closed) is never public, the CSRF
  exemption matches whole paths, and a percent-encoded `tenant_id` selector is
  recognised (SA-40).
- OAuth2 authorization server: a `code_verifier` is refused for a code with no
  stored challenge (RFC 9700 §2.1.1); a pushed request's `request_uri` cannot
  be spent by another client; REST and gRPC introspection report `active:
  false` for a user token whose session (`sid`, else `jti`) is missing or
  expired (SA-41).
- TOTP enrolment stages the secret in `user.mfa_pending_secret` (schema v121,
  additive) and promotes it on confirmation, so re-enrolment cannot invalidate
  a confirmed authenticator; setup tokens are single-use and refused for an
  account that already holds a factor; the WebAuthn second-factor finish
  enforces the sign-in gate; wrong MFA codes feed the per-account lockout
  (SA-43).
- Audit records redact the bearer segment of `/api/v1/account/export/{token}`
  on matched routes and, failing closed, on unmatched ones (case-folded,
  decoded to a fixpoint, tolerant of empty segments), in the audit action and in
  the request span (SA-44, OI-03, #889).
- All gRPC services set an explicit 4 MiB decoding limit; `/health/jobs`
  reports an error category instead of the error text (SA-44).
- Kubernetes manifests no longer automount service-account tokens, the ingress
  policy admits only the ingress controller pods, and the dev and e2e Compose
  files bind SurrealDB, RabbitMQ and Vault to `127.0.0.1` (SA-45).
- A suspended tenant refuses federated sign-in (OIDC, OAuth2 social and SAML)
  before any user, federation link or session is provisioned; the refusal is
  `403 tenant_suspended` (OI-02, #877).
- A locked account on a suspended tenant is answered with the uniform invalid
  credentials result for a correct password, on both the password and the
  directory path, instead of confirming the password through
  `tenant_suspended` (OI-01, #878).
- Dependencies: `ammonia` raised for RUSTSEC-2026-0533, `url` for
  RUSTSEC-2026-0592, and `actix-http` and `lettre` for two further advisories;
  the advisories for `cookie 0.16.2`, `chrono` and `humantime` are accepted with
  a recorded reason.
- The token endpoints' combined client-and-tenant read applies the tenant
  suspension check (SA-13) through the same `admitted_tenant_outcome` as the
  separate tenant read, so `client_credentials` mints nothing for a suspended
  tenant's clients on the prefetched client-authentication path either (found
  and fixed before release, in the database-cost work below; ea6efa599).

### Added

- Access tokens carry a `roles` claim (the subject's global role names in the
  token's tenant, direct or through groups, sorted and de-duplicated) when the
  grant carries the `roles` scope, on every grant that mints an access token.
  It is advertised in discovery and documented in `docs/api/roles-claim.md`;
  service accounts may request `scope=roles` and nothing else (SA-18, N15).
- New permission `users:validate_credentials` for the gRPC `ValidateCredentials`
  call (see Security).
- Opt-in WebSocket datastore engine, `AXIAM__DB__ENGINE=ws` (default `http`).
  The SurrealDB SDK has no per-query timeout on remote engines, so REST requests
  are bounded by a request deadline, `AXIAM__DB__WS_REQUEST_DEADLINE_SECS`
  (default 60 s), after which the request is answered `503` with `Retry-After`;
  gRPC requests keep the listener's 30 s timeout. Across a database restart the
  WebSocket engine makes requests wait for the reconnect instead of failing
  (0fab6a065).
- Record caches for the tenant, OAuth2 client and user records read by the
  read-only hot lookups: 5 s TTL (`AXIAM__DB__RECORD_CACHE_TTL_SECS`, `0` turns
  them off), positive answers only, credential material blanked in cached
  accounts, invalidated on every write through the owning repository. On
  another replica a change is visible within the TTL (e519a7bef).

### Changed

- **CONTRACT 1.69** (`sdks/CONTRACT.md`, re-vendored into the eleven SDKs; 1.68
  was the signed AMQP authorization response and the login-glue rules). The
  back-channel logout token carries the JWKS `kid` of its signing key, and
  verifiers select the key by `kid` (a kid-less token is `unknown_kid`) (OI-05,
  #880). AMQP: the requester requires a 1.68 server and offers no
  unsigned-response option (#881); every consumer binds its discard event to
  `timestamp`, `exchange`, `routing_key`, the consumer's own `tenant_id` and
  `reason`, in a normative order (#883); a consumer is told the one message type
  it expects and refuses another layout before decoding (typed consume); a body
  whose first byte is not `{`, a byte order mark included, is refused as
  `malformed` and never stripped; no body escapes the consumer. §12.4: held JWKS
  keys survive a failed refresh for at most 300 s beyond the cache TTL, then are
  refused; the TTL is the configured value or `max-age`, clamped to 300 s; an
  empty key set is a failed refresh (OI-31). §9: the `oidc_refresh`
  single-flight is per refresh token, keyed by a digest of the resolved tenant
  (in lower-case hyphenated UUID form) and the token (never the raw token, never
  logged), so a caller with a different refresh token or tenant never joins
  another key's flight or receives its token set, and a vacated slot is removed
  (axiam-kotlin-sdk#109, axiam-rust-sdk#161, axiam-typescript-sdk#177,
  axiam-python-sdk#115, axiam-java-sdk#142, axiam-csharp-sdk#130,
  axiam-php-sdk#96, axiam-go-sdk#117, axiam-c-sdk#94, axiam-cplusplus-sdk#94,
  axiam-swift-sdk#95).
- Back-channel logout tokens are signed through the access-token signer, so
  their header is exactly `{alg: EdDSA, typ: logout+jwt, kid}`. They remain
  refused as access tokens by their `typ`, their `aud` and the missing
  `tenant_id`/`org_id` claims (OI-05, #880).
- OPAQUE `login/finish` applies the credential-superseded rule through the same
  `User::credential_superseded_at` as the other doors: the credential version
  decides when the artefact carries one, the timestamp only when it does not.
  No behaviour change; the same-second and epoch-ahead cases are pinned by tests
  (OI-04, #872, #873).
- The OpenAPI document and the management registry describe `JobStatus.last_error`
  as a fixed error category.
- **The session-validation cache and the authorization decision cache are on
  by default, with a 5 s TTL** (they were off). A revoked session or a changed
  grant is seen at once on the replica that handles the write, and within the
  TTL on the others; the decision-cache broadcast stays opt-in. To restore the
  previous behaviour set `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS=0` and
  `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=false`; a multi-replica deployment that
  needs revocation to reach every replica on the next request should do so.
  Start-up logs are `info` and name the switch. CONTRACT.md states the new
  session-validation default, so the SDKs need a re-sync (d89e1d192).
- Fewer database round trips per request, with no change in behaviour: an
  uncached authorization check takes one instead of three; token endpoints read
  the client, its tenant and the account in one; REST userinfo reads the session
  and the account in one; the session and user reads check the tenant in the
  repository rather than in the query; the request-audit worker writes queued
  rows in batches of up to 64 and no longer drops rows under load (5bd3b363d,
  3107b0c, 007602af9, a2d6de9ed, 025aea26d, 8a143491f, eb6a32c45).

- Print nothing derived from a callback response in a failed assertion

- Never print a callback response body in a failed assertion

- Rule 7 wording follow-ups (contract 1.69)

- Rule 7 tenant normalisation and test precision (contract 1.69)

- Rule 7 review follow-ups (contract 1.69)

- The oidc_refresh single-flight is per refresh token (contract 1.69)

- Record OI-30 part 2 and mark the plan executed

- Record OI-30 part 1

- Record Wave B2 (OI-32 to OI-41) and the settled cross-SDK readings

- Record OI-42 and its review gate

- Record OI-31 and its review gate

- OI-31 review round 2 (#883)

- Record the Wave A review gate

- OI-31 review round 1 (#883)

- Typed consume, BOM refusal and bounded JWKS stale-if-error (OI-31, #883)

- wire-form paragraph no longer claims the server enforces it (OI-05 review, #883)

- Record OI-14 and its review gate

- Record OI-17 and its review gate

- Record OI-10 and OI-16 with their review gates

- Record OI-11 and its review gate

- Record OI-13 and its review gate

- Record OI-12 and its review gate

- Record the OI-05 contract follow-up

- Record OI-15 and its review gate

- Record OI-20 review round 3

- Record OI-18 and its review gate

- Record OI-07 as executed

- Runs 6, 6b and 6c in the three competitor comparisons, website sentence and figures (OI-07, #561)

- Record OI-06 as executed

- Correct stale statements and comments from the audit review gates (OI-06, #874, #879, #890, #891)

- Record OI-19 and its review gate

- Record OI-20 and its review gate

- Record OI-05 and the contract re-vendoring

- Drop the MCP stub's mock server off the tokio task

- Record OI-04 as executed

- Record OI-03 as executed

- Record OI-02 as executed

- Record OI-01 as executed

- Rewrite OI-07 (#561) against benchmark runs 6, 6b and 6c

- Fix plan for the 26 open issues across the twelve repositories

- Generate the two remaining literal test passwords

- Document the datastore engine, request deadline and record caches

- pool-probe through DbPool; record WS vs HTTP across restarts

- Back the prefetch introspection test's token with a live session

- Give main's new AppDeps literal the request deadline

- Follow main's AuditLogRepository changes in the batching double

- Pin advisories.unmaintained = "all" for cargo-deny 0.22

- Refresh db-query-bench's Cargo.lock copy after the main merge

- Benchmarks: declare the read-cache posture and keep competitors comparable

- Add an opt-in WebSocket datastore engine with a REST request deadline

- Cache tenant, OAuth2 client and user records for 5 s on hot read paths

- Turn the session-validation and decision caches on by default (5 s)

- Rustfmt webauthn_single_use_test

- Clear the CodeQL alerts PR #875 raised in test code

- Record decisions A–F with measurements

- Measure the merged token-endpoint reads; WebSocket reconnect probe

- userinfo's session check reads the account in the same round trip

- Read the client, its tenant and the token's account in one round trip

- Suppress RUSTSEC-2026-0594 (cookie 0.16.2), unreachable

- Give /oauth2/revoke its own row in the rate-limit table

- Database work per request — measurements, changes, options

- Build the role-assignment read from the shared column list

- db-query-bench — SurrealDB server CPU per query, per round trip

- One database round trip per uncached authorization check

- Write queued request rows in batches, one statement per batch

- Check the tenant of the session and user reads in the repository

- Record the Wave 5 review gate

- Threat model, upgrade notes, admin pages and final regression gate (SA-50, close-out)

- Record the Wave 4 review gate

- Correct the refresh comparability wording

- Seventh draft of PUBLIC_BENCH_ANALYSIS — runs 6, 6b and 6c

- State that the SurrealDB 3.3.5 figures represent AXIAM

- Add benchmark run 6c and size the SurrealDB 4.0.1 cost

- Bump github/codeql-action/upload-sarif

- Bump EmbarkStudios/cargo-deny-action from 2.1.1 to 2.1.3

- Record the Wave 3 review gate

- EXECUTED blocks for the Wave 3 SDK tasks (SA-20…SA-30)

- Add benchmark run 6b (4-CPU caps) to the Benchmarks page

- Record the Wave 2 review gate

- Drop the stale npm audit allowlist entry

- Drop the stale picomatch npm-audit allowlist entry

- Monthly dependency and toolchain update (2026-11)

- Highlight the SurrealDB 4 write-statement bug on Benchmarks

- Publish benchmark run 6 and drop the preliminary banner

- Restore the delete-MFA-method summary ahead of the SR4-1 note

- The system-audit scope switch needs an unrestricted organization principal (SA-02, N1)

- Record the wave 1 review gate (wave 1, round 41)

- Add a documented allow-list to the npm audit gate

- Suppress unmaintained chrono and humantime advisories

- Record surrealdb 4.0.1 race-probe results

- re-pin surreal-race-probe to surrealdb 4.0.1

- Bump the minor-patch group with 7 updates

- Bump the base-images group in /docker with 2 updates

- Bump the minor-patch group in /frontend with 9 updates

- Finalize the audit fix plan with the owner's decisions

- Add fix plan for the 2026-11-14 security audit

- Add full security audit of server and SDKs (2026-11-14)

- Bump hono

- Find test executables in Cargo 1.100's build-dir layout

- Bump ammonia 4.2.4 -> 4.2.5 (RUSTSEC-2026-0533)

- Bump @hono/node-server

### Fixed

- The lost migration lease is parked on `pending::<()>()`, which behaves as
  before but builds under Rust 1.100 with `-D warnings`.
- Admin UI: the organization settings "Saved" notice timer is cleared on unmount.
- Tests and CI: tests that minted a user token without a session now create a
  live one; CI finds test executables in Cargo 1.100's build layout; two
  CodeQL alerts raised in test code are cleared.

- Wave A review gate round 2 (OI-03, #889)

- Wave A review gate follow-ups (OI-03 #889, OI-04 #873, OI-06, OI-07 #561)

- Align contract 1.69 §8 with A.1 and D-5 (OI wave A, OI-05 follow-up)

- Refuse a suspended tenant on the prefetched client-auth path

- Sign back-channel logout tokens with their JWKS kid; contract 1.69 (OI-05, #880, #881, #883)

- One credential-superseded rule for OPAQUE login/finish; pin same-second acceptance (OI-04, #872, #873)

- Redact the bearer segment of an unmatched path over non-empty segments (OI-03, #889)

- Refuse a suspended tenant before federated provisioning (OI-02, #877)

- Answer a lock in force uniformly before the suspended-tenant refusal (OI-01, #878)

- Log the requested user count, not one read from the id list

- Keep only user ids in the bench seed, not whole User records

- Read the audit row's organization before its fields move

- Suspension upgrade steps, sid/jti introspection wording, queue-signing caveats (wave 5, round 1)

- uma_test user token names a live session (wave 4 follow-up, QR1-1)

- Bounded dot-segment decoding, session-aware introspection, spend-before-store TOTP setup (wave 4, round 1)

- Compare run 6c at plaintext, not under mutual TLS

- No automounted SA tokens, controller-scoped ingress policy, loopback-only dev/e2e service ports (SA-45, h15-supply-deploy)

- Redact path-borne tokens from audit, explicit gRPC decode cap, error category on /health/jobs (SA-44, h12-directory-audit-gdpr)

- Pending TOTP secret, single-use setup tokens, MFA lockout and second-factor sign-in gate (SA-43, h08-authn-recovery)

- CI regressions from SA-40/41/42 and SA-06 (wave 4 follow-up)

- Accept RUSTSEC-2026-0594 (cookie 0.16.2) with reason, no upgrade path

- SSRF guard never reaches metadata, safe DCR host glob, SIIT prefix special-purpose (SA-42, h05-ssrf-dcr)

- PKCE downgrade, PAR pre-consume client check, session-aware introspection (SA-41, h04-oauth2-as)

- Exact REST edge matchers for dot segments, CSRF exemption and tenant selector (SA-40, h01-rest-authn)

- Take url 2.5.9 for RUSTSEC-2026-0592

- Address wave 2 round 3 findings (wave 2, round 4)

- Address wave 2 round 1 findings (wave 2, round 2)

- Contract 1.68 for the Wave 2 server changes (SA-17, C5/C6/C7/N2/N12/N14/N15)

- Add the roles scope and claim to access tokens (SA-18, N15)

- Pass toolchain explicitly to the pinned rust-toolchain steps (SA-16, N17)

- Pin release-opaque actions, fix dev image, keep DB passwords off command lines (SA-16, N17/N18/N19)

- Sign authz responses per tenant and honour reply_to (SA-15, N2)

- Document amqp.internal_queues.require_signature on the docs site (SA-14, N3)

- Sign and verify the server-internal mail and outbound queues (SA-14, N3)

- Enforce tenant suspension at every door (SA-13, N16)

- Enforce RBAC on gRPC UserService GetUser and ValidateCredentials (SA-12, N4)

- Bind SAML assertions to this SP's audience and ACS Recipient (SA-11, N21)

- The SSRF-pinned client never uses an environment proxy (SA-10, N13)

- Erasure cancel restores the account's prior status (SA-09, N11)

- Raise the b7 org baseline as the organization admin (SA-02, N8)

- Resolve wave 1 review round 39 findings (wave 1, round 40)

- Resolve wave 1 review round 37 findings (wave 1, round 38)

- Resolve wave 1 review round 35 findings (wave 1, round 36)

- Resolve wave 1 review round 33 findings (wave 1, round 34)

- Resolve wave 1 review round 31 findings (wave 1, round 32)

- Resolve wave 1 review round 29 findings (wave 1, round 30)

- Resolve wave 1 review round 27 findings (wave 1, round 28)

- Resolve wave 1 review round 25 findings (wave 1, round 26)

- Resolve wave 1 review round 23 findings (wave 1, round 24)

- Resolve wave 1 review round 21 findings (wave 1, round 22)

- Resolve wave 1 review round 19 findings (wave 1, round 20)

- Resolve wave 1 review round 17 findings (wave 1, round 18)

- Resolve wave 1 review round 15 findings (wave 1, round 16)

- Resolve wave 1 review round 13 findings (wave 1, round 14)

- Resolve wave 1 review round 11 findings (wave 1, round 12)

- Resolve wave 1 review round 9 findings (wave 1, round 10)

- Bump actix-http and lettre for new RUSTSEC advisories

- Resolve wave 1 review round 7 findings (wave 1, round 8)

- Resolve wave 1 review round 5 findings (wave 1, round 6)

- Resolve wave 1 review round 3 findings (wave 1, round 4)

- Resolve wave 1 review round 2 findings (wave 1, round 2)

- Resolve wave 1 review findings (wave 1, round 1)

- Scope group member counts to the caller's tenant (SA-08, N20)

- Derive the timing-equalising dummy hash from production Argon2 params (SA-07, C3)

- Retire the stale OPAQUE record on every password hash write (SA-06, N7)

- mTLS device login refuses a non-active service account (SA-05, N5)

- /oauth2/authorize treats client-minted tokens as anonymous (SA-04, N6)

- Typed access tokens; purpose JWTs rejected (SA-03, N10)

- organization-level guard on system audit, org settings and audit export (SA-02, N1, N8, N9)

- Bootstrap always requires the setup token (SA-01, C1)

- Cancel the org settings 'Saved' timer on unmount

- Park the lost migration lease on pending::<()>

### Documentation

- Threat model 2.47.0 (T-496 to T-529, each with its control and pinning tests;
  T-500 and T-510 updated for OI-01, OI-02 and OI-05) and the website summary
  regenerated from it.
- Upgrade notes for the 2026-11 security-audit fixes in
  `docs/deployment/README.md`, admin pages for tenant suspension and internal
  queue signing, and the SA-01 bootstrap note.
- Corrections to the deployment guide, the auth handler, `reset_mfa`, gRPC cap
  test and CSRF comments, and the documentation of the logout token `typ` upgrade
  path (OI-06, #874, #879, #890, #891).
- Benchmark runs 6, 6b and 6c (cloud VM, AXIAM 1.3.0 and 1.3.1, SurrealDB 4.0.1,
  and the SurrealDB 3.3.5 comparison) in the public analysis, the website
  Benchmarks page and the three competitor comparison documents (OI-07, #561).
- CONTRACT 1.69 §8 and §12.4 text and its conformance vectors (OI-31).
- Database cost per request (`claude_dev/db-query-optimization.md`, measurements,
  decisions A-F), the datastore engine, request deadline and record-cache
  settings on the website configuration page, the new cache defaults in the
  deployment guide, admin README, security profiles and CONTRACT.md, and the
  benchmark page's declared read-cache posture (56bc712c0, 726ca641a, 21d05550d,
  b638fa0de).

## [1.3.1] - 2026-11-11

### Changed

- Bump the minor-patch group with 3 updates

- Bump hash-wasm in /frontend in the minor-patch group

- Assert login_hint attribute, not its serialised spelling

- Bump jsdom from 30.1.3 to 31.0.0 in /frontend

- Bump webauthn-rs from 0.5.5 to 0.6.2

- Bump the minor-patch group with 4 updates

- Bump the base-images group in /docker with 2 updates

- Bump the minor-patch group in /frontend with 11 updates

- Bump github/codeql-action/upload-sarif

- Bump sigstore/cosign-installer from 4.1.2 to 4.1.3

- Bump bufbuild/buf-action from 1.6.0 to 1.7.0

- Bump docker/login-action from 4.7.0 to 4.8.0

- Make two flaky tests deterministic about what they check

- News posts for 1.2.0 to 1.3.0 and a Security pass at 1.3.0

### Fixed

- Tests: `a_failed_append_is_logged_though_its_awaiter_was_dropped` (`axiam-audit`)
  could fail when the blocking write task finished before the test's single
  poll read its `JoinHandle`, so the poll was `Ready` instead of `Pending`. The
  test now holds the log buffer the task writes its error line to across the
  poll and the drop, so the task cannot return first.
- Tests: `allow_no_candidate_and_another_tenant_cost_the_same` (`axiam-api-rest`)
  failed under the coverage build when one timing median left the 1.5x band by
  noise (ratio 0.64 against 0.67). The measurement now runs up to three times
  and fails only if every attempt leaves the band; an early return (about 0.57)
  still fails every attempt.

- Move webauthn-rs-proto to 0.6 with webauthn-rs and adapt API

## [1.3.0] - 2026-11-08

### Added

- Migrate to SurrealDB 4.0

### Changed

- **Breaking: SurrealDB 4.0.** AXIAM now requires SurrealDB 4.0.0. The Rust SDK
  moves to 4.0.0 and every shipped manifest (Compose, Kubernetes, CI) pins
  `surrealdb/surrealdb:v4.0.0`. A 3.x client refuses a 4.0 server and the reverse
  upgrade is one-way, so the database and AXIAM move together. A fresh datastore
  needs nothing; for an existing 3.x datastore, follow the upgrade note in
  `docs/deployment/README.md`, which starts with a verified `surreal export`.
- Minimum supported Rust is 1.95 for the server workspace (SurrealDB 4's
  dependencies need it) and 1.89 for `axiam-opaque`, matching the Rust SDK.
- Tests run with an 8 MiB thread stack (`.cargo/config.toml`): SurrealDB 4's
  recursive parser overflows libtest's 2 MiB threads in debug builds.

- Lift the PAR limit in the honour-lane test app

- Give the E2E job room for the optimised dependency build

- Wait for the OAuth2 client list request instead of sampling it

- Compile the containerized-reactor test outside its 10-minute bound

- Optimise dependencies in dev and test builds

- Drop dependency debug info in the Test and coverage jobs

- Record the same-host SurrealDB 3.3.5 and 4.0 comparison

### Fixed

- Device authorization grant: a token poll racing another poll of the same
  approved grant could be answered "device code has already been used" while
  the grant was still unredeemed, because the concurrent poll's
  `last_polled_at` write aborted the redemption and that abort was read as a
  redemption. The redemption now retries on a write conflict; the status guard
  still admits exactly one.
- Release tooling: `scripts/mass-tag.sh` rerun after a partial failure skipped
  vendored spec files the failed run had already copied, so it could tag an SDK
  without them. A copy that matches the platform but is not committed is now
  staged.
- Tests: `the_deprecated_redirect_uri_branch_still_works_and_says_so` failed
  about two runs in three when its binary ran in parallel. tracing cached the
  log callsite as unwatched when another test thread registered it first; the
  test now uses a global subscriber and matches its own client's line.
- CIBA: a token request that lost a write conflict, for example to a concurrent
  poll, was answered "auth_req_id has already been used" although the request was
  still unredeemed. It now retries; the status guard still allows one redemption.
- Migrations: two servers starting together without the migration lease could
  fail on a write conflict before the other had recorded the version. A conflict
  is now retried.
- Rate-limit sweep: the stale-bucket selection used a bound SurrealDB 4 cannot
  serve from its index, so every sweep scanned the table. The cutoff is now bound
  as a parameter.

- Size the write-conflict budget for SurrealDB 4's open-winner conflicts

- Give role holder-epoch writes the hot-row retry budget

- Device grant conflict, mass-tag rerun, wasm ctutils, a test flake

### Security

- SurrealDB 4.0 clears RUSTSEC-2026-0452 (`surrealkv`) and RUSTSEC-2026-0454
  (`surrealdb-core`), and with them RUSTSEC-2026-0194 and RUSTSEC-2026-0195
  (`quick-xml` 0.39). `wasmtimer` 0.4.5 drops `pin-utils` (RUSTSEC-2026-0441).
  All five ignores are removed; five remain.
- `axiam-opaque-wasm`: update `ctutils` 0.4.2 to 0.4.8 for RUSTSEC-2026-0385
  (non-constant-time mask generation, and branching `u128` comparisons on
  32-bit targets, which wasm32 is). The published `@axiam/opaque-wasm` and the
  admin UI are built from this lockfile. CI now audits it, which it did not.

## [1.2.5] - 2026-11-06

### Fixed

- Patch actix advisories and ignore the surrealdb 4.0-only ones

### Security

- Update `actix-http` to 3.20.3 and `actix-web` to 4.18.2, fixing HTTP/1 request
  smuggling through malformed chunked trailers (RUSTSEC-2026-0446) and memory
  exhaustion from compressed request bodies (RUSTSEC-2026-0447, RUSTSEC-2026-0448,
  RUSTSEC-2026-0455).

### Changed

- CI: ignore RUSTSEC-2026-0452 (`surrealkv`) and RUSTSEC-2026-0454
  (`surrealdb-core`) in `cargo deny` and `cargo audit`. The only fix is surrealdb
  4.0.0. Both still affect the deployed database, which runs surrealdb v3.3.4 on
  `surrealkv` storage, so keep its volume and port private. Review date 2026-12-06.

## [1.2.4] - 2026-11-06

### Changed

- CI: ignore RUSTSEC-2026-0441 (`pin-utils` unmaintained) in `cargo deny` and
  `cargo audit`. It reaches the lockfile only through `wasmtimer` for wasm32
  targets of `surrealdb`, so no AXIAM artifact contains it, and the advisory has
  no patched version. Review date 2027-02-06.

- Ignore the pin-utils unmaintained advisory

### Fixed

- mass-tag bumps the C SDK's numeric version macros and version test

## [1.2.3] - 2026-11-06

### Fixed

- Server image: replace the distroless base's libssl3 3.0.20-1~deb12u2 with the
  builder's patched 3.0.22-1~deb12u2, clearing CVE-2026-84782 (HIGH), which
  failed the release Trivy image scan on amd64 and arm64, along with the other
  OpenSSL CVEs fixed in that version. AXIAM uses no DTLS, so the HIGH was not
  reachable in the server.

- Overlay patched libssl3 on the distroless server image

### Changed

- Release workflow: print Trivy's table output to the job log when the image
  scan fails, so the log names the CVE without the code-scanning UI.

## [1.2.2] - 2026-11-04

### Fixed

- Stop naming libxmlsec1-openssl, renamed on Ubuntu 26.04 runners

## [1.2.1] - 2026-11-04

#### Upgrading — read before you upgrade

- **A federated sign-in must be completed in the browser that started it**
  (#837). An SSO sign-in in flight at the moment of the upgrade is refused at
  its callback and must be started again. A non-browser client that drives the
  public federation endpoints must send the start and the completion through
  the **same cookie jar** (`sdks/CONTRACT.md` §12.1 rule 12b). Use the SDK
  releases at contract 1.66: the C and Swift SDKs before 1.66 did not carry the
  start's cookie to the completion and would be refused; the other nine already
  did when one client instance is used for both.

### Added

- Session lineage key so logout reaches grants issued before a console refresh (#844)

- Audit administrator OAuth2 client writes (#834)

- IdP-hint auto-redirect and default provider field (G-B, W3.2)

- Accept the provider kind name as an IdP hint (G-B, D-N24)

- axiam_idp_hint and per-client default_idp (G-B, W3.1)

- Native sign-in trust card and grant option (G-A, W2.4)

- Native sign-in grant with a provider ID token (G-A, W2.3)

- Verify a provider ID token for native sign-in (G-A, W2.2)

- native_login trust block on OIDC providers (G-A, W2.1)

- Exchanged tokens carry the exchanging client's client_id (G-D)

- A refused refresh-token replay revokes its session (G-C)

### Security

- **Federated sign-in is bound to the browser that started it (login CSRF,
  #837).** The four public start operations set `__Host-axiam_fed_bind`
  (`HttpOnly; Secure; SameSite=Strict; Path=/`, 256 random bits, reused while
  the browser holds a well-formed one) and record its digest on the login
  state. The OIDC, OAuth2 and SAML JSON callbacks and `POST
  /auth/federation/handoff` refuse a request that does not carry it with the
  uniform `401`, before any code is redeemed or assertion used; the SAML and
  Apple cross-site returns carry the binding on the handoff code to the
  redemption. With `cookie_secure` off (local HTTP) the cookie is
  `axiam_fed_bind`. Threat model T-495.
- **Re-authentication is forwarded to the upstream provider (#838).** A start
  request may say `reauthenticate: true` (the sign-in page does on `fresh=1`,
  `reauth=1` and step-up hops): AXIAM then sends `prompt=login`/`max_age=0`
  (OIDC; `max_age=0` only for Google and Apple), `ForceAuthn="true"` (SAML) or
  `auth_type=reauthenticate` (Facebook), and refuses an `auth_time` or
  `AuthnInstant` from before the start. A provider that asserts no instant is
  accepted on the request alone, as documented. T-493 amended.

### Fixed

- **Logout reaches the grants issued before a console refresh (#844, D-N43).**
  A console refresh (`POST /api/v1/auth/refresh`) replaces the session row
  under a new id, and a code grant names the id current at `/oauth2/authorize`,
  so since D-N39 a `POST /auth/logout` after the first refresh did not revoke
  the grants authorized before it, and an RP-initiated logout with such a
  grant's `id_token_hint` left the console (SSO) session alive (F4-R12-08).
  Every session now carries a **lineage** key, minted at sign-in and copied by
  every refresh, and refresh tokens and session participants record it. Every
  single-session logout (`/auth/logout`, the cookie-hop logout,
  `/oauth2/end_session`, SAML single logout) ends the lineage: all grants of
  the sign-in are revoked, an `id_token_hint` from before a refresh ends the
  live console session, and back-channel logout reaches every client that
  joined, each with the `sid` it was issued. The `sid` claim is unchanged and
  nothing outside the sign-in is reached. Schema v115 is additive (three
  optional `lineage_id` columns and their indexes, no backfill); a console
  session that refreshed before the upgrade keeps the 1.2.0 limit for its older
  grants. See `docs/api/logout.md`.

- Bind federated sign-in to the starting browser; forward re-authentication upstream (#837, #838)

- re-pin surreal-race-probe to SurrealDB 3.3.5; patch RUSTSEC-2026-0433

- Patch RUSTSEC-2026-0433 (pulldown-cmark 0.13.6) and yanked async-executor

- Handle ldap3_proto 0.9 LdapBindCred::Unsupported; patch RUSTSEC-2026-0433

- Redact the MFA challenge and setup tokens in Debug

- Logout revokes before it deletes, so a failed logout is retryable (F4-R12-07)

- A code replay revokes its session's refresh tokens (#842)

- An admin MFA reset revokes the user's OAuth2 refresh tokens (#841)

- Logout revokes the session's refresh tokens (#839)

- Quiet reload of a stripped re-auth hop; no-referrer on the error redirect (#836)

- server-marked re-authentication hop and hop binding (#835)

- Idp hint review findings (#833)

- Resume the login hop after SSO (#832)

- Native sign-in re-check findings (#831)

- Native sign-in hardening from the W2 F4 review (#830)

- hashed-only nonce and azp-first audience for native sign-in (#829)

- Run the post_auth gate on native sign-in (#828)

- Record a cross-client presentation of a live superseded row (#824)

- Close the W1 F4 informational findings (#823)

- Audit a failed replay revocation as revocation_failed, not refused (#822)

- Only the token's own, proven client can revoke a session by replay (#821)

### Changed

- Schema **v114** (additive, no backfill): `browser_binding_hash` on
  `federation_login_state` and `sso_handoff_code`, and
  `federation_login_state.reauthenticate_after`.
- Schema **v115** (additive, no backfill): `lineage_id` on `session`,
  `oauth2_refresh_token` and `session_client` (#844).
- OpenAPI: `reauthenticate` (optional boolean, default `false`) on
  `OidcStartRequest`, `OAuth2StartRequest` and `SamlLoginRequest`. Contract
  1.66.

- Generate the fixture password instead of a literal (CodeQL #843)

- Contract 1.66 names the C and Swift jar defects found by the rule 12b ports (#837)

- Regenerate openapi.json and management-registry.json for contract 1.66 (#838)

- Record surrealkv race-probe results for SurrealDB 3.3.5

- Bump ldap3_proto from 0.8.1 to 0.9.0

- Bump the minor-patch group with 2 updates

- Bump the base-images group in /docker with 2 updates

- Bump the minor-patch group in /frontend with 2 updates

- Stop Debug-formatting the login result in the F4-R12-07 test

- Release 1.2.0 review addendum 2 and W5 results

- Declare the 500 of /auth/logout and reset-mfa in the OpenAPI spec (D-N44)

- State the D-N39 logout limit and update logout.md (F4-R12-08, F4-R12-11)

- Record D-N43 and D-N44

- Release 1.2.0 review addendum 1 — sweeps re-check

- Declare end_session's 500 in the OpenAPI spec (D-N42)

- Record D-N40 to D-N42

- Release 1.2.0 review corrections (#840)

- Record D-N39 (logout revokes the session's refresh tokens)

- Combined F4 security review of release 1.2.0 (W5.3)

- 1.2.0 release notes, upgrade notes and comparison rows (W5.1, W5.2)

- Contract 1.65 review addendum 3 and W4 wave results

- Record D-N38 (targeted pass for the contract 1.65 leftovers)

- Contract 1.65 review addendum 2 — sweep 2 re-check

- Contract 1.65 review addendum 1 — fix-round re-check

- Contract 1.65 amendments from the W4.13 review (C165-09…13, -19; D-N36)

- Record D-N36 and D-N37 from the contract 1.65 review

- Contract 1.65 cross-SDK conformance review (W4.13)

- Record D-N32 to D-N35 from the W4 SDK ports

- Contract 1.65 — native sign-in helper, idp_hint, refresh-reuse note (W4.1)

- Record D-N30 and D-N31 at the start of W4

- W3 wave results

- F4 W3 addendum 2 — sweep 2 re-check

- Record D-N28 and D-N29 from the W3 re-check

- F4 W3 addendum 1 — sweep 1 re-check

- Record D-N25 to D-N27 from the W3 F4 review

- F4 security review of social-gap W3

- IdP hint docs, OpenAPI and threat model (G-B, W3.3)

- Record D-N22 to D-N24 from W3.1

- W2 wave results

- F4 W2 addendum 2 — sweep 2 re-check

- Record D-N20 and D-N21 from the W2 re-check

- F4 W2 addendum 1 — sweep 1 re-check

- D-N18 per-client binding is not part of 1.2.0 (#830)

- Record D-N16 to D-N19 from the W2 F4 review

- F4 security review of social-gap W2

- Native sign-in docs, OpenAPI, discovery and threat model (G-A, W2.5)

- Record D-N12 to D-N15 from W2.3

- Record D-N10 and D-N11 and correct §3.1 steps 6-7

- W1 wave results and the single-PR amendment

- F4 addendum 2 for the social-gap W1 sweep

- Bump the minor-patch group with 4 updates

- Bump react-router in /frontend in the minor-patch group

- Bump the base-images group in /docker with 4 updates

- F4 addendum for the social-gap W1 sweep

- F4 security review of social-gap W1

- re-amend T-37/T-254 for G-C and record the G-D actor rule (2.45.0)

- Record D-N8, D-N9 and the §3.4 correction from W1

- Record the maintainer's answers to D-N1 … D-N7

- Link issues #816-#819 and name the repositories each wave needs

- Assess the 2026-10-30 social-login analysis and plan G-A…G-D

- Keep the digest-pinned Docker base images current

## [1.2.0] - 2026-11-01

1.2.0 follows 1.1.3 and closes the social-login gap the 2026-10-30 analysis
named, in four items (G-A to G-D) and the review findings filed while they were
built (#816 … #819, #821 … #824, #828 … #836). It adds one grant, one
authorize parameter, one client field and three schema versions (v110 to v113,
all additive), and changes two behaviours: a replayed refresh token now revokes
its session, and logging a session out now revokes its refresh tokens. Each wave ended in a security review of its own diff, and every
finding of those reviews is fixed in its wave or recorded on its issue. The
sign-in contract moves to 1.65 and the eleven SDKs follow as minor releases.

#### Upgrading to 1.2.0 — read before you upgrade

- **A replayed refresh token now revokes the session** (`standard` clients, and
  `fapi2` clients after their grace window). To keep the 1.1.x behaviour set
  `oauth2.refresh_reuse_response` to `refuse` on the organization before or right
  after the upgrade; a tenant can only tighten it. An organization settings
  `PUT` from a pre-1.2.0 client resets `refuse` to `revoke_session`.
- **Logging a session out now revokes its refresh tokens** (`/auth/logout`,
  RP-initiated logout, SAML single logout), for every client and grant bound to
  that session. A relying party that kept refreshing after its user signed out
  now gets `invalid_grant`. No setting. It does not reach a code grant issued
  before the console session last refreshed (#844).
- **The schema moves from v109 to v113**, additive throughout; the runner applies
  it at boot. A development database that ran a pre-release v112 must drop
  `federation_id_token_replay` and the v112 stamp first.
- **Native sign-in is off until you register it**: per OIDC provider
  (`native_login`) and per client (`grant_types`).
- **1.2-line SDKs need a server of 1.2.0 or later** for the federation-config
  admin calls (`native_login` is a required response member).

The full notes are in
[`claude_dev/release-1.2.0-upgrade-notes.md`](claude_dev/release-1.2.0-upgrade-notes.md).

### Added

- Native sign-in with a provider ID token: a new grant at `POST /oauth2/token`,
  `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`, with
  `provider` (a federation provider's UUID or `provider_slug`), `id_token` and
  `nonce` (the app's raw nonce; the app gives the provider's SDK its
  SHA-256 hex, and the token's `nonce` claim must equal that hash, the case of
  its hex letters ignored — a claim equal to the raw value is refused), optional `scope` and
  `resource`. A mobile app that signed the user in with the provider's own SDK
  (Sign in with Google, Sign in with Apple, an OIDC
  provider's native SDK) exchanges the ID token for the client's ordinary
  sign-in token set: an access token naming the client and a new session, a
  refresh token under the usual rotation and client binding, and an AXIAM ID
  token carrying the request's nonce when `openid` was asked; DPoP- and
  certificate-bound clients get bound tokens. Off unless an operator enables
  `native_login` on an OIDC provider and lists the app's client IDs (a token is
  issued to its `azp` when it has one, else to its single `aud`; with a listed
  `azp`, `aud` may be the provider's web client ID, as on Android), and only
  for a client whose `grant_types` lists the grant (public clients included).
  Every refusal of the token or the configuration is one `invalid_grant`
  ("the provider ID token is not acceptable"); a scope that would need the
  user's consent is `consent_required`; a `nonce` over 512 bytes is
  `invalid_request`; every interactive-sign-in reactor gate applies
  (`login.post_auth`). Rate limited per tenant and address at
  `AXIAM__RATE_LIMIT__LOGIN_PER_MIN` (bucket `oauth2_provider_id_token`), and
  audited as `federation.native_login` (never the token or the nonce). Each
  provider ID token is accepted once in the whole deployment: a dedicated
  `federation_id_token_replay` record keyed on the issuer and the hash of the
  token's signing input (the bytes its signature covers, so an ECDSA
  signature's second encoding is the same token)
  (schema v112, additive; not tenant data, so left to the sweep by the tenant
  purge) is kept until the token's `exp` plus 120 seconds and swept by a new
  cleanup job of the same name, which appears in
  `GET /health/jobs`. The per-provider `native_login` trust block
  (`enabled`, `client_ids`, `max_token_age_secs`) is set on
  `PUT /api/v1/federation-configs/{id}` and in the admin console, which also
  lists the grant on the OAuth2 client form; the grant is listed in
  `grant_types_supported` of the OIDC discovery document. The OpenAPI spec is
  regenerated, and `docs/api/native-sign-in.md` documents the grant, with
  threat-model entries T-489 to T-492. It is not token exchange: X4 still
  refuses ID tokens. (G-A, #816, #828, #829, #830, #831)

- Provider hint and per-client default provider for browser sign-in (#817):
  `/oauth2/authorize` (and `/oauth2/par`) accept `axiam_idp_hint`, a
  federation provider's UUID, `provider_slug`, or branded kind name (`google`,
  `github`, `facebook`, `apple`, `microsoft`, case-insensitive; a slug wins
  over a kind name, and a kind two offered providers share is ignored as
  ambiguous; the generic kinds are not accepted), and an OAuth2 client may
  register `default_idp` (a provider id) on the administrator API
  (`POST`/`PUT /api/v1/oauth2-clients`, `null` clears). Both are resolved on
  the server against the tenant's effective, enabled providers — the list
  `GET /api/v1/auth/federation/providers` shows — and the sign-in page receives
  only the matched provider's id (`/login?…&idp=<uuid>`). The hint overrides
  the default; a hint that names nothing (unknown, disabled, another tenant's)
  is ignored and the response is byte-identical to one without it (apart from
  the hint's own echo inside `return_to`); a default
  whose provider was later disabled is ignored, never an error. A
  `default_idp` the tenant cannot see is refused with `400` on create and on
  update. Read on every `authn_request_params` lane and for `fapi2` clients;
  it changes nothing that is issued, and with a live session no sign-in page
  is shown. Dynamic registration and CIMD cannot set `default_idp`. The sign-in
  page starts the matched provider by itself after 1.5 seconds (3 with reduced
  motion) once the user has entered their workspace, behind a "Choose another
  way to sign in" control, and never loops (a failed provider leg links back
  without the provider id; nothing starts for an unlisted id or a provider
  already started or declined in the last ten minutes); on a re-authentication
  hop it only highlights the provider and waits for a click (#833). Which hops
  those are is decided by the server (#835): `reauth=1` (a stale session cookie,
  or an `honour`-lane interaction such as `prompt=login`, an unmet `max_age` or
  a step-up), a step-up `acr`, or the new `/login?…&fresh=1`, set on the first
  hop of an `honour`-lane request whose request in force — the pushed copy
  under PAR, the query string otherwise — says `prompt=login` or `max_age=0`,
  read with the server's own parser; the page no longer reads `prompt` or
  `max_age` out of `return_to`. A pushed hint is bounded at push time like
  the query one; the console client form
  gains a "Default identity provider" select. There is deliberately no
  `kc_idp_hint` alias. Documented in `docs/admin/oidc-authn-parameters.md`
  (with a Keycloak migration note) and `docs/admin/browser-login-hop.md`;
  threat-model entries T-493 and T-494; OpenAPI regenerated. The sign-in page
  also writes `fresh=1` in place of a `reauth=1` or step-up `acr` it removes from
  the address bar, so a reload of an interaction hop stays quiet, and the
  form-post error redirect sends `Referrer-Policy: no-referrer` (#836). Schema
  v113 (`oauth2_client.default_idp`, additive). (G-B, #817, #833, #835, #836)

- Administrator OAuth2 client writes are audited: `POST`, `PUT` and
  `DELETE /api/v1/oauth2-clients` write `oauth2.client_created`,
  `oauth2.client_updated` and `oauth2.client_deleted` rows naming the
  administrator, the tenant and the client. An update lists the *names* of the
  members it changed (`changed_fields`, against the stored row) and, when
  `default_idp` moved, its new provider id or `null`. Only successful writes are
  recorded; no row carries the client secret or its hash. Dynamic registration,
  RFC 7592 and the conversion to public keep their own rows. (#834)

- Tokens issued by token exchange (RFC 8693 same-domain delegation and
  impersonation, and X4 cross-domain exchange) now carry the RFC 9068 §2.2
  `client_id` claim, naming the client that ran the exchange. Introspection
  reports it: `POST /oauth2/introspect` now echoes `client_id` from any access
  token that carries the claim, so code, refresh, CIBA and device tokens report
  it too. gRPC `IntrospectToken` also prefers the claim. Every exchanged token
  also carries a new marker claim, `axiam_exchanged: true`, which no other
  token carries. An exchanged token is never accepted as an `actor_token`,
  including by the client it names, so the #518 rule cannot be bypassed by
  exchanging a foreign token first and then presenting the result as the
  actor. Tokens from every other grant are unchanged byte for byte. (G-D, #819)

### Changed

- A refused refresh-token replay now revokes the session the replayed token
  belongs to: on a `standard` client, and on a `fapi2` client once its 60-second
  grace window has passed, presenting an already-rotated refresh token is still
  answered `400 invalid_grant`, and now also invalidates that session (published
  to the revocation feed when it is enabled) and revokes every refresh token
  issued under it, the successor included. Other sessions of the same user are
  untouched, a `fapi2` retry inside the grace window is still accepted, and a
  token revoked by a logout of its session, by `/oauth2/revoke`, by a password
  reset or by another user-wide revocation is not a replay. The new organization/tenant setting
  `oauth2.refresh_reuse_response` defaults to `revoke_session`; setting it to
  `refuse` restores the 1.1.x behaviour (refuse, mark and audit only). The
  `oauth2.refresh_token_replayed` audit row gains a `response` key
  (`revoked_session` | `refused` | `refused_unverified_presenter` |
  `revocation_failed`), a `failed_writes` key on a failed revocation, and
  `token_client_id`. Only the replayed token's own client, passing the token's
  DPoP/mTLS sender constraint, triggers the revocation; any other presenter is
  refused the same way and revokes nothing (#821); its row says
  `refused_unverified_presenter`, or `refused` when the policy is `refuse` or the
  token names no session, since no revocation was withheld. "The session" is the browser
  sign-in, so the revocation reaches every client's refresh tokens under it, with
  no back-channel logout sent; it ends the console (SSO) session too only if that
  session has not been refreshed since the code was issued (a console refresh
  gives the session a new id, F4-R12-03). An organization
  settings `PUT` from a pre-1.2.0 client resets `refuse` to `revoke_session`.
  Schema v110, additive. (G-C, #818, #821, #822, #823)

- A single-session logout now also revokes every OAuth2 refresh token issued
  under that session, for every client and grant bound to it (authorization code
  and native sign-in alike): `POST /api/v1/auth/logout`, RP-initiated logout
  (`/oauth2/end_session` and its cookie hop) and SAML single logout. Before, the
  session's refresh tokens outlived it and kept minting access tokens naming the
  dead session. The user's other sessions keep theirs; a token revoked at logout
  is a stale credential, not a replay. A logout whose refresh-token or session
  write fails is now reported as failed (`500`, no redirect to the relying
  party) instead of as signed out. The refresh tokens are revoked before the
  session is deleted, so after any failure the session is still live and
  repeating the logout with the same credential completes it: the bearer token,
  the `id_token_hint`, or the OP-session cookie, which the failure page of the
  cookie hop and of IdP-initiated SAML logout keeps for that reason
  (F4-R12-07, D-N43). The native sign-in grant
  records its client as a session participant, so back-channel logout reaches a
  native client that registered a `backchannel_logout_uri`. **Limit, the common
  case for a browser session:** a refresh token names the session id current
  when its grant was authorized, and a console refresh (`/auth/refresh`) moves
  the session to a new id, so after one `POST /auth/logout` (and the cookie-hop
  logout) ends the console session but not the code grants issued before it.
  RP-initiated logout with the grant's own `id_token_hint` does revoke that
  grant's refresh tokens, but the console (SSO) session survives it and the next
  `/oauth2/authorize` signs the user back in. Native sign-in is unaffected (its
  session id never rotates); a session lineage key that closes this is #844.
  See `docs/api/logout.md`. (F4-R12-01, #839, D-N39; F4-R12-08)

- A replayed authorization code now also revokes every OAuth2 refresh token
  issued under the session the code was issued from (the code's own and any
  sibling grant's, for every client), beside the RFC 6749 §10.5 session
  invalidation it already did; before, those refresh tokens kept minting access
  tokens after the replay. The answer is still `400 invalid_grant`; a failed
  revocation is logged at `error` with `revocation_failed` and `failed_writes`
  and does not change it. (#842, D-N41)

- SDK contract 1.65 (`sdks/CONTRACT.md`, `sdks/openapi.json`,
  `sdks/management-registry.json` re-vendored): §37 specifies the native sign-in
  helper (`login_with_provider_id_token`, with the SHA-256 nonce rule), `idp_hint` on
  the begin and PAR helpers (a hint on the begin URL is carried into the pushed
  request), the refresh-reuse note in §9, and that no redirect is followed on an
  `/oauth2/*` POST. The eleven SDKs ship it as minor releases; source-breaking
  changes are listed in each SDK's CHANGELOG, and the C SDK moves to SOVERSION 3
  and the C++ SDK to SOVERSION 5. (G-A, G-B, #816, #817, #836)

### Fixed

- A provider sign-in started from the login hop — automatically or with a
  provider button — now returns to the relying party's authorization request when
  it completes (OIDC, OAuth2, SAML and Apple alike) instead of ending on the
  console dashboard, and a failed provider leg's "Back to sign in" keeps the
  request's `return_to` but not the provider id. That hop is resumed only by the
  callback of the sign-in that stored it: the tab keeps the start's `state`
  (SAML: `relay_state`), the SAML and Apple handoff redirects (and Apple's
  form-post error redirect) now also carry the spent value as `state`, and a
  callback without it or with another value lands on the dashboard. (#832, #835)

- An administrator's MFA reset (`POST /api/v1/users/{id}/reset-mfa`) now also
  revokes the user's OAuth2 refresh tokens, as a password reset does. It ended
  the user's sessions and evicted their factors, but a refresh token issued
  before the reset kept minting access tokens. A failed revocation fails the
  reset (`500`); every step is idempotent, so it can be retried. (#841, D-N40)

### Security

- The threat model is 2.45.0 with 494 threats: T-489 to T-492 (native sign-in:
  audience, replay, stale or nonce-less tokens, the per-provider switch) and T-493, T-494
  (provider hint, `default_idp`) are new, and T-37, T-249, T-250, T-254 and T-471 are amended. T-254's
  "detectable and invalidates the family" is true again for the first time since
  1.0.0-beta13 on the `standard` lane; the in-window `fapi2` residual stays
  recorded. Residuals recorded rather than closed: the native-sign-in trust is per
  tenant, not per client (T-489), and the first-sign-in account-existence signal
  is shared with browser login (T-491). (#816, #817, #818, #819)

## [1.1.3] - 2026-10-29

### Changed

- Cargo update b3-mesh-delegation-grpc example lockfile

- Run frontend and website checks on the newest Node line (26)

- Update b5/b7 example deps, TypeScript 6 -> 7

- Npm update website lockfile

- Npm update frontend lockfile

- Cargo update backend lockfile

- Bump the minor-patch group with 2 updates

- Bump docker/login-action from 4.6.0 to 4.7.0

- Bump the minor-patch group in /frontend with 7 updates

- Bump github/codeql-action/upload-sarif

- Bump the npm_and_yarn group across 2 directories with 2 updates

## [1.1.2] - Unreleased

1.1.2 follows 1.1.1 and closes the seventy-nine issues the 1.1.1 reviews, the
maintainer's contract answers, the 1.1.2 wave reviews and the combined review
filed (#720 … #741, #746, #747, #750 … #758, #760, #764 … #792 and #794 … #809)
with nine waves: the erasure path,
PKI and Vault (W1); rate limiting, audit attribution and the boot (W2); the
schema runner, OAuth2 clients and the spec (W3); network policy (W4); the
FreeRADIUS recipe (W5); CI and tooling (W6); SDK contract 1.64 (W7); release
readiness (W8); the sweep (W9). It adds no route and no migration (the schema
stays at v109). Each wave ended in a security review of its own diff, and every
Low and Informational finding of those reviews was fixed in its wave. Every
closed issue has one entry below, ending in its number. Issues #513
(OpenID Basic OP and FAPI 2.0 certification submissions) and #561 (benchmark
run 6) stay open: both wait on the maintainer's runs and submissions.

#### Upgrading to 1.1.2 — read before you upgrade

- **There is no migration, and the "roll replicas one at a time" note of 1.1.1 is
  withdrawn.** The runner now takes a real lease: the row `_migration_lock:startup`
  holds a `holder` and an `expires` on the datastore's clock (five minutes,
  refreshed every minute while it migrates). A replica that finds a live lease
  waits and logs `Another instance holds the migration lease; waiting for it`;
  the lease's holder deletes only its own row, and a migration another replica
  recorded first is read as "applied by another instance" and the boot
  continues. A rolling update or a scale-out from zero needs no special
  ordering. The lease's two fields are part of the setup DDL
  (`MIGRATION_TABLE_DDL`, `IF NOT EXISTS`), so no v110 was taken. **Give a
  starting replica time to wait:** the HTTP listener, and `/health` with it,
  is bound after the migrations, so a replica waiting for the lease answers no
  probe. The shipped `k8s/server/deployment.yml` gains a `startupProbe` on
  `/health` (10 s period, 60 failures); an orchestrator of your own needs the
  same allowance, or its liveness probe kills the waiting replica. A 1.1.1
  replica still running during the roll ignores the lease; that costs nothing
  from 1.1.1 to 1.1.2, which adds no migration (#755, #770, #769, #773).
- **The runner refuses an out-of-order application of a non-additive
  migration.** A migration missing below the newest one recorded (a datastore
  that ran a branch build) is still applied late with a `WARN`, but only if
  every statement is a `DEFINE … IF NOT EXISTS`; otherwise the replica stops
  with a boot error naming the version (`Migration vN '…' is not recorded but
  vM is, and vN is not additive …`) and has changed nothing. A released build
  never leaves such a gap. The procedure is in the deployment guide,
  "Recovering from a refused migration gap" (#729, #771).
- **`AXIAM__RATE_LIMIT__TRUSTED_PROXIES=none`** (case-insensitive, the whole
  value) now means "no proxy sits in front": no peer's `X-Forwarded-For` is
  read, every request is keyed on its peer on both listeners, and the boot logs
  no `WARN`. `none` beside other entries stops the boot. An empty value keeps
  its 1.1.1 meaning (every peer's header is read) and logs one `WARN` when
  either the REST or the gRPC listener has native TLS on. A value that is not
  valid UTF-8 stops the boot instead of being read as empty (#758, #731, #732,
  #790).
- **Audit rows' `ip_address` is now derived by the limiters' rule.** The
  request row's `ip_address`, the `ip_address` of the handlers' own rows and
  the `http.client_ip` log field are the transport peer unless it is listed in
  `TRUSTED_PROXIES`, then the rightmost untrusted hop; they no longer follow
  the leftmost `X-Forwarded-For` entry. The request row gains
  `metadata.forwarded_for_claimed`, the leftmost entry as the caller wrote it,
  when it differs. A query or an alert that read `ip_address` as the claimed
  address must read `forwarded_for_claimed` (#752).
- **AMQP-ingested audit rows carry `metadata.ingested_via = "amqp"`,** set by the
  server after the message's metadata is merged, so a producer's own
  `ingested_via` is overwritten; the server's own rows carry none. The console
  shows it and the export carries it. **Rows ingested before 1.1.2 carry
  none**, so the absence of the key does not prove a server wrote an older row
  (#741, #789).
- **An erased user's refresh-token rows are deleted at erasure,** after their
  revocation and in the same unit, and the cleanup task's `oauth2_refresh_token`
  job deletes every row expired more than seven days ago, revoked or not, at
  most 5 000 per tick. The first run after the upgrade works through the backlog
  over as many ticks as it needs. The replay record of a rotated token
  (`oauth2.refresh_token_replayed`, T-254) lasts as long as its row (#753,
  #781, #783).
- **Two new `422` codes on the admin client `PUT`.** On a client whose
  `managed_by` is `dcr` or `cimd`, `422 resource_exceeds_registration_policy`
  refuses an `allowed_resources` entry outside the tenant's
  `external_client_allowed_resources`, and `422
  redirect_exceeds_registration_policy` refuses a redirect host outside the
  registration policy (DCR's `dcr_allowed_redirect_hosts`, CIMD's own policy).
  A value the row already holds still saves. A console or script that widened
  such a client must narrow its request. **The same `422
  redirect_exceeds_registration_policy` now also refuses a new
  `post_logout_redirect_uris` or `backchannel_logout_uri`** on such a client when
  its host fails the row's redirect-host predicate; the message names the member,
  values the row already holds are exempt, `backchannel_logout_uri: ""` (a clear)
  is accepted, and an administrator-managed client is not bounded (#746, #768,
  #800).
- **A role delete that releases a `network:` grant writes one
  `network_role.deleted` audit row,** with the role's id and name and its
  `network:` permissions (action, effect) as the gate read them. Delete a role
  with no `network:` grant and no row is written. An alert on
  `network_role.*` should include it (#727).
- **Every `X-Forwarded-For` field line is read, joined in the order received.**
  Before 1.1.2 the rate limiters and the audit rows read the first line only. A
  request that carries the header twice, as HAProxy's `option forwardfor` makes it
  when it adds its own line, is now one list (RFC 9110 §5.3), and the rule selects
  from the proxy's line, not the client's. A request with any line that is not
  visible ASCII has no header at all and is keyed on its peer. Behind such a
  proxy, a client's rate-limit bucket and the audit row's `ip_address` now come
  from the proxy's line, not from a value the client wrote (#796).
- **SCIM refuses a request that carries both the `axiam_access` cookie and a
  provisioning token.** It answers `401` as ambiguous, before the token is
  resolved. An identity provider sends the token alone and is unaffected; a
  script that kept a console session cookie beside the token must drop the cookie.
  The `Bearer` scheme is matched in any letter case, and a refused token is
  recorded `authenticated: false` in the request row (#801).
- **During a mixed 1.1.1/1.1.2 roll one account erasure can still run twice.** A
  1.1.1 replica ignores 1.1.2's exclusive claim, so the result is one erasure
  record and a doubled SSF `account_purged` notification, bounded by the rollout
  window; once every replica runs 1.1.2 the claim is exclusive (#806).
- **Upgrading from 1.1.0 directly.** 1.1.1 renamed the FreeRADIUS recipe's
  profiles (D3 is now **Static**, D4 is now **Live**), and the rename moved
  files and variable names. An operator who goes from 1.1.0 straight to 1.1.2
  replaces the recipe as one set:

  | 1.1.0 | 1.1.1 and later |
  |---|---|
  | `docker/docker-compose.radius-d4.yml` | `docker/docker-compose.radius-live.yml` |
  | `docker/radius/raddb/d4/` | `docker/radius/raddb/live/` |
  | `raddb/d4/axiam-d4.sh` | `raddb/live/axiam-live.sh` |
  | the modules file `raddb/d4/axiam_d4` | the modules file `raddb/live/axiam_live` |
  | `AXIAM_D4_URL`, `AXIAM_D4_SITE` | `AXIAM_LIVE_URL`, `AXIAM_LIVE_SITE` |
  | `/var/run/axiam-d4` | `/var/run/axiam-live` |
  | `$-INCLUDE /etc/freeradius/axiam-d4/verify.conf` in `raddb/eap` | `$-INCLUDE /etc/freeradius/axiam-live/verify.conf` |

  **The rename fails closed:** a mixed set (an `eap` file from one release beside
  a `raddb/live/` set from another, or an unrenamed `AXIAM_D4_URL`) makes
  FreeRADIUS reject every device and never admit one on a stale file. That is an
  outage, not an exposure. Replace the whole `docker/radius/raddb/` set and the
  compose override together, rename the two variables, mount
  `/var/run/axiam-live` where `/var/run/axiam-d4` was, and restart FreeRADIUS. A
  deployment that runs only the Static profile needs no change beyond taking
  the new `raddb` set whole. Also: `docker/radius/fetch-crl.sh` exits **3** when
  the installed list has less than a quarter of its lifetime left or has expired
  and, since 1.1.2, when it finds the lock held; alert on any non-zero exit. The
  Live compose override now starts FreeRADIUS as `freeradius -f -xx -l stdout`
  (it was `-X`, which serves one request at a time) (#725, #721, #765).

### Security

- **A junk `Authorization` header no longer detaches a cookie request from its
  user in the request row.** One carrier rule (the `axiam_access` cookie first,
  then `Authorization`) serves the audit middleware and the extractor (#751).
- **The principal rate-limit key trusts only a token the session extractor
  admits,** and the shared counter refunds its charge on `401` and `403` (#754).
  **A revoked session's token no longer spends its user's allowance** on the
  in-process governor; the limiter asks the session validator before charging
  (#786).
- **The request row's `authenticated` flag follows the extractor's verdict,** for
  every extractor; a token the extractor refused is recorded `authenticated:
  false` with the outcome (#787).
- **A GDPR erasure is claimed exclusively, with a lease,** so two replicas no
  longer run one erasure at once (#738). **An erasure cut between its
  anonymization and its record is recovered with its proof and the second
  certificate revocation** (#737). **A unit stalled past its lease no longer
  scrubs or re-anonymizes the erased account** (#784), and **a stalled unit's
  role pass no longer writes a second `network_role.unassigned` row** (#792).
- **The erasure pseudonymizes `grantee.id` in `network_role.*` rows** and writes
  one `network_role.unassigned` row per assignment it removes (#758).
- **The Vault-reason sanitiser masks a token that follows an escape sequence**
  (`\n`, `\t`, `\r`, `\"`, `\uXXXX`, `%XX`) (#740).
- **A cleared network write's success row survives a client that goes away:** the
  write and its append run as one spawned task the handler awaits (#726). **A
  revocation's decision-cache flush and stale-claim row no longer ride the
  handler's future** (#775), **an orderly stop waits for a cleared write's
  spawned task** (#776), and **the decision cache refuses an insert computed
  before a revocation's flush** (a per-stripe invalidation generation) (#791).
- **Deleting a role that carries a `network:` deny leaves a row** (see the
  upgrade note) (#727).
- **The boot reconcile skips the network half for a tenant whose kind it
  failed to read,** with one `warn`, instead of revoking from it (#728); **the
  organization-level actions are skipped for that tenant too** (#777).
- **The Live recipe's token cache can no longer be re-poisoned by a refused
  token** (`Cache-Read-Only := yes` beside `Cache-TTL := 0`; the retry stores
  with a negative TTL) (#720), **and its read no longer inserts the `-`
  sentinel** (#764).
- **The erasure and audit minimisation cover the request row's claimed
  address.** `metadata.forwarded_for_claimed` is cleared by the Art. 17 scrub and
  truncated like `ip_address` when minimisation is on (#794).
- **Every `X-Forwarded-For` field line is read.** Repeated lines are one list
  (RFC 9110), so a listed proxy that adds its own line rather than appending
  (HAProxy's `option forwardfor`) no longer lets a client's forged first line
  choose its rate-limit bucket or the audit row's address, on REST and gRPC
  (#796).
- **A decision-cache flush of an organization tenant reaches its
  organization-level principals' cached decisions in every member tenant,** and
  refuses an evaluation in flight against any tenant, so a grant revoked from an
  organization admin is no longer served from the cache until the TTL (#797).
- **SCIM `/Groups` flushes the decision cache.** A member added or removed by
  create, `PUT` or `PATCH` has its cached decisions dropped, and a group delete
  flushes the tenant, as the native group routes do (#798).
- **SCIM's provisioning token follows the carrier rule.** A request that carries
  both the `axiam_access` cookie and a provisioning token is refused `401` as
  ambiguous, a refused token is recorded `authenticated: false` in the request
  row, and the `Bearer` scheme is matched in any case (#801).
- **An erasure leaves no grantee id in `network_role.*_refused` rows** (`after.user`
  of an assignment's, `before.user` of an unassignment's), **and its role pass
  flushes the erased account's cached decisions,** locally and by broadcast
  (#802).
- **Dependency refresh behind the release gate:** tokio 1.54.0 → 1.54.1
  (RUSTSEC-2026-0384, a race in `tokio::time::Interval`; 1.54.0 is also yanked)
  and ctutils 0.4.3 → 0.4.4 (RUSTSEC-2026-0385, non-constant-time mask generation
  and `u128` comparisons, pulled in by `aes-gcm`, `digest` and `phc`). Lockfile
  only. The PKI tests that wrapped CA keys under an all-zero constant now use a
  per-process random key, and the assertion messages the waves added print
  labels, not bodies or errors (see Tests and CI).
- **The Sign in with Apple client secret is signed by `ring`, and RUSTSEC-2026-0387
  is ignored on the strength of that change.** The advisory (crypto-bigint <0.7.6,
  timing variability in subtraction, division, zero counting and Montgomery
  multiplication) has no fix AXIAM can take: crypto-bigint 0.5.5 is held by
  `elliptic-curve` 0.13 and `cx448` 0.1.1, under `pgp` 0.21.0 and `jsonwebtoken` 11,
  both newest. Its one secret-key use in AXIAM was the ES256 client secret minted
  with the tenant's `.p8` key on every Apple OIDC callback, which an
  unauthenticated caller can start; `jsonwebtoken`'s `rust_crypto` signer ran that
  on `p256` 0.13. The JWS is now assembled in `axiam-federation` and signed by
  `ring`, already the TLS provider, so no crate enters the graph. The `.p8` must be
  PKCS#8 (`PRIVATE KEY`), which is what Apple issues; a SEC1 `EC PRIVATE KEY` that
  `jsonwebtoken` also took is now refused with a message saying so. Every other
  use is public-key only: AXIAM generates no Ed448, X448 or EC OpenPGP key and
  imports none, verifies ES256/ES384 without signing, and runs OPAQUE on
  Ristretto255. The reachability note is in `deny.toml`.
- **The example apps' lockfiles take body-parser 2.4.0 and zod 4.6.7.**
  The Trivy filesystem gate (HIGH, fixed upstream) flagged body-parser 2.3.0
  (CVE-2026-111181, denial of service through unhandled decompression) in
  `examples/b5-rp-logout-app` and `examples/b7-mcp-server`, and zod 4.6.5
  (CVE-2023-54404, unbounded array validation) in the latter. Both stay inside
  the ranges `express` and the example declare, so `package.json` is unchanged;
  qs moves to 6.16.1 with body-parser.

### Changed

- **The migration lease and the non-additive refusal** (see the upgrade notes)
  (#755, #729).
- **`TRUSTED_PROXIES=none`, rule-derived audit IPs and the AMQP provenance mark**
  (see the upgrade notes) (#758, #752, #741).
- **The two `422` codes on the admin client `PUT`** (see the upgrade notes)
  (#746). **A CIMD client's redirects are bounded by the CIMD policy, not the DCR
  host list** (#768).
- **SDK contract 1.64** (§34.8): the recovered `gdpr.user_pseudonymized` row may
  carry `certificates_revoked: null` with `recovered: true`; a `429
  rate_limit_exceeded` on a device poll is not terminal (the loop waits
  `Retry-After`, counts it as one interval and polls again), and a `5xx` is
  not terminal either; C163-10's wording is relaxed (the refusal names the member
  and the value where the SDK keeps it); `ingested_via` joins §8;
  `network_role.deleted` joins §8's informative list; the two `422` codes join
  §27.4 rule 7; `/uma2/perm` mints a ticket only for a set the PAT's own client
  registered (§20 rule 9). It adds no operation. **All eleven SDKs re-sync and port
  the device-poll rule in one round** (`ilpanich/axiam-typescript-sdk#150`,
  `axiam-rust-sdk#138`, `axiam-python-sdk#103`, `axiam-c-sdk#77`,
  `axiam-cplusplus-sdk#80`, `axiam-csharp-sdk#111`, `axiam-go-sdk#103`,
  `axiam-java-sdk#121`, `axiam-kotlin-sdk#80`, `axiam-php-sdk#87`,
  `axiam-swift-sdk#78`, closing their issues `…#148`, `rust#137`, `python#102`,
  `c#76`, `cplusplus#78`, `csharp#110`, `go#102`, `java#120`, `kotlin#79`,
  `php#86`, `swift#77`) (#750, #760).
- **The spec declares four refusals it already returned:** `422
  reserved_metadata_key`, `409 already_exists`, `503 service_unavailable` and
  `409 conflict` / `stale_version`; a unit test lists the operations that must
  declare each (#756), **and the password-hash gate's `503` on password change and
  reset confirm** (#772).
- **The Live compose override starts FreeRADIUS threaded** (`-f -xx -l stdout`)
  (#765).
- **The administrator `PUT /oauth2-clients/{id}` bounds a DCR or CIMD client's
  `post_logout_redirect_uris` and `backchannel_logout_uri`** with the same host
  predicate as its `redirect_uris` (see the upgrade notes) (#800).
- **The OpenAPI spec declares `401`, `429` and `500` on `POST /oauth2/token`,
  `429` on `POST /uma2/perm`, and `429` on login, password change and reset
  confirmation.** The server already answered them; the spec, its digest and the
  management registry change, and a client generator's output grows these
  responses (#803).

### Fixed

- **The CRL cache serves its own list while the datastore clock leads the
  replica:** `current()` follows the clock instead of refusing a list dated ahead
  of it (#736).
- **The refresh-token sweep is bounded** (5 000 rows per tick, no unbounded
  `DELETE` over full scans) (#781), **and the two new `audit_log` reads on the
  erasure path no longer scan the tenant's trail** (#782).
- **The network-gate enumeration test is green again** after the erasure's
  unassignment moved out of the pinned unit (#780).
- **`fetch-crl.sh` run with the lock held still runs the age check** and exits 3
  near expiry (#721).
- **The gRPC listener's native TLS is counted in the empty-`TRUSTED_PROXIES`
  `WARN`** (#731). **A segment named after a uniqueness index is a
  `duplicate_name`,** not a `duplicate_vlan` or `stale_version` (#778).
- **`certificate_binding.bound` records the nodes the gate checked** and, since
  the route refuses a bound certificate, no `before`; **the assignment row's
  `node` is the gate's node** (`/network`'s id for a tenant-wide assignment)
  (#730). **The success row's `before` is dropped** and the stale text around it
  corrected (#779).
- **The k8s liveness probe no longer kills a replica waiting on the migration
  lease** (#770).
- **The migration runner's additive-change scanner skips trailing `--`, `//`, `#`
  and `/* */` comments and honours backslash escapes inside string literals,** so
  a comment containing an apostrophe can no longer hide a non-additive statement
  from the out-of-order guard (#799).
- **The migration-lease comment no longer quotes the server's text,** which the
  conflict-marker check read as a second classifier of unique violations (#795).
- **The additive-migration scanner fails closed on what it cannot read:** a
  `⟨…⟩` identifier, a bare `/` (a regex literal), an ASCII `<` that is not a type
  argument or cast, an unterminated comment, a scan that ends inside a quote or
  at bracket depth other than zero each make the migration non-additive (#807).
- **An erasure reads the tenant's audit trail once, not three times, to clear the
  `network_role.*` grantees:** one `SELECT` over the four actions and one
  `UPDATE` replace three passes, with the same rows cleared (#808).

### Documentation

- **Threat model:** the entries the waves amended are reconciled by W8.3 (T-102,
  T-118, T-187, T-212, T-233, T-336, T-424, T-428, T-444, T-447, T-457, T-462,
  T-470, T-472, T-474, T-477, T-483, T-484, T-486 and SEC-087). The model is
  2.44.0: 488 threats, 457 mitigated, 21 open, 10 not applicable; no status
  changed.
- **T-212 and T-428 no longer name the removed public-client bucket** (#734).
- **T-254 states the replay-record bound after #753:** the record stops a week after the row's expiry (#783).
- **T-462 is amended for exit 3 and `Cache-Control: no-cache`,** and the
  fail-closed rename note is written (see the upgrade notes) (#725).
- **The FreeRADIUS recipe's text agrees with its code:** the 401 retry's comment
  and tests say what they show (#722); the lock-held alert, T-486's wording and
  the upgrade note's module name (#766); rename leftovers and the history
  note (#724).
- **Text behind the code after W1:** the `cleanup.rs` comments, T-472 and the
  dead-letter join-error line already read as the issue words them; verified and
  closed (#739).
- **Text and hygiene after W3:** the schema-doc sentence, the `oauth2_clients.rs`
  comment, the device-flow guide, T-447, T-424's clustered-skew sentence (#747).
- **Text and hygiene after the 1.1.1 merges:** `TRUSTED_PROXIES` "honour nobody",
  the `authenticated` flag, the action-grammar pin, the erasure-row items, the
  gRPC sweep pin, the `D3`/`D4` current-text sites, the `bench-quick` and
  `apiIndex.ts` guards, and the v109 development-datastore note (#758).
- **Text and hygiene after W3's sweep:** the lease clock on a cluster, the
  `EXPLAIN` pin and the 1.1.1 replica during the roll (#773).
- **Text and hygiene after W1:** the recovery does not re-run step (a),
  `delete_expired`'s count, the race tests (#785).
- **Hygiene after W5:** the schema test message, the `mkdir` lock-held case, a
  long header line (#767).
- **The `D4` comments in the network model and its test are corrected** and the
  commit-history note added to `docker/radius/README.md` (#724).
- **The Live recipe's text agrees with its code:** the lock-held alert, T-486's
  wording and the upgrade note's module name (#766); the 401 retry's comment and
  the e2e's assertions say what they show (#722).
- **The deployment guide has a section on schema migrations at startup** and a
  procedure for a refused gap (#771).
- **Text and hygiene after the 1.1.2 merges:** the peer-only rows of the
  `TRUSTED_PROXIES` guide, T-484's AMQP sentence, the GDPR D-04 sentence dated,
  T-444's order, the plan's merge notes, `bench-quick`, the v109 note's place, the
  `-xx` log note and the mixed-version erasure line (#806).

### Tests and CI

- **A behavioural test of the audit wrap on the federation routes,** and a gRPC
  sweep test (#733). **The bucket-name scan reads `increment_by` keys** (#735).
  **The action-grammar pin sees `pub(crate)` and `&'static str` constants** (#788).
- **The e2e filter covers the listener and the `cnf` check** (#723); **the Live
  e2e runs its rotation step concurrently** (#765); **`check-token-cache.py` sees
  the action-block and optional call forms** (#774).
- **Test messages no longer interpolate a token, a body or an error,** and the
  PKI tests use a per-process random key (#757).
- **`bench-quick` validates `quickvus`;** `apiIndex.ts` is regenerated and
  diffed by CI (#758).
- **The migration lease's refresh and own-row release are tested** with four
  mutations caught (#769). **The v109 `EXPLAIN` pin** (#747).
- **A GDPR recovery concurrency test** (#758).
- **The gRPC key extractor's address rule and a `TRUSTED_PROXIES=none` test on
  the gRPC listener** (#790).
- **The RADIUS e2e workflow's path filter includes the access-token carrier rule
  and the decision's client-address and limiter files** (#804).
- **The assertion messages the waves added print labels, not bodies, errors or
  FreeRADIUS logs;** the e2e's log readers redact the token after `Bearer` and
  `access_token`, its redaction test builds its fake token at run time, and the
  ten remaining PKI tests use a per-process random CA wrapping key (#805).
- **The RADIUS e2e's log readers also redact a bare token:** every run that starts
  with `eyJ` goes, which covers the `-->` and `Tmp-String-2 :=` lines FreeRADIUS
  prints without a `Bearer` or `access_token` marker (#809).

### Still open

- **#513** (certification submissions) and **#561** (benchmark run 6) are the
  maintainer's: fresh conformance runs, the submissions, the run on the
  benchmark host. They carry the `1.1.x` milestone and are not closed by 1.1.2.

## [1.1.1] - 2026-10-20

1.1.1 follows 1.1.0 and closes the fifty-four issues its reviews filed (#664 …
#699, #702 … #715, #717, #718, #745 and #749) with eight waves: PKI, Vault and the cleanup
path (W1); rate limiting, audit attribution and SAML (W2); OAuth2, CIBA, the
device grant and UMA (W3); network policy and the schema runner (W4); the
FreeRADIUS recipe (W5); CI and tooling (W6); SDK contract 1.63 (W7); release
readiness (W8). Each wave ended in a security review of its own diff and the
whole branch in a last one: no Critical, High or Medium finding is open (two
Medium findings, R111W1-01 and R111W4-01, were found in the release's own diff
and fixed in their wave). It carries SDK contract 1.63 and threat model 2.43.0
(488 threats: 457 Mitigated, 21 Open, 10 Not applicable). Every closed issue
has one entry below, ending in its number.

#### Upgrading to 1.1.1 — read before you upgrade

- **The schema moves from v107 to v109.** Both migrations are additive and
  neither backfills. **v108** adds `user.erasure_audit_pending` (with its index)
  and the table `tenant_purge_pending` (#689); **v109** adds the
  `rate_limit_bucket` sweep index (#676) and `oauth2_refresh_token.dpop_jkt`
  (#681). **Roll replicas one at a time:** the migration lock is not checked, so
  two simultaneous first boots may fail one of them, which recovers on restart
  (#755). The runner now applies every listed migration that is not recorded, in
  order: a datastore that recorded a higher version without a lower one has the
  lower one applied, with a `WARN` (#704).
- **Set `AXIAM__RATE_LIMIT__TRUSTED_PROXIES`** (a comma-separated CIDR list) on
  every deployment that has a proxy in front of AXIAM, and on every deployment
  with native TLS. `X-Forwarded-For` is now read only from a peer on the list,
  by the REST and the gRPC limiters alike. An empty list keeps the 1.1.0
  behaviour, with one boot `WARN` when native TLS is on; a value that does not
  parse stops the boot. Kubernetes: the ingress pod CIDR; Compose: the Caddy
  network (#686, #711).
- **The public-client `/oauth2/token` bucket is gone.** A flood that sends no
  credentials now meets `429 rate_limit_exceeded` with `Retry-After`, no longer
  `429 slow_down` (the device grant's `400` keeps `slow_down`). A client that
  keyed its back-off on `slow_down` should key it on the status (#685).
- **The organization scope's `super-admin` loses the six network permissions at
  the first boot of 1.1.1**, one `network_role.permission_revoked_by_reconcile`
  audit row each. Network administration belongs to an ordinary tenant's
  `super-admin` (T-483 is Mitigated). A deployment that relied on the
  organization scope's role for it assigns the role in a tenant first (#702);
  an organization principal still can, for a user of that tenant — the
  bootstrap of its first administrator stays open (see below).
- **A device-only client registered without `token_endpoint_auth_method`** (the
  1.0.x quickstart's shape) is refused `401 invalid_client` at both device
  endpoints since 1.1.0 unless its device sends the secret. If its devices hold
  none, `PUT /api/v1/oauth2-clients/{id}` with
  `{"token_endpoint_auth_method": "none"}` now makes it public. It is admitted
  only when the client's `grant_types` are the device grant and `refresh_token`
  alone, clears the stored secret in the same write and writes one
  `oauth2.client_converted_to_public` audit row; the devices keep their
  `client_id`. Any other change between public and confidential is still refused
  with `400`, and the console still refuses it, so use the API. **The
  conversion revokes the client's refresh tokens and deletes its device grants,**
  so after converting **each device runs the device flow once** (its old
  refresh token is `invalid_grant`); the audit row counts what was revoked
  (#749). The boot warning stops counting a converted client (#675).
- **Public clients with `dpop_bound_access_tokens` lose their outstanding
  refresh tokens at the upgrade.** Their refresh tokens are now bound to the
  DPoP key; a token issued before 1.1.1, or while the client was confidential,
  is `invalid_grant` once and the device signs in again (binding on first use
  would bind a stolen token to its thief). Device-grant tokens now carry
  `client_id` and get `403 authorization_denied` at `/api/v1/device/verify` and
  `/decide`; the message of that body changed, the error did not (#681).
- **Resources created through `/api/v1/resources`, or before UMA provenance, are
  no longer reachable through `/uma2/rreg`:** a resource server reads, updates
  and deletes only the sets it registered, and answers `404` for the rest (#705).
- **A resource server can request permission tickets only for resource sets it
  registered through `/uma2/rreg`.** Resources created through
  `/api/v1/resources` (and sets registered before UMA provenance) are no longer
  ticketable: `/uma2/perm` answers them `400` exactly as an unknown id.
  Register them through the Protection API (#745).
- **A stalled Vault now fails the boot after about ten seconds** (ten-second
  request, five-second connect timeout on the startup and private-CA clients)
  (#667). **AMQP producers** whose audit `action` is outside printable ASCII with
  at most one inner space have their messages dead-lettered, with no broker
  error (#682). **A stored tenant `metadata.orphan_purge`** is kept and ignored;
  writing the key is refused `422 reserved_metadata_key` (#664).
- **FreeRADIUS recipe: the profiles are Static (was D3) and Live (was D4).**
  `docker-compose.radius-d4.yml` → `docker-compose.radius-live.yml`,
  `raddb/d4/` → `raddb/live/`, `axiam-d4.sh` → `axiam-live.sh`, the module
  `axiam_d4` → `axiam_live`, `AXIAM_D4_URL` / `AXIAM_D4_SITE` →
  `AXIAM_LIVE_URL` / `AXIAM_LIVE_SITE`, `/var/run/axiam-d4` →
  `/var/run/axiam-live`. Mixing a 1.1.0 `raddb` set with 1.1.1 files, or keeping
  `AXIAM_D4_URL`, rejects every device (it fails closed). Replace the whole set.
- **`fetch-crl.sh` has a new exit status, 3:** the installed list has less than a
  quarter of its lifetime left, or has expired. **Alert on any non-zero exit,**
  not only on 1 or on the file's age (#695).

### Security

- **Public DPoP-bound clients' refresh tokens are bound to the DPoP key, and a
  device-grant token cannot reach the console's device routes.** See the upgrade
  note above (#681).
- **`X-Forwarded-For` is honoured only from a trusted proxy,** in every
  per-address limiter of the REST and the gRPC listener; without a proxy a
  caller can no longer choose its own bucket (#711, #686, one change).
- **The organization scope's `super-admin` no longer holds the network
  permissions** — and an organization principal still gives a tenant's own
  `super-admin`, tenant-wide, to a user of that tenant, the bootstrap of its
  first administrator, under the network gate's one named exemption
  (`organization-bootstrap`, recorded in the assignment's audit row) (#702); **cleared network-sensitive writes leave their own audit
  rows** — `network_role.assigned`, `.unassigned`, `.granted`, `.revoked` and
  `certificate_binding.bound` (a role delete has none) (#703); **a UMA resource
  server cannot change a set it did not register** (#705), **nor request a
  permission ticket for one, nor for a resource made through
  `/api/v1/resources`;** the refusal is the body an unknown id gets, so the
  permission endpoint no longer tells which ids exist or what they declare
  (#745); **the RADIUS decision
  route verifies the caller's own certificate as a decoy** when no row of the
  caller's tenant resolves, so the cheaper paths no longer tell tenants apart
  beyond those the code lists (#706).
- **Requests under the DPoP scheme are attributed in the audit log** and, on the
  five authenticated federation routes, rate-limited on (address, principal)
  (#670). **Authenticated waiters on the shared crypto semaphore give up after
  `hash_acquire_timeout_secs`:** PKI routes answer `503`, the SLO hop is
  partial, assertion signing answers a `503` retry page (#671).
- **Converting a device client to public revokes what it was issued while
  confidential:** its refresh tokens, which redeemed only with the secret, would
  otherwise have redeemed on `client_id` alone, and its device grants are
  deleted. The revocation runs before the conversion's write, whose failure
  refuses the request with nothing converted, and once more after it; the
  `oauth2.client_converted_to_public` row carries `refresh_tokens_revoked`,
  `device_grants_deleted` and `revocation_complete` (#749).
- **Every client-credential refusal costs one secret verify;** the residual is an
  assertion presented for an unknown client (T-289) (#679). **The admin `PUT` on
  a dynamically registered or CIMD client refuses a grant that self-registration
  would refuse** with `422 grant_exceeds_registration_policy` (#680).
  **`/oauth2/device_authorization` takes `client_id` from the Basic header or the
  assertion;** an unreadable body is a JSON `invalid_request` (#683).
- **AMQP audit ingestion refuses an `action` outside printable ASCII with at most
  one inner space,** which closes the lookalikes of the reserved actions (#682).
- **The tenant metadata key `orphan_purge` is reserved,** and the orphan-purge
  claim row is recognised by its nil organization id and its `orphan-purge-<id>`
  slug, not by a key an administrator can write (#664). **The Vault-reason
  sanitiser masks a token at any position in a word** (`token=hvs.…`,
  JSON-quoted, quoted with a trailing `.`) and no longer masks host names that
  start with `s.` or `b.` (#665).
- **An Art. 17 purge revokes the bound certificates a second time, after the
  anonymization** (T-336) (#668). **A repeated issuer and serial answers `409
  already_exists`, not `500`** (#669).
- **`CrlService::current_at` signs at a past instant it is given,** and a cached
  list of a later epoch is not served for it; a `vault_pki` subject too long for
  the default intermediate name is refused `400` before Vault is called (#666).
  **The startup and private-CA Vault clients time out** (#667).
- **A GDPR erasure or a tenant purge cut past its point of no return is recorded
  by the next start, exactly once** (v108). A recovered
  `gdpr.user_pseudonymized` row carries `recovered: true` and
  `certificates_revoked: null`. The owed-erasure claim reads the pending requests
  once per sweep, not once per user row (R111W1-01, Medium, found in the wave and
  fixed there: 112.8 s at 20 000 users before) (#689).
- **An orphaned tenant-id purge holds its claim from its marker and writes the
  marker only while rows are left** (#714). **CIBA hint-cap contention answers
  `429 slow_down`, not `server_error`** (#678).

### Changed

- **The five 30-per-minute administrative families no longer pro-rate a new key
  late in a minute** (#718). **In-process rate-limit governors, REST and gRPC,
  are swept once a minute** (#673). **The `rate_limit_bucket` sweep evaluates its
  cutoff on the datastore clock** (v109 index) (#676).
- **A cold public-client token flood answers `429 rate_limit_exceeded`,** see the
  upgrade note (#685).
- **The migration runner applies every unrecorded listed migration in order,**
  a lower missing version with a `WARN` (#704).
- **Network repositories return a typed `NetworkConflict`,** mapped to
  `reason_code` in one place; the wire is unchanged. Together with it, the boot
  reconcile matches the typed stale-role refusal (R111W4-01, Medium, found in the
  wave: a deployment whose ordinary-tenant `super-admin` is held by a group did
  not boot) (#708).
- **The console's reply-profile editor needs `network:profiles_write` and
  `network:grant`;** the race marker is renamed `axiam:profiled_placement_raced`
  (#709). **The boot-time device-grant warning reads the live tenants once,** not
  once per client (#712).
- **The admin `PUT` can make a confidential device-only client public in place,**
  see the upgrade note (#675).
- **SDK contract 1.63** (#710): cookies and `X-CSRF-Token` are never sent on
  `/oauth2/*`; SCIM `expected_updated_at` is taken from the response's string;
  the reserved audit actions and which helper may refuse them are stated (§8,
  §34.7). The eleven SDKs port it: 1.1.1 for TypeScript, Rust, Python, C, C#, Go,
  PHP and Swift, **1.2.0 for Java, Kotlin and C++** (the C++ SOVERSION moves to
  3).
- **FreeRADIUS recipe: the profiles are named Static and Live,** with the file
  renames of the upgrade note above (W5.1, no issue of its own, D-1).

### Fixed

- **The FreeRADIUS RadSec example starts on 3.2.8** (`tls_max_version`);
  `require_message_authenticator` is inert on RadSec and the guide says so (#693).
- **`fetch-crl.sh` exits 3 when the installed list is near expiry** (see the
  upgrade note) (#695), **sends `Cache-Control: no-cache`** (#696), and a test
  pins that a `HUP` or `TERM` leaves no temporary files; the trap was already
  present (#694).
- **The Live recipe drops a refused token:** a `401` removes the cached token
  and, if it came from the cache, logs in and asks once more (T-486) (#707).
- **`bench-quick` on `p3-mtls` no longer fails at k6 init** (absolute
  `BENCH_CERTS_DIR`) and records `results/quick/meta.json` (#699).
- **A failed dead-letter append is logged by the write itself,** also when its
  awaiter was cut (#690).

### Documentation

- **Threat model 2.43.0:** T-488 enters (a UMA resource server and a set it did
  not register), and its 2026-10-20 amendment extends it to the permission
  endpoint (#745); T-483 and T-484 are Mitigated; T-289, T-424, T-447, T-457,
  T-462 and T-486 are amended, T-289 once more on 2026-10-20 (the conversion to
  public revokes the confidential-era grants, #749). **The RADIUS e2e workflow triggers on twelve input
  paths and weekly** (#697, #713).
- **The FreeRADIUS guide names `AXIAM__RATE_LIMIT__TRUSTED_PROXIES`** and its VLAN
  tag paragraph is corrected (#698). **Corrections to claims the code
  contradicted:** the network gate's enumeration exemption is pinned to
  `ErasureUnit::prepare` and T-481 restated (#715); the tenant-purge text that waited out the hour (#687); "a leaked device code is worth
  nothing" is reworded (#677); text after W3 (#684); three absolutes in T-444 and
  the guide (#688); text and tests after W1 and W2 (#666, #674).

### Tests and CI

- The bucket-name uniqueness test covers every writer of the shared rate-limit
  counter (#672). The lease-loss shutdown test makes the audit drain observable
  (#692). The `vault_ca_key_store_test` assertions no longer format Vault errors
  (#717). The FAPI conformance workflow skips its report, log, upload, teardown
  and gate steps after a refused dispatch input (#691).

### Deferred to 1.1.2

Each item is an open issue on `ilpanich/axiam`, filed by the release's reviews
(none is a Critical, High or Medium finding): #720 … #730 (W5 and W4), #731 …
#741 (W1 and W2), #746 and #747 (W3), #750 (the SDK conformance review)
and #751 … #758 (the combined review). Among them: #755, the migration lock
is not checked. **#719** (drop the `zip` 8.6.0 audit ignores) is
still open: `utoipa-swagger-ui` 10.0.1 pins `zip ^8.6`. **Open past the tag, the
maintainer's:** #513 (the OpenID certification submissions) and #561
(benchmark run 6).

## [1.1.0] - 2026-10-16

1.1.0 follows 1.0.0 directly: **1.0.1 was prepared and never tagged**, so this
section also carries everything that was to be 1.0.1 (those entries are kept as
they were written, and corrected where 1.1.0 changed them), and the notes below
take an installation from 1.0.0 straight to 1.1.0. 1.1.0 adds
RADIUS D4 (#563), closes the forty-two Low and Informational findings the 1.0.1
reviews filed (#615 … #656) and carries SDK contract 1.62; every closed issue has
one entry below, ending in its number.

#### Upgrading to 1.1.0 — read before you upgrade

**What needs an operator, first.**

- **The schema moves from v94 to v107.** Migrations v95 – v107 run at startup
  like every earlier one. Each is additive and none backfills: v95 and v96 add the
  Vault-forwarding backoff columns (v96 also `ca_certificate.vault_revoked_at`),
  v97 adds `tenant.purge_claimed_at`, v98 adds `certificate.user_id` and its
  index, **v99** adds `serial` to certificates and CA certificates with a unique
  index per issuer (`(issuer_ca_id, serial)`, `(parent_ca_id, serial)`; a
  certificate issued before the upgrade has no recorded serial, so it cannot
  collide, and a root is not recorded; #653), **v100** adds the three network
  tables (`network_segment`, `reply_profile`, `network_policy`; #563), and
  **v101** adds `role.grant_epoch` and `role.holder_epoch`, the two counters the
  network gate's role writes claim (#701), and **v102** adds
  `email_verification_token.email`, `webauthn_credential.sign_count` and the
  `webauthn_assertion` kind of the replay store (the atomicity audit's
  single-use items, under Security below), and **v103** and **v104** add
  `tenant.client_quota_epoch` and `user.mail_epoch`, the counters that make the
  self-registered client quota and the mailed-token daily caps one transaction
  with their counts (the atomicity audit's items 6 and 7), and **v105**,
  **v106** and **v107** add `tenant.hierarchy_epoch`,
  `tenant.opaque_directory_epoch` and `account_deletion.purge_claimed_at`, which
  make a resource re-parent's cycle check, the directory/`opaque_mode = required`
  exclusion and a deletion cancel against the purge sweep one transaction with
  their writes (items 8, 10 and 11). A row written before the upgrade
  reads as "none attempted, due now", "not bound", epoch 0, signature counter
  0 or "not claimed", and the first sweep or the name convention covers it. **Email-verification
  links mailed before the upgrade no longer verify anything:** they name no
  address, and a link now verifies only the address it was sent to. They live
  24 hours; a user holding one asks for another (`POST
  /api/v1/auth/resend-verification`, or the profile page's button), which is
  bound. A WebAuthn sign-in ceremony started before the upgrade (five minutes at
  most) is refused at its finish and is simply started again. **A `super-admin` role that a group
  holds** (a release before 1.1.0 allowed that) does not receive the `network:`
  meta permissions at the boot reconcile: a role carrying a `network:`
  permission is never group-held, so the reconcile withholds them and logs a
  warning naming the tenant and the permission. Unassign the role from the group
  and restart to have them granted.

- **The shipped manifests pin SurrealDB 3.3.4.** The Compose files
  (`docker/docker-compose.{prod,minimal,dev,e2e}.yml`), the Kubernetes
  StatefulSet (`k8s/surrealdb/statefulset.yml`), the Raspberry Pi overlay and CI
  now run `surrealdb/surrealdb:v3.3.4` where they ran the floating `v3` tag (the
  Pi overlay ran `v3.2`). An operator who overrides the image should stay on
  3.3.x: the 1.1.0 race fixes (#701 and the atomicity audit's items 5 – 11)
  rely on its write-write conflict detection, which lets only one of two
  overlapping writes to a claimed row commit. `docs/deployment/README.md`
  "Storage engine" says so.

- **Confidential OAuth2 clients that use the device grant must now authenticate
  (#635, #675).** Before 1.1.0 neither device endpoint authenticated a client.
  Now `POST /oauth2/device_authorization` and the token poll authenticate the
  client the way its registration says (a client secret, `private_key_jwt`, or an
  mTLS certificate), and a public client sends nothing. A client registered
  without `token_endpoint_auth_method` is confidential, and the 1.0.x quickstart
  registered device clients that way: its devices send a `client_id` alone and
  are answered `401 invalid_client` at both endpoints after the upgrade. The poll
  also requires `client_id` now, and a poll that names another client's device
  code is `invalid_grant`. Before upgrading, find these clients
  (`GET /api/v1/oauth2-clients`, `grant_types` containing
  `urn:ietf:params:oauth:grant-type:device_code`, `token_endpoint_auth_method`
  not `none`). Either give the devices the credential — an SDK configured with
  one sends it at both endpoints (contract 1.62 §14.1) — or register a public
  client (`token_endpoint_auth_method: none`) for devices that keep no secret and
  move them to its `client_id`; a client cannot be changed between public and
  confidential (#675 stays open for an administrator `PUT` that would turn a
  device-only client public). At boot the server logs **one warning** that counts
  the confidential clients holding the device grant and the tenants that hold
  them, never a name; the count runs under a 5 s deadline and on a very large
  installation may read "timed out" (#712). A device token for a DPoP- or
  mTLS-bound client is now bound too.

- **Scopes an administrator added to a self-registered client are no longer
  served, and the administrator API now refuses to add them (#613, #636).** The
  scope ceiling bounds a `managed_by: dcr` or `cimd` client's scopes by the
  tenant's effective `dcr_allowed_scopes` wherever they are read. 1.0.0 honoured
  scopes an administrator put on such a client through
  `PUT /api/v1/oauth2-clients/{id}` even when they were outside that list; after
  the upgrade they are withheld — `invalid_scope` at authorize, dropped from
  refreshed and newly minted tokens — while `GET` still shows them. To keep
  serving one, add it to the tenant's `dcr_allowed_scopes` (an empty list offers
  nothing, as at registration). **New in 1.1.0:** that `PUT` answers
  **`422 scope_exceeds_ceiling`**, naming the scopes, for a scope outside the
  effective ceiling; a row already beyond a since-narrowed ceiling may keep what
  it holds but gain nothing. An integration that writes such a row must add the
  scope to `dcr_allowed_scopes` first.

- **Network access (RADIUS D4) adds nine permissions and two limiters (#563).**
  The permissions are `network:join`, `network:admin`, `network:read`,
  `network:segments_write`, `network:profiles_write`, `network:grant`,
  `network:grant_admin`, `network:decide` and `network:export`. They are
  human-only in the management API, and the API refuses a `network:` grant to a
  global role and any resource or permission of the reserved `/network` subtree
  or `network:` namespace on the generic routes. The seeded `super-admin` role
  receives `network:read`, `segments_write`, `profiles_write`, `grant`,
  `decide` and `export`, never `join`, `admin` or `grant_admin`, so holding it
  places no device anywhere; the seeded `admin` and `viewer` roles receive none,
  and the seeded `admin` can no longer assign `super-admin`, because assigning it
  confers the meta permissions the assigner must hold at `/network`. **An
  existing tenant gets the nine permission rows, their descriptions and the
  super-admin grants only through the boot reconcile**, not through a
  migration. Two settings are new: `AXIAM__RATE_LIMIT__NETWORK_ADMIN_PER_MIN`
  (default 30, one bucket per write route, never preset) and
  `AXIAM__RATE_LIMIT__NETWORK_DECIDE_PER_MIN` (6 000 in the machine presets, keyed
  on the caller's `sub`, plus a per-address backstop of ten times that). The
  tenant's `Session-Timeout` cap is `network.session_timeout_max_secs` (default
  3 600, range 300 – 86 400), read and written at
  `GET`/`PUT /api/v1/network/policy` under `network:segments_write` at the
  `/network` root. The D4 recipe needs mutual TLS to end at AXIAM, and with no
  appending proxy in front every per-address limiter keys on a caller-written
  `X-Forwarded-For` (#686, #711): read `docs/deployment/README.md` "Direct, no
  proxy" before you expose the listener.

- **Ed25519 private keys are returned as PKCS#8 v1 (#651).** A new Ed25519 key
  (a certificate issued by AXIAM, a generated CA) is returned in the RFC 8410
  version-1 form, which OpenSSL 3.0 reads (`openssl pkey`) and the FreeRADIUS
  recipe needs; the long PKCS#8 v2 form `ring` wrote is refused by OpenSSL 3.0.
  Keys issued before 1.1.0 stay in the long form — AXIAM stores no private key
  of a leaf, so reissue the certificate if its holder needs the new form.

- **The first `certificate_retention` runs delete rows (#618).** The new sweep
  deletes every certificate row that is eight days past its `notAfter` in a live
  tenant, up to 10 000 rows per tick, and an erased account's certificate
  `metadata` is cleared at erasure. An installation that has kept expired
  certificate rows since 1.0.0 loses them at the first runs, over as many ticks
  as it takes; export what you need first. The eight days are the grace the
  revocation list needs (the tenant purge keeps a revoked row for the same
  time). The legal basis recorded for the rows that are kept until then is
  Art. 6(1)(f) and Art. 32 (the GDPR guide, T-187).

- **Certificate subjects are checked (#649).** A common name, and every other
  subject attribute, with a control character, a non-space whitespace or bidi,
  zero-width or format character, a leading, trailing or doubled space, or more
  than 64 characters (characters, not bytes) is now `400`, and so is a CSR with
  two common names; so is a `vault_pki` intermediate whose default name would
  exceed 64 characters. A tool that sends a long organisation-qualified name must
  shorten it.

- **AMQP: the actions `tenants.` and `gdpr.` are reserved (#637).** An AMQP
  request whose action begins with either (ASCII case-insensitive) is sent to the
  dead-letter queue after the signature checks and before the nonce. A tenant
  purge now bounds the audit rows it deletes by the export receipt found in the
  deleted tenant's own log, and `DELETE /api/v1/tenants/{id}` answers `409` for
  a receipt that claims rows after itself.

- **The orderly stop is 38 s, not 37 s (#628).** The stop adds up to
  20 + 5 + 1 + 2 + 5 + 5 = **38 s** inside the 40 s grace period (the lease
  release is a 1 s step of the budget, and a lost lease is not released), the
  dead-component backstop is **39 s** (was 38 s in the 1.0.1 notes, 35 s in
  1.0.0) and the stop after a lost lease stays 13 s. The grace period must
  still be at least 40 s: the Compose files and the Kubernetes manifest in
  this repository say so. A lost lease seen during a `SIGTERM` stop now exits
  non-zero, as the deployment guide always said.

- **Client SDKs.** All eleven SDKs are at **1.1.0** and implement contract 1.62
  (the `network` operations and manifest namespace, the change-taking form of the
  SSF stream update, the device-grant credential at both endpoints). Each SDK's
  `[1.1.0]` change log lists its source-breaking changes; the **C and C++ SDKs
  move their shared-library ABI to version 2** (`SOVERSION 2`) because
  caller-allocated structs grew, so rebuild anything linked against 1.0.x.

**Settings and answers that change.**

- **Settings that now refuse to start, or refuse a request, where 1.0.0 accepted
  them.** `AXIAM__PKI__CRL_BASE_URL` carrying credentials (`user@host`) stops
  the server at boot (#609). A Vault address that answers with a redirect is an
  error naming the host, not followed: configure its final URL (#611). An OIDC
  or OAuth2 IdP whose token or userinfo endpoint redirects must be configured
  with its final URL (#591). `POST` and `PUT /api/v1/oauth2-clients` answer
  `400` for a `backchannel_logout_uri` that is not a safe absolute `https` URL
  (R101W2-04). A `vault_pki` deployment's Vault token needs `update` on
  `pki/revoke` so that a revoked tenant signing CA reaches the parent's list
  (#612).

- **SAML signatures are held to a narrower set.** A received signature may use
  only `enveloped-signature` and the c14n family (R101W2-01); with
  `allow_sha1_signatures` set, only SHA-1 and the SHA-2 algorithms are admitted,
  not whatever xmlsec verifies (#606); a document with an element named
  `Signature` outside the XML-DSig namespace is refused. Keycloak, Entra ID,
  Okta, Shibboleth and samael are unaffected.

- **Rate limits and caps that integrators can meet.** The five federation flow
  routes keep one bucket each (#614), and an authenticated caller's bucket is
  keyed on the verified principal, `(tenant, sub)`, not on its address (#633): a
  backend that relays many people's sign-ins from one address is no longer one
  caller, and one token used from many addresses is one. Each route also keeps a
  per-address backstop of ten times `end_session_per_min` (300 a minute at the
  default; in-process, per replica). The authenticated ACS and OIDC callback have
  buckets of their own, `federation_link_saml_acs` and
  `federation_link_oidc_callback` (#632), so a counter that the public sign-in
  routes shared is split in two. A client may make three `bc-authorize` calls for
  one hint in ten minutes and gets `429 slow_down` after that (#599);
  `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT` sets the allowance (#639) and a
  refused call is no longer counted, so a test driver that runs more flows than
  the allowance for one user from one client — FAPI-CIBA conformance plans
  included — raises it (the conformance harness sets 1 000) and is otherwise
  refused for ten to twenty minutes (R101W3-06).

- **Answers that change.** A tombstoned tenant's clients get `invalid_client`
  where the grants said `invalid_request` (#601); the device grant refuses a
  suspended or locked-out account with `invalid_grant` (#604); `DELETE
  /api/v1/users/{id}` revokes the account's `User` certificates (#533); a tenant
  purge deletes only the audit rows the export holds and keeps the rest for the
  retention sweep (#602). In 1.1.0 a
  service-account (`sa_`) `client_credentials` request for a tombstoned tenant is
  `invalid_client` after its verify (#641), the device poll names its client
  (#635), CIBA mints no ID token without the `openid` scope (#642), and a SAML
  ACS that cannot take a crypto permit in time answers the `401` of a bad
  signature while the IdP's SSO and SLO receivers answer `503` with
  `Retry-After: 5` (#654).

- **Operations.** The audit dead-letter file is created `0600`, an existing one
  is tightened to `0600` when next opened, and its lines are `{"occurred_at",
  "reason", "entry"}` (#594, #595); a reader running as another user loses
  access. The orderly stop and its backstop are in the first group above (#598,
  #628). The cleanup task gains two sweeps, `certificate_retention` (#618) and
  `rate_limit_bucket` (#638). `GET /health/jobs` gains the job
  `vault_revocation_failing` (#603) and the field
  `request_audit.outbound_abandoned_dropped` (R101W4-01). The CRL number is
  larger than any 1.0.0 number, so it keeps rising across the upgrade; its
  `Cache-Control: max-age` now ends at the refresh, at most half of
  `AXIAM__PKI__CRL_NEXT_UPDATE_SECS` (#608).

### Added

- **802.1X with an AXIAM-issued Device certificate: a FreeRADIUS recipe, not a
  RADIUS server (#563, D3 and D5 of the RADIUS spike).**
  `docs/pki/freeradius.md` is the guide — issue and bind a `Device` certificate,
  export the tenant signing CA, a FreeRADIUS configuration that trusts that CA
  only, EAP-TLS over TLS 1.3 only, `require_message_authenticator = yes`, a
  placement table that rejects a valid certificate nobody listed and is keyed on
  the certificate serial, never on a subject (a subject of `DEFAULT` would match
  every key, R101W6-02), RadSec where the NAS allows, and the revocation lag
  stated as the fetch interval plus `ca_path_reload_interval` (300 s at the
  smallest) plus the session's `Session-Timeout`.
  `docker/docker-compose.radius.yml` references the upstream FreeRADIUS image by
  digest and ships configuration only (`docker/radius/raddb/`); nothing of
  FreeRADIUS (GPLv2) is in the tree. `radius_e2e.rs`, run by `radius-e2e.yml`
  (path-filtered, `workflow_dispatch`, gated by `AXIAM_E2E_RADIUS=1`; a missing
  server is a failure), drives `eapol_test` through issue, bind, accept, a wrong
  CA, another tenant's device (with its leaf alone, with its signing CA, and
  with the shared root) and a revoked device that is still admitted until the
  list reaches FreeRADIUS and refused after; RadSec is documented, not
  exercised. AXIAM still speaks no RADIUS. The authentik comparison's RADIUS row
  reads *recipe, not native*. `claude_dev/radius-reply-profile-design.md` is the
  design note for the reply profile and the network-segment pattern (D5; no
  code). D4, the `rlm_rest` authorize endpoint, is the next entry. Threat
  model: T-449 (`Message-Authenticator` required), T-454 (the recipe vendors nothing), T-456
  (EAP-TLS only, TLS 1.3 only) and T-459 (the tenant signing CA is the only
  anchor) move from Not applicable to Mitigated with that end-to-end as their
  test; **T-450 and T-462 move to Open** — the recipe exposes an adopter to the
  EAP-TLS keys travelling under MD5 obfuscation on plain UDP and to a revoked
  device being admitted until FreeRADIUS has read the list (R101W6-09); the
  other fifteen RADIUS entries stay Not applicable for the recipe and each says
  why (D4 moves five of them to Mitigated, next entry). T-449
  carries a dated correction (`Proxy-State` is returned unmodified, not refused,
  RFC 2865 §5.33), as do T-453 (RFC 5080 §2.2.2's duplicate key), T-459 (the
  shared organization root) and T-461 (the placement table's key).

- **RADIUS D4: AXIAM decides the placement of each 802.1X authentication, and
  holds the network segments and reply profiles that decision reads (#563).**
  FreeRADIUS still terminates RADIUS and EAP-TLS. With the `rlm_rest` recipe
  (`docs/pki/freeradius.md` §5, `docker/docker-compose.radius-d4.yml`) it asks
  `POST /api/v1/network/decide`, once per authentication, which VLAN, filter and
  `Session-Timeout` the device gets, or that it gets none; only a
  certificate-bound service account may ask, and every negative answer reads the
  same. A segment is a resource in the reserved
  `/network/{zones|quarantine}/<site>/<segment>` subtree, so deny-override and
  inheritance apply and a quarantine is a deny; its reply profile is typed, in
  the closed `axiam-radius-reply/1` dictionary, and clamped to the tenant's cap.
  New: twelve management operations (the registry is now **202 operations in 29
  namespaces**, with a `network` manifest namespace), a write gate (H1 – H6 and
  the §5.3 bounds on every route that could create or widen a placement), the
  nine `network:*` permissions, the `network_admin_per_min` and
  `network_decide_per_min` limiters, schema v100, contract §36, the console's
  *Network access* section, and an end-to-end test (`eapol_test` through
  placement, a cached token, an unbound certificate, revocation at the next
  authentication, quarantine, a wrong site key, AXIAM down and 18 non-allow
  answers). Threat model: T-478 … T-487 enter; T-457, T-461, T-463, T-464 and
  T-468 move from Not applicable to Mitigated; T-462 stays Open. The native
  RADIUS front end (option A) stays unbuilt.

- **The network gate's role writes act as one transaction with its reads
  (#701, R110W6-04; the maintainer's review of #716).** The gate decides a
  grant or revoke on a role, an assignment or unassignment (user, service
  account, group), an `is_global` update and a role delete on reads it makes
  before the write; two such writes to one role could each pass it on a state
  the other was changing — a `network:join` grant racing the writer's
  assignment of the role to itself (H6), a `network:` grant racing a group
  assignment (§4.2 rule 2), `is_global: true` racing a `network:` grant
  (rule 1), an `inherit: false` assignment racing a deny (rule 3), a revoke
  deleting a deny its gate never saw. Each write now claims, inside its own
  transaction, the role epochs the gate read first (schema v101) and writes the
  role row, so overlapping writes conflict on it; the one that lost answers
  **`409 conflict`** with `reason_code` `stale_version` and leaves a
  `network_role.*_refused` audit row. A revoke deletes only the grant whose
  effect its gate read. Two assignments of one role still both succeed. Race
  tests on `surrealkv` hold both requests at a barrier after their gates cleared
  them, one per interleaving. T-481 records it and stays Open for what the gate
  reads about the writer's own rights and a binding's account.

- **The CIBA hint cap's allowance is a setting, and a refused call is no longer
  counted (#639).** `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT` (default 3, at
  least 1, checked at boot) sets how many `bc-authorize` calls one client may
  make for one hint in ten minutes. A refused call is taken back by a
  conditional decrement, so a driver that retries is not held refused by its own
  retries, and the bound — at most the allowance in any two consecutive windows,
  across replicas — holds under concurrency; a late call overtaken by the next
  window is refused, which closes a hole of 1.0.1. The conformance harness sets
  1 000.

- **A boot warning counts the confidential clients that hold the device grant
  (#675 — the issue stays open on 1.1.x; this entry does not close it).** One
  `warn!` at startup names the number of such clients and of tenants, never a
  client or tenant name, and points at this change log and
  `docs/api/device-flow.md`; it never fails or delays boot. What stays open is
  letting an administrator `PUT` turn a device-only client public.

### Security

- **An email-verification link verifies only the address it was mailed to, and
  an address change spends the old address's links (the 1.1.0 atomicity audit,
  item A; Medium).** A verification token named an account, not an address: a
  user could ask for a link to the address the account had, change the address
  by self-service to one they do not own, and redeem the link — the new address
  became verified, the account `Active`, and ID tokens carried
  `email_verified: true` for it (an SAML IdP could issue it as an email
  `NameID`, T-313). The token now stores the address it is mailed to (schema
  v102), and redeeming it is one transaction that consumes it and marks the
  address verified only `WHERE email = <the token's address> AND
  email_verified_at IS NONE`, so a token for another address verifies nothing.
  Every write that changes a user's `email` — self-service, an administrator,
  SCIM — deletes the user's unconsumed verification **and password-reset**
  tokens in the same transaction, so a reset link mailed to the old address no
  longer outlives it either. A link minted before the upgrade names no address
  and is refused (upgrade notes above). Tests: `user_test`'s route-level attack
  (mint for A, change to B, redeem: `400`, B unverified, A's reset link `400`
  too), `email_verification_binding_test` (on `surrealkv`, a redemption racing
  the address change with both held at a barrier after their reads, 8 rounds a
  run, 20 of 20 runs). Threat model: T-40 and T-29 extended.

- **A WebAuthn assertion signs in once, and the signature counter is enforced
  (the 1.1.0 atomicity audit, item B; Low).** The authentication ceremony's
  challenge travels in a stateless state token that nothing recorded as used,
  so a captured (state token, assertion) pair signed in again for the token's
  five minutes, and two copies sent together each opened a session. The token
  now carries a `jti`, recorded in the replay store DPoP proofs and client
  assertions use (`oauth2_proof_replay`, kind `webauthn_assertion`, UNIQUE
  index, swept by the same job) when an assertion against it verifies; a
  second finish with the token is `401`. The authenticator's signature counter
  is now stored with the credential (schema v102) and an assertion is accepted
  only if its counter is greater, or both are zero (W3C WebAuthn §7.2 step 21),
  compared inside the write; the credential's stored passkey is updated from
  the result (`webauthn-rs`'s `update_credential`). Both the second-factor and
  the usernameless ceremonies. Tests: `webauthn_single_use_test` drives the
  real ceremony with a software P-256 authenticator on `surrealkv`: a replay is
  refused, a parallel double-submit opens exactly one session (8 rounds a run,
  20 of 20 runs), a non-increasing counter is refused. Threat model: T-32
  extended.

- **A sign-in's counter reset no longer undoes a lock committed after the
  sign-in read the account (the 1.1.0 atomicity audit, item 5; Low).** The
  login read the account, checked the lock, verified the password and only then
  reset the failed-login counter. Guesses sent together at threshold − 1 all
  passed the check; a wrong one locked the account, and a correct one landing
  after it cleared the lock and got a session — up to one extra guess per
  concurrent request each lockout cycle. The reset is now conditional on the
  lock inside the write (`UPDATE … WHERE locked_until IS NONE OR locked_until
  <= time::now()`); when it matches nothing the sign-in is refused as a wrong
  password is, and no session, challenge or token is issued. Every path that
  proves a credential shares it (password, OPAQUE, directory bind, JIT
  provisioning); gRPC `ValidateCredentials`, which resets no counter, asks the
  same question after its verify before it answers `valid`. Test:
  `lockout_race_test` (on `surrealkv`; four guesses held at a barrier after
  their reads, the correct one admitted after every wrong one committed: no
  session, the lock stands; 8 rounds a run, 20 of 20 runs). Threat model: T-36
  corrected.

- **`dcr_max_clients` holds against registrations sent together (the 1.1.0
  atomicity audit, item 6; Low).** `POST /oauth2/register` counted the tenant's
  self-registered clients and created the client in a later statement, so N
  registrations sent together each counted `max - 1` and all landed; a CIMD
  `client_id` counted its rows before the document fetch and upserted after it,
  with the same result for first appearances of different documents. The count
  before the write stays as the early refusal (before an initial access token is
  spent, before a fetch); the ceiling is now counted again inside the create's
  own transaction, which refuses at it — the same `403 invalid_request` for a
  registration, the same audited refusal for a CIMD client — and writes
  `tenant.client_quota_epoch` (schema v103). SurrealDB detects only write-write
  conflicts, so it is that shared write that makes overlapping creates for one
  tenant conflict; the loser is retried on a fresh snapshot, where its count
  sees the winner's row. Tests: `client_quota_race_test` (on `surrealkv`, six
  registrations or first appearances at `max - 1` held at a barrier after their
  counts: exactly one lands; 8 rounds a run, 20 of 20 runs). Threat model:
  T-272 corrected, T-275 extended.

- **A mailed token's daily cap holds against requests sent together, and a
  burst of reset requests leaves one live link (the 1.1.0 atomicity audit, item
  7; Low).** The password-reset cap (three a day) and the verification-resend
  cap (two a day) were counts made before the mint, so requests sent together
  each counted under the cap and each minted; for a reset, each request's
  invalidation of the older links ran before the others' tokens existed, so
  several links were live at once. The count, the invalidation and the new
  token are now one transaction that refuses at the cap and writes
  `user.mail_epoch` (schema v104), so overlapping mints for one account
  conflict and the loser re-counts on a fresh snapshot. The responses are
  unchanged: the public endpoints answer the same `200 {"sent": true}` whether
  or not a mail was sent, and `POST /api/v1/users/me/resend-verification` its
  `429` at the cap. Test: `mail_cap_race_test` (on `surrealkv`, six requests
  through the real services held at a barrier after their counts: exactly the
  cap's worth mint, one reset link is live; 8 rounds a run, 20 of 20 runs).
  Threat model: T-41 corrected, T-29 extended.

- **A resource re-parent can no longer close a cycle in the hierarchy (the
  1.1.0 atomicity audit, item 8; Low).** The cycle check walked the new
  parent's ancestors before the write, in statements of its own, and the
  re-parent's transaction claimed only the new parent (#308). Two re-parents
  that each closed half of a loop — X under Y and Z under W, with Z above Y and
  X above W — each walked a hierarchy without the other's edge and both
  committed; every authorization check beneath the cycle then failed closed on a
  depth overflow. The walk now runs inside the re-parent's transaction, which
  writes `tenant.hierarchy_epoch` (schema v105), so overlapping re-parents in one
  tenant conflict and the loser re-walks on a fresh snapshot and gets the
  existing `400` "cycle detected in resource hierarchy". A create cannot close a
  cycle (a new resource has no descendants), and the reserved `/network`
  subtree's writes only create nodes; neither claims anything. The re-parent,
  create and delete statements also bind their record ids instead of formatting
  them into the query. Test: `hierarchy_cycle_race_test` (on `surrealkv`, two
  movers held at a barrier after their reads: exactly one lands and every node's
  ancestor walk succeeds; 8 rounds a run, 20 of 20 runs). Threat model: T-86
  extended.

- **An administrator's OAuth2 client patch is written only over the row it was
  validated against (the 1.1.0 atomicity audit, item 9; Low).** `PUT
  /api/v1/oauth2-clients/{id}` checked each rule — the public/confidential
  line, the redirect URIs an added `authorization_code` needs, CIBA and FAPI on
  the merged row, the self-registered scope ceiling — against a read of its
  own, and wrote only the patch's fields; two patches each validated against the
  row before the other could both land and leave a merged row neither had
  validated. The handler now reads once, checks every rule against that read,
  and writes only if the row still carries the read's `updated_at`; a row
  written since answers **`409 conflict`** ("the OAuth2 client changed since it
  was read; read it again and retry") and nothing is written. The precondition
  is the server's own read: no request member or `If-Match` header, so the SDKs'
  request shapes are unchanged; the route documents the new `409`. Test:
  `client_patch_race_test` (on `surrealkv`, a patch adding `authorization_code`
  and one clearing the redirect URIs, held at a barrier after their reads:
  exactly one lands; 8 rounds a run, 20 of 20 runs). Threat model: T-258
  extended.

- **An enabled directory and `opaque_mode = required` can no longer both be
  saved at once (the 1.1.0 atomicity audit, item 10; Low).** Each refused the
  other on a read made before its write — the directory save read the effective
  settings, the settings write read the directory — and the two writes touch
  different rows, so an enable and a `required` sent together both landed and
  every directory account was locked out of sign-in. Both writes now claim
  `tenant.opaque_directory_epoch` (schema v106): read before the read the rule
  decides on, compared and moved inside the write's own transaction (an
  organization baseline claims every live tenant, and is refused when a tenant
  appeared since its read). A write that lost answers **`409 conflict`** ("the
  tenant's directory or its opaque_mode changed since this request read them;
  reload and retry") on `PUT`/`PATCH /api/v1/directory`, `PUT /api/v1/settings`,
  `PUT /api/v1/tenants/{id}/settings` and `PUT
  /api/v1/organizations/{id}/settings`, whose `409` descriptions now say so. The
  admin console's Directory page, Settings page, tenant override panel and
  organization settings form word that `409` as the Network page words its
  `stale_version`: "Changed by someone else — reload and try again." Not
  changed: the OPAQUE coverage count is a point-in-time check of `Active`
  accounts; an account created during the switch is `PendingVerification` and
  outside it whatever the order. Test: `opaque_directory_race_test` (on
  `surrealkv`, an enable and a tenant `required` held at a barrier after their
  reads: exactly one lands, never an enabled directory under `required`; 8
  rounds a run, 20 of 20 runs).

- **A deletion cancel and the purge sweep never both win (the 1.1.0 atomicity
  audit, item 11; Low).** The cancel link read the request ("pending, inside
  the window") and then marked it cancelled and re-enabled the account in two
  unconditional writes; the sweep selected due accounts and erased them with
  unconditional writes. A cancel at the deadline could land after the sweep had
  selected the account: the subject was told "cancelled" while the account was
  erased — or was left re-enabled after the sweep had revoked its sessions,
  passkeys, groups, roles and certificates. The sweep now claims the request
  before its first destructive step (`account_deletion.purge_claimed_at`, schema
  v107, in a transaction that re-checks the account is still due at the sweep's
  own `now`) and skips an account whose deletion was cancelled; the cancel is one
  transaction that re-checks the request is pending, unclaimed and inside its
  window before it re-enables the account. A cancel that lost answers **`409
  conflict`** ("the account's erasure has already started"); a used token and an
  ended window keep their `403`, and the route now documents `403`, `404` and
  `409`. `mark_cancelled` and `mark_completed` are conditional on the request
  still being pending. Tests: `deletion_cancel_race_test` (on `surrealkv`, a
  cancel and the sweep's claim held at a barrier after their reads: exactly one
  wins, either way round; 8 rounds a run, 20 of 20 runs), `gdpr_handlers_test`
  (a cancel after the claim is `409`, the account stays due).

- **One token per verification mail, and the expiry sweep no longer gives an
  account its daily mail cap back (follow-ups to the 1.1.0 atomicity audit's item
  7; Low).** A resend's mail did not carry the token its capped mint made: the
  handler minted a second, uncapped token for the mail, so every resend left two
  live tokens. It now sends the capped token. And `delete_expired` deleted every
  consumed or expired reset and verification token, which lowered the count the
  daily caps read: three reset links used, one cleanup pass, three more. Tokens
  minted since UTC midnight are now kept until the day is over (a hash that no
  longer redeems anything; the account's erasure still deletes it). Tests:
  `email_verification_test`, `mail_token_sweep_test`. Threat model: T-41 and
  T-29 extended.

- **`ammonia` moves from 4.2.3 to 4.2.4 (RUSTSEC-2026-0373).** Published
  2026-10-16: CSS `url()` was matched case-sensitively. As before it arrives only
  through `surrealdb-runtime`, and AXIAM calls none of it. A `Cargo.lock` change
  only.

- **`sdks/openapi.json` documents the new `409`s.** The OAuth2 client patch
  (item 9), the directory and settings writes (item 10) and the deletion cancel
  (item 11, with its `403` and `404`) — response descriptions only; no request
  or schema changes. The eleven SDK repositories re-vendor the file.

- **The CRL distribution point written into a certificate is the URL that was
  validated (#609, R1W1-11).** `CrlDistribution` checked the parsed URL but
  stored the operator's text, and the parser drops tabs and newlines, lowercases
  the host and percent-encodes, so the URI in a certificate could differ from
  the one that passed the checks. The parser's own serialisation is now stored
  (without the trailing slash), and a base URL carrying userinfo (`user@host`,
  `user:pw@host`) is refused — at boot, naming `AXIAM__PKI__CRL_BASE_URL`.
  Threat model: T-102 amended.

- **The four Vault clients never follow a redirect (#611 (a), R1W1-13).** Every
  request to Vault carries the operator's token in `X-Vault-Token`, and
  `reqwest` strips only the standard credential headers on a cross-host
  redirect, so a Vault address that answered `3xx` would have been followed with
  the token attached. The PKI-engine client, the CA-key store, the secret
  provider's private-CA client and the bootstrap client `axiam-server` hands the
  provider are now built with no redirect policy; a `3xx` is an error naming the
  host that answered and telling the operator to configure the final address,
  never repeating the `Location` or the token. The address is
  operator-configured, so this was not a request-path SSRF, but an unstated
  exception to the rule that a credential-bearing request never follows a
  redirect. Threat model: T-476 enters (Mitigated).

- **The CRL route re-signs each CA's list on its own and decides "unchanged"
  from a light read (#607, R1W1-09; Low).** One process-wide lock covered the
  cache lookup, the custodian load (a Vault round trip for a non-database
  custodian), the wait for a permit on the crypto semaphore and the signature,
  so one slow re-sign stalled every CA's route, cached answers included; and
  every request, on an unauthenticated route, read the PEM of every revoked
  certificate of the CA to learn whether anything had changed. The cache is now
  one slot per CA with its own signing lock; the change check reads fingerprint,
  `revoked_at` and `not_before` only (the PEMs are read to sign); and a re-sign
  waits at most 5 s for a crypto permit, then answers `503 service_unavailable`
  — a cached list needs no permit and is served throughout. The route's OpenAPI
  document gains that `503`. Threat model: T-102 amended.

- **Every replica serves the same CRL, and its `max-age` runs to the refresh,
  not to `nextUpdate` (#608, R1W1-10).** Each replica signed and cached its own
  list with its own clock, so two replicas served different bytes and `ETag`s
  for one state (a relying party behind a balancer got `200`s where it should
  get `304`s), and `Cache-Control: public, max-age` ran to `nextUpdate`, so an
  intermediary could serve the pre-revocation list for up to a day although the
  origin re-signs at once. A list is now a function of the store and a refresh
  epoch aligned to the Unix epoch (half of `AXIAM__PKI__CRL_NEXT_UPDATE_SECS`
  long): `thisUpdate` is the latest of the epoch start, the CA's `notBefore` and
  the newest revocation on the list; the CRL number is `thisUpdate` in seconds
  shifted left 24 bits plus the entry count; the signature is deterministic for
  Ed25519 and for RSA PKCS#1 v1.5, so one state is one set of bytes. `max-age`
  ends at the refresh, at most half the interval, with `ETag` revalidation as
  before. An expired certificate leaves a list only at an epoch boundary, as RFC
  5280 §3.3 expects, so the tenant purge keeps a revoked certificate row until
  eight days past its `notAfter`. The CRL number is monotone only under the
  conditions #615 names (below). Threat model: T-472 and T-102 amended.

- **A Vault revocation that Vault refuses for good no longer starves the sweep
  (#603, R1W1-05).** The sweep read the oldest hundred unforwarded revocations
  at every tick and tried each once, so a revocation Vault refused permanently
  (a serial a `no_store` role never recorded, a mount since reconfigured) was
  retried forever, a hundred of them kept every later revocation off Vault's
  list, and every replica made the same calls. A row now backs off (one minute,
  doubling to six hours), is claimed by a conditional write before the attempt
  so that replicas that read one row make one call, keeps a sanitised reason (no
  token, at most 256 characters), and after twelve refusals — about a day —
  stops failing `vault_revocation` and is reported by a job of its own,
  `vault_revocation_failing`, on `GET /health/jobs`. Schema migration **v95**.
  Threat model: T-470 amended.

- **Revoking a `vault_pki` tenant signing CA reaches its parent's list in Vault
  (#612).** Revoking a tenant signing CA whose parent's key Vault's PKI engine
  holds deleted the CA's issuer and key from Vault but never revoked its own
  certificate there, so the list a relying party walking the chain consults did
  not name it; only AXIAM's own list did. The revocation is now forwarded to the
  parent's signing issuer after the CA's issuer is deleted (Vault refuses to
  revoke a serial that is still an issuer in the same mount), retried in the
  request and then by the same sweep with the same backoff, claim and
  `vault_revocation_failing` reporting. A forward that is pending writes
  `ca_certificate.vault_revocation_pending` (outcome Failure) to the
  organization's audit log, and `DELETE /api/v1/tenants/{id}` adds
  `signing_ca_vault_revocations_pending` to its system audit record. Schema
  migration **v96**; a subordinate CA revoked before the upgrade reads as "not
  forwarded" and is forwarded by the first sweep. **Upgrade note:** the Vault
  token's policy needs `update` on `pki/revoke`, the revoke path of the mount
  that signed the CA (`docs/pki/README.md`); a CA signed in AXIAM before its
  parent's key moved into Vault is refused, since Vault never recorded it, and
  stays in the failing count. Threat model: T-470 amended.

- **One replica purges a tombstoned tenant; revocation has an endpoint-level
  test (#610 (a)–(c), R1W1-12; Informational).** (a) Fourteen test files carried
  a stale comment about the browser rate-limit preset; they now say that it
  gives a late peer its whole budget (comments only). (b) A real TLS client
  against the server's own listener, verifier and connection hook shows a
  revoked leaf and four foreign-anchor leaves refused at `/oauth2/token`, each
  with a control (`tls_client_auth`). (c) The cleanup job runs on every replica,
  and two replicas purging one tombstoned tenant wrote two `tenants.purged`
  records or marked the job failed; a conditional write of
  `tenant.purge_claimed_at` (one-hour lease) now lets one replica purge, a lost
  claim is skipped, and "already purged" is success. Schema migration **v97**.
  The Vault sweep's half is #603's claim; (d) is the OAuth2 client deletion
  entry below. Threat model: T-102, T-475 and T-472 amended.

- **A `User` certificate names its account, and deleting or erasing the account
  revokes it (#533; Low, not local).** No certificate row recorded which user it
  belonged to, so directory linking revoked a user's `User` certificates by
  convention (`metadata.user_id`, or a subject CN equal to the username or
  email, ignoring case) — which could revoke another user's certificate whose CN
  happened to match — and an administrator's `DELETE /api/v1/users/{id}` and the
  Art. 17 purge revoked no certificate at all. `POST /api/v1/certificates` and
  `/certificates/sign-csr` take an optional `user_id` (a `User` certificate
  only, naming a user of the tenant who is neither deleted nor anonymized, and
  agreeing with `metadata.user_id` when that is present; else `400`), and every
  read returns it. Deleting an account revokes its certificates before the
  tombstone overwrites the names the convention needs (one
  `user.certificates_revoked` audit row with the count, when it is above zero),
  and so does the Art. 17 purge (the count goes on `gdpr.user_pseudonymized`);
  erasure revokes and keeps the row. A row with no `user_id` — every certificate
  issued before the upgrade — is still matched by its name, but only if it is
  younger than the account and the name is not also held (case-folded, any
  status) by another account of the tenant, so erasing `Alice` no longer revokes
  `alice`'s certificate (R101W1-01); an older or ambiguous one is revoked by id.
  An erased account's revoked certificate rows keep the PEM, subject and
  `metadata` for the tenant's lifetime (as first shipped; #618, below, clears the
  `metadata` at erasure and deletes the row eight days past `notAfter`). Schema
  migration **v98**, no backfill. Contract 1.61 §27.11 rule 5. Threat model: T-336 and T-187 amended.

- **SAML single logout is tested against a real service provider (#538,
  P23W4-09).** The Keycloak round trip (`saml_idp_keycloak_roundtrip_test`)
  gains four tests that end a brokered session from each side on both bindings
  Keycloak supports: a logout started at Keycloak, whose own signed
  `LogoutRequest` (its `NameID`, the `SessionIndex` AXIAM gave it) AXIAM's
  `/slo` verifies and answers with a signed `LogoutResponse` that Keycloak
  verifies; and a logout started at AXIAM's `/sso/logout`, whose signed
  `LogoutRequest` Keycloak's `SingleLogoutService` verifies and answers with a
  signed `Success` that AXIAM counts as confirmed. Each checks the AXIAM session
  in `/oauth2/revocations` and Keycloak's session gone through its admin API.
  They run in the existing compose step of the `e2e` job; no code changed.

- **Federation no longer sends a credential through a redirect (#591,
  R1W2-04).** The OIDC and OAuth2 token exchanges (client secret, authorization
  code, PKCE verifier) and the OAuth2 userinfo and GitHub verified-email calls
  (the user's access token) went through the redirect-following guard, which
  rebuilt the request on every hop, so a `3xx` from the IdP's endpoint sent the
  secret or the token on to its `Location` — any public HTTPS host. The four calls now use the one-hop guard and a `3xx` is a
  `FederationError` reading "redirect not followed" and naming the endpoint's
  host and path (never the `Location`, a query or the response body). An IdP
  whose token or userinfo endpoint redirects must be configured with its final
  URL. Discovery, JWKS and metadata fetches carry no credential and still follow
  a redirect. Threat model: T-112 carries a dated correction of its rule (and the
  Phase 23 W6 review's "the one exception left"); totals unchanged.
- **OIDC back-channel logout no longer delivers its token through an unguarded
  request, and refuses to register a destination it could not safely reach
  (R101W2-04).** The logout token — a signed JWT naming the user's session — was
  POSTed to a client's `backchannel_logout_uri` with a plain HTTP client: no
  address check, redirects followed, `http` accepted, and the URI was never
  validated when the client was created or updated, so a tenant administrator who
  could manage OAuth2 clients could make AXIAM send that request to an internal
  or link-local address, or to a public URL that redirected there. Delivery now
  goes through the one-hop SSRF guard (`https` required, a non-public resolved
  address refused, the validated address pinned) and a `3xx` is a failed attempt,
  retried like any other and never followed; the retry bound and the failure
  logging are unchanged. **Behaviour change:** `POST` and `PUT
  /api/v1/oauth2-clients` now answer `400` for a `backchannel_logout_uri` that is
  not an absolute `https` URL with a host, carries credentials or a fragment, is
  a loopback, private, link-local or cloud-metadata IP literal, or is
  `localhost`, `*.localhost`, `*.local` or `*.internal` (the rule CIBA ping and
  SSF push endpoints already follow; a loopback `http` URI, which a redirect URI
  may use, is refused because delivery could never reach it). An empty string on
  update still clears the URI. Clients registered under 1.0.0 are **not**
  rewritten (no backfill): a stored value this rule would refuse stays as it is
  and is refused at send time by the guard, so it cannot reach a private
  address — the RP is simply not notified, and the log carries the failed
  attempts. A receiver on a private network is reached by naming its host in
  `AXIAM__PKI__SSRF_ALLOWED_HOSTS` and registering its `https` URL. Dynamic
  registration and Client ID Metadata Documents never read the member. The
  `examples/b5-rp-logout-app` smoke test, whose receiver is plain `http`, now
  proves the refusal instead of the delivery unless `RP_BACKCHANNEL_URL` is an
  `https` receiver. Threat model: T-112 carries a second dated correction
  (back-channel logout was the remaining exception to its rule); totals
  unchanged.
- **The authenticated federation flow routes are rate limited (#614).**
  `POST /api/v1/federation/saml/authn-request` had no limiter, and neither had
  its four siblings, `POST /api/v1/federation/saml/acs`,
  `GET /api/v1/federation/saml/metadata`,
  `POST /api/v1/federation/oidc/authorize` and `POST /api/v1/federation/oidc/callback`.
  Each now carries the browser-endpoint preset (`end_session_per_min`, per IP,
  default 30) in a bucket of its own (`federation_saml_authn_request`,
  `federation_link_saml_acs`, `federation_saml_metadata`,
  `federation_oidc_authorize`, `federation_link_oidc_callback`), so one route's exhaustion never spends another's
  allowance; past its bucket a route answers `429`. No new setting. (As first
  shipped the buckets were keyed on the address, so a backend that relayed many
  people's federated sign-ins from one address shared one bucket per route; since
  #633 an authenticated caller is keyed on its principal, with a per-address
  backstop, and the authenticated ACS and callback have buckets of their own,
  #632 — see the Security and Fixed sections.) Threat model: T-474 carries a
  dated extension; totals unchanged.
- **Replacing or clearing a SAML configuration's assertion certificate is
  audited (#611).** `idp_signing_cert_pem` is the anchor of every federated
  sign-in, yet changing it wrote no specific audit row while the metadata
  certificate did. An update that replaces it with a different certificate now
  writes `federation.idp_signing_cert_changed`, and one that clears it
  `federation.idp_signing_cert_cleared` (the configuration then fails closed),
  each naming the configuration, its provider and the administrator and never the
  certificate, as the metadata pair does. Setting one where there was none,
  re-saving the same one and clearing an absent one write nothing. Threat model:
  T-474 carries a dated extension; totals unchanged.
- **A byte-order mark no longer hides an XML declaration from the SAML "plainly
  UTF-8" refusal (#605, R1W1-07).** The refusal read the declaration only when
  the text began with `<?xml`, so a document beginning with U+FEFF skipped it
  while libxml2 skipped the mark and honoured whatever encoding the declaration
  named. A leading byte-order mark is now stripped once; anything else before
  `<` (after XML whitespace) is refused, and a declaration naming any encoding
  but UTF-8 is read from the true start and refused — at the SP's assertion
  consumer, at the IdP metadata parse and at the IdP's request receiver (and its
  SP metadata import). Every consumer reads the same stripped text: the
  byte-level scans, libxml, samael and xmlsec. A single UTF-8 byte-order mark
  in front of an otherwise plain document is accepted, as in 1.0.0 — Microsoft
  Entra ID serves its federation metadata with one (R101W2-02); a second, or
  one in front of a UTF-16 declaration, is refused. Every libxml parse of a received document, including the
  ACS's signature-placement and assertion-binding parses and the metadata
  signature check, which used libxml's defaults, now uses the receiver's options:
  no recovery, no network access, no default DTD, UTF-8 forced. samael's own
  re-parse inside signature verification still uses libxml's defaults; it is
  recorded as the residual of T-474 (T-67, T-69 and T-474 carry dated
  corrections).
- **`allow_sha1_signatures` admits SHA-1, not every algorithm (#606,
  R1W1-08).** samael has no SHA-1 entry in its algorithm list, so with the
  per-federation escape hatch set the SAML SP verifier passed no list at all,
  which samael reads as "no restriction": any signature or digest algorithm the
  linked xmlsec verifies was accepted (RSA-SHA224, DSA, HMAC, MD5 where xmlsec
  has it). With the flag set, AXIAM now checks every signature's
  `SignatureMethod` and every reference's `DigestMethod` itself before xmlsec
  runs, and refuses the response unless each is a SHA-2 algorithm the default
  path admits, `rsa-sha1`/`ecdsa-sha1` or the `sha1` digest (exact URI match; a
  missing or repeated `Algorithm` is refused). **Behaviour change:** an IdP on
  a configuration with the flag set that signs with anything else (DSA,
  RSA-SHA224, MD5) is now refused at the signature check. Configurations
  without the flag are unaffected. T-69 carries a dated correction.
- **A received XML signature may use only `enveloped-signature` and the c14n
  family, and is verified off the request workers (R101W2-01).** Nothing
  restricted the transforms or the canonicalisation method a signature names,
  and the linked xmlsec (XSLT compiled in) evaluates them — XSLT, XPath, XPath
  Filter 2, XPointer — before it checks the signature value, so a sender with
  no valid signature chose how much CPU AXIAM spent at the SAML assertion
  consumer, at the SAML IdP's SSO and SLO endpoints and at the IdP-metadata
  signature check; the first two verified on the async workers. Every
  signature is now refused before xmlsec runs unless its canonicalisation is
  exclusive c14n, c14n 1.0 or c14n 1.1 without comments and each reference
  carries at most two transforms, each `enveloped-signature` or one of those
  (the only child element admitted is exclusive c14n's `InclusiveNamespaces`;
  exactly one `Algorithm` per method, compared exactly) — on the default path
  and with `allow_sha1_signatures` set alike. The ACS, the IdP's POST-binding
  verification and the metadata check now run on the blocking pool under the
  crypto semaphore. Keycloak, Entra ID, Okta, Shibboleth and samael sign with
  `enveloped-signature` and exclusive c14n and are unaffected. **Behaviour
  change:** an IdP or SP whose signatures name any other transform or a
  `#WithComments` canonicalisation is refused. Threat model: T-477 enters
  (High, Mitigated); T-69 carries a dated correction.
- **The SAML receiver's parser no longer asks libxml to load an external DTD.**
  `receiver_parser_options()`, the libxml options for every received SAML
  document (the assertion consumer, IdP and SP metadata, the IdP's SSO and SLO
  receiver), set libxml-rs's `no_def_dtd` meaning "no default DTD"; for the XML
  parser that value is `XML_PARSE_DTDLOAD`, *load the external DTD subset*. It
  was not reachable — every `<!DOCTYPE` is refused on the bytes before libxml,
  and network access was off — and it is now off. Threat model: T-474 carries a
  dated correction, T-67 and T-69 a short one.
- **Received SAML documents are parsed without a use-after-free, and the
  signature checks fail closed.** `receiver_parser_options()` named UTF-8 as
  libxml's encoding, and libxml-rs 0.3.3 frees that name before libxml2 reads
  it, so every received SAML document (the assertion consumer, signed IdP
  metadata, the IdP's SSO and SLO receiver) was decoded under whatever the
  freed memory then held: usually the parse failed — valid documents were
  refused intermittently, and `cargo test -p axiam-federation --lib` failed
  about one run in ten — and sometimes the XML-DSig namespace read differently,
  which at the IdP's POST-binding verification let a signature reach xmlsec
  without the transform allow-list (R101W2-01). The IdP receiver had it since
  1.0.0. No encoding is named now (`ignore_enc` keeps UTF-8); signatures are
  found by local name, and an element named `Signature` outside the XML-DSig
  namespace refuses the document; `verify_post_signature` refuses a document
  with no signature; the allow-list counts `Transform`s in any namespace.
  **Behaviour change:** an `AuthnRequest`, logout message or signed IdP
  metadata carrying a non-XML-DSig element named `Signature` is refused.
  Threat model: T-477 carries a dated correction, T-67, T-69 and T-474 a short
  one.
- **One client may make three CIBA requests for one hint in ten minutes, and
  the pending list keeps its bounds (#599, T-424; Informational).** The list
  was soonest-expiry-first and capped at fifty, and `requested_expiry` is the
  client's to choose, so a client that may address a user could keep fifty
  short-lived requests ahead of another client's real one; its badge polled a
  30-a-minute bucket keyed on the address, so thirty console tabs behind one
  egress address silenced each other. `POST /oauth2/bc-authorize` now admits at
  most three calls of one client for one hint in any ten minutes (the longest a
  request may live; a client that has made three waits ten to twenty) and
  answers the rest with `429 slow_down`, the per-client limiter's answer, before
  the hint is looked up, stored or mailed. The cap counts calls per (client, hint)
  in the shared rate-limit table, atomically and across replicas, not the
  user's open requests: a hint naming nobody is refused at the same call as a
  real user's, so the refusal says nothing about the hint (T-422), and an
  approved, denied or expired request still counts until its ten minutes have
  passed. One user named by username, by address and by ID token is three
  hints.
  `GET /api/v1/ciba/requests` is ordered by creation, reads each client's name
  once per call, and gains two additive fields, `total_pending` and
  `truncated`; its rate-limit bucket is the signed-in user's, not the
  address's, on the shared counter, or on an in-process per-user limiter when
  `AXIAM__RATE_LIMIT__SHARED=off` (which admits everything on the shared
  counter), and the route keeps a per-address governor at ten times
  `ciba_approval_per_min` as the backstop for calls whose token does not
  authenticate (R101W3-04). The console badge counts `total_pending`.

- **The tenant purge deletes only the audit rows the export holds (#602,
  T-118, T-472; Low).** The deletion accepts an export receipt up to six hours
  old, and the purge then deleted every audit row of the tenant, including the
  receipt and everything written after the export: activity before the
  deletion, the deletion's own revocations, the refusals until the purge. The
  deletion now copies the export's own bound (`exported_through`, the instant
  the export started) into its `tenants.deleted` system-log record as
  `audit_exported_through`, and the purge deletes the tenant's `audit_log` rows
  at or before it, and an `audit_signature` row only when every entry it signs
  is gone. Later rows stay under the tenant id until the audit retention sweep
  removes them (730 days by default); nothing is copied. Without a readable
  export time the purge deletes no audit row; a deletion recorded by 1.0.0 is
  answered from the receipt it names. `tenants.purged` records the export time
  used and the audit rows deleted and kept.

- **A scope a tenant withdraws from `dcr_allowed_scopes` is gone from its
  self-registered clients at their next request (#613, T-289, T-55; Low).** The
  list bounded what a `managed_by: dcr` or `cimd` client could register, and
  was checked only at registration, an RFC 7592 `PUT` and a CIMD fetch, so a
  client already registered kept a withdrawn scope until it chose to
  re-register, and the refresh grant's `stored.scopes ∩ client.scopes` (#520)
  intersected against a row that still held it. The tenant's effective list is
  now a ceiling on such a client's scopes wherever they are read —
  `/oauth2/authorize` (and PAR), the `authorization_code`, `client_credentials`,
  `refresh_token`, CIBA and token-exchange grants, `/oauth2/bc-authorize` and
  `/oauth2/device_authorization` — without rewriting the client row. A
  withdrawn scope is `invalid_scope` when requested and dropped from refreshed
  and newly minted tokens; an access token minted earlier keeps it until it
  expires. An empty list offers nothing, as at registration. A list that
  cannot be read refuses the request with `server_error`. Clients created by an
  administrator never read the list and are unaffected.

- **Deleting an OAuth2 client voids its device grants and CIBA requests (#610
  (d), T-289, T-275; Low).** `ClientGrantStores::revoke`, which the
  administrator's `DELETE /api/v1/oauth2-clients/{id}`, RFC 7592's
  `DELETE /oauth2/register/{client_id}` and the unused-client sweep share,
  revoked refresh tokens and deleted authorization codes and pushed requests, but
  left the client's device grants and CIBA requests. The device poll authenticated
  no client (R101W3-01), so an approved grant still redeemed for a token set
  after its client was deleted; a pending CIBA request stayed on its user's
  approval surface naming a client that was gone. (This entry first gave a
  re-materialised `managed_by: cimd` client as the reason for the device grant;
  that was wrong, as a CIMD client registers only the code grants and can hold
  neither grant.) `revoke` now also
  deletes both, in every status, scoped by tenant and client id
  (`DeviceGrantRepository::delete_all_for_client`,
  `CibaRequestRepository::delete_all_for_client`). The stores are visited in a
  fixed order and the first failure is returned, so the callers that delete the
  row afterwards keep it and retry. A poll in flight when the delete lands cannot
  redeem: `redeem` is one guarded `UPDATE`, which matches nothing once the row is
  gone.

- **The device grant asks whether the account may still sign in before it mints
  (R1W1-06, #604, T-39, T-163; Low).** `POST /oauth2/token` with
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` re-read the user
  after redeeming an approved code and minted an access token and a refresh token
  without `account_may_act`, unlike CIBA and every other grant, so a user
  suspended between the approval and the device's next poll was served a fresh
  access token (the refresh token was then refused). It now applies CIBA's
  predicate, shared rather than copied (`account_may_act` and no brute-force
  lockout): a suspended, locked-out, deleted or removed account is
  `invalid_grant`, nothing is minted and no refresh-token row is written. The
  approval is spent either way, so a further poll with the same device code is
  refused as a used code, and the device starts a new flow after a
  reactivation. A store error on the re-read is now a server error rather than
  `invalid_grant`, as for CIBA.

- **A tombstoned tenant's OAuth2 clients no longer authenticate (R1W1-03, #601,
  T-472; Low).** Client authentication read the client row, which lives until the
  tenant purge, and never the tenant, so after `DELETE .../tenants/{id}` the
  tenant's client could still start a CIBA request at `bc-authorize` (stored, and
  the user mailed), have the tenant's unexpired access tokens introspected
  `active`, and write revocation and PAR rows. Client authentication now reads
  the tenant once, after the credential, and a tenant that is gone is the
  `invalid_client` a wrong credential gets, at `client_credentials`,
  `bc-authorize`, introspection, revocation, PAR, the UMA ticket grant and token
  exchange from the `204` on; `bc-authorize` stores nothing and mails nobody. The
  grants use that read for `org_id` rather than reading the tenant again, so
  those four grants cost no extra read; the other endpoints cost one indexed
  read. The grants' answer for a deleted tenant changes from
  `invalid_request` ("unknown tenant") to `invalid_client`.

- **The conformance workflow validates its `axiam_image` input before it reaches
  `$GITHUB_ENV` (#592, R1W2-05).** The "Select the AXIAM image" step appended
  the dispatch input unchecked, so a value with a newline (possible through the
  API) could set any variable for every later step (`BASH_ENV`, `NODE_OPTIONS`)
  and a leading `::` line would have been read as a workflow command. The step
  now fails the job unless the value is a digest-pinned reference
  (`name[:tag]@sha256:<64 hex>`; empty still builds from the checkout), echoes a
  rejected value escaped on one line, and records its verdict for the report
  step, which says "(digest-pinned)" only for a value that passed.
  Release-pipeline only; no product behaviour changes.

- **`ammonia` moves from 4.2.0 to 4.2.3 (RUSTSEC-2021-0157,
  RUSTSEC-2021-0158).** The HTML sanitiser arrives only through
  `surrealdb-runtime`, which uses it for SurrealQL's `string::html::encode` and
  `sanitize`; AXIAM calls neither and has no direct dependency on it. The advisories
  were published after 1.0.0 was cut, and `cargo audit` in the Security Scan job
  failed on them. A `Cargo.lock` change only; no source or behaviour changes.

- **The CRL number can no longer go down (#615).** `thisUpdate` is clamped to
  the refresh epoch's end less one second and the entries to `thisUpdate`, so a
  datastore clock ahead of the epoch cannot raise a list's number and then lose
  it. There is no high-water row, because one would end the byte-identical lists
  of every replica (#608). The number stays monotone across a change of
  `AXIAM__PKI__CRL_NEXT_UPDATE_SECS` if and only if the new interval is at most
  twice the old; the PKI guide and contract §35 state the rule. Threat model:
  T-102 amended.

- **The CRL route no longer queues unauthenticated callers without bound
  (#616).** Each CA's re-sign is one spawned flight; callers that arrive during
  it wait at most the permit wait (5 s) and share its outcome, a `503` too, and a
  caller that hangs up no longer cancels the re-sign. Threat model: T-102.

- **A failed key release no longer makes a tenant CA's Vault forward refused for
  good (#617).** When Vault refuses a revoked CA's forward because the serial is
  still an issuer in the mount, the sweep re-releases the CA's own issuer and
  then forwards. T-470 names the single-mount dependency.

- **An erased account's certificate rows no longer keep personal data (#618).**
  The erasure clears the account's certificate `metadata` (keeping `user_id` as
  the retry key), and the new `certificate_retention` sweep deletes a row eight
  days past `notAfter` in live tenants — bounded per tick, stop-aware and safe
  with two replicas. One definition of the revocation grace now feeds the tenant
  purge's keep and the new grace. This replaces the 1.0.1 entry above that kept
  the rows for the tenant's lifetime. Threat model: T-187 amended.

- **A Vault refusal's text is sanitised before it reaches the audit log
  (#619).** The reason is masked (the `b.` token prefix included) and cut at
  both audit appends and both forward logs; the reason returned to the caller
  stays whole, because the sweep's matcher reads it. Threat model: T-470.

- **Four small races and edges close (#622).** (a) An orphan purge claims a
  tombstoned marker row under the orphan's id and re-checks for rows under the
  claim, and only the replica whose delete removes the marker records the purge;
  (b) both certificate issuance routes re-read the account after the create and
  revoke, answering `400` with nothing returned, when it is gone, and user
  deletion revokes once more after its tombstone; (c) `DELETE` of an unknown
  user revokes nothing; (d) the Vault failure record is conditional on the
  claim's lease. Threat model: T-472 corrected, T-336 amended.

- **Certificates on the same public key get different serials (#653).** Every
  local signing site draws a 20-octet random serial (top bit clear); Vault's
  `sign-verbatim` picks its own. Schema v99 records the serial and makes it
  unique per issuer. A relying party that keys on `(issuer, serial)` — the
  FreeRADIUS recipe's placement table does — no longer sees two certificates
  collide.

- **Certificate subjects refuse control characters and over-long names (#649).**
  The common name refuses control, bidi, zero-width and other format characters,
  stray spaces and more than 64 characters, never echoing the value; a CSR with
  two common names is refused and every subject attribute passes the same rules
  on the local and the Vault paths, before any Vault request. Threat model:
  T-461 amended and corrected.

- **SAML verifications no longer wait without bound on the crypto semaphore
  (#654).** A `CryptoGate` bounds every SAML acquire by
  `hash_acquire_timeout_secs`. A busy ACS answers the same `401` and body as a
  bad signature, metadata fails as before, and the IdP's SSO and SLO receivers
  answer `503` with `Retry-After: 5` and write no state; the IdP's own signing
  (authenticated) stays unbounded. Threat model: T-477, T-102 and T-474 amended.

- **The authenticated federation flow routes are limited by principal, not by
  address (#633).** The five routes key both limiter layers on the verified
  `(tenant, sub)` taken from the audit middleware's cached identity — no extra
  verification — so a backend relaying many users from one address is not one
  caller and one token used from many addresses is one. A sender-constrained
  token is keyed on `(address, tenant, sub)`, a request with no identity on its
  address. Each route keeps an outermost per-address backstop at ten times
  `end_session_per_min` (300 a minute at the default; in-process, per replica).
  Threat model: T-474 extended.

- **The device grant authenticates its client (#635).** Both device endpoints
  authenticate the client by its registered method, with the FAPI and `cnf`
  checks of the other grants; an unknown client costs one verify against a fixed
  hash; a foreign `client_id` is `invalid_grant` before the poll is recorded, so
  no refusal spends or reveals a grant; the public-client poll bucket is keyed on
  the route limiter's client address, not on the proxy (R110W3-01, which also
  fixes public code and refresh requests behind a proxy). RFC 8628's "no client
  authentication" holds for public clients only. See the upgrade note. Threat
  model: T-289.

- **The scope ceiling no longer withholds administrator-added scopes silently
  (#636).** `PUT /api/v1/oauth2-clients/{id}` of a `dcr` or `cimd` row refuses,
  with `422 scope_exceeds_ceiling`, a scope outside the effective
  `dcr_allowed_scopes`. See the upgrade note.

- **A forged export receipt can no longer set the purge bound (#637).** The
  actions `tenants.` and `gdpr.` are refused from AMQP (to the dead-letter queue,
  after the signature checks and before the nonce); a tenant purge deletes up to
  `min(exported_through, receipt timestamp)` of the receipt found in the deleted
  tenant's own log, and keeps the whole trail when there is none; deletion
  refuses a receipt that claims rows after itself. Threat model: T-118 corrected,
  T-472 amended.

- **The CIBA hint cap's rows are swept (#638).** The cap reads the previous
  window with a plain read, not an upsert, and the new `rate_limit_bucket` job
  deletes rows older than twice the longest window in use (600 s) plus a 60 s
  clock margin — bounded and safe with two replicas. Threat model: T-424 amended
  (T-422's note with it).

- **Residual paths after the tombstoned-tenant fix are closed (#641).** The
  tenant tombstone transaction deletes the tenant's `device_grant` rows, and a
  service-account (`sa_`) `client_credentials` request for a tombstoned tenant
  answers `invalid_client` after its verify instead of a distinguishable
  `invalid_request`. The other two paths of the issue were closed with #635. Threat model: T-472
  amended.

- **The IdP's self-checks parse with recovery off (#634).** Both
  `saml_idp/sign.rs` self-checks use the receiver's parser options; a source-scan
  test pins both calls.

- **The FreeRADIUS CRL fetch refuses a forged or older list (#643).**
  `docker/radius/fetch-crl.sh` installs only a `200` that parses, whose
  `openssl crl -verify` prints exactly `verify OK` (OpenSSL exits 0 on "verify
  failure"), and whose number is not lower than the installed one; it sends the
  stored entity tag (one well-formed tag, bound to the installed file's SHA-256),
  treats `304` as unchanged, holds a lock for the run, pins the scheme (`http://`
  only with `FETCH_CRL_ALLOW_HTTP=1`) and never follows a redirect. The guide
  links it; the end-to-end and a 64-check script harness run its refusals.
  Threat model: T-462 amended (still Open).

- **rustls moves from 0.23.45 to 0.23.46 (RUSTSEC-2026-0346 … -0349).** The
  advisories (secrets in `Debug` output, an ECH rejection that exposes
  outer-server data, Brotli certificate decompression of up to 1 GiB, a
  ServerHello key-exchange downgrade) were published after 1.0.0; `cargo deny`
  and `cargo audit` failed on them. The yanked `yoke-derive` 0.8.3 moves to
  0.8.4. `Cargo.lock` only, and the lockfiles of `examples/b3-mesh-delegation-grpc`
  and `tools/surreal-race-probe`; no source changes.

### Fixed

- The console's tenant Settings page no longer writes the organization's
  inherited `false` for the SAML IdP and SSF switches into a tenant's own
  override on an unrelated save: it sends a switch only when the administrator
  changed it or the tenant's override already carries it, and switching a
  surface back on removes the tenant's `false` so it follows the organization
  again. This supersedes the 1.0.0 note that the page sends both switches at
  their effective values on every save (#600).
- A line in the audit dead-letter file (`AXIAM__GDPR_AUDIT_DLQ_FILE`) is now
  `{"occurred_at", "reason", "entry"}` rather than the bare audit entry, so the
  file records when the event happened and why the row is there
  (`channel_full`, `channel_closed` or `datastore_error`); anything of yours that
  reads the file sees the new shape, and the replay recipe in the deployment
  guide reads both forms and carries the two fields into the replayed row's
  `metadata` as `occurred_at` and `dead_lettered_reason` (#595).
- In the minimal profile (`AXIAM__AMQP__ENABLED=false`), an outbound enqueue the
  in-process queue refuses no longer waits on the datastore on the caller's path.
  The `<kind>.delivery_abandoned` row is still written, one per refusal, but is
  handed to the audit middleware's non-blocking queue. The `WARN` for a refusal
  is logged for the first one of a kind and then at most once a minute, with the
  count suppressed since (#596).
- Refused outbound enqueues can no longer crowd request rows out of the audit
  queue, where a SCIM reconciliation used to leave one row per in-scope user and,
  for a tenant above about five thousand users, fill the queue and drop every
  tenant's request rows. In the minimal profile a reconciliation now **waits for
  room** in the in-process queue instead of being refused — it runs in the
  cleanup task, so no request waits — leaving a quarter of the queue to live
  changes, and it offers the target's links (refused erasure `DELETE`s first,
  then every other linked account, which is what deprovisions) before its
  in-scope users. Only a closed queue, the run's five-minute deadline or a stop
  ends its offers, for the rest of that step: what it held back is one
  `scim_push.delivery_abandoned` row with `refused_count`, and the repairs of the
  downstream read are still offered after it. A provisioning fan-out and a
  linked user's groups do not wait (one runs on the request, the other on the
  queue's own consumer): they stop at their first refused enqueue and record
  the rest as one such row. (An earlier revision of this entry had every bulk
  run stop at its first refusal, "the next run offers them again"; for a target
  larger than the queue every run stopped at the same user, so its links and
  repairs were never offered — R101-01.) The audit queue also keeps a quarter of its room (1 024
  of 4 096 rows) for request rows: a refusal row that finds only that reserve is
  shed and counted in the new `GET /health/jobs` field
  `request_audit.outbound_abandoned_dropped`, never in `request_audit.dropped`
  (which again counts request rows only) and never in the dead-letter file
  (#596).
- An orderly stop no longer waits without a bound for the cleanup task: it is
  told to stop before the drains, starts no further sweep, GDPR erasure or
  export, and is given 5 s after the audit drain (2 s after a lost lease) before
  the sweep it is in is cut, so a long sweep at `SIGTERM` no longer meets the
  orchestrator's kill. The `SIGTERM` stop now adds up to 38 s inside the 40 s
  grace period (37 s as first written; #628 made the lease release a step of the
  budget); the dead-component backstop moves from 35 s to 39 s. In the
  minimal profile, the stop after a lost lease fits its 15 s backstop: requests
  still in flight 5 s after the loss are cut (closed without a response) so the
  audit drain runs, where before a slow request held the drain until the
  backstop ended the process. The deployment guide says what each stop can cut
  and by how much (#598).

- The conformance gate no longer reads a newly parked module as green (#593,
  R1W2-06). `gate.py` tolerated `WAITING` whatever the baseline said, so a
  regression that made a module park instead of fail passed. A second baseline,
  `conformance/baseline-unattended.json`, records per plan the modules that park
  on the runner for want of a browser (recorded from run 38317560409: 27 for
  `mtls`, 27 for `self-signed`, 40 for `private-key-jwt`), and `WAITING` is a
  regression for any module it does not list; the gate fails closed on a missing
  or malformed baseline. Green now means the modules that complete unattended
  passed. Release-pipeline only.

- The SSF streams page no longer reverts a receiver's change, and a stream `PUT`
  can be made conditional on the version the form read (#590, R1W2-03). The page
  built its `PUT` from the form's load-time state, so a receiver that paused the
  stream or narrowed `events_requested` between the form's load and its save was
  reverted; and when the administrator removed every event the receiver had
  narrowed to, `events_requested` was omitted, which the API reads as every
  allowed event — more events about the tenant's users than the receiver asked
  for. `PUT /api/v1/ssf/streams/{id}` takes an optional `expected_updated_at`: a
  version that is not the stream's current one is `409` and nothing is written;
  absent keeps the old behaviour, so an existing client is unchanged. The page
  sends it, always sends the stored narrowing cut to the new ceiling, and
  refuses a save that would leave none of the receiver's events; it sends `[]`
  ("none") only when the receiver's own narrowing already is `[]`. An absent
  `events_requested` still means every allowed event, so an SDK's update helper
  must send what it read (contract 1.61 §32; #631). Threat model: T-406 amended.

- The GDPR records' dead letter no longer blocks the request worker, and is
  durable and owner-only (#594, R1W2-07). `gdpr.data_export_requested` and
  `gdpr.erasure_requested` reached the dead-letter file
  (`AXIAM__GDPR_AUDIT_DLQ_FILE`) from request handlers through synchronous file
  I/O on an actix worker, the file was created under the process umask (`0644`)
  and it was never synced. The write now runs on the blocking pool and is
  awaited, so the record is on disk when the handler moves on; the file is
  created `0600`, and an existing one that group or others can read is tightened
  to `0600` when it is next opened (a warning if it is another user's, and the
  record is still written); the data is synced after each GDPR record and each
  writer batch. **Upgrade note:** a log shipper or sidecar that read the file as
  another user loses access; run it as the server's user. (The issue's second
  sub-item, two records sharing a line, did not hold: each record is one
  `write_all`, and a test now pins it.) Threat model: T-108 amended.

- **The bootstrap Vault client is built, and tested, through the one builder
  that never follows a redirect (#620).** `axiam_auth::secrets::bootstrap_client()`
  shares its no-redirect builder with the private-CA client, and the redirect
  test builds through it (checked by mutation). Threat model: T-476 corrected.

- **Two rate-limit buckets no longer share a name with existing ones (#632).**
  The authenticated SAML ACS and OIDC callback were registered under
  `federation_saml_acs` and `federation_oidc_callback`, the names of the public
  first-time-SSO routes, so each pair was one counter with two limits; they are
  now `federation_link_saml_acs` and `federation_link_oidc_callback`. A
  source-scan test (`rate_limit_bucket_names_test.rs`) fails on a repeated
  bucket name; the two intentional exceptions (`directory_config`, `uma_rreg`)
  are listed with their exact counts. This corrects the 1.0.1 entry above, which
  claimed a bucket of its own for each route.

- **The tenant audit export and its receipt use the datastore's clock (#640).**
  `AuditLogRepository::datastore_now()` (required, with no `Utc::now()` default)
  bounds the export, and the receipt is written after the last page, so the
  bound and the audit timestamps are on one clock. Threat model: T-118.

- **Text and hygiene after the 1.0.1 OAuth2 wave (#642).** The reason for voiding
  a deleted client's device grants is corrected where it was written (the poll
  authenticated no client; a CIMD client cannot hold either grant — the `#610
  (d)` entry above, T-289), the client `DELETE` text lists device grants and
  CIBA requests, CIBA mints no ID token without `openid`, and `boot.rs` is
  re-indented; the OpenAPI document carries the wave's changes.

- **Ed25519 private keys are returned as PKCS#8 v1, which OpenSSL 3.0 reads
  (#651).** `ring` wrote the long version-2 form (an embedded public key) that
  OpenSSL 3.0.13 refuses; the four `serialize_pem` sites now return the RFC 8410
  version-1 form (`openssl pkey` exits 0). The FreeRADIUS guide's re-encoding
  workaround is gone. See the upgrade note for keys issued earlier.

- **The conformance workflow's `module_timeout` no longer reaches bash
  arithmetic (#623).** `fapi-conformance.yml` validates `plan_name` and
  `module_timeout` in a first step, before checkout, with the inputs passed
  through `env:` and errors `%q`-escaped; `conf_require_uint` in `lib-env.sh`
  refuses a non-numeric value before any arithmetic in `run-plan.sh` and
  `run-some.sh`; `validate_inputs_test.sh` (281 checks) runs in CI. A dispatch
  with `a[$(…)]` failed in the validation step with the value only escaped.

- **A cut erasure keeps its audit row (#624).** A user's whole erasure runs as a
  unit of its own (`cleanup::AuditedWork`) from the pipeline through the
  `account_deletion` completion and `gdpr.user_pseudonymized`; the stop
  waits for it inside the cleanup bound, and the unit gives itself up before its
  point of no return (the anonymization), never crossing it once the stop has
  been requested. A unit cut past that point is logged and listed in T-444.

- **A cleanup cut no longer holds a tenant purge for an hour or loses its record
  (#655).** The same design for a tombstoned tenant's purge (claim →
  `tenants.purged`) and an orphan's: the stop is checked between tenants, the
  purge stops before the removal of the tenant row, and a drop guard releases
  the claim on every exit but success, so the next start purges at once. The
  guide's list of what a cut cleanup can leave is restated. Threat model: T-444
  and T-472 amended.

- **The GDPR dead letter's structured event can no longer be skipped (#625).**
  `axiam.audit.dlq` is emitted before the file append, and the file's failure has
  an event of its own. The append is not spawned (a detached write would escape
  the bounded stop join); the residual is in T-108.

- **Turning a surface back on under an organization `false` says it stays off
  (#627).** After a save that turned the SAML IdP or SSF switch on, the tenant
  settings page says it stays off while the organization keeps it off — only
  then, never on a failed read-back.

- **The lease release is inside the stop budget, and the REST cut is tested
  (#628).** The cleanup task is told to stop as soon as the REST listener
  returns and at a lease loss itself, which closes the 0 – 7 s gap; the lease
  release is a 1 s step of the budget (`ShutdownBudget::lease_release`), so the
  orderly stop is 38 s and the backstop 39 s (see the upgrade note); and the
  lost-lease cut of a request in flight is tested through the listener, with a
  sign-in whose body is held.

- **The unattended conformance baseline records where it came from, and the
  gate refuses a plan it does not know (#630).** `gate.py` refuses a plan that
  `baseline.json` does not name unless `--new-plan` says so (37 unit tests), and
  `baseline-unattended.json` was re-recorded from `fapi-conformance` run
  38779757053 — its plans are identical to the old lists, so only `source` gained
  the dated provenance.

- **A check that the FreeRADIUS recipe vendors nothing (#648).**
  `scripts/check-radius-vendors-nothing.py` (with a self-test) runs in
  Architecture Invariants; T-454 cites it beside `cargo-deny`'s licence list and
  states what it does and does not catch.

- **The `radius-e2e` path filter covers what the end-to-end depends on (#650).**
  `crypto.rs`, `subject.rs`, `server.rs` and the check script join the filter.

- **`Tunnel-Private-Group-Id` is written with its tag (#652).** The guide and
  the end-to-end write the three VLAN attributes with `:0`; FreeRADIUS 3.2.8
  encodes `Tunnel-Private-Group-Id:0` exactly as the untagged form, so the
  end-to-end pins the Accept's octets and fails on any non-zero tag. The design
  note's "tag `0x00`" lines are corrected, dated.

- **An administrative `Service-Type` is refused with `400`, matching the
  OpenAPI document (#700, R110W6-02).** A reply-profile create or replace naming
  `administrative_user` or `nas_prompt_user` was answered `403
  authorization_denied` naming `network:grant_admin`, a permission nobody can be
  granted while the administrative class is disabled. The write gate now
  refuses it before any permission check, with `400 validation_error` and one
  `reply_profile.write_refused` row (rule `3.3:admin-class`), which is what the
  published `RadiusServiceType` says. `sdks/openapi.json` and the contract are
  unchanged: §36.3 rule 5 already tells an SDK to depend on neither status.
  T-478 carries a dated correction.

### Documentation

- **SDK contract 1.61: the 1.0.1 fields (carried by contract 1.62, below).** `sdks/CONTRACT.md` records, in the new **§34.5** and
  marked inline where each rule lives, what 1.0.1 added to the surface an SDK sees. Additive,
  and the only SDK work: `Certificate.user_id` and the optional `user_id` on certificate issue
  and CSR signing, with the rule for which certificates deleting, erasing or linking an account
  revokes (§27.11 rule 5, #533); `SsfStreamInput.expected_updated_at`, the `409` it carries and
  the three meanings of `events_requested` on a stream update, which every update helper must
  send as read (§32.2, §32.3 rule 4, #590); and `CibaPendingList.total_pending` and `truncated`
  (§33.3 rule 16, #599). Informative: the per-hint cap on `bc-authorize`, the SHA-1 escape hatch
  admitting SHA-1 only, the assertion-certificate audit names, a managed client's scopes under the
  tenant's current policy, the certificate revocation list's cache lifetime and replica-identical
  bytes (under a fixed interval and agreeing clocks; #615 narrows the cases where the number
  falls to an interval change beyond twice the old one), a CA's revocation under Vault custody, the device grant's account check, the removal of a
  client or a tenant, and the `400` for an unsafe `backchannel_logout_uri`. No operation is added;
  `openapi.json` and `management-registry.json` are regenerated by the same release, and every
  SDK re-syncs.

- **The open-register prose and T-469 (#597).** The sentence that read "with one
  exception — T-447" had already been corrected to "with no exception" in model
  2.40.0, where T-469 is Mitigated; the tree was checked again for 1.0.1 and
  nothing changed.

- **Text behind the code after the certificate and Vault fixes (#621).** (a) The
  admin guide and the Operate page say a revoked certificate's row is kept
  "eight days after it expires"; (b) `vault_revocation`'s real failure rule is
  stated; (c) `crates/axiam-server/tests/crl_purge_margin.rs` pins
  `REVOCATION_GRACE_SECS` at no less than the longest CRL `nextUpdate` plus a day
  (it fails at seven days); (d) the Operate page lists every sweep.

- **#626 — already done in 1.0.1.** The 1.0.1 notes carry an entry each for
  #590 and #594, written by 1.0.1's own release task; they are in this section
  (#626).

- **#629 — already done in 1.0.1.** The deployment guide, both Compose files, the
  Kubernetes manifest and the Operate page list the five stop steps and the
  lease-loss drain of 3 s; 1.1.0 changes the arithmetic itself (the upgrade note
  on the 38 s stop), and the same places state the new sum (#629).

- **The FreeRADIUS guide states what the CRL reload re-reads (#644).**
  `ca_path_reload_interval` re-reads the CA directory, not `ca_file`; replace
  `ca.pem` atomically and never delete it without a restart, and an "Error
  replacing X509 store" line means the old trust still holds.

- **The revocation lag includes HTTP caching (#645).** Fetch the list direct or
  with `no-cache`; the stated bound is the fetch interval plus
  `ca_path_reload_interval` plus the session's `Session-Timeout`, plus any shared
  cache's `max-age`. The design note's cell carries a dated correction.

- **The guide covers RadSec's and the NAS's halves of Blast-RADIUS (#646).**
  `require_message_authenticator = yes` on the RadSec client and the NAS's own
  half are stated.

- **#647 closes as superseded by #651.** The guide's Ed25519 re-encoding
  snippet, which left the private seed on disk, is gone: keys are returned as
  PKCS#8 v1, so there is nothing to re-encode (#647).

- **API clients can no longer widen a stream narrowing by mistake (#631).**
  Contract 1.62 requires every SDK to offer a change-taking form of the SSF
  stream update, so a helper sends what it read and a caller states only the
  change; the plain converter keeps a documented duty. The eleven SDKs port it,
  and the OpenAPI text and §32 say the same.

- **Contract §33.3 rule 16 states the CIBA list's per-address backstop (#656).**
  §27.15 note 10, stale since 1.0.1, is corrected with it, and the route's
  OpenAPI response description names the backstop.

- **SDK contract 1.62.** `sdks/CONTRACT.md` records it in §34.6, items (a) – (ae):
  the `network` management namespace (§36, twelve operations, whose full-body
  `PUT`s are `replace_*` writes, §27.4 rule 5) and its manifest namespace
  (§27.6.2); the device grant's credential at both endpoints (§14.1, §14.2),
  with client secrets in the form body only; the change-taking SSF form; the
  rule that `null` on a request member is dropped and the request `user_id` is
  an untyped string; a converter over a typed `updated_at` keeps the server's
  string; the three-meanings text at the `update_stream` call site;
  `rate_limit_exceeded` replaced by the code's `slow_down` in §33.3 rule 13; no
  session or adopted credential on any `/oauth2/*` request (§6.1 rule 11, §12.1
  rule 3, §14.6); the reserved `tenants.` and `gdpr.` actions (§8, §8b); the
  `reason_code` on a network `409`; pruning of a manifest is a MAY, and none of
  the eleven SDKs prunes. The registry is 202 operations in 29 namespaces.

- **Threat model 2.42.0: the 1.1.0 release in one model.** The model is **487
  threats, 454 mitigated / 23 open / 10 not applicable** (2.40.0: 475, 437 / 17 /
  21; 2.41.0, the never-tagged 1.0.1, 477, 443 / 19 / 15). T-476 (a Vault
  redirect carries `X-Vault-Token` off-host) and T-477 (a received XML signature
  chooses what the verifier evaluates) entered at 2.41.0, Mitigated; T-478 …
  T-487, for the network write gate and the decision route, enter now, six of
  them Mitigated and T-481, T-483, T-484 and T-486 Open. T-449, T-454, T-456 and
  T-459 moved from Not applicable to Mitigated for the FreeRADIUS recipe and
  T-450 and T-462 to Open; D4 moves T-457, T-461, T-463, T-464 and T-468 to
  Mitigated and leaves T-462 Open. Open at High or Critical are eleven, none a
  defect awaiting a fix in AXIAM's code. Entries amended or corrected with a
  dated note in their own text include T-39, T-55, T-67, T-69, T-102, T-108,
  T-112, T-118, T-163, T-187, T-212, T-275, T-289, T-336, T-406, T-415, T-422,
  T-424, T-444, T-445, T-453, T-454, T-459, T-461, T-462, T-470, T-472, T-474,
  T-475, T-476, T-477, T-478, T-481, T-483, T-484 and T-486. The five copies
  (`Axiam.json`, `threat-model-stride.md`, `threat-modeling-and-security.md`, the
  website's generated model and its Security page) and
  `docs/compliance/FINDINGS.md` are brought to one statement. The release's F4
  reviews are the `claude_dev/security-review-release-1.1.0-*.md` files, one per
  wave W1 – W6 and one for the combined branch; they found three Medium findings
  in the release's own diff (R110W1-01, R110W3-01, R110W6-01), all fixed in the
  wave, and nothing Medium or higher in the combined review. Their Low and
  Informational findings are #664 … #715 on the `1.1.x` milestone.

- **The eleven client SDKs** carry contract 1.62 in their `[1.1.0]` change logs
  (their unreleased `[1.0.1]` sections are folded into it); each lists what
  changed in it. A conformance review of the eleven ports
  (`claude_dev/sdk-contract-1.62-conformance-review.md`) found no High and three
  Medium findings, all fixed in the SDK pull requests: the C and C++ shared
  libraries grew public structs without a new `SOVERSION` (now 2), and PHP blanked
  an unseen SSF event-type URI. Five SDKs now withhold the session or adopted
  bearer on `/oauth2/*`. The deployment guide, the Compose and Kubernetes
  comments and the Operate page state the stop arithmetic as `boot.rs` does, and
  the guide's list of what a cut cleanup can leave is the one #655 left.

### Deferred to 1.1.x

What 1.1.0 does not contain, named so that nobody has to infer it. Each item is
an open issue on `ilpanich/axiam`.

- **Open past the tag, the maintainer's:** #513 — the OpenID Basic OP and FAPI
  2.0 certification submissions and the sign-off table in
  `docs/conformance/REVIEW-JUDGEMENTS.md`.
- **Benchmark currency:** #561 — run 6 against Keycloak 26.8.0, Zitadel v4.19.4
  and authentik 2026.8.3. Until it lands, the website's benchmark page states
  that its numbers are run 5.
- **RADIUS option A, the native front end:** not built and declined (G-11); the
  reopen condition is on record in the spike. D4 (#563) is in this release.
- **#675, the administrator `PUT` that would turn a device-only client
  public:** the boot warning and the upgrade note above ship; the issue stays
  open for the `PUT`.
- **Filed from the release's reviews, all on `1.1.x`:** #664 … #715 — #664 …
  #669 (wave W1), #670 … #674 (W2), #675 … #686 (W3), #687 … #692 (W4), #693 …
  #698 (W5), #699 (the quick-bench recipe), #700 … #709 (W6), #710 (the 1.63
  contract items) and #711 … #715 (the combined review). Among them: #686 and
  #711, the per-address limiters key on a caller-written `X-Forwarded-For`
  without an appending proxy; #712, the boot warning's count of clients on a very
  large installation; #714, an orphan purge cut before its claim exists;
  #702 and #703, the network write gate's residuals (T-483, T-484, kept Open);
  #701 (T-481) is fixed in this release for the role writes, and T-481 stays
  Open for the writer's own rights and a binding's account. #700 is fixed in
  this release too: an administrative `Service-Type` is a `400`. The eleven SDK repositories carry their own follow-up issues for the
  conformance review's Low and Informational findings (e.g.
  `ilpanich/axiam-rust-sdk#132`, `ilpanich/axiam-python-sdk#99` and `#100`).

## [1.0.0] - 2026-10-10

#### What 1.0.0 means

AXIAM 1.0.0 is the first stable release. REST, gRPC, AMQP and the SDK contract
are under semantic versioning from here; security fixes ship in `1.0.x`. For an
integrator, a `1.x` release promises the following:

- **No breaking change to those four surfaces within `1.x`.** The REST API as
  the OpenAPI document (`sdks/openapi.json`) describes it, the gRPC services in
  `proto/`, the AMQP messages in `docs/api/asyncapi.yml` and the SDK contract
  (`sdks/CONTRACT.md`, at **1.60** for this release) change within `1.x` only in
  ways a client written against 1.0.0 keeps working with — a new route, a new
  optional field. An incompatible change waits for `2.0`.

- **Security fixes ship as `1.0.x` patch releases, and only the latest `1.0.x`
  patch is supported** (`SECURITY.md`, "Supported versions"). No alpha or beta
  pre-release is supported any longer.

- **The eleven client SDKs** (Rust, TypeScript, Python, Java, Kotlin, C#, PHP,
  Go, Swift, C, C++) are tagged `v1.0.0` in the same release run and carry
  contract 1.60; each SDK's own changelog lists what changed in it.

- **No independent third-party audit has been performed; the shared-responsibility checklist applies.**
  The OpenID Foundation conformance runs the project publishes are self-runs,
  not certifications (#513 stays open past the tag); the STRIDE threat model,
  the compliance matrices and the checklist are on the website's Security
  section.

#### The beta line

AXIAM reached 1.0.0 through an alpha line that began on 15 July 2026 and
nineteen betas, `1.0.0-beta01` (26 August 2026) to `1.0.0-beta19` (7 October
2026); their sections below record what each one added, and nothing in them is
repeated here. `v1.0.0-beta18` (6 October) is the last pre-release tag on the
repository, and the client SDKs were last tagged at `v1.0.0-beta17`.
`1.0.0-beta19` was prepared — its release pull request (#575) merged on 7
October with the version bump and the section below — but its tag was never
pushed, so no beta19 image, GitHub Release or npm package was published,
although its dated section below and the website's news post presented it as
released: the code merged and the tag was skipped. 1.0.0 supersedes it, so an upgrade from
`1.0.0-beta18` takes in the beta19 section as well as this one.

#### Upgrading from the beta line — read before you upgrade

Each of these changes what an existing deployment, integration or script sees
after the upgrade; the full entry is in the section named. Schema migrations v85
and v90 – v94 run at startup like every earlier one.

- **SAML: an identity provider that signs with SHA-1 is refused (#531,
  decision D-3).** Sign-in through an IdP that still signs its responses with
  `rsa-sha1` fails at the signature check. Move the IdP to SHA-256; until you
  can, set `allow_sha1_signatures: true` on that federation configuration alone
  (`POST`/`PUT /api/v1/federation-configs`, or *Accept SHA-1 signatures* in the
  console) — turning it on is audited as `federation.sha1_signatures_allowed`.
  A response or IdP metadata document that carries a DTD is refused whatever
  the configuration (#531, #530), and IdP metadata is now cached for up to 24
  hours, so an IdP's new sign-in URL is picked up when the copy expires or at
  once when the configuration is saved (#530). *Changed*, *Security*.

- **Deleting a tenant erases it (#523).** The answer is still `204`, but the
  tenant is tombstoned at once (its sessions and refresh tokens revoked in the
  request) and its data purged by the cleanup job within one cleanup interval
  (5 minutes by default); its slug stays taken (`409`) until then. The first
  sweep after the upgrade also purges the rows tenants deleted with an earlier
  version left behind (not their audit entries), with one `tenants.purged`
  record (`metadata.orphan: true`) each. The tenant's own audit entries are
  purged with it, so export them first (T-118). A service account's access
  token, and a user's on gRPC unless `AXIAM__GRPC__STRICT_REVOCATION=true`,
  runs out within its lifetime rather than at the deletion. The tenant's
  certificates and signing CAs are revoked in the request too, and stay on their
  issuers' revocation lists until they expire (R1W1-01), so a purged tenant
  leaves revoked certificate rows behind until then. *Security*.

- **`tls_client_auth` accepts only the client's own organization's chain
  (R1W1-02, T-475).** An OAuth2 client registered for `tls_client_auth` must
  present a certificate AXIAM issued in its own tenant, or one whose verified
  chain ends at a CA held by its own organization. A CA you trust only through
  `AXIAM__SERVER__TLS__CLIENT_CA_PATH` no longer authenticates such a client:
  import it, keyless, into the client's organization
  (`POST /api/v1/organizations/{org_id}/ca-certificates/import`). Refusals stay
  `invalid_client`. *Security*.

- **Deleting an OAuth2 client revokes what it was granted (#517).** Deleting a
  client, or the unused-client sweep evicting one, signs its users out of it at
  the next refresh and voids any authorization in flight, for every kind of
  client; issued access tokens run out on their own. *Security*.

- **Device approval takes a console sign-in only (#549).**
  `GET /api/v1/device/verify` and `POST /api/v1/device/decide` answer `403`
  (`authorization_denied`) to a token AXIAM minted for an OAuth2 client — a
  token carrying `client_id` — as the CIBA approval routes have since
  1.0.0-beta18. The user approves on the verification page. *Security*.

- **Webhook deliveries no longer follow redirects (#555).** A receiver that
  answers with a redirect (an `http` to `https` upgrade, a trailing-slash or
  host canonicalisation, a load balancer hop) now fails every attempt and is
  dead-lettered: re-register each such webhook at its final URL. *Changed*.

- **The stop grace period is 40 s (#569, #554, #555).** The REST shutdown is
  now 20 s, then up to 5 s for the gRPC server, 2 s for the minimal profile's
  in-process outbound queue and 5 s for the audit drain, with a fatal-stop backstop at 35 s. The
  shipped Compose files and `k8s/server/deployment.yml`
  (`terminationGracePeriodSeconds: 40`) carry it; if you copied the earlier
  settings into your own manifests, give the server at least 40 s. A dying
  consumer or gRPC server now stops the process in order, still exiting
  non-zero. *Fixed*, *Changed*.

- **An email relay on `localhost` is refused, and a private one must be listed
  (#529).** An SMTP host on a private address needs its network in
  `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS` (comma-separated CIDR blocks), or
  every send to it fails; a relay on `localhost` is refused whatever the list
  says (run it as a service on a listed network). An HTTP provider's `api_url`
  must be `https` and globally routable, with `AXIAM__PKI__SSRF_ALLOWED_HOSTS`
  as its exception list. A
  stored configuration that breaks the rule fails at the send, so read the mail
  consumer's log after upgrading. Moving a configuration to another SMTP server,
  port or TLS mode, or another `api_url`, now requires the password or API key
  in the same request (#525). *Security*.

- **Notification rules mail once per event type and window, 15 minutes by
  default (#551).** Existing rules take the default, so a second incident of the
  same type within 15 minutes arrives as a count in the next mail; lower a
  rule's `window_minutes` (1 at least) where that matters. A custom
  admin-notification template shows the count only if it uses
  `{{suppressed_count}}` and `{{window_note}}`. *Security*.

- **Alerts on lost audit rows must move (#553).** The per-row `Audit channel
  full` log line is gone: alert on `GET /health/jobs` (`status: degraded`, the
  new `request_audit` object) or on the `axiam.audit.loss` log target at
  `ERROR`. An invalid `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES` stops the boot.
  *Security*.

- **The audit dead-letter file is provisioned; replay it before a rollout
  (#552).** `docker-compose.prod.yml` gains the `gdpr-audit-dlq` volume and an
  init service (`just prod-clean` deletes the volume, so replay it first); the
  Kubernetes server writes to an `emptyDir` that does not survive the pod's
  deletion, so replay the file before rolling the Deployment while it holds
  rows. If you replayed a dead-letter file with the previous recipe, the rows it
  created break that tenant's audit listing: remove them and replay with the
  corrected statement. *Security*.

- **A federation update's explicit `null` now clears the field.** A client
  that serialises every member of `PUT /api/v1/federation-configs/{id}` as
  `null` now clears those fields; send only the fields you mean to change.
  *Fixed*.

- **Vault-backed PKI: the Vault token needs `update` on `pki_int/revoke`
  (T-470, a #565 follow-up).** A revocation of a `vault_pki` CA's leaf is now
  forwarded to Vault; without that capability every such revocation is audited
  as pending and the new `vault_revocation` job keeps failing. *Security*.

- **`/oauth2/authorize` is rate-limited, 30 a minute per IP (#532).** Behind a
  large NAT or proxy, or for a conformance or load rig driving authorizations
  from one host, raise `AXIAM__RATE_LIMIT__END_SESSION_PER_MIN`. *Security*.

#### Smaller behaviour changes an integrator may meet

- Token exchange: an `actor_token` not issued to the exchanging client is
  `400 invalid_request` (#518).

- A locked, inactive, anonymized or deleted account's tokens are `active: false`
  at introspection and answered `401` at UserInfo (#520); a `fapi2` client's
  `claims` naming `id_token.sub` with a value is refused (#520); a refresh keeps
  only the scopes the client is still registered for (#520).

- Revocation and introspection: a body `client_id` that disagrees with the Basic
  `Authorization` header is `400 invalid_request`; `client_id` in those form
  bodies becomes optional in the OpenAPI document (#526).

- Under hash-permit saturation a locked account's login answers `503`, and every
  refused gRPC `ValidateCredentials` answers `UNAVAILABLE`, as a wrong password
  does; a refusal also takes as long as one (#564).

- `tls_client_auth` refuses a revoked AXIAM-issued certificate at once; an
  invalid `AXIAM__PKI__CRL_BASE_URL` or `AXIAM__PKI__CRL_NEXT_UPDATE_SECS`
  stops startup; certificates issued before 1.0.0 carry no CRL distribution
  point (#565).

- The console's tenant Settings page sends the SAML IdP and SSF switches at
  their effective values on every save (#536).

- The minimal profile writes a new `<kind>.delivery_abandoned` audit action for
  a delivery lost at a stop (#555); a failing SCIM target's queued references
  can dead-letter without a request while its breaker is open (#550).

- SDK users: contract 1.60 makes a replay store fallible (Rust's
  `ReplayStore::check_and_record` and Go's store interface change, D-7) and
  keeps hostname verification with a custom CA (§6); see each SDK's changelog.

### Added

#### Federation and PKI

- **A certificate revocation list per issuing CA** (#565, P23W6-10). Each CA
  whose key AXIAM holds publishes a signed RFC 5280 CRL (version 2, DER,
  `application/pkix-crl`) at `GET /pki/v1/{org_id}/ca/{ca_id}/crl`:
  unauthenticated, rate-limited per IP in a bucket of its own
  (`AXIAM__RATE_LIMIT__CRL_PER_MIN`, default 60), signed with the CA's key
  through the custodian that holds it (RSA-4096 and Ed25519), with a CRL
  number, the CA's key identifier, `nextUpdate` a configured interval ahead
  (`AXIAM__PKI__CRL_NEXT_UPDATE_SECS`, default one day, 300 s – 7 days, never
  past the CA's expiry) and an entry for every revoked, unexpired leaf and
  subordinate CA it signed. `Cache-Control: public, max-age` runs to
  `nextUpdate`, with `ETag`, `Last-Modified` and `304` on `If-None-Match`. Every
  certificate AXIAM signs from now on — generated and CSR-signed leaves, and
  tenant signing CAs — carries a CRL distribution point naming its issuer's
  list, built from the new `AXIAM__PKI__CRL_BASE_URL`, else the issuer URL;
  with neither an absolute URL the extension is omitted and the server warns at
  startup. A revoked or expired CA, a keyless imported anchor and a `vault_pki`
  CA answer `404`. **Upgrade notes:** schema migration v90 adds a revocation
  date to both certificate tables (a certificate revoked earlier is listed from
  its `notBefore`); certificates issued before this release carry no
  distribution point, so point their relying parties at the route by hand; an
  invalid `AXIAM__PKI__CRL_BASE_URL` or `AXIAM__PKI__CRL_NEXT_UPDATE_SECS` stops
  startup. The OpenAPI document gains the route under a new `pki` tag.

- **SAML: an optional metadata signing certificate for an external IdP**
  (#530, P23W3-07). A SAML federation configuration takes
  `idp_metadata_signing_cert_pem` (`POST`/`PUT /api/v1/federation-configs`,
  returned by every read; *Metadata Signing Certificate* in the console's SAML
  form): the PEM certificate the identity provider signs its metadata document
  with, distinct from `idp_signing_cert_pem`, which verifies assertions. Set,
  the metadata is read only through that signature (see *Security*); `null` on
  an update clears it; a non-SAML configuration answers `400`
  (`validation_error`). **Upgrade notes:** schema migration v93 adds the
  optional column; no existing configuration has one, so none changes
  behaviour until an operator sets it.

#### CIBA and the console

- **A signed-in user's pending CIBA requests are listed, so an account with no
  vouched address can approve one (#566).** D-74 mails the approval prompt only
  to an address something vouches for, and the approval page was reached only by
  the mail's link, so a federated account (which stays `PendingVerification`,
  T-160) never learned its request's id and the client saw `expired_token`. New
  `GET /api/v1/ciba/requests?status=pending` returns the caller's **own** pending,
  unexpired requests, soonest expiry first (at most 50): the client's name, the
  binding message, the scopes, the requested `acr`, the expiry, and the
  `request_id` and `version` the existing approval page uses; never the
  `auth_req_id`. Another user's, a decided and an expired request are absent, so
  the list is no oracle (T-430). Only `status=pending` exists; any other value is
  `400`. The route is a console surface under the approval routes' rules: a
  console sign-in only (a token AXIAM minted for an OAuth2 client is `403`), and a
  rate-limit bucket of its own under `AXIAM__RATE_LIMIT__CIBA_APPROVAL_PER_MIN`
  (default 30 a minute per IP, never moved by a profile). The console's user menu
  shows a badge with the count, refreshed about once a minute and when the menu
  opens, and lists the requests, each opening the approval page. The decisions are
  unchanged (CSRF, the version read, the deciding session audited). The D-74
  decision stands; the limitation noted under 1.0.0-beta18 (a federated account
  gets no approval mail and cannot reach the page) no longer holds. T-446, T-431
  and T-447 are amended (statuses unchanged).

- **The console shows and switches the SAML identity provider and the SSF
  transmitter (#536).** Until now an administrator could not see from the
  console which third parties receive security events about a tenant's users, nor
  turn either surface off during an incident: `saml_idp_enabled` and
  `ssf_enabled` were changed only through the settings API, and there was no SSF
  page. **Settings:** both are now switches on the organization's Settings tab
  (the only place either is turned on), on the tenant's Settings page and as a
  group in the tenant's Security Overrides, with the layered state shown: a
  surface the organization disabled reads "Disabled by the organization" and
  cannot be switched on, one the tenant switched off says so, and an enabled SSF
  transmitter that is inactive (a deployment of more than one tenant without
  per-tenant issuers) says why. **SSF Streams** (Identity group, `/ssf`, seen with
  `ssf_streams:read`; register, replace and delete need `ssf_streams:write`) lists
  each stream's receiver, audience, delivery method, endpoint, status and who set
  it, with `events_delivered` beside `events_allowed`. The push
  `authorization_header` is write-only and never shown; the form says that moving
  a push endpoint to another origin requires it again and refuses the save
  without it; an edit that loses a race (`409`, T-406) reloads the list and says
  the stream changed. T-406 is amended (status unchanged). Upgraders: the tenant
  Settings page now sends both switches at their effective values on every save;
  before, a tenant that had switched a surface off was put back on the
  organization's value by an unrelated save, and so was one saved from the Security
  Overrides panel, which now carries a group for them.

#### Commit summaries

- Updated website to 1.0.0

- Show and switch the SAML IdP and SSF surfaces; SSF streams page (#536)

- List a signed-in user's pending requests so an unmailed account can approve (#566)

### Changed

#### SAML federation

- **SAML: identity-provider responses signed with SHA-1 are refused**
  (#531, P23W3-08, decision D-3). AXIAM's SAML service provider now verifies an
  IdP's response with the SHA-2 RSA and ECDSA algorithms only (RSA- and
  ECDSA-SHA-256, -384 and -512, for the signature and its digests), as its own
  SAML identity provider already did for the requests it receives. **Behaviour
  change / upgrade notes:** sign-in through an IdP that still signs with
  `rsa-sha1` fails at the signature check after upgrading. Move the IdP to
  SHA-256; if it cannot yet, set the new per-federation escape hatch
  `allow_sha1_signatures: true` on that configuration
  (`POST`/`PUT /api/v1/federation-configs`, or *Accept SHA-1 signatures* in the
  console), which restores the earlier rule for that provider alone and is
  recorded in the audit log (`federation.sha1_signatures_allowed`, naming the
  configuration and the administrator). The field defaults to `false`, is
  refused (`400`) on an OIDC or OAuth2 configuration, and arrives with schema
  migration v92, which rewrites no row.

#### Management API, delivery and operations

- **The SCIM target `PUT` can be made conditional on the version the
  administrator read (#555, P23W5-09).** `PUT /api/v1/scim-targets/{id}` was
  conditional only on the version the server read during the request, so two
  administrators who opened the edit form at the same version both saved and the
  second silently replaced the first's scope, mapping or deprovision policy.
  `ScimTargetInput` gains an optional `expected_updated_at` (the `updated_at` the
  client read): when present and the target has changed since, the answer is
  `409` and nothing is written. The field is additive and ignored on create; a
  body without it behaves exactly as before (last writer wins), so existing
  clients and scripts keep working. The console now sends the `updated_at` its
  edit form was opened from. The client SDKs gain the field with contract 1.60.
  T-416 is amended (status unchanged).

- **The webhook deliverer no longer follows redirects (#555, P23W5-10).**
  Webhook deliveries went through `guarded_fetch`, which follows a `3xx` (every hop
  SSRF-checked) and re-sends the HMAC-signed request and its body to the
  `Location`, so a receiver's operator could forward deliveries - personal data in
  event bodies - to a host the tenant never registered. They now go through
  `guarded_fetch_no_redirect`, like SSF push, outbound SCIM and the CIBA ping: a
  `3xx` is never followed and the attempt is retried (then dead-lettered like any
  failure), with the reason `the receiver answered with a redirect, which is not
  followed`. **Behaviour change for upgraders:** a webhook whose receiver answers
  with a redirect (an `http` to `https` upgrade, a trailing-slash or host
  canonicalisation, a load balancer hop) used to be delivered to the final URL and
  now fails every attempt; register the receiver at its final URL. T-112 is
  amended (status unchanged).

- **The minimal profile records a delivery its in-process dispatcher loses
  (#555, P23W5-A4).** With `AXIAM__AMQP__ENABLED=false`, a webhook, SSF push,
  outbound SCIM or CIBA-ping delivery that was queued or waiting for a retry when
  the process stopped, or that a full queue refused, left at most a
  `<kind>.delivery_attempt` audit row and no terminal one. An orderly stop now
  writes one terminal **`<kind>.delivery_abandoned`** audit row (outcome
  `Failure`, the system actor, the target as the resource, the delivery id, the
  attempts made and a fixed `reason`) for every such delivery, and an enqueue the
  queue refuses writes one too. The consumer gives an attempt already in flight
  500 ms to finish (it keeps its own verdict if it does) and the teardown waits at
  most 2 s (`OUTBOUND_DRAIN_DEADLINE`) before the audit drain; the 40 s grace
  period and the 35 s fatal-stop backstop are unchanged. **For upgraders:**
  `delivery_abandoned` is a new action, deliberately not `delivery_failed`, so a
  tenant's `scim_delivery_failed` notification rule does not mail anyone when an
  instance restarts; alert on `*.delivery_abandoned` separately if a lost
  delivery matters. A `SIGKILL`, an out-of-memory kill and a stop that overruns
  its deadline still lose the queue without a row, and queued mail has no such
  row. The full profile is unchanged. T-445 is amended (status unchanged, still
  Open).

- **The FAPI conformance workflow is gated on a regression, not on a browser
  (#555, P23W5-11).** `fapi-conformance.yml` drives no browser, so every
  interactive module ends `WAITING` on an unattended run and its last step failed
  every run: a gate that is red by design signals nothing. The step now runs
  `conformance/scripts/gate.py` over the suite's machine-readable results and the
  new `conformance/baseline.json` (the 2026-09-25 runs) and fails only on a module
  that `FAILED` (or could not start, was interrupted, or overran the module
  timeout), a module below its baseline, a baselined module the run did not
  report, or a plan that left no result or evaluated nothing; `WAITING` and
  `SKIPPED` are tolerated and named in the job summary. Green means "no
  regression", not "certified". The rules are unit-tested with fixture result
  files (run by CI). The workflow also passes `inputs.axiam_image` (and the
  step outcome) through `env:` instead of interpolating them into `run:` scripts,
  closing a template injection for anyone who may dispatch it. Runbook: "The CI
  gate". Release-pipeline only; no product behaviour changes.

#### Commit summaries

- The Keycloak round trip prints AXIAM's refusal reason when a leg fails

- Release plan — the regression gate table (W4.8)

- Release plan — the maintainer hand-off (W4.9)

- Release plan — the pipeline findings (W4.6) and the wave results

- Threat model 2.40.0 — the 1.0.0 release pass, six corrections, no status change

- 1.60 — tls_client_auth accepts only the client's own organization's chain (R1W1-02)

- Regenerate the spec, the registry and the API index after R1W1-01

- The roadmap's real totals — 218 tasks across 25 phases

- The AXIAM 1.0.0 post, the SDK reference page at contract 1.60

- Phase 24 at W4 — W1, W2 and W3 done, the total corrected to 218

- The remaining beta wording — the dated posts' cautions, the benchmark page, the AsyncAPI milestone

- 1.60 third pass — the W1 items (#520, #524, #525, #526, #530, #531, #532) and the federation null rule

- The CRL handler's row in the frontend coverage matrix (#565)

- Rustfmt the email-config test

- Regenerate the spec and the registry after W1; the CRL route's pki tag placed

- F4 review of release 1.0.0 wave W1

- The redirect-query test builds its request once

- The pairwise NameID leak test uses a username hex cannot spell

- Rustfmt the notification publisher's key list

- The notification publisher is credited with the window keys (#551)

- The authorize tests do not share a pro-rated limiter minute (#532)

- The auth-contract mocks answer the user menu's pending-request list (#566)

- The dead-letter test takes the generated test password (#552)

- Cover the W2 console pages to the coverage floor

- Regenerate the spec and the management registry after W2

- /oauth2/authorize documents its 429 (#532)

- Phase 24 — the 1.0.0 release

- The 1.0.0 wording — beta, pre-1.0 and "not until a stable release" rewritten to what 1.0.0 claims

- Refuse a tag whose version the tree does not declare

- Mark prereleases, and let only the server release be Latest

- Make the image scan gate on HIGH/CRITICAL as it says it does

- 1.60 second pass — the eleven ports' questions answered

- 1.60 — the #588 answers and the 1.0.0 additions (§34.4, §31, §14, §15, §8, §35)

- Document AXIAM__AUTH__AUTH_PEPPER, the env provider's spelling of the pepper (#555)

- F4 review of release 1.0.0 wave W2

- A minimal-profile server reads no AMQP queue; a broker confirm is not a record (#555)

- Release 1.0.0 plan — decisions D-1 … D-10 accepted; one pull request for all waves

- Release 1.0.0 plan — state measured, triage of the 36 open issues, waves W1–W4

- 1.59 — the cross-SDK review of the Phase 23 ports (§28.12, §29–§33)

- The Security and Docs sections at 1.0.0-beta19 — model 2.37.0, contract 1.58, the beta18/19 post

- Bring the repository documentation to Phase 23 — design chapters 8f–8j, API and PKI guides, compliance matrices

- T-388 closes with the contract 1.58 fan-out — model 2.37.0

- Phase 23 close-out plan — the threat model and the docs at the shipped state

- Time the dummy-verify floor against a bracketing reference

- Bump rustls

- Bump dtolnay/rust-toolchain

- Bump the npm_and_yarn group across 2 directories with 2 updates

- Bump config

- Bump the minor-patch group in /frontend with 7 updates

### Fixed

#### Sign-in, tokens and federation

- **Federated users' sessions keep refreshing after the email-verification
  grace period** (#519, P23W1-07). The AXIAM session refresh
  (`POST /api/v1/auth/refresh`, which keeps the admin console signed in)
  applied the password sign-in's status rule, email-verification grace
  included. Federated accounts stay pending verification for life, so their
  sessions were refused a refresh once the grace period (24 hours by default)
  had passed since the account was provisioned. The refresh now applies the
  rule every other credential-to-principal path uses: a locked, inactive,
  anonymized or deleted account is refused, a pending one never. Password
  sign-in keeps the grace period. Threat model 2.38.0: T-160 amended.

- **Discovery publishes how the revocation and introspection endpoints
  authenticate** (#526, P23W2-06). The discovery documents — bare and
  per-tenant `/.well-known/openid-configuration` and the RFC 8414
  `/.well-known/oauth-authorization-server` metadata — named neither
  `revocation_endpoint_auth_methods_supported` nor
  `introspection_endpoint_auth_methods_supported`, which RFC 8414 reads as
  `client_secret_basic` alone, although both endpoints accept every method the
  token endpoint does. They now publish the token endpoint's list (revocation)
  and that list without `none` (introspection, which refuses a public client),
  with the matching `…_auth_signing_alg_values_supported` members that
  `private_key_jwt` requires. To make the published `client_secret_basic`
  true, both endpoints now also take a Basic client's `client_id` from the
  `Authorization` header alone (and a `private_key_jwt` client's from its
  assertion), as the token endpoint does; a body `client_id` that disagrees
  with the header is `400 invalid_request`. **Upgrade note:** `client_id` in
  the `RevokeRequest` and `IntrospectRequest` form bodies becomes optional in
  the OpenAPI document; a request that sends it is unaffected.

- **A changed telephone number loses its verification** (#526, P23W2-07). A
  SCIM `PUT` or `PATCH` replacing `phoneNumbers` left `phone_number_verified_at`
  as it was, so `phone_number_verified` could vouch for a number nobody
  verified. `UserRepository::update` now clears it whenever the stored number
  changes, unless the same write sets it, so every writer inherits the rule;
  an unchanged number keeps its verification. No AXIAM API sets the
  timestamp today, so this guards the verification flow to come.

- **A person first seen late in a minute gets the browser-endpoint preset in
  full** (#532 follow-up). The shared rate-limit counter charges a key it has
  not seen before the share of the wall-clock minute already gone, less 10 %,
  at every limit of 20 or more — a smoothing meant for machine traffic, which
  assumed every human-facing limit sat below 20. The browser-endpoint preset
  (`AXIAM__RATE_LIMIT__END_SESSION_PER_MIN`, 30) does not, so since #532 put
  `/oauth2/authorize` behind it, a person whose address first appeared in a
  minute's last second had about three authorization requests left in it; the
  end-session routes and the SAML identity provider's browser routes were
  pro-rated the same way. Those buckets now skip the cold-entry seed and give a
  newly seen address the whole preset whenever it arrives; the sliding window
  still carries the previous minute. Machine buckets of 20 or more keep the
  seed. `docs/deployment/rate-limit-sizing.md` is corrected.

- **An explicit `null` clears a federation configuration's nullable fields.**
  `PUT /api/v1/federation-configs/{id}` documented `null` as clearing
  `idp_signing_cert_pem`, `provider_slug`, the three OAuth2 endpoints, the two
  Apple identifiers and `button_icon`, but read `null` as absent and left each
  as it was; `metadata_url` behaved the same. Each is now cleared by an explicit
  `null` and kept when omitted, as contract §27 requires of a sparse update
  (only `idp_metadata_signing_cert_pem` already did). A `null` still meets the
  relational rules: an OAuth2 configuration's endpoints are required, so
  clearing one is `400`, and the Apple identifiers clear only together.
  **Behaviour change:** a client that sends these fields as `null` — a
  serializer that emits every member, for instance — now clears them; send
  only the fields you mean to change.

#### Durability and operations

- **A dying consumer or gRPC server no longer ends the process mid-flight, and
  the gRPC server now stops with the REST listener (#554).** In the full profile
  the authz, audit-ingestion and mail consumers and the gRPC server each ended
  the process with `std::process::exit(1)` when they stopped, wherever it was:
  audit rows still queued, requests in flight and a GDPR purge between its
  erasure and its audit row were lost. Each now takes the stop a lost minimal-
  profile lease takes: the REST listener stops accepting and finishes what is in
  flight, the gRPC server is told to stop and awaited (up to 5 s), the audit
  queue is drained, and `serve` returns an error naming the component, so the
  process still exits non-zero and the orchestrator still restarts it. The
  `exit(1)` remains only as a backstop if that has not finished within 35 s (the
  REST shutdown, the gRPC stop, the audit drain and a margin; a lost lease keeps
  its 15 s).
  The gRPC server previously had no shutdown signal at all, so a `SIGTERM` left
  it serving, with its calls cut off, until the runtime went; it now finishes
  its calls first. `start_grpc_server` takes a trailing shutdown future
  (`std::future::pending()` serves for the life of the process). T-444 is
  amended; its status is unchanged.

- **The stop grace period now covers the REST shutdown plus the audit drain
  (#569).** On `SIGTERM` the REST listener waits up to 30 s (actix's default,
  never set) for requests in flight, and the audit drain then takes up to 5 s
  more, but the minimal Compose file and the benchmark overlay allowed 30 s in
  all, the full production Compose file and the Kubernetes manifest the
  platform defaults (10 s and 30 s), so a stop with a request still running
  could be killed during the drain and lose the audit rows the orderly stop
  exists to keep. The shutdown timeout is now set explicitly to 20 s, and the
  grace period is **40 s** (20 s requests, 5 s gRPC, 5 s audit queue, margin) in
  `docker-compose.prod.yml`, `docker-compose.minimal.yml`, the benchmark
  harness's Compose files and `k8s/server/deployment.yml`
  (`terminationGracePeriodSeconds: 40`). Upgraders who copied these settings
  into their own manifests should set their grace period to at least 40 s;
  `docs/deployment/README.md` ("Stopping, and the grace period") gives the
  arithmetic. The benchmark harness's `bench-up` now also creates the
  `docker/.secrets/*.hex` key files (and the directory) under `umask 077`
  instead of writing them and then running `chmod 600`.

- **Five cleanup sweeps are listed on `GET /health/jobs` from start (#535).** The
  sweeps for SSO hand-off codes, unused dynamically registered clients, unused
  CIMD clients and expired registration tokens, and the revocation-feed prune,
  were recorded by the cleanup loop but not registered, so until their first run
  the endpoint showed them as absent, which reads as "not deployed", the
  silence T-129 exists to break. The first four are now registered on every
  start (DCR and CIMD are tenant settings, so no process switch gates them).
  The revocation-feed prune is registered, and recorded, only when
  `auth.revocation_feed_enabled` is on: a deployment without the feed no longer
  lists a `revocation_feed` job that had nothing to do. A test scans
  `cleanup.rs` so that a sweep recorded and not registered fails the build.
  T-129 is amended; its status is unchanged.

- **The boot log no longer says the pepper is unset when it is set (#555).**
  `AXIAM__AUTH__PEPPER` is read by the configuration layer, so a deployment that
  set it worked (and a release build booted), but the secret-provider branch
  logged `AXIAM__AUTH__PEPPER not set` because the provider looks for the logical
  key `auth_pepper`, which the `env` provider resolves to
  `AXIAM__AUTH__AUTH_PEPPER`. The log now says where the pepper came from - the
  secret provider, or the configuration (`AXIAM__AUTH__PEPPER`) - and, when there
  is none, `no auth pepper configured: set AXIAM__AUTH__PEPPER (or provide
  `auth_pepper` through the secret provider; the env provider reads it from
  AXIAM__AUTH__AUTH_PEPPER)`. Nothing is renamed: the logical key keeps its name
  for the `file` and `vault` providers, and no variable an operator sets changes.

#### Benchmark tooling

- **The benchmark stacks publish their ports on loopback, not on every interface
  (#567).** Every `benchmarks/targets/*/docker-compose*.yml` published its
  application, TLS and (AXIAM) gRPC ports as `"${BENCH_APP_PORT:-8090}:8090"`,
  which Docker binds on `0.0.0.0` - past `ufw` - while the benchmark posture raises
  AXIAM's limiters and lockout threshold to 1 000 000, so a benchmark host on a LAN
  offered four identity servers with their limits off to the LAN for the length of
  a run. Each published port (and the optional cAdvisor stack's) is now
  `${BENCH_BIND_ADDR:-127.0.0.1}:<host port>:<container port>`. The harness drives
  the stacks on `localhost`, so a run needs nothing. **An operator who reaches a
  stack from a container** (through `host.docker.internal:host-gateway`, the Docker
  bridge) must set `BENCH_BIND_ADDR=0.0.0.0`: the FAPI conformance workflow now
  does, and the conformance runbook says so. The run-6 runbook's interim "firewall
  the ports" instruction is replaced by the loopback default.
  `runner/bind-addr-selftest.sh` (a new step of the CI job "Bench Harness
  Self-Tests") fails when any `ports:` entry of any compose file under
  `benchmarks/` lacks the variable.

- **`rl-prod-check` lists eight limiter families it had silently dropped (#568).**
  `benchmarks/runner/rl_prod_check.py` carried no row for `bc_authorize_per_min`,
  `ciba_approval_per_min`, `device_login_per_min`, `ssf_per_min`,
  `ssf_admin_per_min`, `saml_admin_per_min`, `directory_admin_per_min` and
  `scim_target_admin_per_min`, so `rl-prod-summary.md` could not say "not
  checked" about them: a reader counting `RateLimitConfig`'s knobs against the
  table's rows found the gap only by counting. Each now has a row with its
  route and no scenario (driving them is a separate decision), and
  `runner/rl-prod-posture-selftest.sh` fails when a `*_per_min` field of
  `RateLimitConfig` has no row, so the next family cannot repeat it. Benchmark
  tooling only; no server behaviour changes.

#### Commit summaries

- Raise the authorize rate limit for the harness, as login's is

- The email-config key is generated, and the CRL purge test names its leaves

- mass-tag leaves an identifier at the start of a commit summary as spelled

- mass-tag rewrites only the version, not every string that contains it

- mass-tag bumps the website API index's API_VERSION

- mass-tag's dry-run orphan warning names CHANGELOG.md, not the scratch copy

- mass-tag keeps the hand-written [Unreleased] block intact when folding it

- mass-tag dry run simulates the platform bump for the SDKs

- No secret-bearing values in assertion messages, no literal passwords or keys

- mass-tag bumps every vcpkg manifest of the C and C++ SDKs

- tls_client_auth accepts only a certificate of the client's own organization (R1W1-02)

- A deleted tenant's certificates are revoked and stay on the CRL until they expire (R1W1-01)

- Escape the operate page's inner backticks; the email-config test takes a generated secret

- The tenant purge removes W2's notification windows

- Clearing or replacing a SAML metadata signing certificate is audited (T-474)

- An explicit null clears a federation config's nullable fields

- The browser-endpoint preset gives a newly seen address its whole budget (#532)

- A vault_pki leaf's revocation reaches Vault's own list (T-470)

- The SAML SP reads IdP metadata through its signature and caches it (#530)

- Discovery publishes revocation and introspection auth methods; a changed phone number loses its verification (#526)

- A require_par client's unpushed request is refused before the login hop (#524)

- An omitted provider secret follows only the same server (#525)

- The SAML SP verifier refuses SHA-1 and DTDs (#531)

- rate-limit /oauth2/authorize on both mounts (#532)

- A refresh narrows the grant to the client's current scopes (#520)

- The dead-letter file has a byte budget with a reserve for the GDPR records (#553, #552, R1W2-02)

- UserInfo and introspection ask account_may_act (#520)

- The notification window is claimed off the audit worker, once per replica and window (#551, R1W2-01)

- claims.id_token.sub is honoured on the honour lane and refused on fapi2 (#520)

- Hold the email provider to the outbound address policy (#529)

- The approval page refreshes the pending-request badge after a decision (#566)

- Deleting a tenant tombstones, revokes and purges it (#523)

- The in-process dispatcher records a delivery it loses at stop or refuses (#555)

- The FAPI conformance gate fails on a regression, not on a missing browser (#555)

- The boot log names the pepper variable an operator sets (#555)

- The deliverer follows no redirect; a 3xx is a retry (#555)

- The target PUT takes the version the administrator read (#555)

- Deleting or sweeping a client also voids its codes and pushed requests (#517)

- The benchmark stacks publish their ports on loopback unless told otherwise (#567)

- rl-prod-check lists the eight limiter families it had no row for (#568)

- Every sweep the cleanup loop records is registered on /health/jobs (#535)

- The fatal-stop backstop covers the whole orderly stop (#554)

- A session refresh asks account_may_act, not the sign-in rule (#519)

- The stop grace period covers the REST shutdown and the audit drain (#569)

- A dead consumer or gRPC server stops the full profile in order (#554)

- An RFC 8693 actor token must be the exchanging client's (#518)

- The audit dead-letter file is provisioned in prod compose and k8s, and the GDPR request records use it (#552)

- Deleting a client revokes its refresh tokens first (#517)

- Lost request-audit rows are counted, signalled and dead-lettered (#553)

- Publish a CRL per issuing CA; tls_client_auth refuses a revoked leaf (#565)

- A notification rule mails once per event type and window, not once per event (#551)

- A per-target breaker so a tarpit downstream cannot stall a replica's provisioning (#550)

- A locked account costs the verify an unknown name costs (#564)

- Only a console sign-in reads or decides a device authorization (#549)

- Read the dashboard's clock once, not during render

- Retry a conflicted SAML participant record instead of assuming a winner

### Security

#### OAuth2 and OpenID Connect

- **`/oauth2/authorize` is rate-limited** (#532, P23W3-09). The authorization
  endpoint, bare and on the per-tenant mount (`/t/{tenant_id}/oauth2/authorize`),
  carried no limiter, although every request reads the client, one carrying the
  sign-in cookie also reads the session and the account, and on a tenant with
  Client ID Metadata Documents a new URL-shaped `client_id` costs an outbound
  fetch. Both mounts now carry the browser-endpoint preset the SAML sign-on
  routes use, `AXIAM__RATE_LIMIT__END_SESSION_PER_MIN` (default 30 a minute per
  IP, never moved by a profile), in a bucket of their own (`oauth2_authorize`)
  that the two mounts share. **Behaviour change / upgrade notes:** a 31st
  authorization request in a minute from one address is answered `429`; where
  many people start sign-ins behind one NAT or proxy address, or a conformance
  or load rig drives authorizations from one host, raise that knob. It also
  sizes `/oauth2/end_session` and the SAML browser routes, each in its own
  bucket. The OpenAPI document lists the `429` among the route's responses.

- **A `require_par` client's unpushed authorization request is refused before
  the sign-in page** (#524, P23W2-03). A browser with no session that reached
  `/oauth2/authorize` (or `/t/{tenant_id}/oauth2/authorize`) for a
  `browser_sso` client registered `require_par` — every `fapi2` client is —
  with its parameters inline rather than a `request_uri` was sent through the
  login hop, and the request was refused only on the return leg: a person
  signed in for nothing, and a FAPI conformance reviewer saw a sign-in page
  before the error page. The refusal no longer needs a principal: it is
  answered at once, in place (`400`, never a redirect, an error page for a
  browser and the JSON error object otherwise), with the same
  `invalid_request` and wording a signed-in caller gets. A pushed request is
  unaffected. `docs/conformance/REVIEW-JUDGEMENTS.md` open point 6 is closed;
  the certification sign-off run confirms the screenshot.

- **`claims.id_token.sub` with a value is honoured, or refused — never
  dropped** (#520, P23W1-11). OIDC Core §5.5.1 lets a relying party name the
  subject it expects in the `claims` parameter
  (`{"id_token":{"sub":{"value":"…"}}}`) and forbids a token for anybody else;
  AXIAM ignored the member on every lane. On a client registered
  `authn_request_params: honour` it is now answered exactly as a mismatched
  `id_token_hint` is: a signed-in user who is not the named subject is sent to
  sign in again, and if that sign-in still produces somebody else — or the
  request carried `prompt=none` — the answer is `login_required`
  (`account_selection_required` under `prompt=select_account`) and no code is
  issued; a `sub` member that cannot be read is `invalid_request`.
  **Behaviour change:** a `fapi2` client sending a `claims` whose
  `id_token.sub` carries a `value` (or `values`) is refused `invalid_request`
  at the authorization endpoint, inline or pushed, where the constraint
  used to be dropped. A `sub` request without a value, and every request from
  an `ignore`-lane client, are unchanged. Threat model 2.38.0: T-239 amended;
  totals unchanged.

- **UserInfo and introspection stop answering for a suspended account**
  (#520, P23W1-12). Neither endpoint read the account a token names:
  `POST /oauth2/introspect` reported a locked or deactivated user's refresh
  token `active: true` although the refresh grant refused it, and UserInfo
  answered the user's access token until it expired. Both now apply the rule
  every grant and `/oauth2/authorize` use — a `Locked`, `Inactive`,
  `Anonymized` or `Deleted` account, or one that no longer exists, may not
  act; `PendingVerification` may. **Behaviour change:** such an account's
  tokens are `active: false` at `POST /oauth2/introspect` (access and refresh
  tokens) and at gRPC `TokenService/IntrospectToken` (access tokens), with no
  other member, from the moment the status changes; `GET` and
  `POST /oauth2/userinfo` answer them with the `401` an expired or revoked
  token gets, and gRPC `UserInfoService/GetUserInfo` with `UNAUTHENTICATED` —
  now also for an `openid`-only token whose account was removed, which used to
  be answered from the token. Reactivating the account restores the answers,
  since nothing is revoked. Client-credentials and service-account tokens,
  and gRPC `ValidateToken`, are unchanged. Each of these calls now reads the
  user row once (UserInfo already did whenever a scope released a claim).
  Threat model 2.38.0: T-39 amended; totals unchanged.

- **Narrowing a client's scopes narrows the refresh tokens it already holds**
  (#520, P23W1-13). A scope removed from a client's registration — by an
  administrator (`PUT /api/v1/oauth2-clients/{id}`), by the client itself
  through RFC 7592 (`PUT /oauth2/register/{client_id}`), or by a Client ID
  Metadata Document re-fetched under a narrower tenant policy — stayed on
  every refresh token issued earlier, and each rotation copied it forward. The
  refresh grant now keeps only the scopes the client is still registered for,
  in the grant's order. **Behaviour change:** the access token, the ID token
  (issued only while `openid` remains) and the response's `scope` carry the
  narrowed set, and the rotated refresh token holds it, so adding the scope
  back to the registration does not restore it to an existing grant — the end
  user authorizes again. A tenant withdrawing a scope from
  `dcr_allowed_scopes` reaches a dynamically registered client's grants at its
  next `PUT`, which must drop the scope. Threat model 2.38.0: T-55 and T-289
  amended; totals unchanged.

- **Deleting or sweeping an OAuth2 client revokes what it was granted** (#517,
  P23W1-05). `DELETE /api/v1/oauth2-clients/{id}` and the unused-client sweep
  removed the client row and revoked nothing. For a client discovered through a
  Client ID Metadata Document (`managed_by: cimd`) the `client_id` is the
  document's URL, so the client's next request re-created the row and every
  refresh token, authorization code and pushed authorization request issued
  before the row went worked again. Both now revoke the client's refresh tokens
  and delete its outstanding codes and pushed requests before they remove the
  row — the same function RFC 7592's `DELETE /oauth2/register/{client_id}` now
  calls — and keep the row if that fails (the admin route answers `500`).
  **Behaviour change:** deleting a client, or the sweep evicting one, signs its
  users out of it at the next refresh and voids any authorization in flight,
  for every kind of client; access tokens already issued still run out on their
  own (at most the access-token lifetime). Threat model 2.38.0: T-289 and T-275
  amended; totals unchanged.

- **Token exchange: the actor token must belong to the exchanging client**
  (#518, P23W1-06). RFC 8693 delegation accepted any valid same-tenant access
  token as `actor_token` and wrote its `sub` into the issued token's `act`
  claim, so a client holding somebody else's token — an MCP server receives its
  callers' tokens by design — could attribute a delegation to that party.
  Scopes never widened, but `act` is what audit, attribution and actor-keyed
  policy read. The actor token must now have been issued to the client that
  authenticates the exchange: its `client_id` claim (tokens from the code,
  refresh, CIBA and device grants) or, for a client-credentials token, its
  `sub` must be that client's `client_id`. **Behaviour change:** an integrator
  that passes a token issued to another client, a console sign-in or a service
  account's token as `actor_token` now gets `400 invalid_request`
  (`actor_token was not issued to the exchanging client`); pass the exchanging
  client's own `client_credentials` token, the usual choice, which works as
  before. RFC 8693's `may_act`, which would let a subject token name other
  permitted actors, is planned for `1.0.x`. Threat model 2.38.0: T-471 entered
  Mitigated; 471 threats, 430 mitigated / 20 open / 21 not applicable.

- **Device grant: only a console sign-in reads or decides a device
  authorization** (#549, P23W5-06, T-447). `GET /api/v1/device/verify` and
  `POST /api/v1/device/decide` admitted any live user access token, including
  one AXIAM minted for an OAuth2 client through the code, refresh, CIBA or
  device grant — and CSRF does not apply to a bearer token. A relying party
  holding one of its user's tokens could start a device authorization for a
  device client it controls, so it knew the `user_code`, and approve it in the
  user's name: the device client then redeemed that client's registered scopes
  and a refresh token without the user ever seeing the page. Both routes now
  answer such a token `403` (`authorization_denied`) before the code is looked
  up — the rule the CIBA approval routes have applied since 1.0.0-beta18, now
  one check both surfaces call. **Behaviour change:** an integrator that
  approved or inspected device flows with a token from its own OAuth2 client
  gets `403`; the user must approve on the verification page with a console
  sign-in. The OpenAPI annotations of both routes list the `403`. Threat model
  2.38.0: T-447 Mitigated; 469 threats, 427 mitigated / 21 open / 21 not
  applicable.

#### Accounts, tenants and email

- **A locked account costs the password verify an unknown name costs** (#564,
  P23W6-09, T-469). The password login refused an account serving a temporary
  lockout before it took a hash permit or ran any Argon2id verify, while an
  unknown name and a wrong password each cost one (SEC-026). Since the lockout
  is triggered by the caller's own failures, a name that answered fast after N
  wrong passwords was an existing account, and when the hash permits were
  saturated it answered `401` where every other branch answered `503`. gRPC
  `UserService/ValidateCredentials` answered an unknown name, and a locked,
  non-active or directory account, `valid: false` with no verify at all. The
  lockout branch now runs the equalising dummy verify under the same permit
  and timeout before it refuses — still before the directory is contacted, and
  never against the account's own hash, so a correct password during a lockout
  neither succeeds nor shows — and `ValidateCredentials` takes its permit before
  it branches and runs the dummy verify on every refusal. **Behaviour change:**
  under hash-permit saturation a locked account now answers `503` on
  `POST /api/v1/auth/login`, and every refused `ValidateCredentials` call
  answers `UNAVAILABLE`, exactly as a wrong password does; a refusal also now
  takes as long as one. Threat model 2.38.0: T-469 Mitigated and T-30's residual
  removed; 469 threats, 428 mitigated / 20 open / 21 not applicable.

- **Deleting a tenant now erases it: tombstone, revoke, purge** (#523,
  P23W2-04, GDPR Art. 17). `DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}`
  removed the tenant row (and the directory, SAML, SSF, CIBA and SCIM
  configuration) and nothing else: the tenant's users with their password
  hashes, MFA secrets and contact details, its sessions, OAuth2 clients and
  refresh tokens, federation configurations, its encrypted SMTP or provider
  credential, webhook secrets, certificates and CA material, roles, groups,
  consents and audit entries all stayed in the datastore — and the tenant's
  users could keep refreshing their sessions. The deletion now **tombstones**
  the tenant (schema v91, `tenant.deleted_at`): in the request it revokes the
  tenant's sessions (published to the revocation feed when it is on) and its
  OAuth2 refresh tokens, and from the `204` on the tenant is gone from every
  read, sign-in, token issuance and refresh, so its access tokens fail the
  per-request session check. The cleanup job's new **`tenant_purge`** sweep
  (listed on `/health/jobs`) then removes every tenant-scoped table's rows, in
  the order the GDPR user erasure uses, and the tenant row last; it records
  `tenants.purged` in the system audit log beside the `tenants.deleted` record,
  which stays. The tenant's own audit entries are purged with the rest — the
  deletion still requires a fresh audit export first (T-118). A test pins
  that every table with a `tenant_id` (or tenant `scope_id`) is in the purge.
  **Behaviour change / upgrade notes:** the response is still `204`, but the
  data is removed asynchronously, within one cleanup interval
  (`cleanup_interval_secs`, 5 minutes by default); a deleted tenant's slug
  stays taken (`409`) until the purge has run. On its first run after the upgrade, and daily
  after that, the sweep also finds rows left behind by tenants deleted with an
  earlier version — rows whose tenant no longer exists — and purges them, except
  their audit entries, which the audit retention window governs; expect one
  `tenants.purged` record (`metadata.orphan: true`) per such tenant. A service
  account's access token carries no session, so it runs out within its
  lifetime (15 minutes by default) rather than at the deletion; so does a
  user's on gRPC unless `AXIAM__GRPC__STRICT_REVOCATION=true`. Threat model
  2.38.0: T-472 entered Mitigated, T-118 corrected; 472 threats, 431
  mitigated / 20 open / 21 not applicable.

- **The email provider is held to an outbound address policy** (#529,
  P23W3-11, T-473). An organization or tenant administrator's SMTP host and
  port, or an HTTP provider's `api_url`, was dialled as written — `lettre`
  resolved the host itself and `reqwest` the URL — so a saved configuration,
  or one press of `POST …/email-config/test`, made AXIAM open connections to
  loopback, the cloud metadata service or the pod network and send an SMTP
  greeting, or a `POST` carrying the provider's API key, there. The SMTP host
  now gets the directory connector's address guard (moved, unchanged, to
  `axiam_pki::address`, so both share one implementation): resolved once;
  loopback, link-local (the metadata service), unspecified, multicast and
  special-purpose addresses, and this host's addresses on AXIAM's REST and gRPC
  ports, always refused; a private address only inside the new operator
  allow-list **`AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`** (comma-separated CIDR
  blocks, unset admits none); and the connection pinned to the vetted address
  with the configured host as the TLS name. An explicit `api_url` goes through
  `guarded_fetch_no_redirect`: `https`, globally routable, never redirected,
  with `AXIAM__PKI__SSRF_ALLOWED_HOSTS` as its exception list. Both are checked
  on `PUT` at organization and tenant scope (a `400`) and at every send. A host
  name's refusal is one sentence whatever it resolved to, and a connection that
  fails after the check — refused, reset, timed out — is one generic answer, at
  the self-test and in the `email.delivery_failed` audit row's `error_class`
  (`connection_error`). The two self-test routes get their own limiter,
  **`AXIAM__RATE_LIMIT__EMAIL_TEST_PER_MIN`** (default 10 a minute per IP per
  route, never moved by a profile). **Behaviour change / upgrade notes:** an
  email provider on a private address now needs its network listed in
  `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`, or every send to it fails; a relay
  on `localhost` is refused whatever the list says (run it as a service on a
  listed network); an `api_url` must be `https`; a stored configuration that
  breaks the rule keeps its row and fails at the send, so check the mail
  consumer's log after upgrading. `axiam-email` moves from layer 1 to layer 2
  of the crate layering. Threat model 2.38.0: T-473 entered Mitigated, T-300
  amended; 473 threats, 432 mitigated / 20 open / 21 not applicable.

- **An email provider's stored secret follows only the same server** (#525,
  P23W2-05). Saving an email configuration without re-entering the secret
  kept the stored one whenever the provider kind was unchanged, whatever the
  destination — so an administrator who could edit the configuration, but
  was never given the SMTP password, could point `host` at a server they run
  and receive the password in the next `AUTH`. At organization and tenant
  scope alike, an omitted SMTP password is now kept only when `host` (compared
  without case), `port` and the TLS mode (`starttls`) are unchanged, and an
  omitted API key only when `api_url` is unchanged or removed (the provider's
  own endpoint); otherwise `PUT …/email-config` answers `400`
  (`validation_error`) and stores nothing. A stored secret that is empty (an
  unauthenticated relay) is not protected and follows the change as before.
  **Behaviour change:** moving a configuration to another SMTP server, port
  or TLS mode, or to another `api_url`, now requires entering the password or
  API key in the same request.

#### SAML federation

- **SAML: the service provider refuses a response carrying a DTD, and SHA-1
  signatures** (#531, P23W3-08). The SP verifier parsed a `SAMLResponse` with
  libxml and quick-xml, neither refusing a document type declaration, and
  accepted `rsa-sha1` signatures; AXIAM's own IdP receiver refused both.
  Neither was exploitable (entities are not substituted, canonicalisation
  refuses entity references, and a SHA-1 collision needs the IdP to sign
  attacker-prepared content), so this is hardening. A response that contains a
  markup declaration (`<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`) or is
  not plainly UTF-8 is now refused before either parser reads it, whatever the
  configuration; SHA-1 is refused as described under *Changed*. Threat model
  2.38.0: T-67 and T-69 amended; totals unchanged.

- **SAML: an identity provider's metadata can be signature-checked, and is
  cached** (#530, P23W3-07). The service provider took an IdP's entity ID,
  sign-in URL and binding from its metadata document on the strength of the
  HTTPS fetch alone, and fetched it again on every SP-initiated sign-in: whoever
  could serve the metadata URL chose where users were sent with their
  `AuthnRequest` (the assertion certificate is pinned on the configuration and
  never read from metadata, so assertions could not be forged), and every
  sign-in depended on the metadata host being up. With
  `idp_metadata_signing_cert_pem` set (*Added*), the document must carry exactly
  one enveloped signature, on its `EntityDescriptor` root and naming the root's
  `ID` — the placement rule AXIAM's SAML receivers use — that verifies against
  the certificate with a SHA-2 algorithm (`allow_sha1_signatures` does not
  apply to metadata), and only the signed bytes are read; a document that is
  unsigned, signed by another key or with SHA-1, altered after signing, or an
  aggregate (`EntitiesDescriptor`) is refused and no sign-in starts. Every metadata document, with or without the certificate,
  is now refused when it declares a DTD or entity, is not plain UTF-8, or is
  past its `validUntil`. Parsed metadata is cached per server process for the
  document's `cacheDuration` (one hour when it states none), held between five
  minutes and 24 hours and never past `validUntil`; editing the configuration
  drops the cached copy, and a refused document is never cached. A refetch
  whose sign-in URL names another host than the cached one writes a
  `federation.saml_sso_host_changed` audit row (system actor; the configuration,
  the old host and the new host). **Behaviour change:** an IdP that moves its
  sign-in URL is picked up when the cached copy expires (at most 24 hours, or
  at once by saving the configuration) rather than at the next sign-in; IdP
  metadata carrying a `<!DOCTYPE` is refused. Threat model 2.38.0: T-474
  enters, Mitigated.

- **SAML: clearing or replacing an IdP's metadata signing certificate is
  audited** (#530 follow-up, T-474). An update that sets
  `idp_metadata_signing_cert_pem` to `null` turns the metadata signature check
  off, so the IdP's sign-in URL is again trusted on the strength of its HTTPS
  fetch; one that replaces it re-anchors the check on another certificate. The
  first now writes a `federation.metadata_signing_cert_cleared` audit row, the
  second `federation.metadata_signing_cert_changed`, each naming the
  configuration, its provider and the administrator, as turning SHA-1 on
  already writes `federation.sha1_signatures_allowed`. Setting a certificate
  where there was none, re-saving the same one or clearing an absent one
  writes nothing. Threat model 2.38.0: T-474 amended; totals unchanged.

#### PKI

- **`tls_client_auth` accepts only a certificate of the client's own
  organization (R1W1-02, T-475; High).** The deployment's one mTLS listener
  trusts every organization's flagged anchors at once, and any organization
  administrator can flag a CA of their own — an imported one whose key they hold
  included. OAuth2 `tls_client_auth` (RFC 8705 §2.1) asked only that a
  certificate chained to *some* anchor and carried the client's registered
  subject DN or SAN, so one organization could mint a certificate with another
  organization's client DN and obtain that client's tokens. The listener now
  records, per connection, the chain the handshake verified (fingerprints of each
  intermediate and the anchor), and the token endpoint accepts a
  `tls_client_auth` certificate only when AXIAM issued it in the client's own
  tenant, or when its chain ends at a CA record of the client's organization,
  active and in date, and passes through no CA another organization — or, for a
  tenant signing CA, another tenant — holds. `self_signed_tls_client_auth` is
  unchanged. **Behaviour change for upgraders:** a `tls_client_auth` client's
  certificate must chain to its own organization's anchor. A CA you trust only
  through your own `AXIAM__SERVER__TLS__CLIENT_CA_PATH` bundle, and never
  imported into the client's organization, no longer authenticates such a
  client — import it there, keyless
  (`POST /api/v1/organizations/{org_id}/ca-certificates/import` with its
  `public_cert_pem`); a leaf AXIAM issued in one tenant no longer authenticates
  a client of a sibling tenant. Refusals stay `invalid_client`; the log names
  the rule. The FAPI conformance registrar imports its CA accordingly.
- **Deleting a tenant revokes its certificates, and the purge no longer takes
  them off their issuers' revocation lists (R1W1-01, #523 with #565; T-102,
  T-472).** A tenant deletion revoked none of the tenant's certificates or
  signing CAs, and the `tenant_purge` sweep then deleted every `certificate` and
  `ca_certificate` row of the tenant — so a leaf revoked before the deletion
  dropped off its organization CA's CRL once the tenant was purged, and the
  tenant's live leaves stayed valid to every relying party outside AXIAM until
  they expired. `DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}` now
  revokes every unexpired certificate of the tenant (forwarding a `vault_pki`
  leaf to Vault, retried by the `vault_revocation` sweep) and every signing CA of
  the tenant (releasing its key from the custodian) before the `204`, and the
  tombstone transaction revokes once more. The purge **keeps** each revoked,
  unexpired certificate and CA row — its `metadata`, or a CA's sealed key,
  cleared — until its `notAfter`, so the CRL keeps naming it, and removes it
  after; every AXIAM sign-in refuses it, as it reads the status. Upgraders: a
  deleted tenant's certificates now appear on their issuers' CRLs, and a purged
  tenant leaves revoked certificate rows behind until they expire; the
  `tenants.deleted` system-log entry gains `certificates_revoked`,
  `vault_revocations_pending` and `signing_cas_revoked`. The certificates a
  tenant deletion made before 1.0.0 left behind (the orphan sweep's residue) are
  revoked and kept the same way when that sweep reaches them, so they too appear
  on their issuers' CRLs until they expire.
- **OAuth2 mTLS client authentication refuses a certificate AXIAM revoked**
  (#565, P23W6-10, T-102). `tls_client_auth` matched the client's registered
  subject DN or SAN on any certificate that chained to a listener anchor, and
  flagging an AXIAM CA as an anchor wrote it into that bundle — so a revoked
  AXIAM-issued leaf kept authenticating its OAuth2 client at AXIAM's own token
  endpoint (and PAR, CIBA, introspection and revocation, which share the
  client authentication) until it expired. After the match, `tls_client_auth`
  and `self_signed_tls_client_auth` now look the certificate up by fingerprint,
  as device sign-in does, and refuse with `invalid_client` one AXIAM issued
  that is revoked or expired, or whose issuing CA is. A certificate AXIAM did
  not issue — self-signed, or from an external CA — is decided by the match
  alone, as before. **Behaviour change:** a client presenting a revoked
  AXIAM-issued certificate is refused at once; each mTLS client authentication
  costs one more database read. Not in this release (planned for `1.0.x`): the
  listeners' TLS handshakes do not consult the revocation list, there is no
  OCSP responder, and a `vault_pki` CA's revocations do not reach Vault's own
  list (T-470). Threat model 2.38.0: T-102 Mitigated, T-470 entered Open; 470
  threats, 429 mitigated / 20 open / 21 not applicable.

- **A revocation of a `vault_pki` CA's leaf reaches Vault's own revocation
  list** (T-470). Vault's PKI engine, not AXIAM, signs the list of a CA whose
  key it holds, and a leaf revoked in AXIAM was never revoked in Vault, so a
  relying party validating such a leaf itself — a VPN gateway, a FreeRADIUS
  server — never learnt of the revocation. `POST
  /api/v1/certificates/{id}/revoke` now also calls Vault's `POST
  <int_mount>/revoke` with the certificate's serial, through the address and
  token issuance uses. AXIAM's revocation is written first and stands whatever
  Vault answers; if Vault refuses or cannot be reached (two attempts within ten
  seconds) the route still answers `200`, an audit row
  `certificate.vault_revocation_pending` records why, and the cleanup job's new
  `vault_revocation` sweep (listed in `GET /health/jobs`, failing while any
  revocation is pending) forwards it on a later tick — together with
  revocations no request made, such as a directory deprovisioning's. AXIAM's
  CRL route still answers `404` for a `vault_pki` CA: relying parties read
  Vault's per-issuer list, `/v1/<int_mount>/issuer/<issuer_id>/crl/der`, which
  Vault names in its leaves once the operator sets `config/urls` on the mount;
  the PKI guide shows how. **Upgrade notes:** the Vault token's policy needs
  `update` on `<int_mount>/revoke` (`pki_int/revoke` by default) — without it
  every revocation of such a leaf is audited as pending and the sweep keeps
  failing; schema migration v94 adds `certificate.vault_revoked_at`, and the
  first sweep after the upgrade forwards the revocations of unexpired
  `vault_pki` leaves made before it. Threat model 2.38.0: T-470 Mitigated; 474
  threats, 434 mitigated / 19 open / 21 not applicable.

#### Durability and operations

- **Lost request-audit rows are counted, signalled and dead-lettered (#553,
  P23W5-A10, T-108).** The audit middleware drops a row when its 4 096-row queue
  is full and loses one when the datastore refuses the append; each left a single
  log line (the second at `WARN`) and nothing to alert on. Both are now counted
  since process start and reported as a new, additive `request_audit` object on
  `GET /health/jobs` (`dropped`, `failed`, `dead_lettered`, `not_recoverable`,
  `dead_letter_configured`, `last_loss_at`, `recent_loss`; the endpoint's
  exposure is unchanged). A loss in the last fifteen minutes turns the endpoint's
  `status` to `degraded` (still HTTP 200), and the server logs the totals on the
  `axiam.audit.loss` target at `ERROR`, the first time and then at most once a
  minute; the per-row `Audit channel full` line is gone, so move any alert that
  matched it. Upgraders: when `AXIAM__GDPR_AUDIT_DLQ_FILE` is set, the lost rows
  are now also appended to that file (one `CreateAuditLogEntry` JSON line each,
  replayable like the GDPR records) through a queue to a writer task, so the
  request path does no file I/O. With it unset, as in any deployment that does
  not mount a volume for it, the rows are counted and logged only and the server
  warns at start. Rows still in memory when a process is killed rather than
  stopped are lost; an orderly stop drains both queues. The file is **bounded**
  (R1W2-02, the wave's security review): the new setting
  `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES` (bytes; 192 MiB by default, at least 1 MiB;
  any other value fails the boot) caps it, request-audit rows fill at most nine
  tenths of it and are then refused and counted in `not_recoverable`, and
  `request_audit` gains an additive `dead_letter_full`, which also turns `status`
  to `degraded` until the file is replayed and moved with the server stopped. The
  last tenth is kept for the GDPR records. A request row's `action` (the path)
  and `ip_address` (the forwarded client address) are cut to 512 and 64 bytes
  with a `...[truncated]` marker, in the dead-letter line and in the audit row
  itself, so a client can no longer size the lines.

- **The audit dead-letter file is provisioned in the production Compose file and
  the Kubernetes manifests, and the GDPR request records use it (#552,
  P23W5-A7/A8, T-108).** `AXIAM__GDPR_AUDIT_DLQ_FILE` was set only by
  `docker-compose.minimal.yml`; in `docker-compose.prod.yml` and `k8s/` (whose
  server runs with `readOnlyRootFilesystem: true`) it was unset, so an audit row
  the datastore refused was logged and gone. **Operators: this adds a volume and a
  setting.** `docker-compose.prod.yml` gets a named volume `gdpr-audit-dlq`
  (project `docker`, so `docker_gdpr-audit-dlq`), a one-shot `gdpr-audit-dlq-init`
  service that hands it to the server's user (the server now waits for it) and
  `AXIAM__GDPR_AUDIT_DLQ_FILE=/var/lib/axiam/audit-dlq/gdpr-audit-dlq.jsonl`;
  `just prod-clean` (`down -v`) deletes the volume, so replay it first. The
  Kubernetes server gets the same key in the `axiam-config` ConfigMap (so an
  overlay that replaces the container's `env`, like the Raspberry Pi one, keeps
  it) and an `emptyDir` volume `audit-dlq` with `sizeLimit: 256Mi`, mounted at
  `/var/lib/axiam/audit-dlq`. The kubelet enforces that limit by evicting the
  pod, and eviction deletes the `emptyDir` with the file in it, so the limit
  must never be reached: the ConfigMap also sets the file's budget,
  `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES=201326592` (192 MiB), below it, and both
  Compose files set `AXIAM_GDPR_AUDIT_DLQ_MAX_BYTES` (same default), since their
  volume has no limit and shares the datastore's disk; raise a budget and its
  volume's limit together (R1W2-02). An `emptyDir` survives a container restart and not
  the pod's deletion (a rollout, a drain, an eviction): the Deployment is 2 to 10
  replicas under an HPA and the file is per replica, so a shared ReadWriteOnce
  claim does not fit and a per-replica one means a StatefulSet. Replay the file
  before rolling the Deployment while it holds rows, or mount a per-replica volume
  of your own at that path. Behaviour: the two GDPR request records,
  `gdpr.data_export_requested` and `gdpr.erasure_requested`, whose refused append
  was only logged, now take the same route as the erasure records (file and
  `axiam.audit.dlq` event; the request itself still succeeds); the helper behind
  it is renamed `write_audit_with_dead_letter`. With the variable unset the server
  now logs one warning at start covering the request-audit rows and the GDPR
  records alike. `docs/deployment/README.md` ("The audit dead-letter file") has the
  replay recipe and what each volume survives. The recipe is now checked by a test
  that runs its `jq` filter over lines the writer produced and reads the rows back
  through the audit repository, and that test found a **defect in the previous
  recipe**: its `CREATE audit_log SET …` let SurrealDB generate the record id, and
  AXIAM's audit list cannot parse such an id (`invalid UUID`). The statement now
  creates `type::record("audit_log", <string>rand::uuid::v7())`. If you replayed a
  dead-letter file with the old statement, those rows make that tenant's audit
  listing fail; find them by their non-UUID record id, remove them as the
  datastore's root user (the append-only rule is a table permission) and replay
  them with the new statement.

- **A notification rule mails each recipient once per event type and window, not
  once per event (#551, P23W5-13, T-117).** A rule for an event an attacker can
  raise in volume — failed sign-ins spread over addresses and accounts — mailed
  every recipient once per audit row; the batching the threat model recorded
  never existed. Each rule now has a **window**, `window_minutes` on
  `/api/v1/notification-rules` (an additive, optional field: 1 to 1440, **15 by
  default**, `400` outside those bounds; the console's rule form edits it). Of
  the events of one type that match one rule, the first in a window is mailed and
  the rest are counted; the first mail after the window says how many were not
  sent (`suppressed_count` and `window_note` in the built-in notification
  template; a tenant's or organization's custom template shows them only if it
  uses those placeholders). The window of (tenant, rule, event) is claimed in the
  datastore (schema **v85**, the `notification_window` table), so several
  replicas still mail once; if the claim cannot be made, nobody is mailed and the
  audit row stands. Upgraders should know that existing rules take the 15-minute
  default, so a second incident of the same event type within 15 minutes of the
  first now arrives as a count in the next mail rather than as a mail of its own;
  lower a rule's window (to 1 minute at least) where that matters.
  `scim_delivery_failed` keeps its own limit of one notification per SCIM target
  per hour and is not windowed again.
  The window costs one datastore write per replica and window, not one per event,
  and it is off the audit path (R1W2-01, the wave's security review): inside a
  window a replica knows to be open it counts events in memory and writes the
  count at its next claim and every ten seconds; a claim that loses a write
  conflict four times is counted the same way; and notification rules run on a
  task and bounded queue of their own beside the audit middleware's worker, so a
  slow notification step drops notifications (counted, with a `WARN` on
  `axiam.audit.notification` at most once a minute), never request-audit rows. A
  count a replica holds is lost if the process is killed before its next flush,
  and on several replicas a count can be reported one window late.

- **A tarpit SCIM downstream no longer stalls every tenant's outbound provisioning
  on a replica (#550, P23W5-07, T-414).** Each replica's `scim_push` consumer
  makes one delivery at a time, so a target that accepted connections and never
  answered held every tenant's SCIM pushes for ten seconds (twenty with a token
  request) per queued reference. The deliverer now has a **per-target breaker**:
  a target with five or more consecutive failures whose last failure is inside
  its window is not called — the attempt is a retry, reason `target is failing;
  backing off`, with no request and no write to the target's delivery state. The
  window is the consumer's own backoff (`AXIAM__SCIM_PUSH__BACKOFF_BASE_MS` and
  `__BACKOFF_CEILING_MS`) applied to the failures past five: 5 s, then doubling
  with each further failure, up to an hour by default. Once it has passed, the
  next reference is tried; a success closes the breaker. Upgraders should know
  that references queued for a failing target while its breaker is open use up
  their `AXIAM__SCIM_PUSH__MAX_ATTEMPTS` without a request and dead-letter as
  before (counted once in `dead_lettered_total`, notified at most once an hour);
  reconciliation queues them again. The 10 000-member group bound
  (`MAX_GROUP_MEMBERS`) is now pinned by a test. The issue's second option, a
  per-target concurrency budget with more than one delivery in flight per
  consumer, is **deferred to 1.0.x**.

### Documentation

- **SDK contract 1.60: the answers to #588 and the 1.0.0 additions.** The follow-up ports of
  contract 1.59 raised sixteen questions (A1 – A7: rows that missed an SDK showing the same
  defect; B1 – B9: clarifications that collided once implemented). `sdks/CONTRACT.md` answers
  each in one testable sentence in the new **§34.4**, amends §34.2 and the §34.3 rows in place,
  and assigns the rows: Go (`updateBody` sends no list the read lacked), Python, TypeScript and
  Kotlin (a failed cold-cache key fill counts toward the once-a-minute limit), Swift (every open
  enum refuses `.unknown` on encode), C#, C and C++ (a fresh connection per never-retried
  write), PHP (the `poll()` docs), Go and Rust (a §16 retry never waits past the CIBA
  deadline), Kotlin and C++ (one validation error for every local refusal), Java (a decoded
  draft may lack a required member).
  - **Incompatible SDK changes, decided for 1.0.0 (D-7):** a replay store that cannot answer
    gives no verdict — the SET stays unjudged and `verify_set` raises `NetworkError`, instead of
    the SET being refused as `replayed` and then acknowledged and lost — so a store interface
    conforms only with a failure channel: Rust's `ReplayStore::check_and_record` and Go's store
    interface become fallible; Swift's already throws and, with the other eight, verifies.
  - **Second pass: the 1.60 ports' questions answered (§34.4 C-1 … C-16).** The store failure is
    a `NetworkError` (§2, P3); after the first store failure in a `poll` batch the remaining
    verified SETs are unjudged, the recorded ones returned, and a new §19 `ssf_unjudged` event
    SHOULD say so (P1); the SSF key cache expires within 10 minutes and a failed expiry refresh
    counts toward the refetch limit (P6); a capped CIBA wait is served or `expired_token` raised
    at once (P10); C#'s re-send remedy and the meaning of "never-retried" (P11); the scope of
    "every local refusal", and C's input builders refusing an `_UNKNOWN` value (P12.2); a custom
    CA keeps hostname verification (§6). The rows the eleven ports implemented in their first
    phase are marked "port (phase 1)".
  - **Additive:** `ScimTargetInput.expected_updated_at` (§31), `window_minutes` on the
    `notification_rules` models (§27.15), the `403` on the device approval routes (§14), the
    §15.2 rule 9 on `actor_token`, and informative notes on the minimal profile (§8), client
    removal, tenant deletion, the `email_config` address policy, `ValidateCredentials`, the CIBA
    pending list, and a new **§35** on certificate revocation lists. The §21.3.1 vector A pin
    and the §21.9 DPoP-decline reason are stated. No other wire change; the OpenAPI document and
    the registry are regenerated by the same release, and every SDK re-syncs.

- **SDK contract 1.59: the cross-SDK review of the Phase 23 ports (contracts 1.53 –
  1.58).** The review read the eleven SDK repositories at their 2026-10-09
  `claude/contract-1.58-sync` merges rather than the ports' reports; the evidence,
  file and line, is `claude_dev/sdk-phase23-ports-conformance-review.md`. Every SDK
  implements §28.12, §29, §30, §31, §32, the §32.7 receiver helper and §33 — the four
  REST-only SDKs took the helpers' MAYs — and PHP signs §33.2 with ES256 and EdDSA only.
  `sdks/CONTRACT.md` fills §28.12.7 and §29.10 … §33.10 from the code and adds **§34**:
  - **Twelve clarifications, P1 … P12**, among them: `poll` never keeps a `jti` it does
    not return (a batch interrupted by a failed key fetch lost its events in all
    eleven SDKs); a `5xx` on `ciba_poll` is transient whatever its body (the server's
    own `500 {"error":"server_error"}` ended the loop in five); anything that fails
    after a `2xx` ends `ciba_await`; the §9 exemption covers the tenant-path OAuth2
    endpoints; "never retried" includes an HTTP library's transparent re-send.
  - **Forty-two divergences**, each contract fixed, forced by the language, or an SDK
    fix named as one of eleven follow-ups, F-59-01 … F-59-11 (#576 … #586). The most
    serious SDK-side ones: TypeScript printed a write-only secret from a failed
    write's error (#577); Swift's `Sensitive` is printed by `dump` (#584); Java and
    Kotlin re-sent a management write after a dropped connection (#579, #583).
  - §32.8 helper test 8 and §33.8 test 8 are tightened so that the two most common
    defects fail a required test. No wire change; `CONTRACT.md` is the only artefact
    to re-sync, from the merge commit.

- **Threat model 2.40.0: the 1.0.0 release wave in one model.** The security half
  (W1) was written at model 2.38.0 and the durability and operations half (W2) at
  2.37.0, each counting its own totals, so the totals quoted in the bullets above
  are each half's alone; 2.39.0 merged them and entered T-475 (R1W1-02), and 2.40.0
  is the release pass. The model is **475 threats, 437 mitigated / 17 open / 21
  not applicable**: T-102, T-108, T-117, T-447, T-469 and T-470 are closed,
  T-471 … T-475 entered Mitigated, and no open entry — the ten at High or
  Critical included (T-18, T-94, T-124, T-133, T-135, T-146, T-148, T-180, T-216,
  T-306) — is an unhandled defect in AXIAM's own request path. T-447 carries both
  halves' text (the device grant's closure and the CIBA pending-request list
  behind the same console-sign-in check). The release pass changes no status: it
  records as corrections what the release's two F4 reviews found the text of
  T-102, T-108, T-118, T-470, T-472 and T-474 to overstate, each a Low or
  Informational finding filed for `1.0.x` (#594, #595, #601 … #603, #605,
  #607 … #609). `claude_dev/threat-model-stride.md`,
  `claude_dev/threat-modeling-and-security.md` and the website's Security section
  carry the totals, register and coverage tables; the ASVS checklist's V2.1.7
  row reads Pass, as FINDINGS.md's F-03 has since it was fixed, and its summary
  now counts its 106 rows (101 Pass, 5 N/A, none Deferred).

- **A minimal-profile server reads no AMQP queue, and a broker confirm never means
  AXIAM recorded an event (#555, P23W5-A6).** With `AXIAM__AMQP__ENABLED=false` the
  authorization-request and audit-ingestion consumers are not started, so a service
  that publishes to a broker left running next to the server is confirmed by that
  broker while nothing reads the message. The deployment guide's minimal-profile
  section, the AMQP section of the API guide, the AsyncAPI description and the
  website's minimal-profile page now say so. The matching informative note for
  `sdks/CONTRACT.md` §8, to be fanned out to the seven AMQP SDKs' READMEs, ships
  with contract 1.60.

### Deferred to 1.0.x

What 1.0.0 does not contain, named so that nobody has to infer it. Each item is
an open issue on `ilpanich/axiam`.

- **Scheduled for `1.0.x`:**
  - #533 — Bind certificates to users (a schema migration and a contract field).
  - #538 — SAML single logout is untested against a real SP.
  - #561 — Benchmark currency: run 6 against Keycloak 26.8.0, Zitadel v4.19.4
    and authentik 2026.8.3. Until it lands, the website's benchmark page states
    that its numbers are run 5, against the versions it names.
- **Open past the tag, the maintainer's:** #513 — the OpenID Basic OP and FAPI
  2.0 certification submissions and the sign-off table in
  `docs/conformance/REVIEW-JUDGEMENTS.md`. The code they depend on (#524,
  #526) ships in 1.0.0.
- **On request, unscheduled:** #563 — RADIUS (a FreeRADIUS-backend route, and a
  native front end if reopened).
- **Carried from items that ship in 1.0.0:** the SCIM per-target concurrency
  budget (#550); certificate status in the listeners' TLS handshakes (CRLs in
  the rustls verifiers) and an OCSP responder (#565); RFC 8693 `may_act`
  (#518).
- **Filed from the release's two security reviews and its follow-ups:**
  - #590 — R1W2-03: the SSF streams page reverts a receiver's change.
  - #591 — R1W2-04: federation still sends credentials through the
    redirect-following guard.
  - #592 — R1W2-05: the conformance workflow's image input reaches
    `$GITHUB_ENV` unvalidated.
  - #593 — R1W2-06: the conformance gate cannot see a newly parked module.
  - #594 — R1W2-07: the GDPR records' dead-letter path blocks the request path
    and is not durable.
  - #595 — R1W2-08: dead-letter lines carry no time.
  - #596 — R1W2-09: a refused in-process enqueue writes on the producer's path.
  - #597 — R1W2-11: the open-register prose omits T-469.
  - #598 — R1W2-12: two edges of the stop budget.
  - #599 — R1W2-13: the CIBA pending list's bounds.
  - #600 — R1W2-14: a tenant settings save pins an inherited `false`.
  - #601 — R1W1-03: a tombstoned tenant's clients still authenticate.
  - #602 — R1W1-04: the tenant purge destroys audit rows no export covers.
  - #603 — R1W1-05: the Vault revocation sweep can starve.
  - #604 — R1W1-06: device-grant redemption does not ask `account_may_act`.
  - #605 — R1W1-07: the UTF-8 refusal does not see past a byte-order mark.
    Fixed in `1.0.1` (see `[1.0.1]`).
  - #606 — R1W1-08: the SHA-1 escape hatch admits every algorithm.
    Fixed in `1.0.1` (see `[1.0.1]`).
  - #607 — R1W1-09: the CRL route's global lock and per-request read.
  - #608 — R1W1-10: CRL consistency across replicas and caches.
  - #609 — R1W1-11: the CRL distribution point is not the URL validated.
  - #610 — R1W1-12: test hygiene and sweep races (a stale test comment, an
    endpoint-level revocation test, the purge and Vault sweeps across replicas,
    client deletion).
  - #611 — R1W1-13: two unaudited or unguarded edges (Vault client redirects,
    SAML assertion certificate replacement).
  - #612 — Revoking a `vault_pki` tenant signing CA is not forwarded to its
    parent's list in Vault.
  - #613 — A tenant withdrawing a scope from `dcr_allowed_scopes` does not
    narrow existing dynamically registered clients until their next RFC 7592
    `PUT` or Client ID Metadata Document fetch.
  - #614 — `POST /api/v1/federation/saml/authn-request` has no rate limiter.

## [1.0.0-beta19] - 2026-10-07

### Changed

- Bump config from 0.15.26 to 0.15.27 in the minor-patch group

- Bump the minor-patch group in /frontend with 7 updates

- Bump the npm_and_yarn group across 2 directories with 2 updates

- Bump rustls from 0.23.43 to 0.23.45 in /examples/b3-mesh-delegation-grpc

- Bump dtolnay/rust-toolchain

### Fixed

- Retry a conflicted SAML participant record instead of assuming a winner

- Read the dashboard's clock once, not during render

- Time the dummy-verify floor against a bracketing reference

## [1.0.0-beta18] - 2026-10-06

### Added

- **Benchmark run 6: the runbook and the harness it needs (G-10, T23.10.2(a), D-75,
  D-76).** `claude_dev/run6-runbook.md` (built like run 5's; a complete copy-paste
  section, the four pinned versions, what changed since run 5, the minimal-profile
  measurement, the rate-limit posture per pass, and exactly what to send back for the
  seventh draft). **Keycloak 26.8.0** and **Zitadel v4.19.4** (each with an image
  override, `BENCH_KEYCLOAK_IMAGE` / `BENCH_ZITADEL_IMAGE`; Keycloak 26.8.0 needed no
  configuration change and its six shared cells pass a dry run at p0, p2 and p3). **No
  benchmark credential is a literal any more**: `runner/bench-creds.sh` generates every
  target's passwords per stack into a mode-600 file (removed by `bench-down`), the compose
  files require them (`${VAR:?…}`), the seed and k6 config carry no default, and a new
  `runner/credential-selftest.sh` (CI) fails on the next one. `deploy=minimal` runs
  AXIAM without the broker in the harness (a compose overlay, `axiam_deploy_profile` in
  `meta.json`, a report banner, `BENCH_EXPECT_DEPLOY`, single instance, outbound deliveries
  lost on restart per T-445); `runner/resting-sample.sh` measures a stack's memory at rest;
  `runner/pull-pinned-images.sh` pins every image by digest; `BENCH_SCENARIO_ONLY` runs a
  chosen cell set. **Fixed in the harness:** `rl=prod` left seven REST families at the
  neutralized value while `rl-prod-check` compared them with the shipped one (now pinned
  from the Rust source); `meta.json`'s `image_digest` was the image id; a stale
  `axiam.bulk.env` survived `bench-down` and mislabelled later cells. No measurement is
  published; the maintainer runs run 6 after `1.0.0-beta18` is cut.

- **authentik as a fourth benchmark target (G-10, T23.10.1, D-7).**
  `benchmarks/targets/authentik/` pins **authentik 2026.8.3** in the shape of the
  Keycloak and Zitadel targets: a `server`, a `worker` and PostgreSQL (no Redis;
  authentik dropped it in 2025.10), the run-5 caps on every container (the worker
  carries the server cap, so the stack's configured ceiling is 6 CPU / 5 GiB
  against Keycloak's 4 / 3), the same PostgreSQL image and tuning, container
  names `bench-authentik`, `bench-authentik-worker`, `bench-authentik-postgres`.
  The image is `BENCH_AUTHENTIK_IMAGE` (default `ghcr.io/goauthentik/server`; the
  Docker Hub mirror works the same way). **No credential literal anywhere**: the
  secret key, the PostgreSQL password, the bootstrap admin password and token are
  generated per run by `bench-up` into a mode-600 file under `.seed/` (removed by
  `bench-down`) and are required compose variables; the bench user's password is
  generated by the seed and the client secret by authentik; nothing prints one.
  `runner/seed.sh` seeds it through authentik's REST API (an OAuth2 provider with
  an explicit `grant_types` list, which 2026.x requires, an application, the
  bench user) and its smoke checks assert more than a status, because two
  authentik answers are HTTP 200 on failure (introspection `{"active": false}`
  and a flow-executor password stage handed a wrong password). Wired through
  `lib/targets.js`, the runner's container list, the settle-gate fallback,
  `report.py` (server-only = server + worker) and the justfile (`bench-matrix` and
  `bench-dry-run` skip `p3-mtls`, which authentik's listener cannot do; `bench-up`
  refuses it). **Equivalence, determined on a running container:** client
  credentials, introspection, JWKS and userinfo are the same operation as on the
  other targets (introspection and userinfo read PostgreSQL on every request); the
  **ROPC grant is not a password login** — it accepts an app-password token and
  rejects the real password — so `oauth2_password_login` drives the **flow
  executor** instead (three client calls, about six server requests, measured as
  one operation via the new `doSteps()`), which verifies the real password
  against authentik's real hash (PBKDF2-SHA256, 1 000 000 iterations); `report.py`
  labels that one cell `protocol-variant` (new per-cell mechanism, the other
  targets' login cells are untouched). `token_refresh` is `fallback-op` there:
  authentik issues refresh tokens only from the authorization-code and device
  grants. `runner/scenario-filter-selftest.sh` now also pins the exact scenario
  set each competitor runs (new `BENCH_LIST_SCENARIOS=1` on the runner prints it
  without k6), and a new `runner/authentik-selftest.sh` (CI step "authentik
  target self-test") guards the compose credentials, the container-name lists,
  the report arithmetic and the `p3-mtls` refusal. `benchmarks/README.md` gains
  "The authentik target" with the equivalence table and the memory accounting. No
  measurement is published; run 6 is the measurement (T23.10.2).

- **`docker/docker-compose.minimal.yml` and the minimal-profile guide (G-8,
  T23.8.3).** SurrealDB plus `axiam-server` with `AXIAM__AMQP__ENABLED=false`
  and nothing else — no RabbitMQ, no Vault, no AMQP keys — in its own Compose
  project (`axiam-minimal`), on **one replica by design** (no `deploy.replicas`,
  a fixed container name that refuses `--scale`, the reason in a comment),
  with healthchecks, a **30 s stop grace period**, and the **GDPR audit
  dead-letter file on a named volume** (`AXIAM__GDPR_AUDIT_DLQ_FILE`; a
  one-shot `volume-init` hands both volumes to uid 65532). `just minimal-up`,
  `minimal-down` and `minimal-clean` mirror `dev-up`; `minimal-up` mints the
  secrets the profile needs under `docker/.secrets/` (database credentials, JWT
  keypair, pepper, email, GDPR, MFA, federation, PKI and OPAQUE keys).
  `docs/deployment/README.md` gains the minimal profile's operating guide: how
  to run it, what a restart loses in audit terms (deliveries without a terminal
  row, a lost `ExportReady` mail, SSF events), the orderly stop and its grace
  period, the dead-letter file and how to replay it into the trail, external
  audit producers to stop before switching, when to choose it, and the steps to
  move to and from the full profile. The website's Operate → Deploy page carves
  the minimal profile out of its "stateless, scale horizontally" passage and
  gains a "Minimal profile (no broker)" section;
  `AXIAM__GDPR_AUDIT_DLQ_FILE` leaves the configuration-coverage exemption
  table now that it is documented.
- **Resting footprint, measured and published (G-8, T23.8.3).** At rest, not
  under load, on a freshly migrated empty datastore, as the median resident set:
  **207.3 MiB** for the minimal stack (server 120.7 + SurrealDB 86.6) against
  **330.9 MiB** for the full one (server 130.3 + SurrealDB 86.0 + RabbitMQ
  114.6) — about 124 MiB, 37 %, for the broker. The server ran as the native
  release binary, not as an image; method, raw samples and the script are in
  `benchmarks/resting-footprint/`, and `benchmarks/PUBLIC_BENCH_ANALYSIS.md` §5
  gains the row with its caveats (not comparable with the under-load figures).
  The Zitadel comparison's whole-stack cell and change log carry a dated note.

- **Minimal profile — AXIAM without a broker (G-8, T23.8.1, D-59).**
  `AXIAM__AMQP__ENABLED=false` (default `true`) runs AXIAM with SurrealDB only:
  no RabbitMQ connection and no topology, and neither `AXIAM__AMQP__URL` nor the
  AMQP signing key is required (the refusal of a missing key stands unchanged
  for `true`). **Single-instance by definition**, enforced at boot by a
  **singleton lease** in the datastore (schema **v83**, `minimal_profile_lease`:
  TTL 30 s, renewed every 10 s; a boot that finds another instance's live lease
  waits up to 45 s and then refuses; an instance whose renewal finds the lease
  taken stops in order and exits non-zero; an orderly stop releases it). Two more boot refusals,
  each naming the switch and the fix: the decision-cache broadcast
  (`AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`) and **any enabled
  reactor registration in the datastore, in any tenant** (a `fail_closed` reactor
  with no transport would deny logins). Not started: the asynchronous
  authorization consumer, the external audit-ingestion consumer, the reactor
  transport, the cross-replica cache invalidation. Webhooks, SSF push, outbound
  SCIM, CIBA ping and transactional mail run on **in-process bounded queues**
  (1 024 per kind) with the same deliverers, the same retry policy
  (`AXIAM__<KIND>__MAX_ATTEMPTS` and the backoff variables), the same outcome
  table and the same audit rows as the AMQP path — a dead letter is the audit
  row only, and **queued messages and mail are lost on restart**. At runtime,
  enabling a reactor registration answers **`409`** naming the profile (the
  build that composes no transport keeps `503`), the gRPC reactor administration
  answers `FAILED_PRECONDITION`, and `GET /health` gains `profile`
  (`"full"` | `"minimal"`) and, in `minimal`, `unavailable`
  (`reactors`, `amqp_authz`, `amqp_audit_ingestion`,
  `decision_cache_broadcast`) — additive; `sdks/openapi.json` regenerated. The
  composition root is now `axiam_server::boot::serve`, generic over the
  datastore connection, so a test boots the whole server with no broker over the
  embedded engine and runs a login, a webhook delivery and an SSF push through
  it. See *Minimal profile (no broker)* in `docs/deployment/README.md`.
- **CIBA — client-initiated backchannel authentication, complete (G-7, T23.7.1 –
  T23.7.3; contract 1.58).** AXIAM is an OpenID Connect CIBA Core 1.0
  authorization server in poll and ping modes (no push), with signed
  authentication requests and the FAPI-CIBA client: `POST /oauth2/bc-authorize`,
  the CIBA grant at the token endpoint, the user's approval on the console after
  a full sign-in (with step-up) and an approval e-mail, the ping on the shared
  outbound dispatcher, rate-limit and lockout coverage of the grant. The three
  entries below are the server work; this one is the rest. **Contract §33** (CIBA,
  the client's half: `ciba_initiate`, `ciba_poll`, `ciba_await` and
  `ciba_handle_ping`, the server rules an SDK can observe, error mapping,
  `Sensitive<T>` for `auth_req_id`, `client_notification_token` and the signed
  request's key material, `ciba_initiate` never retried, sixteen required tests
  per SDK) is **contract 1.58**: additive, SHOULD in the seven full-surface SDKs
  and MAY in the other four, with no operation added to the management registry
  (190 across 28). **§21.3.1 vector A is amended in place**: the discovery
  document's `mtls_endpoint_aliases` has a seventh member,
  `backchannel_authentication_endpoint`, so an SDK whose test pinned the six keys
  must re-vendor `CONTRACT.md` and update the pin (the post-merge SDK fan-out, D-35,
  carries both). **Website:** the *Integrate* page "CIBA (backchannel
  authentication)" (registering a client, the request, approval and step-up,
  polling and `slow_down`, ping, tokens, limits and lockout, what is not
  supported), linked from the OAuth2 and FAPI pages, and the contract anchors
  at 1.58. **Tests:** `frontend/e2e/ciba.spec.ts` drives poll mode end to end
  through the real approval page (tokens carrying the approval's evidence,
  denial, a second redemption refused, expiry, `slow_down` growth, a request for
  nobody, a multi-factor request a password session cannot approve, refused
  parameters, and the limiter counting failed client authentications at
  `bc-authorize` — the Keycloak 26.7.x class); the e2e stack lowers
  `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_MIN` to 20 so the limiter can be
  exhausted quickly (the shipped default stays 60). Ping mode end to end is the
  Rust test `ciba_ping_flow_test` (the approval route, the production deliverer
  through its test seam, a loopback receiver, then the client's redemption):
  a compose receiver cannot satisfy the outbound guard (`https`, a publicly
  routable address, a certificate from the Mozilla roots) without weakening it.

- **CIBA — user approval, e-mail notification and ping mode (G-7, T23.7.2).**
  The user's half of a backchannel authentication request, and the client's
  notification that it was decided. **Approval API** (the device grant's user
  routes' neighbours: a signed-in human session and the CSRF check):
  `GET /api/v1/ciba/requests/{request_id}` returns what the page shows (client
  name, scopes, `binding_message`, the requested authentication classes, expiry
  and the `version` to send back — never the `auth_req_id`), and
  `POST …/approve` / `POST …/deny` decide, conditional on that version. A request
  that is unknown, another user's, expired, already decided or changed since it
  was read is one `404`; a request that asks for a class the session has not
  achieved answers `403 step_up_required` naming it (the page sends the user
  through the existing login hop and back). Each route has its own rate-limit
  bucket under the new `AXIAM__RATE_LIMIT__CIBA_APPROVAL_PER_MIN` (default 30,
  never moved by a profile). Both decisions are audited (`ciba.approved`,
  `ciba.denied`: user, request, client, mode and the `acr` achieved — never the
  `binding_message`). **Console page** `/ciba/approve?request_id=…`: shows the
  client, scopes and binding message (as text), approves or refuses, offers the
  step-up, and says one thing for every request that cannot be decided; a
  signed-out visitor following the mail link is brought back to it after signing
  in. **E-mail notification:** a stored request for a user who may sign in sends
  one `ciba_approval` mail (built-in template, customisable per organization or
  tenant — schema **v82** admits the kind) with the client's name, the binding
  message and a link to the page by record id — never the `auth_req_id` or any
  token; at most three a minute per user whatever the clients asking, so a flood
  of `bc-authorize` requests cannot become a flood of prompts. **Ping mode:** an
  approval or a refusal of a ping-mode request queues one message on the new
  `ciba_ping` kind of the shared outbound dispatcher (`axiam.ciba_ping`,
  `.retry`, `.dlq` with the seven-day TTL; retry variables
  `AXIAM__CIBA_PING__MAX_ATTEMPTS`, `…__BACKOFF_BASE_MS`, `…__BACKOFF_CEILING_MS`,
  defaults 5, 5000, 3600000) holding only the request's record id and tenant; the
  deliverer re-reads the request and the client, opens the sealed credentials and
  sends `POST {"auth_req_id": …}` with `Authorization: Bearer
  <client_notification_token>` to the client's notification endpoint through
  `guarded_fetch_no_redirect` (`https`, no internal address, a redirect is never
  followed): `2xx` delivered, a redirect, 408, 429, 5xx or no answer retried,
  any other `4xx` dead-lettered. `axiam.ciba_ping` is in AsyncAPI.

- **CIBA — Client-Initiated Backchannel Authentication, core (G-7, T23.7.1).**
  OpenID Connect CIBA Core 1.0, poll and ping modes (push is not offered). A
  client that already knows whom it wants to authenticate calls the new
  **`POST /oauth2/bc-authorize`** (also under `/t/{tenant_id}`), authenticating
  exactly as at the token endpoint (the registered method decides; D-17 applies
  to `fapi2` rows), with `scope` (must include `openid`), exactly one of
  `login_hint` (username or e-mail) or `id_token_hint` (an ID token this
  server issued to this client), an optional `binding_message` (at most 64
  printable characters), `requested_expiry` (30–600 s, default 300),
  `acr_values` and RFC 8707 `resource`; a ping-mode client also sends
  `client_notification_token`. The answer is `auth_req_id` (256 bits, stored
  only as its SHA-256), `expires_in` and `interval` (5 s). `login_hint_token`,
  `user_code` and `request_uri` are refused `invalid_request`; CIBA Core §13's
  `invalid_binding_message` is new. **A hint
  naming nobody, a user who may not sign in or a user under brute-force lockout
  is answered exactly like a real one** and the request simply expires —
  `unknown_user_id` is never sent, so the endpoint is not a user oracle. The
  token endpoint accepts `grant_type=urn:openid:params:grant-type:ciba` with
  `auth_req_id`: `authorization_pending`, `slow_down` (the interval grows by 5 s
  per early poll, to 60 s, as for the device grant), `access_denied`,
  `expired_token`, and `invalid_grant` for another client's or tenant's,
  unknown or already-redeemed `auth_req_id`; redemption is single-use on the X6
  two-layer arbiter, and the account is re-read after it (status and lockout).
  Tokens carry the approval's evidence: the ID token's `auth_time`, `acr` and
  `amr`, the access token's `sid` naming the approving session, and a refresh
  token (for a client holding `refresh_token`) with the same snapshot. New
  pending-request store (schema **v80**, `ciba_request`; a ping-mode request's
  `auth_req_id` and notification token sealed under `pki_encryption_key`, so
  ping needs that key), swept by the new `ciba_request` job on `/health/jobs`
  and removed with its user (erasure) and tenant. The approval service API the
  identity pages will call (T23.7.2) is in `axiam_oauth2::ciba::CibaService`
  (`lookup_for_approval`, `approve`, `deny`), every transition conditional on the
  version read and on the request's own user; the user-notification port is
  `CibaUserNotifier` (no notifier is wired yet). **Client metadata:**
  `backchannel_token_delivery_mode` (`poll`/`ping`) and
  `backchannel_client_notification_endpoint` (ping only, under the webhook
  outbound URL policy) on `POST`/`PUT /api/v1/oauth2-clients` and RFC 7591/7592
  registration (the CIBA grant only with an initial access token, never
  anonymously; a CIBA-only registration needs no redirect URI);
  `backchannel_user_code_parameter: true` is refused; a CIBA client must be
  confidential. Discovery, in both issuer forms, gains
  `backchannel_authentication_endpoint`,
  `backchannel_token_delivery_modes_supported` (`poll`, `ping`),
  `backchannel_user_code_parameter_supported: false`,
  `backchannel_authentication_request_signing_alg_values_supported` (`PS256`,
  `ES256`, `EdDSA`) and the grant type, and `mtls_endpoint_aliases` gains a
  seventh member, `backchannel_authentication_endpoint` (a `tls_client_auth`
  client authenticates there). **Signed authentication requests and the
  FAPI-CIBA client (D-61).** `backchannel_authentication_request_signing_alg`
  (`PS256`, `ES256` or `EdDSA`) is accepted at the admin API and RFC 7591/7592
  registration with exactly one of `jwks`/`jwks_uri` (an inline `jwks` must
  hold a key of that algorithm), stored (schema **v81**) and echoed. A client
  that registered it must send **every** request as a signed `request` JWT
  (CIBA Core §7.1.1) under exactly that algorithm, verified against its
  registered keys; one that did not cannot send one. The JWT must carry `iss`
  (the client id), `aud` (the issuer, deployment or tenant-path form, string or
  array), `exp`, `nbf`, `iat` and `jti`; `exp - nbf` is at most 60 minutes and
  `nbf` at most 60 minutes old (FAPI-CIBA), and the `jti` is single-use (the
  proof-replay table, kind `ciba_request_object`). The request's parameters come
  from the JWT only — any authentication-request parameter beside `request` is
  refused — and every failure is `invalid_request` describing it. A `fapi2`
  client may hold the CIBA grant only with signed requests (and, as for every
  grant, `tls_client_auth`/`self_signed_tls_client_auth`/`private_key_jwt` and
  sender-constrained tokens), must send a `binding_message`, and in ping mode a
  `client_notification_token` of at least 22 characters. **Rate
  limits:** the new `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_MIN` (default 60;
  `gateway` 600, `mesh` 6000) is the endpoint's own bucket, keyed like
  `/oauth2/token`, plus a per-client bucket after authentication and a fixed
  three notifications per user per minute; the CIBA grant is counted by
  `TOKEN_PER_MIN` like every grant, and client-authentication failures at
  either endpoint are audited as `oauth2.client_auth_failed`. Every stored
  request is audited as `oauth2.ciba_initiated`. `sdks/openapi.json` is
  regenerated; the contract section (§33), the SDK helper and the website page
  follow in T23.7.3.

- **Outbound SCIM provisioning (G-6, T23.6.1 – T23.6.4, contract 1.57).** A
  tenant administrator can register downstream SCIM 2.0 service providers
  (**targets**) and AXIAM pushes the tenant's user and group lifecycle to them,
  with reconciliation. T23.6.1 added the model (schema v79: `scim_target`,
  `scim_target_link` and `scim_target_state`; the credential, a bearer token or
  an OAuth 2.0 client secret, sealed with AES-256-GCM under
  `pki_encryption_key`, write-only); T23.6.2 the lifecycle-to-SCIM translation
  and delivery on the shared dispatcher; T23.6.3 the nightly and on-demand
  reconciliation, the dead-letter notification (`scim_delivery_failed`) and
  erasure propagation. **T23.6.4 adds the management surface:**
  `GET`/`POST /api/v1/scim-targets`, `GET`/`PUT`/`DELETE
  /api/v1/scim-targets/{id}` and `POST /api/v1/scim-targets/{id}/reconcile`
  (`202` when the run was claimed, `409` while one holds the claim or the
  target is disabled), for human administrators only (a service-account token
  is `401`) under the new permissions `scim_targets:read` and
  `scim_targets:write`. `GET` returns the target with its delivery state (last
  success and failure, a fixed-vocabulary reason, consecutive failures,
  dead-lettered total, last reconciliation) and **never the credential**. Every
  write is validated: `base_url` and `token_url` under the webhook outbound
  address policy (https, no private or local address), a group scope of 1 to
  100 groups of the tenant, bounded name, client id and credential. **The
  credential is bound to its URL:** moving it (`base_url` of a bearer target,
  `token_url` or `base_url` of a client-credentials one — the access tokens the
  secret yields go to `base_url`) or switching the authentication kind
  without supplying it is `400` naming the field; an update is conditional on
  the version it read (`409` when overtaken); a credential without
  `pki_encryption_key` is `503`. Creating a target enabled, or enabling one,
  starts a reconciliation. Deleting a target removes its links and state and
  **does not deprovision anything downstream.** New setting
  `AXIAM__RATE_LIMIT__SCIM_TARGET_ADMIN_PER_MIN` (default 30, one bucket per
  write route, never moved by a profile), documented in
  `docs/deployment/rate-limit-sizing.md` and the deployment guide. The admin
  console gains **Identity → SCIM Targets** (list with delivery state, create
  and edit with the auth-kind switch, a write-only credential field that is
  required when the URL or kind changes, a group scope picker, the deprovision
  policy, delete with the downstream warning, *Reconcile now*). `CONTRACT.md`
  gains **§31 Outbound SCIM targets** (contract **1.57**, non-breaking: SHOULD
  as part of §27, in all eleven SDKs; `ScimTargetInput.credential` is
  `Sensitive<T>`); `sdks/openapi.json` and `sdks/management-registry.json` are
  regenerated (190 operations across 28 namespaces, the new `scim_targets`
  namespace). The website's *Integrate* section gains **Outbound SCIM
  provisioning**, and the three competitor comparisons now record the feature.
  **The SDKs must re-sync `CONTRACT.md`, `openapi.json` and
  `management-registry.json` from the merged commit.**

- **Outbound SCIM provisioning: reconciliation, dead-letter notification and
  erasure propagation (T23.6.3, G-6, D-58).** A `scim_reconcile` job in the
  cleanup loop (listed in `/health/jobs`) reconciles each enabled target once a
  day, claimed in the datastore so replicas do not double-run it: it re-queues a
  reference for every in-scope user and group and every linked resource, pages
  the downstream `GET /Users` and `/Groups` (100 per page, at most 100 pages and
  five minutes per run, through the same no-redirect SSRF guard and credential
  path as delivery), clears the digest of a resource whose downstream copy
  differs, drops the link of one that is gone (it is created again), and
  deprovisions a downstream account whose `externalId` is an out-of-scope,
  disabled or erased user **of this tenant**. A downstream account with no
  `externalId`, a foreign one, or another tenant's user is never touched. A
  new `scim_delivery_failed` notification event (the console's rule editor lists
  it) mails a tenant's rule recipients when a delivery is dead-lettered. GDPR
  erasure reaches the downstream as `DELETE`: the link row (ids and a digest
  only) survives the erasure cascade until that `DELETE` succeeds, a refused one
  leaves it `deprovisioned` with `erase_pending`, and reconciliation retries it.
  `NotificationEventType` gains `scim_delivery_failed`, so `sdks/openapi.json`'s
  enum does too. Documented in the erasure section of
  `docs/compliance/gdpr-compliance.md`.

- **Outbound SCIM provisioning: the source, the client and the deliverer
  (T23.6.2, G-6, D-57).** AXIAM can now push user and group changes to a
  downstream SCIM 2.0 service provider. Management routes, the console and the
  contract section follow in T23.6.4, so nothing registers a target yet.
  `ProvisioningSink` is a new core port the SurrealDB user and group repositories
  call after every committed write of a provisioned field (user create, update of
  username, email, status or name metadata, delete, erasure, the directory-account
  methods and the deletion-request status write; group create, rename, delete and
  every membership change), so the REST API, SCIM inbound, directory sign-in and
  sync, federation just-in-time provisioning and GDPR erasure are all covered
  without touching their call sites; login bookkeeping reports nothing. A
  `ScimProvisioner` turns each report into one **reference**
  (`{resource_type, axiam_id}`, no attribute of a person) per enabled target on a
  new `scim_push` kind of the shared outbound dispatcher (`axiam.scim_push`,
  `.retry`, `.dlq`; the dead-letter queue discards after seven days). The
  `ScimPushDeliverer` re-reads the target, the resource and its link at every
  attempt and sends `POST /Users`, `PATCH` (replace on the mapped attributes
  only, skipped when the digest of the representation is unchanged) or `DELETE`
  (always for an erased user; for a deprovisioned one when the target's policy
  says so, else `active=false`); groups carry `displayName`, `externalId` and the
  linked members. Every request, the OAuth2 token request included, goes through
  the no-redirect SSRF guard; a redirect is never followed. New environment
  variables `AXIAM__SCIM_PUSH__MAX_ATTEMPTS`, `AXIAM__SCIM_PUSH__BACKOFF_BASE_MS`
  and `AXIAM__SCIM_PUSH__BACKOFF_CEILING_MS` (defaults 5, 5000, 3600000),
  documented on the Integrate page; `axiam.scim_push` is in `docs/api/asyncapi.yml`.

- **SAML 2.0 IdP end-to-end tests: a `samael` reference SP and a real Keycloak
  (T23.2.7, G-2).** Tests only; no server, contract or OpenAPI change.
  `saml_idp_e2e_test` drives the production route table with a service provider
  built from `samael`'s SP-side API (it builds and signs the `AuthnRequest`,
  parses and validates the `Response`): SP-initiated login on the HTTP-POST binding
  (signed request, IdP credential issued through the administrator route) and on
  HTTP-Redirect (`signed_redirect`), IdP-initiated login, the attribute mapping,
  the pairwise `NameID` (stable for one SP, different for two SPs and two users),
  single logout from a `samael`-built `LogoutRequest` on both bindings (session
  revoked, `GET /oauth2/revocations` shows it, the `LogoutResponse`'s detached
  signature verifies under `samael`'s URL verifier), a replayed `AuthnRequest` ID,
  an ACS URL outside the registry and its near-miss spellings, the D-20 `404` on
  metadata, SSO and SLO for a tenant without the feature (and the routes absent
  in a build without `saml`), and `samael` refusing the same response under each
  wrong expectation. `saml_idp_keycloak_roundtrip_test` (`#[ignore]`, run by CI's
  compose job beside the X4 step) imports AXIAM's IdP metadata into a real
  Keycloak realm, registers Keycloak's exported SP metadata through
  `parse_sp_metadata` and `create_service_provider`, and carries a broker login
  both ways through a cookie-jar client, on both AuthnRequest bindings, signed:
  Keycloak accepts the response, issues tokens whose claims are the SAML
  attributes, and links the pairwise `NameID`; a tampered response, a response for
  another browser's request and a replay are refused. `saml_idp::test_support`
  re-exports `samael` and `openssl` so the harness needs no new dev-dependency.
  **SP metadata normalisation (D-54):** `parse_sp_metadata` now reads SP metadata
  that `samael` could not type. On the libxml tree, after every byte-level refusal,
  an ISO-8601 `cacheDuration` on the `SPSSODescriptor` is dropped and an
  `AssertionConsumerService` with no `index` is given the lowest unused
  non-negative index in document order, each with a draft warning that names it;
  an `index` that is present but invalid is still refused, and a document needing
  neither yields the same draft as before. The website's SAML IdP page now says an
  SP must sign with a SHA-256 or stronger digest (`samael`'s default signature
  template uses SHA-1, which AXIAM refuses).

- **Shared Signals Framework transmitter: push and poll delivery and the event
  sources (T23.5.3, G-5, D-48, D-49, D-51, D-52, D-53, contract §32.6).** AXIAM now
  transmits. **Push (RFC 8935)**: the `SsfPush` deliverer
  (`axiam_oauth2::ssf_delivery`) runs on the shared outbound dispatcher with
  queues of its own (`axiam.ssf_push`, `.retry`, `.dlq`; retry variables
  `AXIAM__SSF_PUSH__MAX_ATTEMPTS`, `…__BACKOFF_BASE_MS`,
  `…__BACKOFF_CEILING_MS`, documented beside the webhook ones). Each attempt
  re-reads the stream and signs against it as it is then — gone or disabled
  dead-letters, paused or now poll goes to the buffer — and POSTs
  `application/secevent+jwt` with the stored `Authorization` header **only through
  `axiam_pki::ssrf::guarded_fetch_no_redirect` with `allow_private = false`**: one
  resolved, address-pinned hop, a `3xx` returned as the answer and **never
  followed** (so neither the SET nor the credential can reach a host nobody named),
  a 64 KiB response cap. **Response mapping (D-49, D-53)**: `2xx` is delivered; a
  `400` with an RFC 8935 `err` dead-letters with the code in the
  `ssf_push.delivery_failed` audit row, `401` and `403` dead-letter, **any other
  `4xx` except `404`, `408` and `429` dead-letters with the reason
  `HTTP <status>`** (it will not change on retry); `404`, `408`, `429`, `5xx`,
  timeouts, connection failures, a `3xx` and anything else retry. The push
  dead-letter queue carries a **seven-day `x-message-ttl`** (a dead-lettered
  message holds an unsigned subject); the webhook queues' arguments are unchanged.
  **Poll (RFC 8936)**: `POST /ssf/v1/poll/{stream_id}` with the receiver's
  `ssf.manage` token (the same one `404` for a stream that is not its own):
  `maxEvents` clamped to 100, `returnImmediately` honoured (a long poll waits at
  most 30 s, and **at most one long poll waits per stream per instance** — a
  second concurrent one answers at once), `400` on a push stream, a negative
  `maxEvents` or more than 1 000 `ack` / 100 `setErrs` entries, `413` over 32 KiB,
  `ack` deletes exactly that stream's rows, each `setErrs` entry deletes its row
  and writes an `ssf_stream.poll_set_error` audit row with the RFC 8935 code, SETs
  are signed at poll time, a paused or disabled stream answers an empty `sets`;
  bucket `ssf_poll` under `AXIAM__RATE_LIMIT__SSF_PER_MIN`. The **buffer** keeps at
  most 1 000 events per stream (the oldest dropped), seven days at most, one row
  per `jti`; its expiry sweep `ssf_event_buffer` is on `/health/jobs`. Resuming a
  paused push stream releases its held events oldest first. **Event sources** are
  emitted where the change happens, through one emitter (a no-op with
  `ssf_enabled` off, one `txn` per operation): `session-revoked` from the session
  repository's `invalidate`, `invalidate_user_sessions` and
  `invalidate_user_sessions_except` (never from a redemption or expiry, whether or
  not the revocation feed is on); `credential-change` from a password change and
  reset, a SCIM password write, an OPAQUE registration, TOTP confirmation, an MFA
  reset or method deletion and a WebAuthn registration (`Passkey` →
  `fido2-platform`, `SecurityKey` → `fido2-roaming`) — **never `x509`**, because
  certificates bind only to service accounts and an SSF subject is a user;
  `account-disabled` and `account-enabled` from an administrator's status write,
  SCIM `active` and (disable only) a directory deactivation — the directory sync
  never re-enables an account; `account-purged` from `DELETE /api/v1/users/{id}`,
  **SCIM `DELETE /Users/{id}`** and the GDPR erasure, with the subject captured
  before the write; and **`assurance-level-change`** from the honour lane's
  step-up: schema **v78** adds `ssf_step_up`, a ten-minute record (one per tenant
  and user, the latest replacing) of the session the user held and its `acr`,
  written when an authorization request interacts for a step-up with a valid OP
  session and consumed once by the return leg that arrives with a new session of
  the same user, which emits only when the `acr` differs (`previous_level`,
  `change_direction`, `initiating_entity: user`); nothing travels in `return_to`.
  The record's expiry sweep `ssf_step_up` is on `/health/jobs`; the row goes with
  its tenant and with both user-erasure paths. The stream-updated announcement of
  a status change obeys the tenant's `ssf_enabled` like every other producer.
  `openapi.json` regenerated (the poll route, tag `ssf-receiver`); the management
  registry is unchanged apart from its spec digest. **Contract §32 amended in
  place before 1.56 ships (no version bump)** to say all of the above; the
  `axiam.ssf_push` queues are in `docs/api/asyncapi.yml`.
- **The Shared Signals Framework transmitter in the documentation (T23.5.4,
  G-5, contract 1.56 §32).** The website's *Integrate* section gains **Shared
  Signals (SSF) transmitter**, after the SAML identity provider page: the six
  CAEP and RISC events as EdDSA-signed SETs with no `exp` that a receiver must
  de-duplicate on `jti`; the disable-only `ssf_enabled` switch and discovery in
  both issuer forms (an empty `404` when off); registering a receiver
  (`ssf_streams:read` / `ssf_streams:write`, the deployment-unique audience,
  `subject_format`, the write-only sealed `Authorization` header that never follows
  the endpoint to another origin, `receiver_client_id` with `ssf.manage`); the
  receiver's `/ssf/v1/*` API, what it may change, the statuses and who may set
  them, verification every 60 s, poll and push including which responses retry and
  which dead-letter; what triggers each event; the buffer and dead-letter bounds,
  the retry and rate-limit variables; privacy; and what is not supported. The
  settings page lists `ssf_enabled`, and the revocation-feed, back-channel logout
  and *Federation* pages link to it. The SDK receiver helper and the `ssf`
  management namespace remain the post-merge fan-out of D-35.

- **The SAML identity provider in the documentation: website page, contract
  amendment (T23.2.9, G-2, contract 1.55).** The website's *Integrate* section
  gains **AXIAM as a SAML identity provider**: what a per-tenant IdP offers
  (SP-initiated and IdP-initiated sign-on, HTTP-Redirect and HTTP-POST, always-signed
  assertions, a pairwise persistent `NameID`, a signing credential issued by the
  tenant's CA with issue / promote / retire rotation, single logout), how to
  register a service provider (the console's *SAML Service Providers* page or the
  §29 API; metadata import is a parse to a draft), the metadata and endpoint paths
  under `/saml/v2/{tenant}`, the `saml` build feature and the layered
  `saml_idp_enabled` switch (an empty `404` when off), `AXIAM__AUTH__SAML_PAIRWISE_KEY`
  (never change it), the rate-limit buckets, and what is not supported (assertion
  encryption, signed metadata, the artifact and SOAP bindings, a SAML logout chain
  from non-SAML logouts). The *Federation — SAML & OIDC* page no longer reads as
  though AXIAM were only a service provider and links to it, the settings page lists
  `saml_idp_enabled`, and the generated API index now carries the `saml` operations
  (and places the `ssf` tags the generator refused). **Contract 1.55, amended before
  it ships, no version bump:** §29's status text and §29.10 say the routes have
  landed and that all eleven SDKs (Kotlin, Swift, C and C++ over REST included) are
  in scope, §29.8 gains an eighth required test (`get_idp` readiness decoding, no
  caching, the implicit tenant), and the breaking-changes log records the amendment
  with D-43's `401`. The SDK ports remain the post-merge fan-out of D-35; one
  tracking issue covers contract 1.53, 1.54 and 1.55 together.

- **Shared Signals Framework transmitter: the stream registry, SET issuance,
  the stream management API and discovery (T23.5.2, G-5, D-44 … D-52, contract
  1.56 §32).** AXIAM can now act as an SSF 1.0 transmitter of CAEP
  `session-revoked`, `credential-change` and `assurance-level-change` and RISC
  `account-disabled`, `account-enabled` and `account-purged` events; push and
  poll delivery and the event sources follow in T23.5.3, so nothing is
  transmitted yet. **Management** (namespace `ssf`, tag `ssf`):
  `GET`/`POST /api/v1/tenants/{tenant_id}/ssf/streams` and
  `GET`/`PUT`/`DELETE …/ssf/streams/{stream_id}`, permissions
  `ssf_streams:read` / `ssf_streams:write` (human-only), each write validated —
  the push endpoint held to the webhook outbound address policy, the receiver
  bound to an OAuth2 client of the tenant with the `client_credentials` grant
  and the new scope **`ssf.manage`**, the audience **unique across the
  deployment** (`409`), the push `Authorization` header write-only and sealed
  under `pki_encryption_key` (`503` without it), and never following the endpoint
  to another origin. **Receiver protocol** (tag `ssf-receiver`):
  `/.well-known/ssf-configuration?tenant_id=` and, with tenant issuer paths,
  `/.well-known/ssf-configuration/t/{tenant_id}` (one empty `404` for every way of
  having nothing to say); the SSF stream management API `/ssf/v1/stream`
  (`GET`, `PATCH`, `PUT`; `POST`/`DELETE` `403`), `/ssf/v1/status` and
  `/ssf/v1/verify`, authenticated by the receiver's client-credentials token with
  `ssf.manage`, every other stream the same `404`. **SETs**
  (`axiam_oauth2::ssf`): `typ: secevent+jwt`, EdDSA with the deployment key's
  `kid`, the tenant's issuer, the stream's audience, a 128-bit CSPRNG `jti`, no
  `sub`, no `exp`, one event; `iss_sub` subjects by default, `email` only on the
  administrator's choice and only for an address AXIAM vouches for; signed only
  at delivery for an enabled stream that carries the event. A disable-only
  layered setting **`ssf_enabled`** (default `false`) switches a tenant's
  transmitter on. `OutboundKind::SsfPush` (`ssf_push`) is declared for the push
  deliverer. Schema **v77**: `ssf_stream`, `ssf_event_buffer` and
  `security_settings.oidc_ssf_enabled`, deleted with their tenant (the buffer
  with its stream too). New rate-limit knobs `AXIAM__RATE_LIMIT__SSF_PER_MIN`
  (60, one bucket per receiver route and discovery form) and
  `AXIAM__RATE_LIMIT__SSF_ADMIN_PER_MIN` (30, one per write). `openapi.json` and
  `management-registry.json` regenerated (184 operations across 27 namespaces);
  contract 1.56 adds §32 with the optional receiver helper (`verify_set`,
  `poll`) for the seven full-surface SDKs.

- **SAML 2.0 identity provider: single logout (T23.2.4, G-2, D-37 … D-39).**
  `GET`/`POST /saml/v2/{tenant_id}/slo` (HTTP-Redirect and HTTP-POST, a
  `LogoutRequest` or a `LogoutResponse`) and the IdP-initiated trigger
  `GET /saml/v2/{tenant_id}/sso/logout`, behind `saml`, on the D-20 `404`, with
  the `end_session_per_min` preset in the buckets `saml_idp_slo` and
  `saml_idp_sso_logout`. **Every message from an SP is signed by its registered
  certificate**: the Redirect binding over the exact query octets (RSA-SHA-2
  only), the POST binding as the root's one enveloped signature verified on that
  node (SHA-1 refused); `verify_signed_xml` is never called; an SP with no
  certificate cannot initiate, and its `LogoutResponse` only advances the chain.
  A verified request ends **whole AXIAM sessions** — the ones the SP participates
  in, by (tenant, SP, `SessionIndex`) and then the `NameID` value and format, or
  by `NameID` when it names no index — through OIDC back-channel logout and then
  `AuthService::logout`, so `GET /oauth2/revocations` shows them; no match is
  `Success`. The other SPs of those sessions are then told, one at a time
  through the browser, a signed `LogoutRequest` on their registered binding (a
  **detached** query signature on Redirect, so no XML signature exists to harvest;
  an enveloped one on POST, re-verified, through the one auto-post page); each
  answer is consumed once on the X6 arbiter and only from the SP the request went
  to; at most 32 SPs; the run ends with a signed `LogoutResponse` (`Success`, or
  `PartialLogout` when an SP has no endpoint, answered unsigned or not `Success`,
  or the cap was hit) to the initiator. AXIAM signs nothing for an unverified
  request. Every answer to a verified message clears every OP-cookie copy and the
  API cookies; `/slo` never reads the OP cookie. The trigger answers `403` to
  `Sec-Fetch-Site: cross-site`. Audit `saml_idp.logout` (never a `NameID`). The
  IdP metadata now advertises `SingleLogoutService` for both bindings. Schema
  **v76**: `saml_sp_session` (the participant record) and `saml_logout_run` (the
  replay guard and the chain); both are deleted with their tenant, their SP and
  by both erasure paths, swept by the cleanup scheduler and listed on
  `/health/jobs`. Threat model **2.26.0**: **T-366, T-370 … T-379, T-381 … T-384
  and T-312 Mitigated**, each citing its tests (369 mitigated, 15 open); T-380
  stays open, accepted. No contract or OpenAPI change: these are browser routes.

- **SAML IdP registry and credential routes, IdP metadata and SP metadata import
  (T23.2.5, G-2, contract §29).** Eleven routes under
  `/api/v1/tenants/{tenant_id}/saml`, OpenAPI tag `saml`, **compiled into every
  build** and independent of the tenant's `saml_idp_enabled` (only
  `parse-sp-metadata` needs `samael` and answers `503` without it):
  `get_idp` (the IdP's URLs, whether SAML is available and enabled, the credential
  slots), the service-provider registry (list with `search`, create, get, replace,
  delete) and the signing credential (list newest first, issue, promote, retire).
  Every SP write runs the validator and then the four D-42 refusals —
  `encrypt_assertions: true`, an `sp_signing_cert_pem` the SSO endpoint cannot use
  (undecodable, RSA under 2048 bits, anything but RSA or ECDSA on P-256, P-384 or
  P-521), a changed `entity_id` on update, an `allowed_groups` entry outside the
  tenant — each a `400 validation_error` naming the rule; a repeated `entity_id`
  and an occupied slot are `409 conflict`, and an occupied slot is refused
  **before any key is generated**. **Promote** retires the `active` credential
  (its key destroyed) and makes `next` active in **one transaction**, refused
  unless the id is the current `next` and inside its validity window (`409`);
  of two concurrent promotions one wins. **Retire** works on `next` and `active`
  and is idempotent. `SamlIdpCredential` is a response type of its own — no key,
  no ciphertext, no custody. **`parse-sp-metadata` parses to a draft and never
  writes** (D-41): exactly one of `metadata_xml` and `metadata_url`; a URL is
  fetched once, only through the SSRF guard (`https`, no loopback, private,
  link-local or cloud-metadata address, every redirect hop checked); a document
  with any DTD or entity declaration, a non-UTF-8 encoding, over 512 KiB, an
  aggregate or anything but one `EntityDescriptor` with one SAML 2.0
  `SPSSODescriptor` is refused with one of three generic messages that never
  carry the document, a status line or an address; the document's own signature
  is reported, not evaluated; `encrypt_assertions` is never set. **`GET`/`HEAD
  /saml/v2/{tenant_id}/metadata`** serves the tenant's IdP metadata (D-40):
  unauthenticated, unsigned, a fixed escaped template with the `active` and then
  the `next` signing certificate and no encryption key, `Cache-Control: public,
  max-age=3600`, a strong `ETag` and `304`; a tenant with SAML off, an unknown or
  non-canonical id, no publishable credential and a build without SAML all answer
  the same empty `404`. The permissions are `saml_sp:read`, `saml_sp:write` and
  `saml_idp:credential` (human principals only: a service-account token is
  refused with the `401` every human-only route answers; another tenant's id is
  `403`); the seven writes each have a per-IP bucket under
  `AXIAM__RATE_LIMIT__SAML_ADMIN_PER_MIN` (default 30, never preset), the
  metadata route the `end_session_per_min` preset in the bucket
  `saml_idp_metadata`; seven audit actions (`saml_sp.created`, `.updated`,
  `.deleted`, `.metadata_parsed`; `saml_idp.credential_issued`, `.promoted`,
  `.retired`) carry the actor, ids, the names of what changed and fingerprints,
  never a certificate or a document. Deleting a service provider now removes what
  the datastore holds for it (its pending sign-on requests) in the same
  transaction. `idp_entity_id`, `idp_sso_url` and `idp_slo_url` moved out of the
  `saml`-gated module. `openapi.json` and `management-registry.json` are
  regenerated (179 operations, 26 namespaces). Threat model: T-357 … T-365,
  T-367 … T-369 and T-309 are Mitigated (353 mitigated / 31 open); T-366 stays
  open until T23.2.4 adds the rows its cascade must also remove. A revoked or
  expired issuing CA is now a `400` on `issue_idp_credential` (the generic
  certificate routes keep their existing answer).

- **Directory e2e against a real OpenLDAP and a real Samba AD DC (T23.3.6,
  G-3).** The oracle for the whole G-3 stack: `docker/docker-compose.directory.yml`
  brings up OpenLDAP (slapd with ppolicy, TLS 1.2 floor, a read-only bind
  account) and a Samba Active Directory domain controller, each seeded with
  people, a direct and a nested group, a disabled entry (ppolicy's permanent lock
  `000001010000Z`; `userAccountControl` bit `0x2`) and an entry whose name holds
  filter metacharacters, on fixed private addresses so the T23.3.7 address guard
  and its allow-list are exercised rather than bypassed. The CA, both
  certificates and every password are generated at run time by
  `scripts/gen-directory-e2e-secrets.sh` into the gitignored
  `docker/.secrets/directory/`; nothing is committed. Images are pinned by
  digest. `crates/axiam-server/tests/directory_e2e.rs` (gated by
  `AXIAM_E2E_DIRECTORY=1`; without it every test prints `SKIPPED`, with it a
  missing server is a failure) configures the directory through the §30 routes
  and drives `POST /api/v1/auth/login`, the group mapper, a real authorization
  engine and `sweep_directories` against **both** servers: login with JIT
  creating the account `Active` and marked, a role on a mapped AXIAM group
  effective for the directory member, an unmapped directory group granting
  nothing, a nested group, a disabled account refused with the unknown-user
  answer, seven filter-injection payloads refused (each presented with the real
  password of the entry it would select unescaped) and the metacharacter entry
  signing in only under its exact name, a plaintext URL (and loopback, an
  unlisted private range, the metadata address) refused at config time, StartTLS
  accepted, an untrusted server certificate refused, and the sync job
  deactivating a vanished or directory-disabled user as `Inactive` with the row
  kept and its sessions revoked. New workflow `.github/workflows/directory-e2e.yml`
  runs it on `workflow_dispatch` and on pull requests touching the directory
  code. How to run it locally: `docker/directory/README.md`.

- **Directory management routes, console page and docs (T23.3.8, G-3).** The
  six §30 routes exist: `GET`/`PUT`/`PATCH`/`DELETE`
  `/api/v1/tenants/{tenant_id}/directory`, `POST …/directory/links` (wraps the
  D-28 linking function; the owner is signed out everywhere) and `GET
  …/directory/sync-status`, OpenAPI tag `directory`, the permissions
  `directory:read`, `directory:write` and `directory:link` (service-account
  tokens refused, another tenant's id `403`). **Every write** runs
  `axiam_directory::config::validate` and the address guard on the URL as
  written (a name re-pointed since the last save is caught by an unrelated
  write), each refusal a `400` naming the rule — IPv6-literal hosts, loopback,
  link-local and the metadata address, unresolvable names and unlisted private
  addresses included; **moving `url`, `start_tls`, `bind_dn` or the trust
  anchors without the `bind_secret` is a `400`** on `PUT` and `PATCH` (F4
  P23W2-01); an enabled directory and an effective `opaque_mode = required` are
  refused together in **both** directions (`409`: the directory write, and the
  tenant, tenant-override and organization settings writes); a write that
  carries a secret is `503` without `directory_encryption_key` (the response
  does not name the key; reads, `DELETE`, the sync status and a write with no
  secret still work — the repository's `update` now needs the key only to seal).
  The bind secret is write-only on exactly two request types, and these routes
  have their own JSON error handler so a body in which it has the wrong type is
  not echoed in the `400`. Audit rows `directory.config_created`,
  `directory.config_updated` and `directory.config_deleted` carry the actor, the
  names of the changed fields, `connection_moved`, `secret_replaced` and, on a
  delete or disable, the count of live directory accounts; a refusal by the
  guard or by P23W2-01 is audited with its rule; never the secret, never an
  anchor's content. New per-IP rate-limit bucket
  `AXIAM__RATE_LIMIT__DIRECTORY_ADMIN_PER_MIN` (default 30, never preset) on the
  four writes. `UserRepository::count_live_directory_accounts` is new. The admin
  console gains a per-tenant **Directory** page (view, create, replace, edit,
  delete; the secret write-only and re-asked when the URL, StartTLS, bind DN or
  trust anchors change; group-mapping table; sync status; link an account), the
  website's *Integrate* section an *LDAP / Active Directory* page, the design
  document a directory chapter, and the deployment guide a *Managing a tenant's
  directory* section — including that an entry without a usable e-mail address
  cannot be provisioned (D-29). `sdks/openapi.json` and
  `sdks/management-registry.json` are regenerated (168 operations, 25
  namespaces; `PATCH` bodies are classified `sparse`); the ports follow from
  the merge commit (§30.10).

- **SDK contract 1.55: §29 SAML service provider registration (T23.2.8,
  G-2).** The normative management surface for AXIAM as a SAML 2.0 identity
  provider, ahead of the routes (T23.2.5 implements them and regenerates
  `openapi.json` and `management-registry.json`): a §27 namespace `saml` under
  `/api/v1/tenants/{tenant_id}/saml` with eleven operations — `get_idp`;
  `list_service_providers` (paginated), `create_service_provider`,
  `get_service_provider`, `update_service_provider` (a **replacement**) and
  `delete_service_provider`; `parse_sp_metadata`, which turns an uploaded or
  server-fetched SP metadata document into a draft and stores nothing (fetched
  only through the SSRF guard, any DTD refused, nothing trusted from an unsigned
  document); and `list_idp_credentials`, `issue_idp_credential`,
  `promote_idp_credential` (one transaction: `next` → `active`, the old
  `active` → `retired`) and `retire_idp_credential`. Nothing is `Sensitive`, and
  `SamlIdpCredential` has no key member. Every write runs
  `validate_saml_service_provider`; `encrypt_assertions` and an SP signing
  certificate the SSO endpoint could not use are refused; `entity_id` is unique
  per tenant and immutable; the routes exist in every build and do not depend on
  `saml_idp_enabled` (`parse_sp_metadata` alone answers `503` without SAML);
  permissions `saml_sp:read`, `saml_sp:write` and `saml_idp:credential`; human
  principals only; a rate-limit bucket `AXIAM__RATE_LIMIT__SAML_ADMIN_PER_MIN`;
  audit rows; no retry of writes; seven portable tests per SDK. Decisions D-37 …
  D-42 pin the rest of W4's SAML work: a per-SP random `SessionIndex` recorded
  before signing (closing T-312 when single logout lands), single logout's
  bindings, verification, narrow signing and revoke-then-propagate chain, the
  IdP metadata document (unsigned, `active` then `next`, the D-20 `404` without
  a credential), SP metadata import, and the credential verbs. The design
  document gains a §8e *SAML 2.0 Identity Provider* chapter. Non-breaking /
  additive; **re-sync `CONTRACT.md` for 1.55 in all eleven SDK repositories**
  from the merged commit.

- **Threat model 2.25.0 (T23.2.8, G-2).** The SAML identity provider's
  remaining elements — the SP registry store and its management routes (SP
  metadata import as an SSRF and XXE surface), the IdP metadata endpoint, and the
  single-logout endpoint with the `saml_sp_session` and `saml_logout_run` stores
  — and **T-357 … T-384**, all entered **Open**: twenty-seven because the
  controls they name are specified and not yet built (T23.2.5 and T23.2.4 close
  them, each with the tests its mitigation lists), and T-380 — a service
  provider's own session outliving an AXIAM session that ends by anything but a
  logout chain — because it is an accepted trade-off (no SAML browser back
  channel). T-309 and T-312 are amended to the decisions that close them. 384
  threats, 340 mitigated / 44 open; `threatTop` corrected to 384.

- **SDK contract 1.54: §30 directory configuration (T23.3.7, G-3).** The
  normative management surface for a tenant's LDAP / Active Directory identity
  source, ahead of the routes (T23.3.8 implements them and regenerates
  `openapi.json` and `management-registry.json`): a §27 namespace `directory` —
  `get`, `set` (replace), `update` (sparse), `delete`, `link_account` (D-28) and
  `get_sync_status` under `/api/v1/tenants/{tenant_id}/directory` — with the
  write-only `bind_secret` **`Sensitive<T>`** in every SDK from the first
  version and never returned; every write validated and run through the address
  guard (`400 validation_error` naming the rule, IPv6-literal hosts included);
  moving the connection (`url`, `start_tls`, `bind_dn`, `trust_anchors_pem`)
  without the secret a `400` (P23W2-01); an enabled directory and
  `opaque_mode = required` refused together, both ways (`409`); `503` without
  `directory_encryption_key`; the permissions `directory:read`,
  `directory:write` and `directory:link`; a rate-limit bucket
  `AXIAM__RATE_LIMIT__DIRECTORY_ADMIN_PER_MIN`; audit rows that record that the
  connection moved and never the secret; no retry of writes; six portable tests
  per SDK. No safety-valve override in this cut (§30.3 rule 7 says why). §29 is
  reserved for G-2's SAML service-provider registration. Non-breaking /
  additive; **re-sync `CONTRACT.md` for 1.54 in all eleven SDK repositories**
  from the merged commit.

- **Directory sources: the sync job (T23.3.5, G-3, D-31).** A background job on
  the cleanup scheduler (`directory_sync` in `GET /health/jobs`, last in each
  tick, one tenant at a time, only tenants whose directory is enabled) keeps
  directory accounts in step with their directory and **cannot grant anything**.
  A vanished entry or one the directory disabled (`userAccountControl` bit `0x2`
  on Active Directory; on OpenLDAP `pwdAccountLockedTime` equal to ppolicy's
  permanent-lock value `000001010000Z` — a timed lockout after failed attempts is
  **not** a disable, since an outsider could trigger it) sets
  the account **`Inactive`** — never `Deleted`, never a hard delete: sessions and
  OAuth2 refresh tokens are revoked through the repositories (so the validation
  cache and revocation feed see it), directory-sourced memberships are removed
  through the D-30 mapper (manual ones kept, decision cache flushed), and
  `account_may_act` then refuses the account on every path, which closes
  T-303's residual for passkeys and the OP cookie. The status is flipped last by
  one compare-and-set, so a failure part-way leaves the account `Active` for the
  next run. **Sync never re-enables, never creates and never links** (D-28): an
  `Inactive` account whose entry is present and enabled is reported once as
  `directory.account_reappeared` ("administrator action required"). A *full* run
  (first, every 24 h, and after any skipped account, bound hit or untrusted
  watermark) looks up every marked account by `entryUUID` or by `objectGUID`
  (the 16 little-endian octets, each escaped, through a new binary-value escaper
  in the one module that puts values into filters) and is the only run that
  concludes "vanished"; an *incremental* run every `sync_interval_secs` searches
  `(<modifyTimestamp|uSNChanged> >= <watermark>)` under `base_dn`, acts only on
  entries whose identifier belongs to a marked account, applies what it read when
  its result bound is hit (and owes a full run), and on Active Directory
  takes the watermark from the rootDSE's `highestCommittedUSN` and falls back to
  a full run when `dsServiceName` changes or no watermark is readable. Present
  and enabled accounts have their username, email and display name refreshed
  through the same cleaners provisioning uses (a colliding change is skipped and
  audited as `directory.sync_attribute_skipped`) and their group mapping applied.
  **The safety valve:** a full run that would deactivate more than 10 % of a
  tenant's directory accounts **and** at least 5 applies nothing, audits
  `directory.sync_safety_valve` once and fails `directory_sync` in job health.
  **Errors change nothing**: a full run reads every answer before it writes any,
  so an unreachable directory, a refused search or a deadline leaves every
  account as it was; an identifier that cannot be put in a filter or matches two
  entries skips that account and is never read as "vanished". State (watermark,
  server identity, last runs, last result) is one row per tenant, schema **v75**
  `directory_sync_state`, deleted in the tenant-delete transaction. There is no
  multi-replica guard (no sweep has one): every replica runs the job and every
  write is idempotent or a compare-and-set. New audit actions
  `directory.account_deactivated`, `.account_reappeared`, `.account_updated`,
  `.sync_attribute_skipped`, `.sync_user_skipped`, `.sync_safety_valve` and
  `.sync_run`; none carries a name, address or DN. `UserRepository` gains
  `list_directory_accounts`, `get_by_directory_external_id`,
  `deactivate_directory_account` and `find_identity_collision_excluding`
  (refusing defaults); `DirectoryGroupMapper` gains
  `remove_directory_memberships`. The attribute cleaners moved from `axiam-auth`
  to `axiam-core` so both callers apply one definition. Operator documentation:
  *Sync* in `docs/deployment/README.md`. No API, contract or SDK change.

- **Directory sources: group mapping (T23.3.4, G-3, D-30).** A directory user's
  groups now become AXIAM group memberships, so roles and permissions assigned
  to those groups apply to them unchanged. **An explicit mapping table only**:
  `DirectoryConfig.group_mappings`, at most 500 rows of `{ directory_group_dn,
  group_id }` stored in the tenant's `directory_config` row (schema **v74**).
  There is no match by name, prefix or wildcard and no AXIAM group is ever
  created from a directory one: a directory group called `admins` gains nothing
  unless a tenant administrator mapped it. A DN is compared after RFC 4514
  normalisation (case of types and values, spacing around the separators,
  `\,` against `\2C`, UTF-8 hex escapes, the order inside a multi-valued RDN);
  every `group_id` must be a group **of the same tenant**, checked in the
  repository's write path before anything is written, and `config::validate`
  refuses a table over 500 rows, a DN that does not parse, a repeated pair, and
  — for OpenLDAP, whose groups are found by search — a table with no
  `group_base_dn`. **The mapping owns only its own memberships**: every
  `member_of` edge it writes carries `source = directory` (new column, schema
  v74; an edge without it is manual), each application adds the missing mapped
  memberships and removes the directory-sourced ones the directory no longer
  backs, and a manual membership — of the same group or another — is never
  touched and never duplicated. Resolution runs over the service-bound pooled
  connection, never the user's bind: Active Directory reads `memberOf` off the
  entry (and each group's own), OpenLDAP searches `group_base_dn` for
  `(&<group_filter>(<member attribute>=<DN>))` with the DN entering the filter
  only through the RFC 4515 escape; nested groups are followed to
  `group_nesting_depth` levels (level N + 1 is never read), a cycle terminates,
  a **hard cap of 1 000 groups per user** refuses rather than truncates (a
  ranged `memberOf` counts as the cap), search references are skipped, a
  referral result fails, and entries go through the fallible parser. It runs on
  **every successful directory sign-in**, a just-provisioned account and an
  existing one alike, before any session or MFA challenge is issued, so a
  removal in the directory takes effect at the next sign-in. **Fail closed**: a
  lookup that fails, times out or hits the cap refuses the sign-in with the
  ordinary failure (not counted against the account) and changes nothing; a
  just-provisioned account whose lookup fails holds no membership and grants
  nothing. A tenant with an empty table asks the directory no group question.
  A membership the mapping changes flushes that one subject's cached
  authorization decisions, locally and on every replica, through the same call
  the group-membership routes make, so a role that arrived through a group the
  directory has since removed does not outlive the sign-in that noticed.
  New audit actions `directory.groups_mapped` (the AXIAM groups added and
  removed and counts, nothing that names a person) and
  `directory.group_mapping_refused`. `DirectoryGroupMapper::apply_for_user`
  (`axiam-core` port, `RepositoryGroupMapper` in `axiam-directory`) is the one
  function the sync job (T23.3.5) will call. `GroupRepository` gains
  `add_directory_member`, `remove_directory_member` and
  `get_user_directory_group_ids`. No API, contract or SDK change: no route
  writes a directory configuration yet (T23.3.8).

- **Directory sources: just-in-time provisioning and linking (T23.3.3, G-3, D-28).**
  A login name that matches no local account is now offered to the tenant's
  directory when it has an enabled directory with `jit_provisioning`: the typed
  name and password are authenticated through the same bind as a directory
  sign-in, timed beside the same dummy Argon2id verify under the same hash
  permit, and on success the account is created **in one write** — `Active`,
  marked with the entry's `entryUUID` / `objectGUID`, an unusable password hash,
  `username` and `email` from the mapped attributes, the display name in
  `metadata.oidc.name` — and the login continues like any other (MFA policy,
  `amr = [pwd]`). A second first login for the same entry finds the first one's
  account; the unique indexes make two concurrent ones yield one account. Every
  other outcome — no directory, `jit_provisioning` off (answered **before** any
  connection), a wrong password, no such entry, a directory that is down — is
  exactly the unknown-name answer at the same cost. **A directory never takes
  over a local account (D-28):** an entry whose username or email equals, in any
  case and across both columns, an existing account's is refused with the
  generic failure and a `directory.jit_refused` audit row; so is an entry with
  no usable e-mail address. Attributes the directory supplies are bounded and
  cleaned (control and bidirectional-override characters) before they are
  stored. Linking an existing account is an explicit act,
  `AuthService::link_local_account_to_directory` (no route yet — T23.3.8): it
  resolves the entry through the directory by the account's login name, refuses
  one already linked to another account, marks the account, then deletes its
  WebAuthn credentials, revokes its `User`-type certificates and every session
  and OAuth2 refresh token (TOTP is kept), and writes `directory.account_linked`;
  interrupted, it is safe to repeat. New audit actions: `directory.jit_provisioned`,
  `directory.jit_refused`, `directory.account_linked`. No API, contract or SDK
  change. Repository additions: `UserRepository::create_directory_account` and
  `find_identity_collision`, `CertificateRepository::revoke_user_certificates`.

- **SAML 2.0 identity provider: the SSO endpoint (T23.2.3, G-2, D-24 … D-27).**
  `/saml/v2/{tenant_id}/sso` serves the Web Browser SSO profile per tenant, on
  the HTTP-Redirect (`GET`) and HTTP-POST (`POST`) bindings, plus
  `/sso/idp-initiated?sp=…` for a service provider that opted in (D-3) and the
  return leg `/sso/continue`. A request is checked in full before anyone is
  asked to sign in — DTDs refused on the bytes (no XML external entity or entity
  expansion reaches the parser), a 64 KiB inflate cap, `IssueInstant` within
  five minutes, the SP found by `Issuer` within the tenant, any signature
  verified (Redirect over the exact query octets; POST as the root's one
  enveloped signature), `Destination` = this tenant's SSO URL, the ACS URL or
  index exactly as registered, HTTP-POST response binding, `RelayState` ≤ 80
  bytes, a request `ID` never seen for that SP — and is then held server-side
  (schema **v73**, `saml_authn_request`) under an opaque handle bound to the
  browser by a cookie. The second leg signs the user in through the same login
  hop and OP-session cookie as `/oauth2/authorize` (which a sign-in now also
  mints at `/saml/v2/{tenant_id}/sso`), applies `account_may_act`,
  `allowed_groups`, `IsPassive` and a `ForceAuthn` bound to the request rather
  than to the hop marker, consumes the handle exactly once, and posts the signed
  response from a page with its own content-security policy (`form-action` the
  ACS origin only). The SPA's `return_to` validator accepts the SAML return leg.
  A tenant whose `saml_idp_enabled` is off, an unknown tenant, and a build
  without `saml` all answer the same empty `404`. Rate-limited at the
  browser-endpoint preset under buckets of their own. Composition: the optional
  deployment key `AXIAM__AUTH__SAML_PAIRWISE_KEY` (D-22) is now read at startup
  (absence logged at INFO); pending requests are swept by the cleanup task
  (`saml_authn_request` on `/health/jobs`). Threat model **2.22.0**: T-317 …
  T-330, T-313 closed.

- **SAML 2.0 identity provider: assertion issuance (T23.2.2, G-2, D-22).**
  `axiam_federation::saml_idp`, a library behind the `saml` feature that the SSO
  endpoint (T23.2.3) will call; no route serves SAML yet. `SamlIdpIssuer::issue`
  turns a verified AXIAM session into a `samlp:Response` for a registered service
  provider: `Issuer` from `idp_entity_id` (`{base}/saml/v2/{tenant}/metadata`,
  the one definition the metadata endpoint will reuse), a bearer
  `SubjectConfirmation` whose `Recipient` and the response's `Destination` are
  the registered HTTP-POST ACS URL used, `InResponseTo` on both when
  SP-initiated and on neither when IdP-initiated, `Conditions` valid five
  minutes and backdated by the existing 60 s skew allowance, the SP's entity id
  as the only `Audience`, `AuthnInstant` = the session's `authenticated_at`,
  `SessionIndex` = the session id, `AuthnContextClassRef` from the session's
  `amr` only (REFEDS MFA, `X509`, `PasswordProtectedTransport` or
  `unspecified`), and an `AttributeStatement` from the SP's attribute mapping
  over user fields, group names and role names. The `NameID` is a persistent
  **pairwise** identifier by default — HMAC-SHA256 under the new optional
  deployment key `saml_pairwise_key` over the tenant, the user and the SP entity
  id (D-22), stable across credential rotation and never containing the user id
  — or the user's email when the SP asks (no address is a refusal). The
  assertion is always signed (enveloped XML-DSig, `rsa-sha256`, `sha256`,
  exclusive c14n, the certificate in `KeyInfo`), the response too when the SP's
  `sign_responses` is set, after the assertion so its signature covers it; the
  issuer then verifies every signature and the document's shape before
  returning. A credential that is not the tenant's, not `active` or outside
  `not_before..not_after` is refused. `failure` builds unsigned, status-only
  responses (`Requester`, `Responder`, `NoPassive`, `AuthnFailed`,
  `RequestDenied`, `InvalidNameIDPolicy`). `check_allowed_groups`,
  `check_acs_url`, `check_request_id` and `check_relay_state` (80 bytes) are
  exposed for the SSO endpoint to call before the login hop. An SP registered
  with `encrypt_assertions` is refused (`Responder`): encryption (D-2) is not
  implemented. Threat model 2.21.0: the trust boundary AXIAM ↔ SAML service
  provider, T-304…T-316.

- **`CertificateType::SamlSigning` (T23.2.1, G-2, D-21).** A fifth certificate
  type for the leaf of a tenant SAML identity provider's signing credential, on
  T22.14's per-type profile: `keyUsage` is `digitalSignature` only (no
  `keyEncipherment` even on an RSA key), `extendedKeyUsage` is
  `id-kp-documentSigning` (RFC 9336, `1.3.6.1.5.5.7.3.36`) so no TLS verifier
  accepts it, and there is no `subjectAltName`; the Vault PKI custodian states
  the purpose as an OID (`ext_key_usage_oids`). It is **internal only and not on
  the wire**: `#[serde(skip)]` keeps it out of every request, response and the
  OpenAPI enum, the certificate inventory refuses it (the `cert_type` assertion
  is unchanged), and `generate` / `sign_csr` refuse it by name. It authenticates
  nobody: the bind endpoint and `MtlsService::authenticate_der` (device login and
  native mTLS) refuse it by type, and both doors are now exhaustive `match`es
  instead of `== Server`, so the next such type is a compile error rather than a
  silently accepted one. Leaf issuance is split so the SAML credential can reuse
  the whole issuing path without writing an inventory row.

- **The SAML IdP signing credential (T23.2.1, G-2, D-21): an RSA-4096 leaf
  with its key sealed at rest.** A new per-tenant `saml_idp_credential` table
  (schema v72) holds the certificate PEM, issuing CA, serial, SHA-256
  fingerprint, `not_after`, a status of `active`, `next` or `retired`, and the
  private key sealed AES-256-GCM under `pki_encryption_key` by
  `DatabaseCaKeyStore`, with the custody recorded on the row so a later custodian
  needs no migration. It is deliberately **not a `certificate` row**, so no
  certificate list or get can return it. At most one `active` and one `next` per
  tenant is a unique index over a computed `slot` field, so the database refuses a
  second one whichever caller wrote it. `SamlIdpCredentialService` in `axiam-pki`
  issues a credential from a caller-named active signing CA of the tenant's
  organization (another organization's CA, another tenant's, a non-signing or an
  expired one is refused), valid at most 730 days and never past its CA, through
  the same issuing path as `CertService::generate` (stopped before the inventory
  write); returns the active credential with its key in a `Zeroizing` buffer for
  the assertion signer; lists credentials without key material; and retires one,
  which destroys its sealed key in the same write. Only one repository method
  selects the key columns, and every `Debug` redacts them. The row is deleted
  with its tenant inside the tenant-delete transaction. Creation is explicit: no
  lazy issuance, no automatic rotation and no REST route yet (the admin route is
  T23.2.5).

- **The SAML service-provider registry (T23.2.1, G-2): model, validation,
  repository, schema v72.** `SamlServiceProvider` in `axiam-core` — entity id
  (unique per tenant), an ACS allow-list (`url`, `binding`, `index`,
  `is_default`), optional SLO endpoint, `NameID` format (persistent pairwise by
  default, email on request), `sign_responses` (default on), `encrypt_assertions`
  (default off, D-2), optional SP signing and encryption certificates,
  `want_authn_requests_signed`, `allow_idp_initiated` (per-SP opt-in, off by
  default, D-3), an attribute mapping table over username, email, display,
  given and family name, groups and roles, and an `allowed_groups` restriction.
  There is deliberately **no `sign_assertions` field**: assertions are signed
  always. `axiam_federation::saml_sp::validate_saml_service_provider` is the
  write-time rule: an ACS URL is refused exactly when an OAuth2 redirect URI
  would be (https except loopback, no fragment) and additionally when it holds a
  `*`, duplicates and a second default are refused, certificates must be exactly
  one parseable `CERTIFICATE` block (a private key is refused by name), and
  encryption or signed requests without their certificate are refused. The
  redirect rule now exists once: the admin OAuth2 client API calls the same
  function. `SamlServiceProviderRepository` with the SurrealDB implementation
  (`create`, `get`, `get_by_entity_id`, `list`, `update`, `delete`), tenant-scoped
  on every verb; the table is deleted with its tenant inside the tenant-delete
  transaction. Nothing serves SAML yet.

- **`saml_idp_enabled`: the layered switch for the SAML identity provider
  (T23.2.1, G-2, D-20).** A new setting on the OIDC policy block, default
  `false`, with exactly the shape of `sensitive_scopes_enabled`: an
  organization baseline, a tenant override that may only turn an organization's
  `true` off (never its `false` on), the same `validate_tenant_override` /
  `clamp_overrides_to_org` treatment, and a clamp that drops a tenant opt-in the
  organization later withdraws. Stored in `security_settings.oidc_saml_idp_enabled`
  (schema v72, `option<bool> DEFAULT false`, so a pre-v72 row reads as off).
  Appears in the settings API (`OidcPolicy`, `SetOrgSettings`,
  `TenantSettingsOverride`; OpenAPI regenerated) and is carried through the
  admin console's whole-row organization save so a save cannot reset it. Nothing
  reads it yet: the SAML endpoints that answer `404` when it is off arrive with
  T23.2.3.

- **Directory sign-in: the LDAP client and the bind-as-user path (T23.3.2,
  G-3).** A tenant's LDAP or Active Directory server can now authenticate its
  accounts. `axiam-directory` gains the client — `ldap3` over rustls only (no
  OpenSSL, no native-tls) — with mandatory TLS verified against the tenant's own
  trust anchors (or the public `webpki-roots` bundle when it configured none) and
  the URL's host, TLS 1.2 as the floor because Active Directory on older Windows
  Server releases has no TLS 1.3 on LDAPS; StartTLS before anything else,
  failing closed when the server refuses it; login names entering filters only
  through RFC 4515 escaping; no DN ever constructed; exactly one matching entry;
  referrals never followed; an empty password refused before any packet; and a
  bounded per-tenant connection pool with connect, operation and end-to-end
  timeouts. The user bind runs on its own connection, which is never pooled. A
  new port, `DirectoryAuthenticator` in `axiam-core`, keeps the layering intact:
  `axiam-server` injects the implementation into `AuthService`, which binds a
  **directory account** — one carrying the new `directory_external_id` marker
  (schema v71, unique per tenant) — to its directory and to nothing else. The
  lockout is checked before the directory is contacted, a failed bind counts
  like a wrong password and a success resets the counter, an unavailable or
  misconfigured directory fails closed and is never answered by the local hash,
  the directory's answer must be the account's own entry, and every refusal is
  the generic `401` with the same equalising Argon2id verify an unknown name
  gets. A directory password is recorded as `amr: ["pwd"]`. Password change,
  reset confirm, a SCIM password write, and OPAQUE login and registration are
  refused for a directory account (`400 validation_error`, SCIM `mutability`,
  OPAQUE's decoy and generic `401`); the reset request answers one exactly as an
  unknown address. The marker's only writer, used first by provisioning
  (T23.3.3), also replaces the account's password hash with an unusable random
  one and drops any OPAQUE record. No account is a directory account yet: there
  is still no provisioning and no management route. Threat model 2.20.0: a new
  trust boundary (AXIAM ↔ tenant directory) and T-291…T-303, one of them open
  (T-300: a tenant-chosen directory host is not held to the private-address
  policy the IdP and webhook fetches apply). The OpenAPI document changes only
  in the unreferenced `User` component, which gains the field.

- **The `axiam-directory` crate and the encrypted directory configuration store
  (T23.3.1, G-3).** The first piece of the LDAP / Active Directory identity
  source: a new crate at layer 3, beside `axiam-federation`, that opts into
  `missing_docs` from its first commit, and a per-tenant `directory_config` table
  (schema v70) with a repository. `axiam_directory::config::validate` refuses, at
  configuration time, a plaintext `ldap://` URL without StartTLS, any other
  scheme, `ldaps://` combined with StartTLS, a URL carrying userinfo, a path, a
  query or a fragment, an empty or control-character DN, a user-filter template
  that is not a single balanced filter with exactly one `{username}` placeholder
  in value position, an empty bind secret, out-of-bounds nesting depth or sync
  interval, and a trust anchor that is not a parseable CA certificate. The bind
  secret is encrypted at rest with AES-256-GCM under a fresh nonce, with a key the
  secret provider holds as the new **optional** `directory_encryption_key`
  (`AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY`); without it the feature is unavailable
  and saving a configuration is refused with an error naming the key, while the
  server still starts. The secret is write-only: never returned, never in `Debug`,
  decrypted only by the one repository method the bind path will call. A tenant's
  configuration is deleted with the tenant. There is no user-visible surface yet:
  no LDAP client, no sign-in path and no REST route, which arrive in the following
  tasks of the same item.

- **Basic OP `REVIEW` judgements and the maintainer's run checklist (T23.1.6, X7.9).**
  `docs/conformance/REVIEW-JUDGEMENTS.md` records, for each of the four Basic OP
  modules the 2026-09-25 run left in `REVIEW` (`oidcc-prompt-login`,
  `oidcc-max-age-1`, `oidcc-ensure-registered-redirect-uri`,
  `oidcc-ensure-request-object-with-redirect-uri`), the suite log, the module's
  own condition, what AXIAM does and the test that pins it, the clause, and what
  the screenshot evidence does and does not show; facts only a suite log can give
  are marked for the maintainer's run. The FAPI 2.0 entries follow (T23.1.7).
  `claude_dev/fapi-conformance-runbook.md` gains the checklist for the final runs,
  which the maintainer makes personally before the release tag. The conformance
  harness gains three small things the final run needs: `report.py` names the
  `SKIPPED` modules (it counted them and listed none) and keeps earlier dated
  reports linked from `index.md`, and `export-evidence.py` /
  `just conformance-evidence` exports the REVIEW screenshots with a manifest.
  No plan, registrar or server behaviour changed, and no final run has been made.

- **FAPI 2.0 `REVIEW`/`WARNING` judgements and the X5.3 submission package
  (T23.1.7, G-1).** `docs/conformance/REVIEW-JUDGEMENTS.md` gains the three FAPI
  2.0 entries, each over all three variants (`mtls`, `self-signed`,
  `private-key-jwt`) with the 2026-09-25 log ids and the evidence images read:
  `ensure-unsigned-authorization-request-without-using-par-fails`,
  `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` (both
  `REVIEW`) and `test-claims-parameter-identity-claims` (`WARNING`). The last is
  written as open: the 2026-09-25 build published `claims_parameter_supported:
  true`, so the warning is not the "claims not supported" deviation, its cause is
  in the suite log only, and whether to honour the `id_token` member of `claims`
  is left to the maintainer. The runbook's maintainer checklist is completed for
  the FAPI plans, and `claude_dev/fapi-certification-submission.md` gains the
  X5.3 package for both the Basic OP and the FAPI 2.0 certifications: what is
  submitted, the run-dependent fields as placeholders, the files to attach, a
  pre-send checklist, and website wording for the mark that stays unpublished
  until the certification is granted. Documentation only. Every entry is
  *proposed*, no final run has been made, and nothing has been sent to the
  Foundation.

- Verifiable-credentials design (OID4VCI issuer, OID4VP verifier, SD-JWT VC) — design only, no code (T23.9.1)

- RADIUS / EAP-TLS spike — decision record, no code: decline a native RADIUS front end for now, FreeRADIUS-backend route when asked, and the prerequisite finding that the tree publishes no CRL or OCSP (T23.11.1)

- Threat model 2.36.0 — the declined RADIUS front end entered as a design-only tenth diagram with the NAS ↔ AXIAM boundary, T-448 … T-468 recorded *Not applicable* (counted apart from mitigated and open on the website), and T-102 reopened: AXIAM publishes no CRL, so a relying party outside it has no revocation channel; `design-document.md` §6.2 and its `pki` settings corrected (T23.11.1, D7)

- *Identity for agents* guide and website page (T23.15.1)

- Comparison documents refreshed (W6a, G-10 and G-11; documentation only): the RADIUS decision (D-77: native front end declined for now, FreeRADIUS-backend route when a named adopter asks, no CRL published yet) in the authentik comparison's outposts row and gap item 6; a run-6 note beside every run-5 citation (run 6 re-measures Keycloak 26.8.0, Zitadel v4.19.4 and authentik 2026.8.3 against `1.0.0-beta18`, numbers follow); and what AXIAM does not do — CIBA has no push mode and no `user_code`, a federated account gets no approval mail (D-74), and outbound SCIM delivers one attempt at a time per replica until #550 is decided. The website's CIBA, outbound SCIM and PKI pages carry the same limits

- **RFC 7592 client configuration endpoint (T23.4.1).** A dynamically
  registered client can now read, replace and delete its own registration at
  `GET`/`PUT`/`DELETE /oauth2/register/{client_id}`. `POST /oauth2/register`
  returns, once, a `registration_access_token` (32 random bytes, stored only as
  a SHA-256 on the client row, schema v69) and a `registration_client_uri`
  under the issuer the registration used. The token is accepted only as
  `Authorization: Bearer`, only for its own client in its own tenant; unknown
  client, wrong token, other tenant and a client with no token (admin, CIMD,
  older DCR) are all `401 invalid_token`. A `PUT` is a full replacement held to
  the registration's own validation under the tenant's current policy, cannot
  touch the profile, the X7 flags or the provenance, and rotates the token as
  one compare-and-swap. A `DELETE` revokes the client's refresh tokens and
  frees its `dcr_max_clients` slot. The routes share the registration limiter's
  preset in their own bucket, and every request is audited without the token.
  CONTRACT 1.53 adds §28.12 (`read_client_registration`,
  `update_client_registration`, `delete_client_registration`, token
  `Sensitive`); threat T-289, model 2.18.0.

- **Browser sign-on on per-tenant issuer paths (T23.1.8, D-11).** On a
  deployment with `AXIAM__AUTH__TENANT_ISSUER_PATHS` set, every completed
  browser sign-in now sets the `axiam_op_session` cookie twice: at
  `Path=/oauth2/authorize`, unchanged, and at
  `Path=/t/{tenant_id}/oauth2/authorize`, for the session's own tenant only. The
  sign-in paths are password, OPAQUE, MFA verify, forced enrolment, both WebAuthn
  ceremonies and the federation handoff. The two copies carry the same value and
  the same `HttpOnly; Secure; SameSite=Lax` and `Max-Age`. A `browser_sso`
  relying party that discovered a tenant issuer therefore gets the login hop
  instead of a `login_required` that always failed closed. The hop resolves under
  exactly the bare path's rules: tenant-keyed lookup, account re-read,
  `browser_sso` gate, honour lane. A copy presented on another tenant's path names
  no session. Every logout clears every copy: `POST /api/v1/auth/logout`,
  `end_session` (bare and per-tenant), and a stale cookie at the path it arrived
  on. The paths come from one list (`csrf::op_session_cookie_paths`), so W3's SAML
  SSO path is one entry. With the setting off, nothing changes. Browser-only: no
  contract change.

- **`GET /oauth2/authorize/logout`, the cookie half of RP-initiated logout
  (T23.1.8, closes F4 residual P23W1-10).** The OP cookie never reached
  `/oauth2/end_session`, so a logout without an `id_token_hint` `sid` cleared the
  cookie and left the session row live. `end_session` now answers such a request
  with a `302` to the `/logout` sub-path of the authorization endpoint it came
  through, on the bare path or the tenant path. The cookie reaches that sub-path.
  It revokes the one session the cookie names in that tenant, clears every
  cookie, and continues exactly as `end_session` would: the allow-listed
  `post_logout_redirect_uri` by exact match, or AXIAM's page. It is GET-only,
  public, rate-limited with the `end_session` preset in its own bucket, and in
  OpenAPI. It sends no back-channel fan-out, which stays reserved for a signed
  hint. A hinted `end_session` is unchanged. Threat T-290; T-237 and T-238
  amended; model 2.19.0.

- **Admin console: the *SAML Service Providers* page (T23.2.6, G-2, contract
  §29).** One page per tenant at `/saml` (sidebar *Identity*), its nav entry and
  its route both gated on `saml_sp:read`, over the eleven §29 routes; no server,
  contract or threat-model change. **Identity provider panel**: the entity id, the
  metadata URL (copyable), the sign-on and logout URLs, and whether SAML is
  available in the build, enabled for the tenant and serving metadata, with what
  to do when it is not. **Service providers** (`saml_sp:write` for every write): a
  searchable, paginated list; manual entry and edit of every
  `SamlServiceProviderInput` member, with the ACS allow-list (binding, index,
  default), the SLO pair, NameID format, `sign_responses`, the two SP
  certificates as PEM, signed-request and IdP-initiated switches, the attribute
  mappings and an `allowed_groups` picker over the tenant's groups. The **entity
  id is read-only on edit** (D-42) and is taken from the stored registration, not
  the form; **`encrypt_assertions` is shown disabled ("not yet supported") and the
  form has no member that could send it as `true`**; an edit re-reads the
  registration and sends a full `PUT`; delete asks first and says it ends no
  session. **Import from metadata**: paste, upload or an `https` URL into
  `parse_sp_metadata`, shown as a **draft** with its fingerprints and warnings and
  the *signature not verified* warning in front, edited in the ordinary form and
  saved only by the explicit save through `create_service_provider`; both or
  neither of XML and URL is refused before any request. **Signing credentials**
  (`saml_idp:credential` for all three actions): status, fingerprint, validity and
  serial; issue from the organization's active CAs into `active` or `next` for 1
  to 730 days (default 365); promote behind a confirmation that service providers
  must have fetched the new metadata; retire behind a confirmation that retiring
  the **active** credential stops SAML sign-on for the whole tenant at once. The
  `400`, `404`, `409` and `503` messages are shown verbatim, past the generic
  redactor. The `saml_admin` row of the frontend coverage matrix is now *covered*,
  and the Playwright permission matrix has the `/saml` route. The
  `saml_idp_enabled` setting has no console control yet; the page says so and
  points to the settings API. Tests: 121 across the service, the form logic and the
  page (fixtures built at run time).

### Changed

- **The W5 F4 security review (Phase 23, threat model 2.35.0,
  [`security-review-phase23-w5-2026-10-05.md`](claude_dev/security-review-phase23-w5-2026-10-05.md)).**
  Behaviour changes, all to surfaces new in this unreleased wave:
  - **Outbound SCIM: a client-credentials target's secret is bound to
    `base_url` too** (T-409). Every access token the secret yields is sent to
    `base_url`, so an update that moves `base_url` of a client-credentials
    target without `credential` in the same write is now `400` naming
    `base_url`, exactly like a moved `auth.token_url`; the console asks for the
    secret when either URL is edited. Contract 1.57 §31.3 rule 2 amended in
    place.
  - **Outbound SCIM: one `scim_delivery_failed` notification per target per
    hour** (T-418, D-73). Every dead letter still writes its
    `scim_push.delivery_failed` audit row and its count on the target's
    `state`; only the mail to a rule's recipients is coalesced, claimed in the
    datastore so replicas agree. Schema **v84** adds
    `scim_target_state.failure_notified_at`.
  - **CIBA: only a console sign-in decides a request** (T-447). The approval
    routes (`GET /api/v1/ciba/requests/{id}`, `…/approve`, `…/deny`) answer
    `403` to an access token AXIAM minted for an OAuth2 client (code, refresh
    or CIBA grant), which names the user and a session but is not the user at
    the console. Contract 1.58 §33 amended in place; OpenAPI describes the
    `403`.
  - **CIBA: the approval mail goes only to an address something vouches for**
    (D-74, D-25's rule): `email_verified_at` set, or the account `Active`. A
    request for an account whose address is unproven is stored and answered as
    before and waits on the approval page unmailed. A federated account, which
    stays `PendingVerification`, therefore gets no approval mail unless its
    address was verified.
  - **CIBA: `ciba.approved` and `ciba.denied` audit rows carry the deciding
    `session_id`** (T-435).

- **The SAML assertion's `SessionIndex` is a per-SP random token, not the AXIAM
  session id (T23.2.4, D-37, closes T-312).** SPs that compared notes could
  correlate one person's sessions through a `SessionIndex` that was the same at
  every SP of a sign-on. The SSO endpoint's second leg now records — or reads
  back — a `saml_sp_session` row (the `NameID` the SP is given and 32 CSPRNG
  bytes, base64url) after the handle is consumed and **before anything is
  signed**, and the assertion carries that index; a second sign-on to the same SP
  in one session reuses it. A failed write is a `Responder` failure with no
  assertion. `SsoIssuance` gains `session_index` and `IssuedResponse.session_index`
  is a string. An SP that stored the session id as a `SessionIndex` sees a new
  value on its next sign-on.

- **An email `NameID` is issued only for an address something vouches for
  (T23.2.3, D-25, T-313).** The SAML IdP asserts a user's email — as the
  `NameID` of an `emailAddress` service provider, or as an `email` attribute —
  only when it was verified or the account is `Active`. A `PendingVerification`
  account with an unverified address is answered `InvalidNameIDPolicy` at such
  an SP (and the attribute is omitted); it still signs on where the `NameID` is
  the pairwise default.
- **A handler may set a stricter `Content-Security-Policy` of its own
  (T23.2.3, D-27).** The security-headers middleware writes the global policy
  only when the response carries none; the one handler that sets its own is the
  SAML auto-post page. Every other response is unchanged.
- **A sign-in mints a third OP-session cookie copy** at the tenant's SAML SSO
  path (`/saml/v2/{tenant_id}/sso`), same value and attributes; logout and both
  `end_session`s clear it with the others (T23.2.3, D-11).
- Front-channel logout declined by design and recorded (T23.12.1, D-6)
- **The webhook dispatcher is now a shared outbound dispatcher (T23.5.1, D-36);
  internal refactor, no behaviour change.** G-5 (Shared Signals Framework push)
  and G-6 (outbound SCIM) need the same durable queue, one-attempt delivery,
  bounded backoff and dead-letter queue that webhooks already had, and sit in
  layers that cannot reach `axiam-api-rest`. `axiam-core` gains
  `outbound::{OutboundMessage, OutboundKind, OutboundPublisher,
  OutboundDeliverer, DeliveryOutcome}` (two object-safe ports); `axiam-amqp`
  gains `outbound` (per-kind topology declaration, publisher, the consume loop,
  the retry policy and the deliverer registry); `WebhookDeliveryService`
  implements `OutboundDeliverer` and `axiam-server` registers it with the
  generic loop. Webhooks keep exactly their queue, retry-queue and DLQ names and
  arguments (`axiam.webhook`, `.retry`, `.dlq`), their on-the-wire message
  format (so in-flight messages and a rolling upgrade are unaffected), signing
  (`X-Axiam-Timestamp`, `X-Axiam-Signature`), SSRF-guarded delivery, the
  `AXIAM__WEBHOOK__MAX_ATTEMPTS`, `AXIAM__WEBHOOK__BACKOFF_BASE_MS` and
  `AXIAM__WEBHOOK__BACKOFF_CEILING_MS` variables, and the
  `webhook.delivery_*` audit records. A test pins the names byte for byte.
  Source-level moves: `WebhookRetryConfig::from_env()` is now
  `OutboundRetryConfig::from_env_for(OutboundKind::Webhook)`
  (`WebhookRetryConfig` remains as an alias of `OutboundRetryConfig`);
  `WebhookDeliveryService::emit` takes `&dyn OutboundPublisher`. The OpenAPI
  document is unchanged.

### Fixed

- **Audit rows survive an orderly stop, and a lost minimal-profile lease is one
  (T23.8.2, P23W5-A1/A2).** An instance of the minimal profile whose singleton
  lease another instance took over called `std::process::exit(1)` from the
  renewal task, losing every audit row the audit middleware still had queued —
  and a lease is lost exactly when the datastore was unreachable, which is when
  that queue fills — together with any request between its write and its audit
  row and a GDPR purge between the erasure and `gdpr.user_pseudonymized`. It now
  stops through the `SIGTERM` path (no new connections, in-flight requests
  finished, the cleanup task's tick finished, the audit queue written) and exits
  non-zero within 15 s, a backstop ending it after that. Every orderly stop, in
  both profiles, now waits up to 5 s for the audit middleware's queue
  (`AuditMiddleware::drain`); before, the runtime's end dropped the queue even on
  a clean `SIGTERM`. The review, path by path, is
  `claude_dev/audit-durability-review-minimal-profile-2026-10-05.md`; threat model
  2.34.0 (T-444, T-445; T-405 amended; T-108 reopened).
- **CI/harness: `fapi-conformance.yml` gets past its bring-up (D-60).** Its first run
  (37268155503) died in the bring-up and every later step would have failed too.
  `bench-up` no longer passes `docker compose up --wait` for the native-TLS
  overlay (`p2-tls13`, `p3-mtls`), whose `healthcheck: NONE` compose refuses; it
  gates on its host-side `/health` probe and still fails fast, with the usual
  ps+logs dump, when a container exits non-zero (`p0`/`p1` unchanged). A new
  `benchmarks/targets/axiam/docker-compose.conformance.yml` (layered on by the new
  `BENCH_COMPOSE_OVERLAYS` hook) makes the `p3-mtls` listener the conformance
  target: it trusts the conformance and benchmark CAs, presents the conformance
  server certificate, runs `optional_self_signed`, and forwards the mTLS-alias base
  URL and default tenant that compose dropped. The workflow now builds the SPA,
  publishes AXIAM on the port the front door proxies to with the front door's
  issuer, seeds with `profile=p3-mtls` (it seeded the plaintext port), registers
  the clients as the seeder's administrator instead of a bearer secret that cannot
  exist for a deployment the job creates, restarts AXIAM once so discovery carries
  the registered tenant, summarises only that run's reports, and uploads the
  server and front-door logs. New `just bench-logs` prints compose logs without the
  stack's secrets in the environment. Workflow, justfile, compose overlay and
  runbook only; no server code.

- **OpenAPI: `AcsEndpoint.index` is published with `maximum: 65535` (F4 W4
  P23W4-05).** The model and contract §29.2 say an unsigned 16-bit integer; the
  schema said an unbounded `int32`, so a generated SDK accepted values the server
  refuses with `400`.

- **Directory just-in-time provisioning: a lost race checks the winner's status
  before mapping groups (F4 P23W3-05).** When two first sign-ins for one
  directory entry race, the loser continues with the winner's account. It now
  refuses an account that may not sign in — deactivated by the sync job in
  between, or suspended — *before* the group mapping runs, instead of re-adding
  directory memberships to it and refusing afterwards. The memberships granted
  nothing while the account was not active, and the answer is unchanged. Test:
  `p23w3_05_a_lost_race_to_an_inactive_account_maps_no_groups`.

- **A tenant delete that fails is reported as a failure (F4 P23W2-02).**
  Since T23.3.1 the tenant delete removes the tenant's directory configuration
  in the same transaction, but the repository never checked the response: a
  transaction that rolled back answered success, so `DELETE
  /api/v1/organizations/{org_id}/tenants/{tenant_id}` answered `204` and wrote
  a "tenant deleted" audit record for a tenant that still existed, encrypted
  bind secret included. The failure is now an error and nothing is recorded as
  deleted.

- **A `client_secret_basic` client now has the same per-client rate-limit bucket
  as a `client_secret_post` one (T23.1.5).** The layer in front of
  `/oauth2/token`, `/oauth2/revoke` and `/oauth2/introspect` read the bucket's
  `client_id` from the form body alone, and RFC 6749 §2.3.1 lets a Basic client
  name itself in the `Authorization` header alone. Under
  `AXIAM__RATE_LIMIT__KEY=client_id` or `ip_client_id` such a request fell back
  to the per-address key, so a Basic client's secret could be guessed from as
  many addresses as the guesser held. The layer now falls back to the id the
  header decodes to (through the same parser the handlers use; the secret is not
  read and nothing is logged). The default key mode, `ip`, never differed.
  Amends T-253. The audit behind it also added tests, with no behaviour change,
  for the §2.3.1 decoding edges, duplicate `Authorization` headers, the
  registered method at the three ordinary token grants, and the FAPI refusal of
  `client_secret_basic` through the admin API, and for the X7.7 sensitive scopes
  (the verified flag in both directions, the §5.1.1 shape, the claims absent
  from the access token, introspection and a refresh, consent not crossing a
  tenant, the update door onto registration, SCIM as the writer).

- **The login hop on a per-tenant issuer path came back refused (T23.1.8).** Its
  `return_to` was built from the query after the tenant scope had appended
  `tenant_id`. The return leg therefore carried a second tenant selector, and the
  scope that added it refused it with `invalid_request`. The interaction hop had
  the same defect. Both now echo the client's own query.

- **An organization-level administrator's logout revoked nothing after a tenant
  switch (T23.1.8).** `POST /api/v1/auth/logout` revoked the session in the
  acted-upon tenant. The admin UI sends `X-Axiam-Tenant` on every request, so
  after a switch that was a child tenant where the session does not live. The
  answer was `204` and the session stayed live. Logout now revokes, and clears
  the OP cookies, in the principal's own tenant.

- **A refreshed ID token on the honour lane no longer loses `auth_time`, `acr`
  and `amr` once the browser session has rotated (T23.1.2, D-9).** The refresh
  grant read its evidence from the session row the authorization code was
  issued under, and `AuthService::refresh` deletes that row at every
  browser-session rotation — about every fifteen minutes for the admin SPA — so
  after the first rotation the claims vanished, where OIDC Core §12.2 wants the
  original `auth_time`. The evidence is now snapshotted on the OAuth2 refresh
  token (schema v68: three optional columns, no backfill, no index), written at
  code exchange from the code's snapshot and copied verbatim at every OAuth2
  rotation. A grant issued before the migration falls back to the old
  live-session lookup, so nothing gets worse. Emission is unchanged: honour
  lane only, never `fapi2` or `ignore`. Amends T-240.

- **`Authorization: bearer <token>` is accepted at `/oauth2/register` and the
  RFC 7592 client configuration endpoint (F4 P23W1-02).** The scheme was
  matched as the literal `Bearer `, so a lower-case or upper-case scheme was
  read as no token at all and answered with the bare `WWW-Authenticate: Bearer`
  challenge, which a client follows by discarding a token that was good. The
  scheme is now case-insensitive, as RFC 9110 §11.1 requires; a scheme with no
  token after it, and any other scheme, are still no token. A pin was added
  for the 16 KiB body limit on `PUT /oauth2/register/{client_id}`.

### Security

- **Phase 23 W4 security review (F4).**
  `claude_dev/security-review-phase23-w4-2026-10-04.md`: single logout (D-38),
  the SAML SP registry and credential routes, SP metadata import with D-54's
  tree rewrite, SET issuance, the SSF receiver API, push and poll delivery and
  the event sources reviewed adversarially. Five fixes (P23W4-01 … -05, above),
  pins for SET token confusion at every verifier and for the wave's multi-value
  `IN` queries. T-370 and T-377 now state the Redirect `SigAlg` rule exactly;
  T-390's residual is corrected (audience squatting where every tenant's SETs
  share one issuer, P23W4-11, a decision for the maintainer) and the website's
  SSF page tells receivers to take `aud` from their stream and require the push
  `Authorization` header. Threat model 2.30.0: 406 threats, 389 mitigated / 17
  open.

- **SSF requires per-tenant issuers in a multi-tenant deployment (F4 W4 P23W4-11, D-55, #539; threat model 2.31.0, T-390).** With `AXIAM__AUTH__TENANT_ISSUER_PATHS` off and more than one tenant, SSF is inactive for every tenant — discovery `404`, no stream on the receiver API, nothing produced or signed, a queued push dead-lettered, a poll answering nothing — and turning `ssf_enabled` on is `400` naming the cause; streams and settings say why (`transmitter_active`, `oidc.ssf_inactive_reason`), a change is logged once at `WARN` and audited as `ssf.inactive_shared_issuer`. Contract §32 amended in place (1.56).

- **A long poll logs an unsignable held event once (F4 W4 P23W4-03).** When the
  deployment key could not sign a held SSF event, `POST /ssf/v1/poll/{id}`
  logged it at `ERROR` on every half-second look of a long poll — about sixty
  lines per waiting receiver per half minute. Once per request now; the
  long-poll wait can no longer underflow its 30-second cap and panic.

- **A page can no longer spend a user's step-up record (F4 W4 P23W4-02, closes
  T-404's residual).** `/oauth2/authorize` consumed the `ssf_step_up` row on the
  return-leg marker alone, before validating the client and `redirect_uri`, and
  in the session that was asked to step up, so any page could suppress the
  user's `assurance-level-change`. The row is now consumed only for a request
  the authorization service accepted, and only by a return leg in another
  session than the one the step-up was asked of.

- **SSF stream writes no longer undo each other (F4 W4 P23W4-01, adds T-406;
  threat model 2.30.0).** Every stream write was read-modify-write, so a
  receiver's `PATCH`, `PUT` or status write that overlapped an administrator's
  change put back the status, allowance, receiver binding or subject format the
  administrator had just set — a `disabled` included — and the push deliverer
  could send a header supplied for a new endpoint to the old one. Writes are now
  conditional on the version they were prepared from: a receiver's write decides
  again from a fresh read (and answers `409` only if the stream keeps changing),
  an administrator's `PUT /api/v1/tenants/{t}/ssf/streams/{s}` answers `409`
  when the stream changed since it was read, and the deliverer reads the stream
  again before it sends. Contract §32.3 rule 4 and §32.6 amended in place (1.56
  is unreleased). 406 threats, 389 mitigated / 17 open.

- **SSF delivery threats T-402 … T-405 (T23.5.4, threat model 2.29.0).** Held
  and dead-lettered events keeping a person's subject (T-402: seven-day TTL on
  `axiam.ssf_push.dlq` and the buffer; an erased subject can outlive the erasure
  there for up to seven days), long polls held open (T-403: one waiting long
  poll per stream per instance), an `assurance-level-change` forged or
  suppressed through the step-up record (T-404) — all three mitigated with
  their tests — and a lost event nobody is told of (T-405, open: production is
  best effort). T-391 gains the no-redirect push, T-392's delivery text is
  corrected, and the SSF store is renamed `ssf_stream + ssf_event_buffer +
  ssf_step_up`. 405 threats, 388 mitigated / 17 open.

- **SSF push cannot be aimed at an internal address, flood a receiver or grow a
  buffer without bound (T23.5.3, closes T-392, T-394, T-395; threat model
  2.28.0).** Every push goes through the shared SSRF guard with
  `allow_private = false` and follows no redirect; retries are bounded by the
  dispatcher and an answer that cannot change on retry dead-letters at once; the
  poll buffer holds 1 000 events per stream for seven days and its sweep is on
  `/health/jobs`. T-388 (replay) stays open until the SDK receiver helper
  de-duplicates `jti`. 401 threats, 385 mitigated / 16 open.

- **SSF transmitter threats T-385 … T-401 (T23.5.2, threat model 2.27.0).**
  Receiver impersonation, cross-tenant stream access, forged, replayed and
  confused SETs, a SET misaddressed through an audience shared across tenants,
  the push credential, push-endpoint SSRF, API and event flooding, the poll
  buffer, subject-identifier linkability, a receiver widening its events,
  delivery after a stream was disabled, attribution, the receiver binding and
  discovery as an oracle. Thirteen are mitigated with their tests; T-392, T-394
  and T-395 stay open until T23.5.3 builds delivery on the decided controls, and
  T-388 (replay) until the SDK receiver helper de-duplicates `jti`. 401 threats,
  382 mitigated / 19 open.

- **Single logout cannot be forged, replayed or aimed at another session
  (T23.2.4, closes T-366, T-370 … T-379, T-381 … T-384; T-312).** The tenant's
  signing key signs a logout message only for a session whose holder ended it or
  for a verified SP request — never for anyone else — and on the Redirect
  binding with a detached query signature, so no `ds:Signature` over a logout
  message exists to be lifted into an assertion (T-316's constraint, T-373).
  Every SP message is verified per node with the D-23 placement rule or over the
  exact query octets; a replayed request `ID`, a foreign or replayed
  `InResponseTo`, a wrong `Destination`, a stale `IssueInstant`, an `EncryptedID`
  and more than 32 `SessionIndex` values are refused; an SP reaches only the
  sessions it took part in, under the `NameID` it was given, in its own tenant.
  Threat model 2.26.0 (369 mitigated, 15 open); the tests each mitigation cites
  are in `saml_idp_slo_test.rs`, `saml_slo_test.rs` and `saml_idp_sso_test.rs`.

- **Directory management: the address guard's answer to a host name no longer
  maps internal DNS (F4 P23W3-04, adds T-356).** A `PUT` or `PATCH` on
  `/api/v1/tenants/{tenant_id}/directory` told the tenant administrator whether a
  host name did not resolve, resolved into a private range outside the
  allow-list, to loopback, to the metadata service or to an AXIAM listener — at
  30 writes a minute, a way to enumerate the deployment's internal names. For a
  host name, every refusal that depends on what it resolved to is now one `400`
  message ("the directory host does not resolve to an address this deployment
  permits…") and one audit rule, `address_guard.not_permitted`; the specific
  rule goes to the operator's log. An IP literal, an IPv6 literal and an
  unparseable URL keep their specific answers. Contract §30.3 rule 1 amended in
  place (1.54 is unreleased). Threat model 2.24.0: T-356 added (Low,
  Mitigated). Tests: `p23w3_04_a_refused_host_name_gets_one_answer_whatever_it_resolves_to`,
  and `the_address_guard_refuses_each_class_as_a_400_naming_the_rule` updated.

- **Request logs no longer carry credentials from the query string (F4
  P23W3-03, closes T-325).** The request tracer (`tracing-actix-web`'s default
  root span) recorded every request's full target, so the SAML SSO endpoint's
  pending sign-on `handle`, `RelayState` and `SAMLRequest`, `/oauth2/authorize`'s
  `state` and `login_hint`, `end_session`'s `id_token_hint`, password-reset and
  GDPR tokens and administrators' search terms reached the request log wherever
  an operator enabled the tracer's span (the shipped `axiam=info` filter does
  not). `axiam-server` now installs `RedactingRootSpanBuilder`: the same fields,
  span name and target, with every query value recorded as `[redacted]` unless
  its parameter is one of a short list of structural ones (tenant, organization
  and client ids, `response_type`, `scope`, `prompt`, pagination and the like),
  and the `{token}` segment of `/account/export/{token}` redacted too. Parameter
  names stay. Threat model 2.24.0: T-325 closed. Tests: `request_span::tests`
  (three), and `t9_4_the_request_logging_layer_records_no_headers_at_all`, now
  pinning the new builder and that it reads no header but `User-Agent`.

- **Directory sources: a lockout for login names AXIAM holds no account for (F4
  P23W3-02, closes T-332).** With just-in-time provisioning on, a sign-in for an
  unknown name is answered by the tenant's directory, and no AXIAM counter stood
  in front of it — the per-account lockout has no account to count against — so
  the login endpoint could spray passwords at directory users who had never
  signed in to AXIAM, limited only by the per-IP limits and the directory's own
  lockout. Failures the directory decides for an unknown name (a wrong password
  or no such entry; an unusable directory counts against nobody) are now counted
  per tenant and login name, trimmed and case-folded, under the tenant's lockout
  policy (`max_failed_login_attempts`, `lockout_duration_secs`, the backoff and
  its cap). Over the threshold, the name is answered as an unknown user — dummy
  verify included — without asking the directory, even with the right password,
  until the lockout expires; a successful sign-in clears it. The counter is per
  process (with N replicas a name gets at most N times the attempts per window)
  and tracks at most 50 000 names. Threat model 2.24.0: T-332 closed. Tests:
  `p23w3_02_guessing_at_an_unknown_name_stops_reaching_the_directory`,
  `p23w3_02_failures_below_the_threshold_still_provision`, and four unit tests
  in `axiam_auth::unknown_name_lockout`.

- **Directory linking also removes the account's federation links (F4 P23W3-01,
  T-336).** `POST /api/v1/tenants/{tenant_id}/directory/links` (D-28) retired
  the passkeys, `User` certificates, sessions and refresh tokens of the account
  it linked, but not its federation links: a social or upstream-IdP identity
  bound to the account kept signing it in without the directory deciding — the
  same way in that deleting its passkeys closes. Linking now deletes every
  federation link the account holds, before the sessions are revoked, and counts
  them in the `directory.account_linked` audit row (`federation_links_deleted`);
  a deleted link is not re-made at the next upstream sign-in, because federated
  provisioning never links by name or address. The response shape is unchanged.
  Contract §30.3 rule 6 amended in place. Test:
  `p23w3_01_linking_removes_the_accounts_federation_links`.

- **Directory sources: the address guard and the frame cap beneath the LDAP
  client (T23.3.7, G-3, D-19, D-32; closes T-300, amends T-295, adds T-331).**
  A tenant administrator chooses the directory URL, so the connector now holds
  every directory host to a deployment rule before it opens a socket.
  `axiam_directory::address::guard` resolves the host once and judges **every**
  address: loopback, unspecified, link-local (`169.254.169.254`, `fe80::/10`),
  multicast and special-purpose addresses are always refused, IPv4-mapped forms
  as the IPv4 address they carry; a private address (RFC 1918, CGNAT
  `100.64/10`, ULA `fc00::/7`) only inside a network listed in the new
  **`AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS`** (comma-separated CIDR blocks;
  unset admits none — a deployment whose directories are on private networks
  must set it); a metadata endpoint inside a private range whatever the list
  says; and an address of this host on AXIAM's REST or gRPC port. IPv6-literal
  URLs are refused (they could never be certificate-checked). The TCP socket is
  opened to a vetted address and handed to `ldap3`, so nothing resolves the name
  again — DNS rebinding between the check and the connect is impossible — and
  the certificate is still verified against the URL's host, for `ldaps://` and
  StartTLS alike; the guard runs at every connection (pool, user bind, group
  lookup, sync). `DirectoryClient::guard` / `RepositoryDirectoryAuthenticator::guard_url`
  is the call the management routes (T23.3.8) make before saving. The
  classification is `guarded_fetch`'s, moved to `axiam_core::ip_class` so the two
  guards cannot disagree. **Frame cap (P23W2-10):** AXIAM now performs StartTLS
  and the TLS handshake itself and gives `ldap3` one end of a private Unix socket
  pair; a relay forwards each LDAP message from the directory only after
  `axiam_directory::frame` has measured it — a declared length above
  **`AXIAM__DIRECTORY__MAX_MESSAGE_BYTES`** (default 2 MiB, clamped to
  64 KiB … 16 MiB) ends the connection from the header alone — and checked it
  whole: definite lengths, single-octet tags, nesting at most 16 deep, a message
  id and an operation. Before this, a hostile directory could make the shared
  connector buffer whatever it sent until the operation timeout, abort the
  process through `lber`'s unbounded recursion (a few tens of kilobytes of
  nesting), or panic a connection task with a short envelope (T-331). Latent
  until now — no route writes a directory configuration — and closed before
  T23.3.8 adds one. Threat model **2.23.0**: T-300 closed, T-295 amended, T-302
  widened, and **T-331 … T-355** added — the frame guard, just-in-time
  provisioning and linking (T-332 open: an unknown name under
  `jit_provisioning` reaches the directory with no AXIAM counter in front of it),
  group mapping, a new **Directory sync job** process with its
  `directory_sync_state` and `user accounts & member_of` stores, and the sync
  job's threats; 355 threats, 337 mitigated / 18 open. Tests: 13 in
  `connector_guard_test.rs` (every refused class at `guard` and at connect, a
  name resolving to loopback, the listener port, the allow-list both ways, DNS
  rebinding, one resolution per connection, the hostname TLS check over a pinned
  address for ldaps and StartTLS, an IP-only certificate refused, an over-long
  length, 20 000 levels of nesting and a short envelope each aborted at once,
  the configurable cap), 19 unit tests for the guard and the frame reader, 5
  classifier tests in `axiam-core`; every existing directory suite unchanged
  and green.

- **SAML SP: a signed document without an assertion can no longer vouch for a
  forged one (T23.2.2, D-23, T-67).** The SAML assertion consumer verified only
  the *first* `ds:Signature` in a response and bound the assertion to *any*
  `Reference` that named it, verified or not. A document the upstream identity
  provider signed for another purpose — a signed `LogoutRequest` or
  `LogoutResponse`, a signed error response — placed ahead of a forged
  assertion carrying a dummy signature made the forged assertion pass, and the
  ACS signed in (or provisioned) whatever user it named: an authentication
  bypass on every SAML federation whose IdP signs such messages with its
  assertion key. A `ds:Signature` is now accepted only as the enveloped child of
  the `Response` root or of the `Assertion` that is its child, at most one per
  parent and each referencing its parent's `ID`; any other `Signature` element
  refuses the whole response; every signature is verified individually on its
  own node; IDs must be unique `NCName`s; and the assertion must carry its own
  enveloped signature. A response signed only at the `Response` level was
  already refused and still is. Present in every release that shipped SAML
  federation.

- **A directory configuration update can no longer redirect the stored bind
  secret (F4 P23W2-01, T-298).** `DirectoryConfigRepository::update` kept the
  encrypted bind secret whenever the request carried no new one, whatever else
  changed, so an update that repointed the URL (and named a CA of the editor's
  choosing as the trust anchor) would have sent the write-only secret to that
  host in the next service bind. Without a new secret, an update that changes
  `url`, `start_tls`, `bind_dn` or `trust_anchors_pem` is now refused with
  `400 validation_error` and changes nothing; re-entering the secret makes it an
  ordinary update. No route writes a directory configuration yet (T23.3.8 adds
  them), so nothing deployed changes behaviour.

- **A `fapi2` client's authentication method is re-checked at request time at
  PAR, introspection and revocation, as it already was at the token endpoint
  (T23.1.5, D-17).** A `fapi2` row edited in the database to
  `client_secret_basic` or `client_secret_post` — which registration validation
  refuses, so only a direct edit produces it — still authenticated at those
  three endpoints with a correct secret (PAR answered `201`, introspection and
  revocation `200`). The `is_strong()` rule is now one function,
  `fapi::enforce_client_authentication`, extracted from `enforce_token_request`
  and called by all of them after the client authenticates and before anything
  is pushed, revealed or revoked, with the same `invalid_client` as the token
  endpoint. A caller without the secret sees nothing new, RFC 7009 §2.2's "an
  invalid token is a 200" is untouched, and no client registered today changes.
  Amends T-253 (its residual is removed).

- **`max_age=0` on the honour lane is now handled as `prompt=login`, so a
  relying party sending it can sign in (T23.1.4, D-14).** The honour lane
  re-authenticated when `elapsed >= max_age`, which for `0` made the
  reauthentication the login hop produces itself "too old" (`0 >= 0`): the
  return leg answered `login_required`, and no relying party sending
  `max_age=0` could ever obtain a code. OIDC Core §3.1.2.1 (1.0 incorporating
  errata set 2) re-authenticates only when the elapsed time is *greater than*
  `max_age` and says `max_age=0` is equivalent to `prompt=login`. `max_age=0`
  now takes exactly the `prompt=login` path in `honour::evaluate`: the outbound
  leg always sends the browser to sign in again (`reauth=1`, whatever the
  session's age), and the return leg is answered with a code whose ID token
  carries the new `auth_time`. A forged return-leg marker on an old session
  behaves as it does for `prompt=login` (the interaction is skipped, and
  `auth_time` still reports the old authentication; the accepted residual
  P23W1-08 is unchanged), and `prompt=none` with `max_age=0` is
  `login_required`. Positive `max_age` values keep `>=` and an unmet one is
  still `login_required` on the return leg, so `oidcc-max-age-1` is unaffected;
  the ignore lane still drops `max_age` and `fapi2` still refuses it. Amends
  plan §4.3 test T2.1 and T-239's mitigation text (no new threat id).

- **A FAPI 2.0 client's essential `auth_time` request is refused instead of
  dropped (T23.1.4, D-12).** OIDC Core §2 makes `auth_time` REQUIRED in the ID
  token when `claims.id_token.auth_time` is requested as **essential**, and a
  `fapi2` ID token has never carried it, so such a client was served a token
  without the claim it said it could not do without, and no error — the same
  silent downgrade T23.1.1 closed for `claims.id_token.acr`. The `fapi2` gate
  now answers `invalid_request` naming `claims` for it, on both carriers
  (inline and pushed), by the same mechanism: `claims` is security-bearing when
  it asks for `id_token.acr`, asks for `id_token.auth_time` as essential, or
  cannot be read well enough to rule either out. A *voluntary* `auth_time`
  request (`null`, or `essential: false`) stays as it was, because an OP may
  decline it; a `claims` asking only for `userinfo` members is still served.
  Nothing changes for a `standard` client: on the honour lane an essential
  `auth_time` is honoured (the lane emits it for every session), and on the
  ignore lane it is dropped as before. Amends T-239 (no new threat id).
  `sdks/openapi.json` carries the extended discovery description; no contract
  change. The audit that came with it pinned, over HTTP, the honour-lane rows
  that had been tested only below it: `id_token_hint` must be signed by this
  deployment and name this user and this client (an expired-but-signed one is
  accepted), `prompt=select_account`, the ignore-lane twin for an essential
  `claims.id_token.acr`, and RFC 6750 §2.2's media type on `POST
  /oauth2/userinfo`.

- **A federated login's recorded authentication instant is never later than the
  moment AXIAM verified the assertion (T23.1.2, D-10).** X7.2 dated a federated
  session by what the upstream provider said — OIDC `auth_time`, SAML
  `AuthnInstant` — which is right for a provider replaying a session it
  established hours ago, and had no upper bound for one whose clock runs ahead
  of AXIAM's, or which asserts an instant in the future. Such a session was
  recorded as authenticated after the assertion that produced it, so `max_age`
  was satisfied by an authentication that had not happened yet by AXIAM's
  clock, and the ID token's `auth_time` post-dated its own `iat`. The instant is
  now `min(upstream, verification)`. `AuthenticationEvidence::upstream` takes
  the verification instant as an argument rather than reading the clock, and
  the SSO callbacks apply the same bound when they verify the assertion, before
  it crosses the 60-second handoff hop. A past instant is kept; an instant
  within the federation path's existing 60-second clock-skew allowance is
  clamped silently; one further ahead is clamped and logged at `warn`, naming
  the identity provider. No configuration was added. Amends T-240.

- **A FAPI 2.0 client's essential ACR request is refused instead of dropped,
  and a request object pushed to PAR is refused instead of ignored (T23.1.1).**
  An independent audit of the X7.1 profile-confusion matrix
  ([`basic-op-gap-plan.md`](claude_dev/basic-op-gap-plan.md) §7) found two
  places where a `fapi2` client's security-bearing request parameter was
  silently discarded — the downgrade the matrix exists to prevent. Both are
  amendments to T-239; neither changes anything for a `standard` client.

  *`claims.id_token.acr` on `fapi2`.* `claims` left the refused list when its
  `userinfo` member began to be honoured, and took the `id_token.acr` member
  with it — but that member is read only on the honour lane, which a `fapi2`
  client can never be on. A `fapi2` client asking for an **essential**
  `urn:axiam:acr:mfa` therefore received a token minted from whatever the
  session was, with no `acr` and no error, where OIDC Core §5.5.1.1 says to
  treat the outcome as a failed authentication. `claims` is now
  security-bearing exactly when it asks for `id_token.acr` (or cannot be read
  well enough to rule that out), so the gate answers `invalid_request` naming
  it, on both carriers; a `claims` asking only for `userinfo` members is
  served as before. Plan row M3 is restored to the matrix tests.

  *`request` at `/oauth2/par`.* The authorization endpoint refuses a request
  object with `request_not_supported`, but the PAR body had no `request`
  member, so serde dropped it and the push answered `201`. RFC 9101 §6.3 tells
  a client the server uses only the object's parameters, so a `prompt=login`
  or `max_age=0` inside one never reached the `fapi2` gate or the honour lane.
  The push now answers `400 request_not_supported`, before client
  authentication, and a blank value is still a template on both carriers.
  `sdks/openapi.json` gains the refused member; no SDK sends it.

  The audit also added tests the matrix named and did not have: the gate on
  the pushed carrier over HTTP (every refused parameter, plus the
  `standard`/`ignore` twin, the `userinfo`-only twin and P2), a `fapi2` row
  edited to `honour` in the database refused at `/oauth2/authorize`, a
  repeated parameter refused on both carriers, a strong-method client's secret
  in an `Authorization: Basic` header refused at all five client-authenticating
  endpoints (M9), DCR and CIMD forcing `authn_request_params: ignore` and
  `browser_sso: false` whatever the request says, and the stored-mode decode
  failing closed.

- **A suspended account's OP browser session no longer buys authorization
  codes (T23.1.3).** The `axiam_op_session` cookie names a session row, and it
  lives as long as the session does (`refresh_token_lifetime_secs`). Locking or
  deactivating a user through `PUT /api/v1/users/{id}`, or a
  `PendingVerification` account's grace period running out, revokes no
  session: the refresh path re-reads the account's status instead. Until now
  `/oauth2/authorize` was the one place a session became a principal without
  that read. A suspended user's browser therefore kept obtaining codes, and
  with them access, ID and refresh tokens, at every `browser_sso` relying
  party for the rest of the session. The endpoint now re-reads the account
  behind a resolved OP session and applies the sign-in rule (the refresh
  path's `check_user_status`, grace period included, exposed as
  `AuthService::check_session_holder`). An account that fails it is treated as
  a revoked session: the browser is sent to sign in with `reauth=1`, the
  cookie is cleared, and the return leg answers `login_required`. Nothing
  changes for an active account or for a request carrying an access token.
  The same independent audit of X7.3 added tests for the open-redirect
  validator on both sides (one 56-candidate list refused by the server and by
  the SPA), session fixation, the MFA-pending password step, cross-tenant and
  cross-user cookie use, `POST /oauth2/authorize`, the decline path's delivery
  rule and plan row M7's end-to-end half, and found no other defect. Amends
  T-237 and T-238.

- **An OAuth2 grant stops minting tokens once its account is suspended (F4
  P23W1-01).** Locking or deactivating a user through `PUT
  /api/v1/users/{id}` revokes no credential; the session refresh path and,
  since T23.1.3, `/oauth2/authorize` re-read the account instead. The OAuth2
  `refresh_token` grant did not, and every rotation stamps a fresh
  `expires_at`, so a relying party holding a suspended user's refresh token
  kept minting access and ID tokens for as long as it kept refreshing. The
  `refresh_token` and `authorization_code` grants now re-read the account and
  refuse a locked, inactive, deleted, anonymised or removed one through one
  function (`axiam_auth::service::account_may_act`, which
  `AuthService::check_session_holder` now calls too). A refused account is
  `400 invalid_grant`; nothing is minted, rotated or revoked, so reactivating
  the account restores the grant. Found by the Phase 23 W1 security review as
  a sibling the T23.1.3 fix missed. Amends T-39 and T-237.

- **Browser sign-on works again for federated accounts more than a day old (F4
  P23W1-03).** The T23.1.3 fix above held the OP cookie to the password
  sign-in rule *including the email-verification grace period*. Every new
  account is created `PendingVerification` and federation provisioning never
  moves a federated user off it, so every federated account is pending for
  life: once its grace period ended, `/oauth2/authorize` refused its cookie and
  the login hop sent it round the sign-in page to `login_required`. The
  existing-credential rule (`account_may_act`, used by the cookie and by the
  OAuth2 grants) now refuses only `Locked`, `Inactive`, `Anonymized` and
  `Deleted` — the rule T-160 already applies to token exchange — and leaves the
  grace period to password sign-in, where it belongs. Amends T-237.

- **A suspended account is no longer signed back in by its identity provider
  (F4 P23W1-04).** Every federated callback — OIDC, SAML and plain OAuth2
  "Sign in with …" — loaded the linked AXIAM user and issued a full session
  without reading its status. Locking or deactivating the account in AXIAM, by
  hand or through SCIM `active: false`, left the upstream account untouched,
  so the user's next federated sign-in undid the suspension. Token exchange
  already refused this (T-160); the browser path did not. Every federated
  sign-in now applies `account_may_act` before a session or a handoff code
  exists: a locked, inactive, deleted or anonymised account is refused with
  the sign-in error a password login gets, and a pending one — every
  federated account is — signs in as before. Amends T-160.

## [1.0.0-beta17] - 2026-09-25

### Added

- Ask before a role with non-inheritable assignments goes global (T22.11b, S-10b 2/2)

- Non-inheritable role assignments (T22.11b, S-10b 1/2)

- The Server certificate names card (T22.14b, S-7b 2/2)

- Server certificates with a SAN list (T22.14b, S-7b 1/2)

- Server certificates, a name fence and a leaf usage profile (T22.14, DF-001)

- Service accounts on the management routes (T22.13, DF-013)

- Verify client certificates on the gRPC listener (T22.12, DF-005)

- A role assignment can stop at its resource — `inherit: false` (T22.11, DF-021)

- `setup-token --remint`, gated on a deployment nobody has bootstrapped (T22.7, DF-019)

- Bind a device's access token to the certificate that obtained it (T22.3)

- **Non-inheritable role assignments in the admin console (T22.11b, S-10b).**
  Every assign dialog offers *Also applies to the resource's descendants*
  (`inherit`, checked by default) once a resource is chosen for a role that is
  not global — never where the server would refuse `inherit: false` — and
  sends the field only when it is unchecked, so every other body is unchanged.
  The role's and the group's assignment listings badge a non-inheritable row
  *This resource only*, and *Stop here* / *Include descendants* changes the
  flag after a confirmation naming the effect. Because a second assign is a
  `409` by design, the change is unassign-then-assign; a refused second call
  re-assigns the old assignment and says so, and a failed restore says the
  subject no longer holds the role.
  Saving a role as global while it has non-inheritable assignments now asks
  first, naming them: a global role ignores where it is assigned, so each would
  apply everywhere. A confirmation, not a refusal — the server accepts the
  change, as T-285's residual records; a role with none is saved exactly as
  before.

- **Server certificates in the admin console (T22.14b, S-7b).** The
  certificate dialogs — *Generate Certificate* and *Sign a CSR* — offer the
  `Server` type with a list of subject alternative names, one row per DNS name
  or IP address. The list is shown only for `Server` and required there; every
  other type's request body is unchanged. The console checks shape only (a row
  is not empty, and is DNS or IP); admission is the server's, and its `400` is
  shown verbatim, including the refusal of a `Server` CSR under a `vault_pki`
  CA. The CSR dialog no longer claims that a leaf carries no `keyUsage` or
  `extendedKeyUsage`, which stopped being true with the T22.14 profile.
  A **Server Certificate Names** card edits `server_cert_allowed_names` where
  it is written: the organization's Settings tab (the baseline), a tenant's own
  Settings page (shown as the effective list the server reads back), and the
  tenant detail page's Security Overrides panel, where *Override Server
  certificate names* distinguishes "follow the organization" from "issue none".
  Each explains the three entry forms, that an empty list refuses every
  `Server` request, and that a tenant may only narrow; a widening is the
  server's `400`, shown as it comes.

- **Server certificates, and the names they may carry (T22.14, DF-001).**
  AXIAM could not issue a certificate a TLS *server* can present: leaves
  carried no subjectAltName, and neither request body had a field to ask for
  one. So every listener in a deployment anchored in an AXIAM organization root
  had its certificate signed offline.
  - **`cert_type: Server`**, the only type that carries SANs, requested through
    a new optional **`subject_alt_names`** field on `POST /certificates` and
    `POST /certificates/sign-csr`: `[{"dns": "…"}, {"ip": "…"}]`. The field is
    required for `Server` and refused with `400` on every other type. A CSR that
    itself requests a `subjectAltName` is still refused.
  - **`server_cert_allowed_names`**, a new setting in the organization baseline
    (`certificate.server_cert_allowed_names` when read back). It holds DNS
    suffixes (`.lakeside.internal`, strictly below, on label boundaries), exact
    hosts, and IP prefixes. Every SAN and the common name must be admitted. It
    is **empty by default, and empty refuses every `Server` request.**
  - **Tenants may only narrow the list**, through the same interlock as every
    other override: removing or narrowing an entry is accepted; adding or
    widening one is a `400`. When the organization later shrinks its list, each
    tenant's effective list is the intersection of the two.
  - **Refused, each with a test:** a trailing dot, a Unicode label (write the
    `xn--` form), a wildcard anywhere but a whole leftmost label, and an
    IPv4-mapped IPv6 address.
  - **A `Server` certificate authenticates nobody.** Binding one to a service
    account is refused with `400`, and device login refuses it.
  - **Under `vault_pki` custody** a generated `Server` leaf carries its names
    in the CSR AXIAM builds, because `sign-verbatim` ignores `alt_names` and
    `ip_sans`. A caller-CSR `Server` request is refused under such a CA.
  - Schema **v67**: `certificate.cert_type` admits `Server`, and
    `security_settings` gains the baseline column. No row is rewritten.

- **The gRPC listener can verify client certificates (T22.12, DF-005).** Its TLS
  configuration called `with_no_client_auth()`, and no setting could change
  that. The same listener carries `ReactorAdminService` as well as
  `CheckAccess`, and by default skips session revocation, so a bearer token
  was all any caller ever needed. A device token, which is certificate-bound
  since T22.3, was refused on every gRPC call, because no certificate could
  arrive to match it.

  Two flat variables, **off by default**:

  | Variable | Values |
  |---|---|
  | `AXIAM__GRPC_TLS_CLIENT_AUTH` | `off` (default) \| `optional` \| `required` |
  | `AXIAM__GRPC_TLS_CLIENT_CA_PATH` | PEM bundle; required unless `off` |

  - **`off` is the handshake that shipped before this change.** No
    certificate is requested, and one a client holds is never sent. This is
    asserted by comparing handshakes against the pre-change configuration for
    four client shapes.
  - **`optional`** verifies a certificate when one is presented. **`required`**
    refuses the handshake without one, before any RPC runs.
  - **A verified certificate reaches the auth interceptor.** A token bound to
    a certificate (`cnf.x5t#S256`) is accepted over a connection presenting that
    certificate, and refused with another device's certificate or with none.
  - **One reload for both listeners.** Point the bundle at the REST listener's
    trust-anchor bundle, and flagging a CA in the admin console reloads both
    without a restart. The gRPC listener has its own verifier, because its
    policy may differ from REST's. On each reload it re-reads its own bundle.
    A reload that finds the bundle empty or unreadable keeps the previous
    anchors.
  - **Refuses to boot, rather than warning**, on an unknown mode, on
    `optional`/`required` without a bundle, on a bundle under `off`, on an empty
    or unreadable bundle, and on either variable set while the gRPC listener is
    plaintext. `optional_self_signed` is refused: it exists for RFC 8705 OAuth2
    clients, and their endpoint is not on this listener.

  The certificate is proof of possession and a network gate, not an identity:
  every call still needs a token. Threat **T-286**; T-234 and T-283 amended.

- **A role assignment can stop at its resource: `inherit: false` (T22.11,
  DF-021).** A resource-scoped assignment always applied to its resource and
  every descendant, so "this building, not its apartments" could only be written
  as an allow at the building plus a deny at every apartment — a workaround that
  grows with the tree.

  The three assign routes — `POST /api/v1/roles/{role_id}/users`, `.../groups`,
  `.../service-accounts` — take an optional `inherit`. Omitted or `true` is
  today's cascading assignment; `false` applies the assignment at `resource_id`
  only, "here and no further". The flag belongs to the assignment, not to the
  role's grants, so it stops **allows and denies alike**, and it changes which
  assignments reach a resource, never how deny-override weighs them: a
  non-inheritable allow below an inheritable deny is still denied. The
  precedence table gains rows 9–11 and loses none
  (`claude_dev/deny-override-design.md` §2.2).

  - **Refused with `400` where it would be ignored:** `inherit: false` with no
    `resource_id` (a tenant-wide assignment has no resource to stop at), and on
    a role with `is_global: true` (a global role applies everywhere).
  - **No update.** A subject holds a role at most once, so changing the flag is
    unassign-and-assign; both invalidate the subject's cached decisions. Mind
    the direction: `false` on an allow narrows access, `false` on a **deny**
    widens it.
  - **Visible.** Every assignment listing carries `inherit` beside
    `resource_id`, and the `grant.pre_assign` reactor payload carries it too.
    The admin console offers it since T22.11b (below).

  Nothing existing changes meaning: schema v66 adds `has_role.inherit` as
  `option<bool>` with no backfill, and an absent value reads as `true`.
  OpenAPI and the management registry regenerated. Threat **T-285**; T-16 and
  T-87 amended.

- **`axiam-server setup-token --remint` (T22.7, DF-019).** Only the SHA-256 hash
  of the one-time bootstrap setup token is stored, and the first-boot mint is a
  no-op once a token row exists — so an operator who lost the token from the
  first-boot log had exactly one recovery path, which was to wipe the volume.

  The subcommand deletes the stored hash, mints a fresh token and prints **the
  token and nothing else to stdout** — never through `tracing`, so it does not
  reach the container log a second time. There is deliberately no `--print`: the
  plaintext is not stored, and storing it so that it could be printed would be
  the wrong fix.

  **It refuses, with exit code `2` and no write at all, on any deployment that
  has been bootstrapped** — one with a `user` row, or one where a setup token
  has already been redeemed. That gate is the whole security argument. Before
  bootstrap there is no administrator to take over and no credential to reset,
  which is exactly the state the operator who lost the token is in; after
  bootstrap the deployment has an authenticated way to create accounts and a
  password-reset flow, so re-minting is never the answer. Both gates run before
  the existing hash is deleted, so a refused call leaves the current token
  working. Exit `0` minted, `1` could not tell (configuration, datastore).

  Argv parsing moved into a unit-tested function, for one branch in particular:
  `setup-token` with the flag missing or mistyped now exits `2` instead of
  falling through and starting a second server against the production datastore.
  An argument the binary does not recognise still serves, as before.

  Threat **T-284**.

### Changed

- Re-pin the race probe to surrealdb 3.3.0 and record the run

- Name the collect target in the PUT-membership assertion

- 2026-09-25 sweep — 165 modules, 0 FAILED, with REVIEW evidence

- Follow the SDK to grpc 1.84.0

- Admit the surrealdb 3.3 sub-crates and suppress the quick-xml pair it brings back

- Cargo update

- Sweep every stamped page, move DOCS_VERIFIED_RELEASE to beta17 (wave 4)

- Announce 1.0.0-beta16 and beta17, and extend phase 20 (wave 3)

- Bring the Docs pages up to 1.0.0-beta17 (wave 2)

- The Security section at 1.0.0-beta17 — model 2.17.0

- The nine Phase 21 entries enter the Threat Dragon file — model 2.17.0

- Phase 22 recorded complete; briefs for the threat-model reconciliation and the beta17 website pass

- C-12 — the fix PRs merge as they pass review; the 1.52 re-vendor becomes one follow-up PR per SDK

- C-12 — Rust fix PR #116, the plan's C-12 EXECUTED block, evidence file complete

- C-12 — C# fix PR #97 in §27.14, T22.18 and the evidence file

- C-12 — §27.14 rows updated from the Rust and C# fix reports; roadmap counts corrected

- C-12 evidence file — sdk-dogfooding-conformance-review.md

- C-12 — Kotlin fix PR #69 in §27.14 and T22.18

- C-12 — CHANGELOG 1.52 entry and roadmap T22.18 (PR numbers pending)

- §27.14 — C++ fix PR #68; C++ joins R-15 and R-27

- §27.14 R-13 and R-27 corrected against the fix PRs

- Contract 1.52 — §27.14 review table, log entry, footer, website

- Contract 1.52 text — the C-12 clarifications

- The six C-12 open defects, fixed in five SDK PRs

- Remove the fan-out 1.51 resume ledger

- C-2 … C-11 executed — ten SDK ports at contract 1.51; C-12 questions answered by SDK

- TS #117 merged (f21e561)

- Ledger, §8.1: C++ #66 merged (473ccbb), Go #87 merged; artifact drift 0

- Ledger, §8.1: Swift #66 merged (db24d26)

- C++ #66 green

- Swift #66 green

- Interim artifact drift count (6, all in the two open ports)

- Ledger, §8.1: C-11 C++ opened as #66

- TS #117 green

- C-9 PR open (axiam-swift-sdk#66); §8.1 row; ledger

- Go-sdk#87 green

- SSO gate follow-ups open (go-sdk#87, typescript-sdk#117)

- C-11 sent back

- C-10 merged

- C-9 sent back for four missing tests

- Ledger — resume check-ins re-armed

- C-10 CI green

- C-10 valgrind race fixed (7f3d5db)

- C-10 PR open (axiam-c-sdk#65); §8.1 row; ledger

- C-10 sent back — SSO completions leave a stale gate

- C-6 merged

- C-8 merged

- C-8 and C-6 CI green

- C-9 Swift running

- C-6 PR open (axiam-php-sdk#73); §8.1 row; ledger

- C-8 PR open (axiam-kotlin-sdk#68); §8.1 row; ledger

- Ledger — usage-limit cut-off state; resume

- C-4 merged

- C-6 sent back — §27.6.1 additions are not a tier decline

- C-4 CI green

- C-4 PR open (axiam-java-sdk#102); C-10 running

- C-5 merged

- Ledger — PR check-in re-armed

- C-5 CI green

- C-5 PR open (axiam-csharp-sdk#95); §8.1 row; ledger

- C-4 and C-5 sent back; C-6 running

- Ledger — SSO gate defect in merged Go/TS ports, follow-up blocked on user

- C-2 merged — wave 1 complete

- C-3 merged

- C-7 merged

- C-3 CI green

- C-3 PR open (axiam-python-sdk#88); §8.1 row; ledger

- C-3 second review finding (Q5 docs vs code)

- C-3 sent back for two tests; C-8 running

- C-7 CI green

- C-7 coverage fixed (94.6 %)

- Ledger — coverage floors per SDK; C-7 coverage red

- C-7 PR open (axiam-go-sdk#86); §8.1 row; ledger

- C-2 CI green

- C-2 PR open (axiam-typescript-sdk#116); §8.1 row; ledger

- Ledger — wave 2/3 toolchains installed

- Ledger — wave 1 running

- Resume ledger for C-2 … C-11

- C-1 landed — axiam-rust-sdk#115 merged as 8e9eb90

- C-1 executed — Rust reference at contract 1.51; fan-out record, port prompt, questions for C-12

- Remove the progress ledger

- Ledger — PR #497 open

- 1.51 text names §2's AuthError

- Ledger — steps 5 and 6

- Contract 1.51 — roadmap T22.15, plan EXECUTED block, T-210 amended

- Ledger — steps 3 and 4

- Contract 1.51 — the dogfooding remediation (C-0)

- Ledger — version 1.51, §27.1 recount in scope

- Ledger — step 2 re-validation findings

- Ledger — contract 1.50 is already taken on main

- Ledger — step 1

- Progress ledger for contract 1.50

- Match the allow-list row by its exact label

- §13 — what is open after PR G

- Keep the allow-list out of a panic message (CodeQL rust/cleartext-logging)

- Do not print a service account's creation body on failure

- Serialize the last XFF-discarding test on the counter lock

- Label listing asserts by name, not by a URI carrying an id (CodeQL)

- The bind is required for devices, RSA-4096 generates, and the broker caveats (T22.9, DF-002/007/015/020)

- Bump lapin from 4.11.0 to 4.12.0 in the minor-patch group

- Bump github/codeql-action/upload-sarif

- Bump the minor-patch group in /frontend with 10 updates

- Bump dtolnay/rust-toolchain

- Bump docker/build-push-action from 7.3.0 to 7.4.0

- Bump docker/setup-buildx-action from 4.3.0 to 4.4.1

- Fix plan for the axiam-domo-demo dogfooding findings DF-001…DF-027

- Added ko-fi link to README.md

- **Every leaf certificate now carries a usage profile (T22.14, DF-001).** The
  profile covers both leaf paths and both custodians:

  | Type | keyUsage | extendedKeyUsage |
  |---|---|---|
  | `User`, `Service`, `Device` | digitalSignature, plus keyEncipherment for RSA | clientAuth |
  | `Server` | digitalSignature, plus keyEncipherment for RSA | serverAuth |

  Leaves used to carry neither extension, which X.509 reads as "any usage".
  Vault-signed leaves used to carry Vault's default keyUsage and no EKU. The
  profile only narrows: every use AXIAM makes of a User, Service or Device
  certificate is client authentication, and each keeps it.

  **Migration:** certificates issued before this release are not re-issued.
  They carry neither extension and behave as before until rotated. A consumer
  that asserted "no key usage extension" on an AXIAM leaf must accept the
  profile; nothing in AXIAM did. Under `vault_pki` custody every
  `sign-verbatim` call now states `key_usage`, `ext_key_usage` and
  `exclude_cn_from_sans`.

- **Service accounts can call the management API (T22.13, DF-013).** Every
  management route took a user token only, so a service account could
  authenticate and then reach nothing but `/authz/check`. Automation that
  provisions a tenant was therefore given a human administrator's credential —
  all of that person's roles, revocable only by locking the person out, and
  audited as the person.

  A service-account token (`aud` = `axiam:m2m`) is now accepted on eight
  families, and on nothing else:

  | Admitted | Still human-only (`401` for a machine token) |
  |---|---|
  | resources, scopes, permissions, roles (assignments included), groups, service accounts, certificates (generate, sign-csr, bind, list, get, revoke), webhooks | `/auth/me` and all self-service, MFA, sessions, passwords, users, organizations, tenants, settings, CA certificates, PGP keys, SCIM tokens, federation, OAuth2 clients, reactors, audit logs, notification rules, email config, WebAuthn policy |

  - **Admitted is not allowed.** Each route is authorized by the roles assigned
    to the service account, exactly as for a user. An account with no role is
    refused every one of them with `403` `authorization_denied`.
  - **Tenant scope.** An account in an ordinary tenant acts there only.
    `X-Axiam-Tenant` works for an account in the organization scope on the
    same terms as for an organization administrator. No service account
    issues under the organization CA.
  - **A certificate-bound device token** (T22.3) is refused on these routes
    without its certificate.
  - **The audit log** records `service_account` as the actor type for a
    service account's request, where every authenticated entry used to read
    `user`. `grant.pre_assign` reactor payloads gain `actor_type`.
  - **OpenAPI.** A second security scheme, `service_account`, is listed as an
    alternative on exactly the operations that admit one — the eight families
    and the two `/authz/check` routes. `bearer` gains a description saying it
    is a user token. The management registry is regenerated.

  **Behaviour changes for existing clients.**

  - **User tokens: none.** A converted route now authenticates a user token
    with the very code the other routes use, and a test compares the two
    extractors case by case.
  - **Machine-audience tokens that name a person are now `401`**, on
    `/authz/check` too. An RFC 8693 exchange that narrowed a *user's* token to
    `axiam:m2m` produces such a token (`sub_kind` = `user`). It used to be
    accepted there as a machine, with no session check behind it.
  - **A user token with `sid` distinct from `jti`** (the OAuth2 shape) is now
    accepted on `/authz/check`. The two routes had been refusing it as
    "session revoked or expired".

  Threat **T-287**.

- **A certificate bound to no service account is a `401`, not a `403` (T22.4,
  DF-027).** `POST /api/v1/auth/device` answered `403` for exactly one of its
  refusals, and it reached that status by matching the **text** of an error
  message raised in `axiam-pki`. Both halves were wrong. A `403` asserts an
  identity and then refuses what it may do; a certificate bound to no principal
  identifies nobody, which is what its three sibling refusals — unknown,
  untrusted, self-asserted — already said with `401`. And a status that depends
  on the wording of a message in a lower crate is a status nobody can change
  safely: a reword in `axiam-pki` that never mentions HTTP would have moved it.

  Nothing is newly disclosed. The counter-argument — that `403` hid "unknown
  certificate" from "known but unbound" — does not survive the change: both are
  `401` now, and the bodies were always distinct messages, which a new test
  pins. Clients that mapped `403` on this endpoint to "bound, but not
  permitted" should map `401` and read the body.

### Fixed

- Retry seed_permissions' UPSERTs on a write conflict

- Resolve the backend per request, not once at startup (T22.10, DF-026)

- The legacy-variable assertion prints neither of its fields

- The healthcheck follows the listener, and can verify it (T22.8, DF-016)

- `subject` is a common name, and `CN=` is understood once (T22.6, DF-023)

- Name the variable the env provider actually reads (T22.5, DF-018/DF-022)

- Keep the device rate-limit test's login limit off the cold-entry path

- Send the CSRF cookie as a request header, not a response builder

- An unbound certificate is a 401, not a 403 (T22.4)

- Device_auth_test issues under a tenant signing CA and names a peer

- Rate-limit the device mTLS login (T22.2)

- A signing CA issues only for the tenant it signs for (T22.1)

- Build with the native build system when swift-build fails

- **Saving any setting in the console no longer discards a Server-name
  allow-list (T22.14b).** Between #495 and this change the console knew
  nothing of `server_cert_allowed_names`, and three of its settings writes
  lost it silently:
  - the organization **Settings** tab sends the whole baseline, which the
    server stores whole, so a save of any other field stored the list as empty
    and `reconcile_tenant_overrides` narrowed every tenant to nothing. That
    direction fails closed: no `Server` certificate could be issued until the
    list was re-entered through the API;
  - a tenant's own **Settings** page stores only what differs from the
    baseline, so a save dropped a tenant's narrowing and put the tenant back
    on the organization's wider list;
  - the tenant detail page's **Security Overrides** panel replaces the override
    whole, with the same result.

  Each path now carries the list it loaded. Neither widening could exceed the
  organization's own list, which is the fence T-288 describes.

- **The console resolves its backend per request (T22.10, DF-026).** Its nginx
  named the backend literally in `proxy_pass`, and nginx resolves a literal host
  once, when it loads its configuration. A console started before
  `axiam-server` therefore did not start at all — `host not found in upstream
  "axiam-server"` — and one whose backend was recreated on a new address kept
  the old one and answered `502` until it too was restarted.

  **The three proxy blocks now go through a variable**, which moves the lookup
  to request time: a `resolver` with `valid=30s` in the `server` block,
  `set $axiam_backend ${AXIAM_BACKEND_ORIGIN}` once beside it, and
  `proxy_pass $axiam_backend` in each block. Routing is unchanged, because
  neither form has a URI part and nginx then forwards the client's request URI
  as sent. Sixteen request shapes answered identically under both templates on a
  real nginx before this shipped, and CI pins seven of them. `proxy_ssl_*` is
  untouched, so an `https` origin is verified against `AXIAM_BACKEND_SNI` exactly
  as before.

  **`AXIAM_BACKEND_RESOLVER` is new and needs setting almost nowhere.** Left
  unset, an entrypoint hook reads it from the container's `/etc/resolv.conf`:
  `127.0.0.11` under Docker, the cluster DNS Service under Kubernetes. A fixed
  default of `127.0.0.11` would have been correct on Docker alone. **On
  Kubernetes, `AXIAM_BACKEND_ORIGIN` must be the fully qualified Service name**
  (`axiam-server.axiam.svc.cluster.local`), because nginx's resolver does not
  apply `search` domains; the shipped manifests route the API past the console,
  so they are not affected.

  Every build of the frontend image now renders the template and runs `nginx -t`
  on it, and a new path-filtered workflow, **Console image**, builds the image
  on a pull request and drives the start-order scenario: console first, `502`,
  backend up, `200`, backend moved to a new IP, still `200`, no restart.

- **`axiam-server healthcheck` can probe a TLS listener (T22.8, DF-016).** The
  probe was `reqwest::blocking::get("http://127.0.0.1:8090/health")` with
  `AXIAM_HEALTHCHECK_URL` as its only knob. On a deployment that terminates TLS
  in the server process — which is how `k8s/server/configmap.yml` runs — that is
  a plaintext request to a TLS listener, so the container healthcheck fails
  forever, and the only recourse was an `AXIAM_HEALTHCHECK_URL` pointing at an
  `https://` address the probe then could not verify.

  **The scheme now follows the listener**: `https` when
  `AXIAM__SERVER__TLS__ENABLED` is true *and* a certificate path is set, `http`
  otherwise — both on `AXIAM__SERVER__PORT`, which the old default ignored.
  Both conditions, not just the path: `docker-compose.prod.yml` sets
  `AXIAM__SERVER__TLS__CERT_PATH` unconditionally and gates the listener on
  `ENABLED`, so reading the path alone would have moved every Compose
  deployment's probe to `https` against a plaintext listener.

  **Trust anchors follow the certificate.** `AXIAM_HEALTHCHECK_CA_FILE` names a
  PEM bundle; with none set, an `https` self-probe trusts the server's own
  `AXIAM__SERVER__TLS__CERT_PATH` chain, because a process verifying the
  certificate it is itself serving gains no trust it does not already have. A
  self-signed server certificate works as its own anchor — verified against
  rustls rather than assumed — and so does a `fullchain.pem`; a file holding a
  CA-issued leaf *without* its issuer does not, which is what the CA file is
  for. The documentation says all three, and says that the certificate must
  cover `127.0.0.1` for the derived default to verify.

  **There is no switch that skips verification.** A probe that accepted any
  certificate would report healthy for anything listening on the port, which is
  worse than no probe — a deployment then stops looking. Failures go to stderr,
  where `docker inspect` and `kubectl describe` surface them.

  A plaintext deployment on the default port probes exactly what it probed
  before; `docker-compose.prod.yml` is unchanged.

- **`subject` is a common name, and a `CN=` prefix is understood exactly once
  (T22.6, DF-023).** Every AXIAM certificate — root CA, signing CA, leaf — has
  exactly one distinguished-name component. The API field that carries it is
  called `subject`, and every documented example spelled it
  `CN=ACME Corp Root CA`, so callers sent that. rcgen then pushed the whole
  string as the **value** of a CommonName RDN, producing a DN of
  `CN=CN=ACME Corp Root CA`, while the row stored the string as given. Two wrong
  answers that also disagreed with each other — and a common name no relying
  party matching on it will accept.

  `subject` is now normalised once, at the top of `CaService::generate`,
  `CaService::generate_intermediate` and `CertService::generate`, before
  anything reads it — so the certificate, the stored `subject` column and (for
  `vault_pki` custody) the derived intermediate name all carry the same value.
  A bare name passes through unchanged; a single `CN=` component, in any case,
  is understood and stripped.

  **A distinguished name is refused, not reduced** (decision D-2): anything else
  containing `=`, such as `O=Acme, OU=Devices, CN=device-001`, is a `400` naming
  the rule. The certificate has one CN, so a parser that accepted the full DN
  would have to discard most of what it parsed, and doing that silently is worse
  than saying so. An RFC 4514 parser for a field with one consumer is scope with
  no user.

  Paths whose subject comes from a parsed certificate or CSR — `import`,
  `sign_csr`, the `vault_pki` read-back — are unchanged: their value is already
  a common name, read out of the artefact rather than asserted by a caller.

  Existing callers that sent a bare name see no change. Callers that sent
  `CN=…` now get the certificate they always meant, and the stored `subject`
  loses the prefix — a client that matched the stored value literally should
  match the common name instead. The documentation, the OpenAPI descriptions,
  the admin UI placeholder and the end-to-end fixtures all show the bare form.

- **Four documented secret variables were read by nothing (T22.5, DF-018 /
  DF-022).** `AXIAM__PKI__ENCRYPTION_KEY`, `AXIAM__EMAIL_ENCRYPTION_KEY`,
  `AXIAM__GDPR_PSEUDONYM_PEPPER` and `AXIAM__FEDERATION_ENCRYPTION_KEY` were
  named by the deployment guide, the PKI guide, the GDPR guide, the
  configuration page, a dozen error messages, and — worse — by `just dev-up`,
  `just prod-up`, the benchmark compose file and the conformance harness. None
  of the four ever reached the server. Every cryptographic secret is fetched
  through the secret provider, which addresses secrets by a logical name and,
  under the default `env` provider, resolves that name to `AXIAM__AUTH__<KEY>`.
  Two of the four map to `AppConfig` fields marked `#[serde(skip)]`; the other
  two have no `AppConfig` field at all. The effect was silent: the operator set
  the key, the feature that needed it stayed off, and the fault looked like the
  feature — the mail consumer refusing to spawn, the email-config endpoints
  answering `500`, webhook registration failing closed.

  Every message, document, compose file and recipe now names the variable that
  is read: `AXIAM__AUTH__PKI_ENCRYPTION_KEY`,
  `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY`, `AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER`,
  `AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY`. **The old spellings are not
  accepted as aliases** (decision D-1): two names for one secret is the trap
  this finding describes, read from the other side. A deployment that still
  sets one gets a `WARN` at startup naming both spellings — and only when the
  variable AXIAM does read is absent, so a migration that sets both is silent.
  The warning is computed from a predicate that answers *is this variable set*,
  never from its value.

  `AXIAM__AMQP__SIGNING_KEY` is deliberately **not** in that set. It is a real,
  honoured variable that `load_config` deserialises into
  `AmqpConfig::signing_key`; the provider's `AXIAM__AUTH__AMQP_SIGNING_KEY`
  merely wins when both are set. Warning about it would tell an operator with a
  working deployment that it is broken.

  The deployment guide and the configuration page now state the rule itself —
  every secret is `AXIAM__AUTH__<KEY>`, with exactly three exceptions
  (`AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD`, `AXIAM__AMQP__URL`) that keep
  the spelling they shipped with — so the next key does not have to be
  discovered the same way.

### Security

- **Device tokens are bound to the certificate that obtained them (T22.3,
  DF-014).** `POST /api/v1/auth/device` authenticates a device by a TLS
  handshake with a client certificate and then handed back a plain **bearer**
  token, so the proof of possession bought nothing after the handshake that
  made it: a token read off a device's flash, or out of a log, was as good as
  the key the device protects. `CnfClaim` and the RFC 8705 `x5t#S256`
  confirmation already existed and were minted for OAuth2 mTLS clients; the
  device path alone omitted them.

  The device token now carries `cnf.x5t#S256` over the certificate rustls
  verified for the connection, and both surfaces refuse it where that
  certificate is not presented again — the REST extractor and the gRPC
  interceptor each run the same `verify_token_binding` on every `cnf`-bearing
  token, so **no enforcement code changed**: the claim was all that was
  missing.

  A token minted before this change carries no `cnf` and is accepted exactly as
  before, so the migration lasts one access-token lifetime. Deployments that
  terminate mTLS at a proxy and forward `X-Client-Certificate` keep getting
  bearer device tokens, deliberately: AXIAM cannot re-check a certificate it
  never saw, and binding a token it would then refuse on first use would be
  worse than not binding it. `docs/pki/README.md` says so, and says what to do
  about it.

- **The device mTLS login is rate-limited (T22.2, DF-028).**
  `POST /api/v1/auth/device` was registered bare — no governor, no shared
  store — while `/auth/login`, the three OPAQUE routes, the six WebAuthn
  ceremony routes and the federation sign-in routes all carried both layers.
  It is also public and CSRF-exempt, as it has to be: a device has no session
  and no cookie. So the one auth endpoint that makes the server complete a TLS
  handshake with a client certificate — the most expensive thing an
  unauthenticated caller can ask of it — was the one an unauthenticated caller
  could ask for without limit.

  New knob `AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN`, default **60**, per IP.
  It sits in the machine family, so `AXIAM__RATE_LIMIT__PROFILE` scales it to
  300 (`gateway`) and 3 000 (`mesh`) — the same 5x and 50x `TOKEN_PER_MIN`
  takes, which is what a fleet behind a single NAT should reach for. No
  existing default moves: a device re-authenticates once per access-token
  lifetime (900 s), so sixty per minute holds nine hundred devices on one
  address and no deployment on the shipped posture sees a new 429.

- **A signing CA now issues only for the tenant it signs for (T22.1, DF-017 /
  DF-025).** `prepare_leaf_issuance` scoped the issuing CA to the
  **organization** and never read `ca_certificate.tenant_id` — the column that
  exists to say which tenant a signing CA signs for. Any principal holding
  `certificates:generate` could therefore name any CA of the organization: a
  sibling tenant's signing CA, or the organization anchor above them. The leaf
  came back recorded under the caller's own tenant, with another tenant's
  issuer, chaining to the root every relying party in the organization trusts;
  the `axiam-domo-demo` dogfooding run rode one to a full MQTT session.

  Both leaf paths — `POST /api/v1/certificates` and
  `POST /api/v1/certificates/sign-csr` — now match the issuing CA against the
  tenant being acted on, and answer **404** when it does not match, following
  the cross-organization precedent: a CA the caller may not use is a CA the
  caller cannot see. The check is made before the CA's status and validity
  window are read, so the refusal cannot be used to learn that a CA exists, is
  revoked, or has expired. An organization-level CA is additionally reachable
  by a principal whose own record lives in the organization's reserved scope,
  which is what leaves the intended path — the organization administrator
  minting under the anchor — byte for byte as it was.

  A tenant that was issuing leaves directly under the organization CA needs a
  signing CA of its own before it can issue again. Certificates already issued
  across the boundary are **not** revoked on upgrade: revocation is an
  operator's act. `docs/pki/README.md` has the reach table and the upgrade
  paragraph.

### Documentation

- **SDK contract 1.52: the C-12 cross-SDK conformance review of the eleven 1.51
  ports (T22.18).** C-12 read each SDK's merged `main` rather than the ports' reports.
  The seven questions 1.51 left open had been answered in up to four ways each, and
  several answers were defects. The review evidence is
  `claude_dev/sdk-dogfooding-conformance-review.md`. `sdks/CONTRACT.md` now writes one
  answer to each, as six rules:
  - **N1, §10.1.** Every public entry point that turns an access token into an identity
    is a rule 9 guard, including an overload with no evidence parameter. A guard that
    cannot reach transport evidence must say in its README that it refuses bound
    tokens.
  - **N2, §17.1.** The acting tenant is the fifth component of the memo key.
  - **N3, §27.13.** A `SubjectAltName` with neither branch or both is refused
    client-side, never sent and never dropped.
  - **N4, §6.1 rule 11 (new).** The device credential's lifecycle:
    - the device POST carries no prior session;
    - a refused device login changes nothing;
    - on success, the credential is used for every request, gRPC included;
    - it is held until logout or another session replaces it;
    - it is never refreshed.
  - **N5, §5.2 rule 1.** The acting-tenant header:
    - it is required on authenticated routes, and never sent off-origin;
    - there is one gate per session;
    - a refusal is `AuthzError`;
    - the responses that record and reset the gate are named;
    - tenant IDs compare as UUIDs.
  - **N6, §27.6.1.** Bindings:
    - a global role with `inherit: false` must be refused;
    - a stated `inherit: true` is accepted, and never sent;
    - a failed rebind is reported as data;
    - `plan` shows a binding Update;
    - metadata compares as JSON values;
    - references resolve by kind.

  The new §27.14 records all thirty-seven divergences, none open. Each is resolved as
  contract fixed, SDK fixed, or forced by the language. §27.10's manifest table is
  refilled from the merged ports. There is no wire change: `openapi.json`,
  `management-registry.json` and `proto/` are unchanged. The C-12 fix PRs merge
  as they pass review. Each SDK then re-vendors `CONTRACT.md` from this change's merge
  commit, in one follow-up PR.

- **SDK contract 1.51 — what the Phase 22 server wave means for the eleven SDKs
  (T22.15, C-0; DF-008 … DF-012).** `sdks/CONTRACT.md` now describes what shipped.
  - **Device login.** `authenticate_device()` joins §1's locked vocabulary and is
    specified in §6.1. It returns `{access_token, token_type, expires_in}`, is reachable
    only with a client certificate, answers `401` for every refusal, and its token is
    certificate-bound (`cnf.x5t#S256`).
  - **Token RPCs.** `validate_token` / `introspect_token` wrap the gRPC `TokenService`
    (new §1.1.1). Until now §10.3 required an SDK to read `cnf` there, while §1 allowed no
    method that could return it.
  - **Acting tenant.** The helper moves from MAY to SHOULD, with a fixed shape (§5.2
    rule 1). It is REST-only, and the value is checked client-side as a UUID, because the
    server silently ignores a malformed one.
  - **`/admin/bootstrap`.** §27.0 lists it with its four outcomes, and no helper.
  - **Manifest.** Resource `metadata`, a resource-scoped role binding with `inherit`, and
    `service_accounts` (§27.6.1). `apply` returns a new account's `client_secret` exactly
    as `create` does, even when a later action fails (§27.5 rule 5).
  - **Per-SDK manifest table.** §27.10 records the two tiers as they are, and three
    defects found reading the code. The PHP manifest never reconciles role grants or
    group bindings. The PHP, Swift, C and C++ manifests never send a resource's parent.
    Swift, C and C++ default a resource type to `"folder"`.
  - **Model notes.** A new §27.13 records S-4, S-7, S-9 and S-10. Every new request field
    is optional. The one thing an existing SDK must tolerate is `"Server"` in
    `certificates.list` responses.
  - **Counts.** §27's figures are re-rendered from the registry: 162 operations, not 147.

  Numbered 1.51 because 1.50 was already taken by the `initial_access_token` fix.
  `openapi.json`, `management-registry.json` and `proto/` are unchanged. All eleven SDKs
  must re-vendor, and `scripts/check-sdk-artifact-drift.py` reports them stale until they
  do. Threat **T-210** is amended: its claim that the SDKs already sent `X-Axiam-Tenant`
  was not true of their code.

- **Device certificates require the bind, and the guide said the opposite
  (T22.9, DF-002).** `docs/pki/README.md` and the website's IoT walkthrough both
  stated that a `Device`-type certificate needs no bind to a service account and
  that looking for a bind endpoint was "looking for something that does not
  exist". `DeviceAuthService::authenticate_device` resolves
  `get_bound_service_account` and refuses with `401` when it answers `None`
  (`crates/axiam-pki/src/mtls.rs:154-160`), so the documented path leaves a
  commissioned fleet failing every login with no obvious cause. Both now state
  the order — service account, certificate, bind, login — the permission
  (`certificates:bind`), that both records must be in the caller's tenant, and
  that the certificate must be `Active` and unexpired at bind time.

- **RSA-4096 CA generation is supported, under every custodian (DF-015).** The
  PKI guide said rcgen's `ring` backend "cannot generate RSA keys, so `POST
  .../ca-certificates` with `Rsa4096` fails", and that Vault custody was the
  only way to generate one. Neither is true: the key is generated by the `rsa`
  crate and handed to rcgen as PKCS#8 (`crates/axiam-pki/src/crypto.rs:70-102`),
  and four tests pin generation and self-signature. Replaced with the trade-off
  that actually applies — RSA-4096 key generation is a probabilistic prime
  search, seconds on a server and tens of seconds with a wide variance on small
  ARM hardware, so a client timeout set for Ed25519 will fire.

- **Two things to decide before putting AXIAM in front of RabbitMQ (DF-007,
  DF-020).** A new section in the broker-TLS chapter of the deployment guide.
  First: with broker-wide `fail_if_no_peer_cert`, AXIAM's own AMQPS client needs
  a certificate before AXIAM exists to issue one — there is no ordering that
  resolves it, so issue that one offline from the same root and let AXIAM issue
  the devices' certificates afterwards. Second: AXIAM's access tokens are not
  consumable by `rabbitmq_auth_backend_oauth2`, whose grammar reads permissions
  out of the `scope` claim — AXIAM's `scope` is an application-defined
  authorization-server claim, and on the device path it is omitted entirely
  because that path cannot request scopes. The arrangement that works is
  certificate login plus an HTTP auth backend.

## [1.0.0-beta16] - 2026-09-19

### Added

- Admin UI for the CIMD posture, and the DCR baseline

- Resolve a URL-shaped client_id from its metadata document (T21.5)

- Per-tenant path issuers, opt-in (T21.6)

- RFC 7591 dynamic client registration (T21.4)

- RFC 8707 resource indicators, end to end (T21.3)

- Admin UI for public OAuth2 clients (T21.2)

- Public clients (`none`) and RFC 8252 loopback redirects (T21.2)

- Serve RFC 8414 discovery alongside OIDC discovery (T21.1)

- OpenTofu stages for the Raspberry Pi 5 k3s deployment

- Host scripts for the Raspberry Pi 5 k3s deployment

- A kustomize overlay for one Raspberry Pi 5 on single-node k3s

- Put TLS on the backend leg, and make the ingress verify it

- Ship the cert-manager examples the manifests already require

- **Admin UI for client ID metadata documents, and for the DCR baseline
  (#477).** The CIMD posture — nine fields, every one a security control by the
  policy's own doc comment — was settable only through the settings API. It now
  has a card on three surfaces: the organization Settings tab, which is the
  only place `cimd.enabled` and `cimd.allow_http` can be turned **on**, because
  both are ordered and no tenant may widen them; the tenant settings page; and
  the organization administrator's per-tenant override panel, where the posture
  is taken over whole or inherited whole, exactly as `Option<CimdPolicy>` models
  it. Both interlocks and all three bounds are mirrored client-side in the
  server's own words — CIMD cannot be enabled while
  `external_client_allowed_resources` is empty (D3) or while
  `cimd.trusted_client_id_domains` is, and that list refuses `*` and a wildcard
  over a whole top-level domain — each rendered under the field it names and
  each blocking the save, so an operator meets the refusal in the form rather
  than in a `400` body. The Dynamic Client Registration card is mounted on the
  organization tab for the same reason: `dynamic_registration` is tighten-only
  against a baseline that defaults to `disabled`, so until now nothing in the
  console could raise it. The per-tenant override panel gains a dynamic
  registration group with it, without which saving any other group discarded a
  tenant's registration policy. Its two counters' help text now says what T21.8
  made true: both govern `managed_by: cimd` rows as well, and a never-authorized
  `anonymous` registration is swept after one hour whatever the TTL says.
  Default (`enabled: false`) tenants see none of it — a badge reading
  **Disabled** and nothing else.

- **Client ID metadata documents (CIMD).** A tenant can accept a `client_id`
  that is an `https` URL and fetch the JSON document published there as the
  client's registration — `draft-ietf-oauth-client-id-metadata-document`, the
  mechanism that lets a desktop MCP client be the same client at every
  deployment it talks to with nothing registered in advance. Enabled by the
  new tenant policy `cimd.enabled` (default `false`): with it off, a
  URL-shaped `client_id` is byte-for-byte today's unknown client and no
  document is ever fetched. Enabling it is refused while
  `external_client_allowed_resources` is empty (a client from a stranger's
  document inherits that list as its audiences and must not be able to name
  its own) or while `cimd.trusted_client_id_domains` is empty (the fetch is
  reachable by an unauthenticated caller who chooses the URL). Eight further
  policy fields bound it: `allow_http`, `trusted_redirect_domains`,
  `restrict_same_domain`, `confidential_only`, `min_cache_secs`,
  `max_cache_secs` and `max_metadata_bytes`. A materialised client is
  `managed_by: cimd`, always faces the consent screen, can never carry a FAPI
  profile, holds no secret, and never overwrites a registration an
  administrator created. The document is fetched through AXIAM's shared SSRF
  guard — resolve, canonicalise, validate, pin, no automatic redirects — with
  a streaming size cap, a content-type check and a timeout. A tenant that
  enables it advertises `client_id_metadata_document_supported` in its
  discovery document; every other tenant's document is unchanged, member for
  member. See
  [`docs/admin/client-id-metadata-documents.md`](docs/admin/client-id-metadata-documents.md)
  (T21.5).

- **SDK contract §28 — MCP resource-server helpers (contract 1.48).** The
  eleven SDKs gain a specified surface for the resource-server half of the MCP
  authorization handshake: build and validate the RFC 9728 protected-resource
  metadata document, serve it unauthenticated at the path RFC 9728 §3.1 derives
  from the resource identifier, and build the RFC 6750 `WWW-Authenticate`
  challenge. One new middleware option, `resource_metadata_url`, attaches that
  challenge to the 401s the guard already emits and to the one class of 403
  where a named scope was missing; with the option unset a guard is
  byte-for-byte what it was, which §28.9 makes a required regression. Setting
  it makes the §10.1 row 6 audience check mandatory — a resource server that
  announces itself must check that a token was minted for it. No AXIAM
  behaviour changes: AXIAM is the authorization server and implements none of
  §28. Contract 1.48 also folds in the `openapi.json` entry T21.3 recorded
  unnumbered, and all eleven SDK repositories must re-sync the vendored
  `CONTRACT.md` (T21.9).

- **SDK contract §28.11 — the cross-SDK conformance review (contract 1.49).**
  All eleven ports of §28 were read against the section and against the
  TypeScript reference, and their thirteen divergences are recorded in a new
  §28.11 with no open row; the evidence is
  [`claude_dev/sdk-mcp-helpers-conformance-review.md`](claude_dev/sdk-mcp-helpers-conformance-review.md).
  Contract 1.49 is non-breaking and clarifying — an SDK written against 1.48 is
  conformant unedited. It fixes six places where §28 was wrong or silent: §28.3
  rule 1 now binds the `Content-Type` **media type** rather than the header
  verbatim, because Fastify appends a charset and offers no supported way not
  to; §28.4 and §28.9 test 2 state that how the `error` parameter is typed is
  the SDK's own choice and how the `invalid_grant` vector is discharged where a
  closed type makes it unwritable; §28.5 rule 4 provides for a §11 helper that
  receives a resolved identity rather than a request and so cannot tell "no
  credential" from "credential rejected"; §28.7's C row gains the
  `metadata_url` accessor §28.1 always required, reserves `MCPResourceMetadata`
  as Go's returned type while stating that no other language needs the
  accommodation, and records that "raises the SDK's `ValidationError`" is a
  per-language mapping; and §28.10's posture table is now maintained upstream by
  the review rather than edited by each port in its own vendored copy — the
  instruction that left the eleven holding five distinct byte-states of one
  document. The 1.49 trailer also states the vendoring rule 1.48 lacked: a
  vendored artefact is re-synced from a **merged** `main`, never a phase branch,
  and the `openapi.json` re-sync is deferred to one named follow-up recorded in
  all eleven repositories. No AXIAM behaviour changes and no server API surface
  moves (T21.9).

- **Documentation and a runnable example for fronting an MCP server with
  AXIAM.** [`docs/api/mcp.md`](docs/api/mcp.md) ties together the pieces T21.1
  through T21.6 and T21.9 shipped separately: the RFC 9728 protected-resource
  document and `WWW-Authenticate` challenge an MCP server publishes (built
  with the SDK's §28 helpers, not by AXIAM), the SDK middleware configuration
  that checks it, tenant settings translated from Keycloak's MCP guide for
  MCP Inspector, VS Code and Claude Code, the D3 audience warning, and one
  worked example per registration mode. [`examples/b7-mcp-server/`](examples/b7-mcp-server)
  is a runnable MCP server on the official `@modelcontextprotocol/sdk`
  streamable-HTTP transport, with a `walkthrough.sh` driving 401 → discovery →
  registration → PKCE + `resource` → token → tool call in each of
  pre-registered, dynamic-registration and CIMD mode, and a `smoke-test.sh`
  proving the server runs. No AXIAM behaviour changes (T21.7).

- **`GET /.well-known/oauth-authorization-server`** (T21.1) — the RFC 8414
  authorization-server metadata path, serving the same document as
  `/.well-known/openid-configuration` with the same optional `?tenant_id=`.
  No flag: the alias is always on, since it publishes nothing the OIDC path
  does not already publish. MCP clients probe this path first and several
  client libraries never fall back to the OIDC one.

- **Public clients (`token_endpoint_auth_method: "none"`).** An OAuth2 client
  can be registered with no credential at all (RFC 6749 §2.1) and completes the
  authorization-code flow with PKCE instead — the shape a desktop or CLI
  application (Claude Code, VS Code, the MCP Inspector), a single-page
  application or a mobile app actually has. The registration mints no secret
  and the creation response carries no `client_secret` member. Enabled per
  client by that one field; a deployment that registers none is unaffected.
  Public clients are refused the `client_credentials`, token-exchange and
  uma-ticket grants, the `fapi2` profile, any mTLS or `private_key_jwt`
  binding, and token introspection; a client registered for a credential that
  omits it is still `invalid_client`, and the method cannot be changed across
  the public/confidential line by an update. See
  [`docs/admin/public-clients.md`](docs/admin/public-clients.md) (T21.2).

- **Loopback redirect URIs accept any port (RFC 8252 §7.3).** A registered
  redirect URI whose scheme is `http` and whose host is `127.0.0.1`, `[::1]` or
  `localhost` now matches a request that presents a different port, so a
  desktop client can listen on the ephemeral port its operating system hands
  it. Scheme, host, path, query and fragment must still match exactly;
  `localhost` and `127.0.0.1` remain distinct hosts; every `https` redirect URI
  keeps byte-for-byte matching; and the token request's `redirect_uri` is still
  compared exactly against the one the code was issued to (T21.2).

- `none` is advertised last in `token_endpoint_auth_methods_supported` at
  `/.well-known/openid-configuration` — a capability statement about the
  deployment, not per-client posture (T21.2).

- **Admin UI for public clients.** The OAuth2 client form offers "Public
  client (no secret)" as a Token Endpoint Authentication option, validates
  the T21.2 refusals (credential-bearing grants, the `fapi2` profile, an
  mTLS/`private_key_jwt` credential alongside `none`, and moving a client
  across the public/confidential line by editing it) before the request is
  sent, and skips the one-time secret dialog for a client that has no secret
  to show (T21.2).

- **RFC 8707 resource indicators.** A `resource` parameter on
  `/oauth2/authorize`, `/oauth2/par`, `/oauth2/device_authorization` and
  `/oauth2/token` names the service a token is for, and the access token minted
  carries that URI as its `aud` instead of `axiam:user` / `axiam:m2m` — which
  is what lets an MCP server, a partner API or one service in a mesh check that
  a token was issued for *it*. Enabled per client by the new
  `allowed_resources` registration field, which is empty on every existing
  client; a request that sends no `resource` mints exactly the token it always
  did. Entries are absolute URIs without a fragment, compared after RFC 3986
  §6.2.2 normalisation and never by prefix; an unregistered or malformed value
  is `invalid_target`, and a second value is too. See
  [`docs/api/resource-indicators.md`](docs/api/resource-indicators.md) (T21.3).

- **A grant's audience cannot be widened.** The resource travels with the grant
  — onto the authorization code, the device grant and the refresh token, where
  each rotation copies it forward — so a refresh re-mints the *same* audience.
  A token request or refresh may repeat the resource or omit it; naming a
  different one, or naming one at all on a grant that was issued without one,
  is `invalid_target` (T21.3).

- **`aud` in the introspection response (RFC 7662 §2.2).** Introspection now
  reports the token's audience, and decodes resource-bound tokens rather than
  reporting them inactive — an introspecting resource server's whole audience
  check is "is this token for me", and it had no way to ask. AXIAM's own REST
  and gRPC endpoints are **unchanged**: they still accept only `axiam:user` and
  `axiam:m2m`, so a token minted for another resource server is refused with
  `401` / `UNAUTHENTICATED` there (T21.3).

- **RFC 7591 dynamic client registration.** `POST /oauth2/register?tenant_id=`
  lets a client create itself, which is what MCP Inspector, Claude Code and
  VS Code expect from an authorization server. **Off by default on every
  tenant**: the new `dynamic_registration` tenant policy is `disabled` unless an
  operator sets it, and the endpoint answers `403` until they do, so the path
  exists and the feature does not. The two other modes are
  `initial_access_token` (RFC 7591 §1.2's protected profile — a caller presents
  a single-use token an administrator minted) and `anonymous` (the open
  profile). A tenant on `disabled` also has no `registration_endpoint` in its
  discovery document, which is therefore byte-identical to the one it served
  before. See
  [`docs/admin/dynamic-client-registration.md`](docs/admin/dynamic-client-registration.md)
  (T21.4).

- **A self-registered client cannot choose its own audiences (D3).** It
  inherits the tenant's new `external_client_allowed_resources` list verbatim
  as its `allowed_resources`, and AXIAM **refuses to store a policy** that
  enables `anonymous` registration while that list is empty — an empty list
  would leave a stranger's client able to obtain the `axiam:user` tokens
  AXIAM's own APIs accept. The same list will be shared with Client ID Metadata
  Documents (T21.4).

- **A self-registered client always gets a consent screen (D4).** The first
  authorization per end user for a client an administrator did not create goes
  through the existing consent hop, whatever scopes it asked for, and the grant
  is recorded through the ordinary OIDC-scope consent records — so the end user
  withdraws it from the account page with no new control. The record covers the
  scope set the user was shown, so a client that later asks for more re-prompts
  (T21.4).

- **`POST` / `GET /api/v1/oauth2-clients/registration-tokens`** — mint and list
  the single-use, TTL-bounded initial access tokens `initial_access_token` mode
  requires. The handle is shown once, carries no identity beyond its tenant,
  and is refused for a tenant not in that mode. Gated on `oauth2_clients:create`
  and `oauth2_clients:list` (T21.4).

- **Abuse controls on the registration endpoint.** A per-IP rate limit
  (`AXIAM__RATE_LIMIT__DCR_PER_MIN`, default **5/min** — the smallest in AXIAM,
  because this is the only endpoint that writes for a caller holding no
  credential), a per-tenant ceiling (`dcr_max_clients`, default 20), a
  background sweep that deletes self-registered clients unused for
  `dcr_unused_client_ttl_days` (default 30; `0` disables it) and reports itself
  at `/health/jobs` as `dcr_unused_clients`, and an audit event for **every**
  registration attempt, successful or not. The sweep never touches a client an
  administrator created (T21.4).

- **A `managed_by` discriminator on OAuth2 clients (D5).** `admin` for every
  client that exists today and everything created through
  `POST /api/v1/oauth2-clients`, `dcr` for a self-registered one. A client that
  is not `admin` may never carry the `fapi2` profile, is always consent-gated,
  and is the only kind the sweeper touches. It is set by the creating code path
  and is absent from the update API — a registration's provenance is a fact
  about how it came to exist (T21.4).

- **Admin UI for dynamic client registration.** The tenant settings page gains
  a Dynamic Client Registration card for every `T21.4` policy field
  (`dynamic_registration`, `dcr_allowed_scopes`, `dcr_allowed_redirect_hosts`,
  `external_client_allowed_resources`, `dcr_max_clients`,
  `dcr_unused_client_ttl_days`), refusing to save `anonymous` mode with an
  empty audience list (D3) or a `dcr_allowed_scopes` naming `address`/`phone`
  client-side, with the same messages the server answers with. The OAuth2
  Clients page gains registration-token issuance (single-use, shown once, like
  a client secret; only shown once a tenant is in `initial_access_token`
  mode), a `managed_by` badge and filter in the client list, and a read-only
  detail view for a `dcr`/`cimd` client in place of the edit form — AXIAM does
  not model an administrator editing a self-registration. The audit log viewer
  badges the three new registration events. Default (`disabled`) tenants see
  none of it (T21.4b).

- **Per-tenant path issuers (`AXIAM__AUTH__TENANT_ISSUER_PATHS`, default
  `false`).** With the flag set, each tenant gains a second issuer identifier,
  `{root}/t/{tenant_id}` — one with no query string, so it is an issuer an MCP
  server can name in the `authorization_servers` of its RFC 9728
  protected-resource metadata and an MCP client can turn into a discovery URL.
  Discovery is served at all three conventional forms (RFC 8414 §3.1 path
  insertion at both well-known paths, and the OIDC Discovery §4 append), each
  returning the identical document whose endpoints are
  `{root}/t/{tenant_id}/oauth2/…` with no `tenant_id` query. An Actix scope
  `/t/{tenant_id}` re-bases the existing OAuth2 endpoints — the same handlers,
  no duplicates — and the `iss` of everything minted there is the tenant issuer:
  the access token, the ID token, the RFC 9207 authorization-response parameter
  and the Back-Channel Logout token. One JWKS signs every issuer. AXIAM's own
  extractors accept the root issuer and any `{root}/t/{uuid}`; the audience
  rules are untouched. With the flag unset nothing is mounted and the existing
  `?tenant_id=` documents are byte-identical. See the issuer section of
  [`docs/deployment/README.md`](docs/deployment/README.md) (T21.6).

- **Tenant isolation under path issuers.** Because one key set signs every
  tenant's tokens, two checks were added rather than assumed: a token whose
  `iss` names a different tenant from its `tenant_id` claim is refused, and a
  token presented under `/t/{tenant}` whose tenant is not that one is refused
  with `401` — the same answer a request with no credential gets. A `tenant_id`
  query parameter on a tenant path is `invalid_request`, agreeing or not
  (T21.6).

### Changed

- Re-pin to surrealkv 0.21.4 and record the re-measurement

- Track Package.resolved, as go.sum is tracked for the Go bench

- Record the 2026-09-13/14 quick-task plans and summaries

- Add the 2026-09-13 and 2026-09-14 sweep reports

- Cache client managed_by on the authorize path

- 2026-09-18 sweep — 165 modules, 0 FAILED, with REVIEW evidence

- Follow the Go SDK main onto jwx v3.3.0

- Measure the T21 MCP-authorization surface — discovery and PKCE redemption

- Drop the rkyv suppression the dependency update made stale

- Updated dependencies

- Record the CIMD surface in the matrix, and what it taught

- Extract the DCR card into its own module

- Revalidate the CIMD admin UI plan against main @ 320ef53

- Plan the CIMD admin UI, and the org-settings save that erases it

- Close T-272, T-275 and T-276 in the records

- Pin MCP-06's refusal, and close T-280 in the records

- Decide and plan the four T21.8 findings (#469–#472)

- Bump the migration tripwire to v65, and hold it to v64's standard

- Record the dcr handler's admin surfaces (T21.4)

- Document AXIAM__RATE_LIMIT__DCR_PER_MIN (T21.4)

- Phase 21 executed — status, commits, and what the plan got wrong

- Correct §28.10/§28.11 R-2's count of unrecorded posture rows

- Discharge the I1 conformance condition, and link the filed findings

- Rustfmt the T21.8 harness and the resource guard

- The MCP security review, and nine STRIDE entries for it (T21.8)

- §28 cross-SDK conformance review, contract 1.49 (T21.9 T9d)

- The adversarial half of the T21.8 harness

- The MCP client sequence end to end, in both issuer modes (T21.8)

- Fronting an MCP server with AXIAM, and the b7-mcp-server example

- Client ID metadata documents — operator page, spec, contract (T21.5)

- Add admin UI for dynamic client registration (T21.4b)

- Bring the orchestrator's amendments onto the accumulation branch

- §28 MCP resource-server helpers, contract 1.48 (T21.9)

- Generate the public-client fixture's password (CodeQL)

- Re-derive management-registry.json after the spec regeneration

- Regenerate sdks/openapi.json for the RFC 8414 discovery alias

- MCP plan — definition of done, SDK fan-out (T21.9), kick-off prompt

- AXIAM as an MCP authorization server — phase 21 plan

- Mark the Pi 5 k3s/OpenTofu plan EXECUTED, and close two verification gaps

- The operator guide for AXIAM on a Pi 5 with k3s

- Name the mandatory runtime settings in the base ConfigMap

- K3s + OpenTofu variant of the Raspberry Pi 5 deployment

- Record the beta15 website pass as EXECUTED

- Sweep every stamped page, move DOCS_VERIFIED_RELEASE to beta15

- Announce 1.0.0-beta15, and extend phase 20 (wave 3)

- Bring the Docs pages up to 1.0.0-beta15 (wave 2)

- The Security section at 1.0.0-beta15 — model 2.16.0

- **Token exchange reads `allowed_resources` for its `audience`/`resource`
  target, and the redirect-URI allow-list is deprecated (SEC-089).** A target is
  accepted if it is one of AXIAM's built-in audiences, appears in
  `allowed_resources`, or — for one release — appears in the client's
  `redirect_uris`. The last branch logs a deprecation warning naming the client
  and the target when it is the one that matched; it will be removed in the next
  release. Nothing that worked stops working today. Move exchange targets to
  `allowed_resources` now:
  [`docs/api/token-exchange.md#audience`](docs/api/token-exchange.md#audience)
  (T21.3).

- **The issuer boot check now says what it is about.** A configured
  `AXIAM__AUTH__OAUTH2_ISSUER_URL` must still be a bare root URL, and the
  message says why: the per-tenant issuer path is derived from it as
  `{root}/t/{tenant_id}` and is never configured. Setting
  `AXIAM__AUTH__TENANT_ISSUER_PATHS` without a root issuer is refused at boot
  rather than producing issuers no client can resolve (T21.6).

### Fixed

- Mark the DCR initial access token Sensitive — contract 1.50

- Carry the whole OIDC policy through an organization save

- Reclaim a never-authorized registration in an hour (MCP-05)

- Bound and reclaim CIMD shadow rows (MCP-04)

- Refuse a wildcard trusted-publisher list for CIMD (MCP-03)

- Accept http://[::1] as a redirect URI

- Redirect an authorization error to a loopback client's port (MCP-01)

- Let AXIAM reach the CIMD publisher from its container

- SC2015 on the org-id guard, and drop a dead jq fallback

- Raise the org baseline, and drop the port from a host pattern

- Return run_erasure_pipeline's doc comment to its function

- Reserve the axiam scheme against use as a resource (MCP-02)

- Six stale struct initializers that stopped compiling before T21.5

- Commit the regenerated spec the merge resolution actually produced

- Compare PathItem via JSON in the discovery-alias unit test

- Make the Vault StatefulSet admit under Pod Security `restricted`

- Open the server -> Vault path, both halves

- Give Vault a component label so commonLabels cannot collapse its selector

- **`/oauth2/authorize` throughput regression since T21.4.** The
  external-consent gate read the client row a second time on every
  authorization, only to learn its `managed_by`. That cost about 19% of
  throughput (609/s to 495/s, p95 113 ms to 156 ms). The value can never
  change for a `(tenant, client_id)`, so it is now served from a bounded 60 s
  cache. Missing clients are not cached, and the service still validates the
  client from a fresh read.

- **Saving the organization settings page reset nine OIDC policy fields
  (#477).** The frontend's `SetOrgSettings` carried no OIDC keys, so every save
  from the organization Settings tab omitted `sensitive_scopes_enabled`,
  `default_locale`, `dynamic_registration`, `dcr_allowed_scopes`,
  `dcr_allowed_redirect_hosts`, `external_client_allowed_resources`,
  `dcr_max_clients`, `dcr_unused_client_ttl_days` and the whole `cimd` posture.
  Each is `#[serde(default)]` on the backend and `PUT
  /organizations/{id}/settings` replaces the whole row, so an administrator
  editing a password rule turned dynamic client registration and client ID
  metadata documents off across the organization — and the baseline clamp that
  runs after the write then dropped every tenant's own posture for being more
  permissive than a baseline that had just been reset. Nothing in the response
  said so. The same defect had reached `sensitive_scopes_enabled` and
  `default_locale` since W7 shipped. The organization form now round-trips all
  nine from the GET, with the server's own defaults when the response carries
  no `oidc` block. No API, schema or settings-field change: the write shape was
  short of the contract it already had.

- **`http://[::1]/…` can be registered as a redirect URI (T21.8).** The
  structural validator both registration endpoints share compared the parsed
  host against `::1`, while a URL parser returns an IPv6 literal *with* its
  brackets — so the IPv6 loopback arm was unreachable and the refusal named
  `::1` as allowed in the same message that refused it. Every other loopback
  comparison in AXIAM spells it `[::1]`: the redirect matcher, the dynamic
  registration host allow-list and the CIMD document validator, all tested on
  it. RFC 8252 §7.3 lists the IPv6 loopback beside `127.0.0.1`. This is the one
  change in this group that makes a request that was refused succeed; the
  widening is one host, reachable only from the machine the user is sitting at,
  and a routable IPv6 literal over `http` is still refused.

- **An authorization error is redirected to a desktop client's ephemeral
  loopback port (MCP-01, T21.8, #472).** Six refusal paths in the authorization
  and PAR handlers compared the presented `redirect_uri` with `==` while the
  success path has applied RFC 8252 §7.3's port allowance since T21.2a. The
  effect landed on exactly the clients this phase exists to serve: a client
  that registered `http://127.0.0.1/callback` and listened on the port the
  operating system gave it got its codes redirected and its errors rendered as
  a page nothing was reading. All six now route through
  `any_redirect_uri_matches`, the one comparison the success path uses.
  Ungated — the widening is bounded by what the client registered, and for any
  registration that is not an `http` loopback URI the matcher is string
  equality and the answer is byte-for-byte unchanged. No error is redirected to
  a URI that was not registered, before or after.

### Security

- **The DCR initial access token is now `Sensitive<T>` in every SDK (contract
  1.50).** `oauth2_clients.create_registration_token` returns
  `initial_access_token`, a one-time bearer credential, but T21.4 never added it
  to the management registry's curated secret table. So all eleven SDK
  generators emitted it as a plain string that appeared in debug and `toString`
  output. The registry now marks it, CONTRACT.md §27.5 lists it (fifteen
  operations), and the SDKs pick it up on their 1.50 re-sync. The wire format
  is unchanged. Only the SDK-side type moves, which is source-breaking for a
  caller that reads the field.

- **`cimd.trusted_client_id_domains` no longer accepts `*` (MCP-03, T21.8,
  #469).** Enabling client ID metadata documents with an *empty*
  trusted-publisher list was already refused, because the fetch is triggered by
  an unauthenticated request that names the URL and no second control bounds
  which host a caller may name — AXIAM's SSRF guard bounds addresses, not
  hosts. `["*"]` produced the same posture and was admitted, so the refusal had
  a one-character bypass and the validator's own entry-shape message
  recommended the spelling that produced it. `*` is now refused, and so is a
  wildcard over a whole top-level domain (`*.com`, `*.io`), which is the same
  posture spelled longer. It is a floor rather than a public-suffix check:
  `*.github.io` still passes, because trusting shared hosting is a decision an
  operator may reasonably make and what bounds it is the per-tenant quota, not
  this rule. `*` remains valid in `cimd.trusted_redirect_domains`, whose
  entries are not fetch targets. Enforced at both settings doors. Validation
  runs on write, so a stored `*` keeps working until that settings row is next
  saved — and no released deployment can hold one, because CIMD itself ships in
  this same unreleased version.

- **A registration nobody authorized is reclaimed in an hour, not thirty days
  (MCP-05, T21.8, #471).** In `anonymous` mode `dcr_max_clients` (default 20)
  is a storage bound *and* an availability budget, and one unauthenticated
  stranger could spend all of it in about four minutes at the endpoint's
  five-a-minute rate limit — then hold it for `dcr_unused_client_ttl_days`,
  30 days by default, because one TTL served two situations with nothing in
  common. The 30-day window is sized for a client somebody uses monthly; a
  client registered and never authorized is not that client, and every MCP
  client this phase serves authorizes within seconds of registering because
  registration is the first step of the same flow. The sweeper now measures a
  `managed_by: dcr` row with no `last_authorized_at`, in a tenant whose
  effective mode is `anonymous`, against **one hour** from `created_at`. It
  does not apply in `initial_access_token` or `disabled` mode — there the row
  exists because an administrator minted a handle, and an operator who does
  that on Friday should not find the registration gone on Monday — it does not
  touch a client that has completed a flow, and it is not switched off by
  `dcr_unused_client_ttl_days: 0`, which is a decision about clients somebody
  uses. The hour is a constant, not a tenant setting: making it one needs a new
  `security_settings` column and therefore a schema migration, which is the
  maintainer's call rather than this change's, and the constant's own
  documentation says what promoting it would cost. `docs/admin/dynamic-client-registration.md`
  now also gives the reason to prefer `initial_access_token` that matters most
  — its quota cannot be spent by somebody with no credential. A per-IP share of
  the quota remains the accepted residual.

- **CIMD shadow rows are bounded by a quota and reclaimed by a sweep (MCP-04,
  T21.8, #470).** A `managed_by: cimd` row counted against no ceiling and was
  deleted by nothing, so a tenant whose trusted-publisher list named shared
  hosting grew client rows without limit, one unauthenticated request each.
  Three bounds, and no new setting or migration for any of them.
  `dcr_max_clients` now caps CIMD rows too, **counted separately against the
  same number** so neither mechanism can exhaust the other's allowance, and
  checked *before* the document is fetched — a tenant at its ceiling must not
  be an outbound amplifier either. The refusal is audited as
  `oauth2.client_registration_refused` with `managed_by: cimd` and carries no
  client-supplied string. `dcr_unused_client_ttl_days` now sweeps CIMD rows on
  their own clock and their own `/health/jobs` counter
  (`cimd_unused_clients`): the clock is the last time the document was
  *presented*, which every authorize, token and PAR request moves, so a
  document in daily use is never swept and one nobody has presented for a
  month is — and re-materialises on the next request if it is still published,
  which is what a cache should do. And the in-memory document cache now evicts
  entries past their TTL and their 24-hour stale window on the insert path,
  since a cache that is never evicted is not a cache. Both fields keep their
  `dcr_` names because dynamic registration defined them, on the precedent
  `dcr_allowed_scopes` set. Unreachable with `cimd.enabled` false, which is the
  default.

- **The `axiam` URI scheme is reserved and can no longer be named as a
  `resource` (MCP-02, T21.8).** AXIAM's own token audiences are spelled
  `axiam:user` and `axiam:m2m`, which are well-formed absolute URIs and were
  therefore well-formed RFC 8707 resource indicators. Registering one in
  `allowed_resources` and naming it in `resource` let a grant mint a token
  stamped with AXIAM's own audience — most sharply on `client_credentials`,
  which mints `axiam:m2m` when no resource is named and would have minted
  `axiam:user` when that one was, reaching past the audience boundary
  invariant I3 is built out of instead of being confined by it. Registration
  and every grant now answer `invalid_target` for any `axiam:` value. No
  deployment can have relied on this: `allowed_resources` is new in this
  release, and the refusal is fail-closed.

## [1.0.0-beta15] - 2026-09-15

### Added

- **`conformance/scripts/run-some.sh`** — create one OIDF plan and run only the
  modules you name in it. A whole-plan sweep is the wrong tool while iterating
  on two modules, and the alternative was re-running dozens of authorizations
  for each attempt. `just conformance-up` now also imports
  `conformance/certs/ca.crt` into the suite's JVM truststore and restarts the
  suite, which `suite.env` has claimed it did since W9 and which it did not.

- **A certificate for a key AXIAM never sees.** `POST /api/v1/certificates/sign-csr`
  issues an end-entity certificate from an uploaded PKCS#10 request, so a key
  can be born in an HSM, an offline ceremony or a device's own secure element
  and never cross the wire in either direction (C-1, T-268). The response is a
  `Certificate` and carries no key field, because there is no key to carry.
  Permission `certificates:generate`, the same as generation — a caller allowed
  to mint a certificate under a CA is allowed to mint one for a key they
  already hold, and this path is the less powerful of the two.

  What AXIAM decides rather than the request: possession is proved by the
  request's own signature; the key must be Ed25519 or RSA with a measured
  modulus of at least 4096 bits; a request asking for a `subjectAltName`,
  `keyUsage` or `extendedKeyUsage` is refused by name rather than silently
  stripped, and every other requested extension is discarded. A CSR asking to
  be a CA comes back a leaf. A CSR-signed certificate is byte-for-byte the same
  shape as a generated one, and binds and authenticates over mTLS identically.

  Contract 1.45 adds `certificates.sign_csr` to the §27 management surface,
  taking it from 159 operations to 160. The admin UI's Certificates page gains
  a **Sign a CSR** action that takes the request as a paste or a file upload
  (C-2).

- **A passkey or a security key can be the first factor.** Forced first-login
  enrolment under a tenant that requires MFA offered TOTP only, so a tenant
  whose authenticator policy is built around security keys still had to hand
  every new user a TOTP app to get in (M-3, T-269). `POST
  /api/v1/auth/webauthn/setup/register/start` and `/finish` run the same
  registration ceremony from the same setup token, under the same attestation
  and user-verification policies as the profile page's, and `finish` completes
  the interrupted login exactly as `POST /auth/mfa/setup/confirm` does. The
  setup page now offers the choice. A setup token still adds an account's
  **first** factor and never a second: an account that already has one is
  refused, as it is on the TOTP path.

  Contract 1.45 adds `webauthn_setup_register_start` and
  `webauthn_setup_register_finish` to §24 and §25; the §27 management surface is
  unchanged, since the `webauthn` tag is not part of it.

### Changed

- 2026-09-15 sweep — 165 modules, 0 FAILED, with REVIEW evidence

- The early-refusal pass and the MFA/CSR wave — model 2.16.0

- Bump the minor-patch group across 1 directory with 3 updates

- Bump github/codeql-action/upload-sarif

- Bump the minor-patch group in /frontend with 8 updates

- Rustls 0.23.45 for RUSTSEC-2026-0285

- Contract 1.46 — both forms a spent-request_uri refusal takes

- First-login MFA enrolment residuals, and end-entity certificates from a CSR (#447)

- First-login MFA enrolment residuals and end-entity CSR issuance

- Record the beta14 website pass as EXECUTED

- Sweep every stamped page and move DOCS_VERIFIED_RELEASE to beta14 (waves 3-4)

- Bring the Docs pages up to 1.0.0-beta14 (wave 2)

- Re-derive the Security section at 1.0.0-beta14 (waves 0–1)

- Close T-39 and T-143 — every SDK polls the revocation feed; model 2.14.0

- **A `request_uri` that is already dead is refused before anyone is asked to
  sign in for it.** `/oauth2/authorize` could not read a pushed request while
  answering an anonymous browser — the handle is single-use and is spent later,
  in the handler, once there is a principal to spend it for — so a browser
  presenting a `request_uri` that had already been used, had expired, or had
  been issued to a different client was sent to `/login`, the person typed a
  password, and the request was refused on the way back. The endpoint now reads
  the handle first. It is a **read**: a handle that is merely unfinished still
  reaches the sign-in page, so the same `request_uri` may still be presented
  twice before the first authorization completes, and the single-use decision
  stays exactly where it was.

- **A `request_uri` refusal reaches the relying party when the request named a
  `redirect_uri` that client registered**, as `error=invalid_request_uri` with
  the request's own `state` (RFC 6749 §4.1.2.1, OIDC Core §3.1.2.6) — the code a
  relying party can act on by pushing again and restarting. A request that named
  no registered `redirect_uri` is answered exactly as before: the authorization
  endpoint's own error page for a browser, the same JSON object for anything
  else. A handle issued to a **different** client keeps `invalid_request`, which
  is a different failure and stays distinguishable. Measured against the OpenID
  Foundation suite, this closes
  `fapi2-security-profile-final-par-attempt-reuse-request_uri`,
  `-par-attempt-to-use-expired-request_uri` and
  `-par-attempt-to-use-request_uri-for-different-client` — all three REVIEW
  before, all three PASSED after. Contract 1.46 records it in §26.2 rule 3;
  no SDK changes, because §26.2 rule 2's authorization URL carries no
  `redirect_uri` and so never reaches the redirected form.

- **A missing or unsupported `response_type` is refused before the login hop.**
  RFC 6749 §3.1.1 makes it REQUIRED and AXIAM supports exactly `code`; neither
  fact depends on who is signing in, so the endpoint decides it before building
  the login redirect, and only when no `request_uri` is present — with PAR the
  pushed value is authoritative (RFC 9126 §4). Delivered under the same rule as
  every other refusal: to a `redirect_uri` the client registered, with `state`,
  or in place. `oidcc-response-type-missing` and the four FAPI `state` /
  `nonce` modules moved from REVIEW to PASSED when run individually (T-270).

- Forced first-login MFA enrolment now returns the user to the application
  they were signing in to (M-4). A new user of an enforcing tenant who arrived
  through an OAuth2 client's `/oauth2/authorize` hop finished enrolment in the
  admin UI's dashboard instead of back at the relying party; the login hop's
  `return_to` is now carried through the setup page and resumed, re-validated
  at each hand-off.

- `sdks/CONTRACT.md` moves to **1.45** (C-3), additive throughout: the §27
  management surface's `certificates` namespace documents `sign_csr` and
  states plainly that its response is not `GeneratedCertificate` — a type
  whose key field is mandatory and would always be absent is a type that
  lies about every value it holds; §24 and §25 document the two WebAuthn
  setup-registration operations; and §5.2 rule 4 documents the self-service
  `mfa_enforced` refusal. The Breaking Changes Log records the whole revision
  as non-breaking: no existing operation, field, or error code changes
  meaning, and a client built against 1.44 keeps working unchanged against a
  1.45 server. `docs/pki/README.md` gains a "bring a CSR" walkthrough for
  operators, and the website's PKI and MFA pages reflect the same additions.

- The STRIDE threat model moves to **2.15.0** (C-3), reconciling the counts
  T-267 (M-2), T-268 (C-1) and T-269 (M-3) moved: 269 threats identified, 256
  mitigated and 13 open — the open count is unchanged, since all three land
  Mitigated on arrival. `claude_dev/threat-model-stride.md`'s by-STRIDE,
  by-severity and by-diagram tables are updated to match; the website's
  generated threat-model views are regenerated at publish time from the same
  model rather than carried here.

- The STRIDE threat model moves to **2.16.0**: T-270 (the dead `request_uri`
  refused before the login hop, and what the early read must not do) and T-271
  (the FAPI `state` / `nonce` bound) enter Mitigated, taking it to 271 threats,
  258 mitigated and 13 open; T-163, T-238, T-255 and T-256 gain the clause that
  says what moved; T-262 is corrected to record that the SCIM error type
  answered `500` for a day after R-4; T-127 records RUSTSEC-2026-0285.
  `claude_dev/threat-modeling-and-security.md` gains the 2.15.0 and 2.16.0
  handoff paragraphs and `claude_dev/website-security-beta15-update-plan.md`
  is the website's entry point.

### Fixed

- Pin the rig's ns/db and read the minted datastore credentials

- The harness must not hand a reviewer the wrong evidence

- Refuse a dead request_uri before the login hop, and report it to the client

- Refuse an unusable authorization request before the login hop

- A contended write answers 503 with Retry-After, not 500

- Do not put an exempt config key on the docs site

### Security

- An administrative MFA reset now removes a user's passkeys and security keys,
  not only their TOTP secret (M-1, T-34). The reset previously cleared
  `mfa_enabled` and the secret and left every registered WebAuthn credential in
  place, so the authenticator an administrator reset the account over came back
  as a live second factor at the next login — the forced TOTP setup turned the
  flag on again and the credential count had never been zero. Operators who
  reset an account because a key was lost or suspected compromised should know
  that, before this release, the key still worked.

- A user can no longer take their own account below their tenant's MFA floor
  (M-2, T-267). `POST /users/{own id}/reset-mfa` is refused with `403` and the
  error code `mfa_enforced` where the caller's tenant enforces MFA; an
  administrator resets it for them. `users:admin` is unaffected, and where the
  tenant does not enforce MFA the self-service reset still works — such a user
  was free to run at one factor anyway. Contract §5.2 rule 4 carries the rule
  for SDKs.

- **rustls 0.23.45 for RUSTSEC-2026-0285** (T-127). The advisory — TLS 1.3
  handshake messages accepted across encryption-level boundaries, CVSS 5.3,
  against 0.23.43 — was published on 2026-09-14 and the lock was moved the same
  day with `cargo update --precise`, taking `rustls-webpki`, `aws-lc-rs` and
  `aws-lc-sys` with it; no manifest changed. Verified by re-running the OIDF
  FAPI 2.0 mTLS plan against the rebuilt binary. The `1.0.0-beta14` release
  artefacts carry 0.23.43; this is the first release that does not.

- **A FAPI 2.0 client's `state` and `nonce` are bounded at push** (T-271).
  `POST /oauth2/par` refuses either beyond 256 characters with
  `invalid_request` when the client's profile is `fapi2` — six times what a
  32-byte value needs, and below the 384- and 1000-character probes the OpenID
  Foundation suite requires to be refused, pinned by a `const` block. A
  `standard` client is deliberately not bounded: a cap is a breaking change
  for a client that packs data into `state`, and there the exposure is an
  authenticated client reflecting text into its own registered `redirect_uri`
  under the 16 KiB form-body cap and a 60-second handle.

## [1.0.0-beta14] - 2026-09-13

### Added

- Datastore and broker credentials through the provider (R-5, T-132)

- An optional session-revocation feed (R-6, T-39/T-143) — contract 1.44

- An mTLS alias is used verbatim, and the vectors SDKs pin (R-8, T-266) — contract 1.43

- Bound what the audit log collects, not just how long it keeps it (R-7, T-110)

- A contended write answers 503 with Retry-After (R-4, T-262)

- Say so when the default tenant is not a UUID (R-3, T-244)

- The §5.5 claims request survives a refresh (R-2, T-241)

### Changed

- Fill the §10.4.1 and §21.10 rows for csharp, php and swift

- Record csharp, php and swift as not reached, and why

- Record the kotlin SDK PR in §13.1

- Record kotlin in §10.4.1 and §21.10

- Record the cplusplus SDK PR in §13.1

- Record cplusplus in §10.4.1 and §21.10

- Record the c SDK PR in §13.1

- Record c in §10.4.1 and §21.10

- Record the java SDK PR in §13.1

- Record java in §10.4.1 and §21.10

- Record the go SDK PR in §13.1

- Record go in §10.4.1 and §21.10

- Record the python SDK PR in §13.1

- Record python in §10.4.1 and §21.10

- Record rust and typescript in §10.4.1 and §21.10

- The plan for the 2026-09-12 residual pass (R-1…R-8)

- Close T-254 — the grace window is a fapi2 behaviour, and every replay is marked

- Record the beta12…beta13 wave — T-237…T-266, model 2.12.0

### Fixed

- Mint the two redaction fixtures instead of writing them down

- Vector C tests for a downgrade, not for `https` (R-8, T-266)

- Clause 4 forbids appending and stripping, not displacing (R-8, T-266)

- One declared personal-data inventory, and a gate on the schema (R-1, T-261)

- Confine the refresh-rotation grace to fapi2, and mark every replay (T-254)

### Security

- **Datastore and broker credentials come from the secret provider** (T-132)

  `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL` were read
  before any secret provider existed, so a deployment that kept every key in
  Vault still had its datastore password in the pod spec — which is the exact
  thing T-132 was closed on, one secret class short.

  They are now three more entries on the provider — `db_username`,
  `db_password`, `amqp_url` — fetched in the same round trip as the other
  eleven. **The Vault token, or the `file` provider's mount, is now the only
  credential a container spec has to carry.**

  The environment variables stay, permanently. `env` is a supported provider
  kind, not a legacy path. What changed is that a deployment configuring a
  *different* provider, and still supplying a value through the environment,
  now gets one `WARN` at boot naming the variable — the one case where an
  operator believes something untrue.

  `just vault-seed` carries the three forward and never invents them: a
  datastore password has to match what SurrealDB was configured with, and an
  invented one gives a Vault that looks configured and a server that cannot
  connect. A value already in Vault always wins over one in your shell, so
  re-running the seeder after a rotation cannot undo it. The Vault policy needs
  no change — it grants read on the path, and the new fields are in it.

  `DbConfig` and `AmqpConfig` no longer derive `Debug`. The broker URL carries
  its password inline by the AMQP URI's own design; it now renders as scheme,
  host and path with the userinfo removed, and a value that does not parse as a
  URL is not echoed at all.

- **A refreshing client keeps the claims it asked for** (T-241)

  A client that names claims with the OIDC Core §5.5 `claims` parameter used to
  receive them on its first access token and not on its second. The resolved
  list rode the authorization code; the refresh grant minted a token without
  it, so access to consented claims ended fifteen minutes after the consent was
  given and the only recovery was a whole new authorization — which the end
  user experiences as the consent not having worked.

  The list now rides the refresh token too (schema v61, additive, no backfill),
  and rotation copies it onto each successor exactly as it copies the session.
  A refreshed access token asserts the same `axiam_requested_claims` the
  code-exchanged one did.

  This carries a request, not a release decision. The filter that decides which
  claims may ever be named — `claims_request::RELEASABLE`, which no request can
  use to reach `phone_number`, `phone_number_verified` or `address` — still runs
  at the authorization endpoint and nowhere else, and every consent gate is
  re-asked at each UserInfo call as before. A refresh token issued before v61
  names no claims and mints exactly the token it minted before.

- **A personal-data column can no longer be added to `user` without being
  classified** (T-261)

  Nothing an operator or a client observes changes. Erasure erases exactly what
  it erased, and an Art. 15 export shows exactly what it showed.

  What changes is what happens to the *next* column. Three code paths decided
  what a `user` column means by writing its name out by hand — the Art. 17
  erasure statement, the administrator's tombstone, and the export's `profile`
  section — so a column added to the schema and to none of them survived
  erasure and never reached an export. That is how `phone_number` and `address`
  were nearly stranded, and the fix at the time was to name them in all three
  and write a warning for whoever came next.

  There is now one declaration instead of three lists
  (`axiam_core::personal_data::USER_COLUMNS`), both erasure statements render
  their shared clauses from it, and a test introspects the live `user` schema
  after migrations and fails on any column the declaration does not classify —
  naming the column, and saying what a classification has to answer. The
  comparison runs the other way too: a classification for a column that no
  longer exists reads as coverage and is not.

- **The refresh-rotation grace window is a FAPI 2.0 behaviour again** (T-254)

  A client on the `standard` profile that presents a refresh token it has
  already rotated is answered `400 invalid_grant`, "refresh token already
  consumed". Since 1.0.0-beta13 it was answered `200` for sixty seconds, and
  rotated again.

  FAPI 2.0 Security Profile §5.3.2.1-9 requires an authorization server that
  rotates refresh tokens to keep accepting the previous one for a short period
  — it is the only recovery a client has from a rotation response lost in
  transit — and 1.0.0-beta13 implemented it for every client. But the profile
  that requires the window also binds every token to a key the client must
  hold, so a replay inside it needs the client's private key as well; on
  `standard` the refresh token *is* the credential, and the same sixty seconds
  was a replay window the server could not tell from an honest retry. The
  window now applies only to a client registered `profile: fapi2`, decided by
  the registration and never by the request. `fapi2` clients see no change:
  the previous token still stays redeemable for sixty seconds after rotation.

  **What to do.** Nothing, unless a `standard` client of yours was relying on
  the window — in which case it was relying on behaviour that existed for three
  days. A client that needs the recovery should be registered `profile: fapi2`,
  which brings the sender-constraining that makes the window affordable.

- **A refresh token presented after rotation is now recorded** (T-254)

  Whether it is served under the FAPI grace or refused, presenting an
  already-rotated refresh token leaves two marks. An audit entry under a new
  action, `oauth2.refresh_token_replayed`, naming the client, its profile, the
  session and a `disposition` of `accepted_under_fapi_grace` or `refused` — and
  never the token or its digest. And a pair of counters on the session the
  token belongs to, readable through a new
  `GET /api/v1/users/{user_id}/sessions`, which the admin UI surfaces as a
  **Sessions** action on each row of *Users*: an amber "FAPI grace retry" badge
  or a red "Replay refused" one.

  A `refused` is worth alerting on — nothing a conformant client does produces
  one. A `fapi_grace_retry` on a `fapi2` client is the mechanism working, and a
  rate to watch rather than a page.

  Schema **v60** adds four optional columns and backfills nothing, so a rolled
  back binary reads a migrated database exactly as it read the unmigrated one.
  A credential revoked at logout is not recorded as a replay: only rotation
  stamps the column the two are told apart by.

## [1.0.0-beta13] - 2026-09-12

### Changed

- **Contract 1.43 — an mTLS alias is used verbatim, and the vectors SDKs pin
  are published** (T-266)

  Nothing an operator observes changes; the server publishes exactly what it
  published. This is the SDK half of a rule that has been normative since
  contract 1.40 and was implemented by nobody.

  §21.3 rule 2 gains the clause that was implicit in it: an SDK preserves an
  alias's query component rather than appending to it. AXIAM's aliases carry
  the tenant that way, so an SDK that appends its own `?tenant_id=` produces a
  duplicate the server cannot resolve to one tenant, and one that rebuilds the
  URL from host and path drops whatever else the deployment put there.
  Displacing the tenant with the one the caller authenticated against is
  correct and is explicitly not what the clause forbids — the multi-tenant
  document names no tenant and the client supplies its own. Either way the
  failure shows up only on a two-listener deployment, which is the deployment
  the rule exists for.

  §21.3.1 publishes the three documents every SDK pins — the member present,
  absent, and malformed — inside `CONTRACT.md` itself rather than as a fourth
  vendored artifact, so eleven repositories assert the same bytes. A malformed
  alias must be **refused**, not fallen back from: quietly presenting a
  certificate to the front-channel host authenticates nothing while appearing
  to work. "Malformed" means not an absolute URL, or a scheme weaker than the
  top-level endpoint the alias replaces — comparing like with like, since an
  alias substitutes for exactly one endpoint. Neither "must be `https`" nor
  "weaker than the issuer" survives contact with the topologies AXIAM ships.

  §21.10 records, per SDK, whether it decodes the member and whether it prefers
  the alias — in the style §21.9 already uses for DPoP, where an unrecorded row
  is not a supported answer.

- **A contended write answers `503` with `Retry-After: 1`, not `500`** (T-262)

  A write that loses an optimistic-concurrency race in the datastore, and
  stays lost after every retry the server spends on it, used to reach the
  client as `500 internal_error`. That is the wrong instruction: the request
  was fine, it lost a race, and the correct advice is to come back in a
  moment. An IdP driving SCIM provisioning — Okta, Entra — reads a `500` as a
  failed sync and re-sends the whole record.

  It is now `503` with the slug `write_contention` and a `Retry-After: 1`
  header; over gRPC it is `UNAVAILABLE` rather than `INTERNAL`. `409` was the
  other candidate and is deliberately not used: in SCIM (RFC 7644 §3.12) it
  means your request conflicts with the resource's state, which a caller
  responds to by changing the request — and that cannot help here.

  Uniqueness violations and state preconditions keep their `409` and carry no
  `Retry-After`. The new answer carries no message of its own beyond a fixed
  sentence, so the datastore's own words stay in the server log where they
  were.

  AXIAM's SDKs need no change: their retry policy (CONTRACT §16) already
  treats `5xx` as transient on a side-effect-free operation and already
  honours `Retry-After` as a floor. Note that a contended `PATCH` is a
  mutation, so no SDK retries it automatically — that decision stays with the
  caller.

### Added

- **An optional session-revocation feed** (T-39, T-143)

  `AXIAM__AUTH__REVOCATION_FEED_ENABLED`, default `false`. With it off nothing
  changes at all: the route is not mounted, no row is written, and the
  deployment is byte-identical to one built before the feed existed.

  With it on, `GET /oauth2/revocations` publishes the base64url SHA-256 of each
  session id revoked within the last access-token lifetime. An SDK route guard
  that polls it (contract §10.4, opt-in on that side too) rejects a revoked
  session within one poll interval instead of within one token lifetime — for
  one cacheable fetch per interval, rather than the per-request round trip
  gRPC introspection costs.

  The document carries hashes and nothing else: never a session id, a subject,
  a tenant or a timestamp. It is bounded by your revocation rate over fifteen
  minutes rather than by history, and filtered on read as well as swept, so a
  sweep that falls behind makes the table large and never the document wrong.

  It is not a control. A guard that cannot fetch the feed behaves exactly as it
  does without it; the feed can only turn an accept into a reject, and local
  verification still decides.

- **`AXIAM__AUDIT__MINIMISE` — bound what the audit log collects, not just
  how long it keeps it** (T-110)

  The audit log is append-only, so what reaches it cannot be erased, only aged
  out. `AXIAM__AUDIT_RETENTION_DAYS` has bounded the retention side since
  1.0.0-beta12. Collection was not configurable at all, so a deployment whose
  lawful basis does not support holding a full client address for two years had
  nothing to turn off.

  With this on, a client address is truncated to its `/24` (IPv4) or `/48`
  (IPv6) prefix and a user-agent string is reduced to a coarse family, both
  immediately before the append. An address that does not parse is dropped
  rather than written through: a value that cannot be parsed cannot be shown to
  have been minimised.

  It does not touch the structured metadata AXIAM's own producers write — the
  client and disposition on a refresh-token replay, the names of released
  claims, a federated subject. Those are accountability evidence other controls
  depend on, and none of it is request metadata.

  Deployment-wide and deliberately not per tenant: audit is a control the
  deployment relies on including against a tenant administrator, and a
  per-tenant switch would let a tenant weaken the evidence used to investigate
  it. Default `false`, and **both states are logged at startup** — an operator
  opening an incident needs to know, before reading rows, whether the addresses
  in them are whole.

  Erasure and the Art. 15 export are unaffected: the erasure scrub clears the
  address outright either way, and the export's audit section never carried it.

- **A default tenant that is not a UUID is reported at startup** (T-244)

  `AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID` is ignored when it does not parse,
  which stays: the value is read while building a public, unauthenticated
  document, and a fat-fingered UUID must not `500` for every relying party. But
  the deployment was never told, so an operator who set it concluded the
  setting does not work.

  There is now one `WARN` at boot naming the variable and saying what will
  happen — the document served is the one served with the variable unset, and
  no endpoint URL will carry a tenant. It describes the value's shape (its
  length, and whether its characters could belong to a UUID) and never the
  value. Nothing is logged on the request path, and the discovery document is
  unchanged in every configuration.

- Hold the full profile claim set, and honour the claims parameter (§5.1, §5.5)

- Answer a person at the authorization endpoint in prose, not JSON

- Bind the authorization code to a DPoP key (RFC 9449 §10)

- Complete the sign-in hops in a real browser, not HtmlUnit

- Serve the SPA on the issuer origin so an authorization can finish

- Basic OP harness, and the first run the harness has ever had (W9)

- Accept client_secret_basic client authentication (W8, G9)

- W7 — the address and phone sensitive scopes (X7 G8)

- W6 — POST /oauth2/userinfo, and the G11 decision

- W5 — the cosmetic parameters, and a real i18n layer

- W4 — the honour lane for the security-bearing parameters

- W3 — the browser login hop and the OP session cookie

- W2 — session authentication evidence, emitted for nobody

- W1 — OIDC authn-request parameter gates, honouring nothing

- Publish RFC 8705 §5 mtls_endpoint_aliases in discovery

- Mirror the beta11 security model and prose

- **The OpenID Connect `address` and `phone` scopes, behind four gates** (X7 G8)

  OIDC Core §5.4 defines two scopes that release a postal address and a
  telephone number. AXIAM holds neither for any purpose of its own — nothing
  authenticates against them, nothing is sent to them, nothing is keyed by
  them — so they are stored to be released to a relying party the end user has
  agreed to, and to nothing else.

  Four things must all be true before either claim reaches a relying party, and
  a different party closes each: the **organization** enabled
  `sensitive_scopes_enabled` (off by default, and the only *disable*-only
  control in the settings model — a tenant may refuse a release its organization
  allows and may never authorise one it forbade); the **operator** registered
  the scope on the client; the **end user** consented, per client and per exact
  scope set; and the client is not on the `fapi2` profile, which collects no
  consent record.

  All four are re-asked **at every UserInfo call**, not once at authorization.
  An access token lives fifteen minutes and the refresh behind it thirty days,
  so a decision taken at issuance would outlive the facts it rested on — which
  is what makes withdrawal effective on the relying party's *next* request with
  the token it already holds, rather than on its next token.

  Claims are returned from **UserInfo only**, never in the ID token: an ID token
  is a long-lived artefact relying parties log and cache. A release is audited
  by claim **name** and never by value, because the audit log is append-only and
  is itself exported to subjects under Art. 15.

  **New self-service surface** (`GET /api/v1/account/consents`,
  `POST`/`DELETE /api/v1/account/consents/oidc-scopes`) and a consent screen in
  all five shipped languages. Withdrawal is one call, no confirmation step, no
  grace period — Art. 7(3) asks for it to be as easy as giving.

  `phoneNumbers` and `addresses` were silently dropped by SCIM and now map onto
  the same columns on create, replace and patch. Provisioning them is not
  authorising them: what a relying party receives is decided four gates later.

  The discovery document advertises the two scopes and the three claims only for
  a tenant that has them, through a new optional `tenant_id` — a caller that
  omits it receives exactly the document it received before, and an unknown
  tenant is answered identically rather than `404`, so discovery is not a
  tenant-enumeration oracle.

  **Nothing registered before this release changes behaviour**, and structurally
  rather than carefully: the two scopes were unregistrable, so no existing
  client carries them and no authorization request could name them.

- Publish RFC 8705 §5 `mtls_endpoint_aliases` in the discovery document

  AXIAM implemented both halves of RFC 8705 — §2 mutual-TLS client
  authentication and §3 certificate-bound access tokens — but published no §5
  metadata, so a deployment that terminates mTLS on a separate host had no way
  to tell clients where that host was. Client configuration had to be passed out
  of band, which is the problem discovery exists to solve.

  Setting `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL` now adds an `mtls_endpoint_aliases`
  object naming the six endpoints where reaching the server over mTLS is
  meaningful: `token`, `userinfo`, `revocation`, `introspection`,
  `device_authorization` and `pushed_authorization_request`. Each is the
  top-level endpoint of the same name re-based on the mTLS host — both are
  derived from one path, so they cannot drift apart.

  `authorization_endpoint`, `end_session_endpoint` and `jwks_uri` are
  deliberately not aliased: the first two are front-channel, where the server
  authenticates the user rather than the client and a browser prompted for a
  client certificate raises a chooser dialog most users cannot answer, and the
  third is public key material that gains nothing from a handshake. The `issuer`
  does not move either — it is an identifier, and OIDC Core §2 requires it to
  match every token's `iss` exactly.

  **Absent by default, and absence is correct.** A present member instructs a
  conforming client to switch hosts, so a single-listener deployment must emit
  none — including one running `client_auth = optional`, where the conventional
  endpoints already serve certificate and non-certificate clients alike. The
  field is omitted rather than serialised as `null`.

  A configured-but-unparseable value fails the discovery request with `500`
  rather than quietly dropping the aliases. Dropping them would route mTLS
  clients to the conventional endpoints — the one outcome the setting exists to
  prevent — and would be indistinguishable, from the client's side, from a
  deployment that has no mTLS host at all.

  SDK contract 1.40 adds §21.3 rule 2, normative for the §21 client role only:
  an SDK making a call over mTLS must prefer an alias over the top-level entry.
  The change is additive and server-side — every existing SDK keeps working
  unchanged against every existing deployment, because no deployment publishes
  the member until an operator configures it.

### Changed

- Stop an_unreachable_vault_is_an_error racing the ports it frees

- Fix four gates this branch broke, and drop two directories it added by accident

- Guard the PATCH no-op list, and test primary_email's two siblings

- Assert what the strict-revocation layer does, not just what it reads

- Cover the reactor health the detail view reports

- Cover the two PATCH paths the op matrix never reached

- Walk the mTLS trust chain, including the cases only data can create

- Assert the invariants the doc comments already claimed

- The 2026-09-11 re-run — zero FAILED across all four plans

- Lift coverage to 96.6%, and fix what writing the tests found

- Un-pend the two scenarios their first runs closed

- Report the SDK actually measured, and measure /oauth2/authorize

- Move four assertions onto the behaviour this branch chose

- Document AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID

- Scope the Trivy filesystem scan to what AXIAM ships

- Re-export the OpenAPI spec for the §5.1 profile claim set

- The run in which every plan reached zero failures

- Where both lanes stand, and the one feature the DPoP lane still needs

- Bump google.golang.org/grpc

- Brief for accepting RFC 8705 §2.2 self-signed client certificates

- The first run in which every module reached an assertion

- Widen the I1 rate-limit band to ±25% to stop CI flakes

- Register /consent in the nav-reach matrix

- Bump @vitest/coverage-v8 to 5.0.0 alongside vitest

- Bump vitest to 5.0.0 alongside @vitest/coverage-v8

- W7 — conformance rows 104–129, GDPR §3.1, and the plan amendment

- W7 — T8.1–T8.6, M8, M10, and the tenant switch at registration

- Bump @vitest/coverage-v8 in /frontend

- Bump vitest from 4.1.11 to 5.0.0 in /frontend

- Bump the minor-patch group with 3 updates

- Bump orhun/git-cliff-action from 4.8.0 to 4.9.0

- Bump @simplewebauthn/browser in /frontend

- Bump the minor-patch group in /frontend with 7 updates

- Record maintainer decisions on the two Basic OP escalations

- OpenID Connect Basic OP gap-closure plan coexisting with FAPI 2.0

- Carry the three remediation details the plan's revision names

- Lock every test that moves the XFF discard counter

- Re-mirror against the post-remediation sources

- Record the beta11 website pass as executed

- Re-read the stamped pages against beta11 and stamp them

- Date the beta post's addendum and extend phase 20

- Carry the beta08…beta11 changes into the Docs pages

### Fixed

- Refuse a Vault CA bundle that parses to no certificates

- Redact a secret whose key carries a prefix

- Retry contended writes instead of reporting them as migration failures

- The DN-mismatch example is prose, not a doctest

- Carry the §5.5 claims request in the batch-authz fixture

- The other three authorization refusals a browser can reach

- A fapi2 client may send `claims`, now that AXIAM honours it

- Make a DPoP proof single-use at the resource endpoints (RFC 9449 §11.1)

- Error_description is NQSCHAR, not prose (RFC 6749 §5.2)

- Compare a DPoP proof's htu in canonical form (RFC 9449 §4.3)

- Five harness gaps, and the evidence the suite was waiting for

- Eight defects the OIDF conformance suite found, one of them a hole

- A self_signed_tls_client_auth client could never open a connection

- Six harness gaps, none of them AXIAM

- Four conformance defects, each one gating a lane

- Private_key_jwt was implemented and never wired to anything

- A subject DN registered as documented could never authenticate

- The FAPI plans asked for the openid scope on a plain-OAuth variant

- Single-quote values written into suite.local.env

- One browser context per test, not per authorization

- Register the Basic OP clients on the honour lane

- Carry the session in `sid` so an OAuth2 access token works at UserInfo

- The driver was polling a long-dead plan

- Drive only a test that is still WAITING

- The driver matches the suite by host, not by base URL

- Deliver an authorization error by redirect when the redirect_uri is registered

- Publish the tenant in the endpoint URLs discovery advertises

- Correct the browser block's match, and discover the tenant instead of trusting a constant

- Advertise the two RFC 8414 members the first conformance run found missing

- The three causes behind W7's five red checks

- The OP session cookie is Secure unconditionally

- Never format a Set-Cookie header carrying a credential

- Box the authorize refusal so the Result's Err stays small

- Don't debug-format a LoginResult into a panic message

- Drop the STRICT_REVOCATION exemption now that it is documented

- **A new personal-data column on `user` was covered by neither erasure path nor
  the Art. 15 export**

  Both erasure statements — the Art. 17 pipeline's `anonymize_user` and the
  administrator's tombstone behind `DELETE /api/v1/users/{id}` — and the export
  job's `profile` section write **explicit column lists**. A column none of them
  names survives erasure and never appears in an export.

  This was latent rather than live: the columns it would have stranded
  (`phone_number`, `address`) are added by this same release, and adding them
  under the assumption that user-row fields are erased for free would have left
  an erased subject holding a telephone number and a postal address
  indefinitely, with the account hidden from the UI — which the tombstone's own
  documentation calls "retention with the UI hidden, not erasure". All three
  paths now name the columns, and the tests erase a subject who has both and
  read the row back rather than inspecting the SQL, so a fourth erasure path
  cannot pass by sharing a statement.

  Recorded in `docs/compliance/gdpr-compliance.md` §1 and §2 as a warning to
  whoever adds the next such column.

## [1.0.0-beta12] - 2026-09-06

### Added

- Four small hardenings the beta11 threat-model review found

- Apply the deployment-origin rule to every SSO start path

- Terminate TLS in the listener — reloadable leaf, TLS 1.3 only

- A `TRUSTED_HOPS` misconfiguration is now visible instead of silent

  Both rate-limit key extractors discard `X-Forwarded-For` entirely when
  `trusted_hops` is greater than or equal to the hops present, and key on the
  connection peer instead. That fallback is correct and unchanged — it is what
  stops a client rotating a single-hop header to mint a fresh bucket per request
  (SECHRD-03). What was wrong is that it happened without a word: with
  `trusted_hops` one too high, every client keys on the proxy's address, the
  whole deployment shares one bucket, and the symptom is "the rate limit is
  mysteriously strict" — which an operator fixes by raising the limit.

  The first discard now logs one `WARN` naming the hop count seen, the
  `trusted_hops` in force and the rule (`proxies − 1`), and every discard
  increments `axiam_rate_limit_xff_discarded_total{protocol="rest"|"grpc"}`. A
  non-zero counter is not automatically a fault; a counter that tracks total
  request volume is. The boot log also states the value and the rule together,
  next to the rate-limit posture line, so the number can be checked against a
  topology before any traffic arrives.

  A request with **no** header is not counted: a client with no proxy in front
  of it is not a misconfiguration, and counting it would bury the signal.

  Narrows T-212 and T-233. `claude_dev/remediation-plan-2026-09-04.md` R-4.

- `just vault-status` reports the Vault's seal type

  AXIAM cannot configure auto-unseal — every Vault OSS seal type needs a cloud
  KMS or a second Vault elsewhere, and `pkcs11` is Enterprise-only — but it can
  make the absence of one **checkable**, the way `just vault-status` already
  makes the token's scope checkable. The report gains a **Seal** section from
  the unauthenticated `sys/seal-status`: the type, `OK` for any auto-unseal
  type, and for `shamir` a clearly worded "no auto-unseal; every restart needs
  `t` of `n` key shares, not production" quoting the quorum from the response.

  A Vault that is sealed *right now* gets its own line, because that is a state
  somebody is about to fix rather than a statement about the configured seal. A
  request that fails reports `unknown`, never `OK`. `--strict` now fails on an
  unconfirmed auto-unseal as well as on an over-scoped token; `just
  vault-status` still does not pass it, so the dev stack's root token on a
  Shamir Vault — both deliberate — does not turn every local run red.

  T-216 stays **open**: this is a check, not a seal.
  `claude_dev/remediation-plan-2026-09-04.md` R-7.

- `/health/jobs` is in the OpenAPI document

  It has carried a `#[utoipa::path]` annotation and a route since T-129 and was
  listed in `paths(…)` by nothing, so it existed in the server and in no
  generated document — the same class of omission contract 1.36 recorded for
  `/auth/me`, `/auth/password/change` and `/admin/bootstrap`. It is the endpoint
  an operator alerts on to learn that a GDPR-erasure or certificate-expiry sweep
  has stopped running.

  It is documented but deliberately **not** §27 client surface: unlike `/health`
  and `/ready`, which answer a fixed one-word contract, this returns a variable
  inventory of a deployment's background jobs, and none of the three is routed
  at the edge. The §27 operation count is unchanged, so **no SDK surface
  regenerates**; the eleven SDKs re-vendor `openapi.json` at the next release as
  they always do.

  `claude_dev/remediation-plan-2026-09-04.md` R-6.

### Changed

- Reconcile the documents after the remediation pass — 220 / 16

- Cover the pre-existing H2 loader and empty-verifier gaps

- A later reload failure must not mask the first

- Serialize the R-4 counter tests

- Prove the renewal on the wire, and reach both handshake bounds

- Remediation plan for the residuals the beta11 threat-model wave left open

- Plan the website's beta11 security and docs catch-up pass

- Record the beta08…beta11 wave — T-212…T-236, model 2.11.0

- The gRPC listener terminates TLS itself: hot-reloadable certificate, TLS 1.3 only

  Until now `start_grpc_server` read `AXIAM__GRPC_TLS_CERT_PATH` /
  `AXIAM__GRPC_TLS_KEY_PATH` once at boot and handed the PEM to tonic's
  `ServerTlsConfig`, which accepts neither a `rustls::ServerConfig` nor a
  certificate resolver. Two consequences followed from that one API limit: the
  leaf was fixed for the process's life, so an ACME renewal at day 60 reached
  the gRPC listener only through a restart and a 90-day certificate expired in
  place without one — while the REST listener beside it kept working, which made
  the failure present as a gRPC bug — and the protocol version stayed at the
  crate default, leaving TLS 1.2 negotiable where REST has been 1.3-only since
  F-04.

  The listener now accepts the TCP connection, completes the handshake with
  `tokio-rustls`, and hands tonic an already-encrypted stream. The rustls
  configuration is built by the composition root over the **same**
  `ReloadableCertResolver` the REST listener serves from whenever both are
  pointed at the same certificate and key — the documented topology — so one
  `SIGHUP`, or one hourly poll, now renews both. A deployment that really does
  point them at different files gets a second registered leaf, reloaded on the
  same triggers.

  **Nothing to change in a deployment.** The environment variables keep their
  flat names and their panic-on-unreadable behaviour, and the `INFO`/`WARN`
  lines an operator greps for are unchanged. The one step that becomes
  unnecessary is the certbot deploy hook's container restart, documented for
  gRPC-over-TLS deployments in the Raspberry Pi runbook §14.5: it is now
  redundant rather than wrong, and removing it saves ~15 seconds of downtime
  every 60 days. A gRPC client that could only speak TLS 1.2 would now be
  refused; none is known, and the mesh clients on this path negotiate 1.3.

  Terminating the handshake ourselves adds one denial-of-service surface — a
  client that opens TCP and never speaks — bounded by 512 concurrent handshakes
  taken with a non-blocking permit (so the accept loop is never starved) and a
  10-second handshake timeout.

  Closes T-234. Narrows T-233 (the TLS-version row is gone) and completes
  T-214's gRPC clause. `claude_dev/remediation-plan-2026-09-04.md` R-1.

- The deployment-origin rule now guards every federated sign-in start, not two of four

  `validate_redirect_uri` accepts any absolute `https://` URL, and until now that
  was the only server-side rule on the OIDC and plain-OAuth2 federation start
  paths. The argument for leaving it there was that the identity provider is
  handed the same `redirect_uri` and compares it against its registered set. It
  does — but that backstop is only as strict as each provider's registration
  hygiene, and several providers accept wildcard or prefix registrations. It is
  also a control AXIAM does not own and cannot inspect. The rule the server
  *does* own — `require_deployment_spa_origin`, added at beta08 for the SAML and
  Apple flows, where the provider never sees the SPA URI at all — is now applied
  uniformly to all four start operations and at the session mint. The provider's
  own check remains, as a second and independent layer.

  **This can break one class of deployment.** If your SPA is served from an
  origin other than your issuer's *and* you sign in through OIDC or plain-OAuth2
  providers, those flows now answer `400` until you set
  `AXIAM__AUTH__SSO_SPA_ORIGINS` to the SPA's origin. That is the same
  requirement the SAML and Apple flows have imposed since beta08, the `400` names
  the variable, and the shipped same-origin topology needs nothing. Origins are
  compared as scheme + host + port, so a different port on the same host is a
  different origin and must be listed.

  The `TODO(T19.14)` that proposed a per-`FederationConfig` registered-redirect
  allowlist is retired rather than carried over: the deployment-origin rule
  already answers where a code may go, and a second list to keep in sync is a
  second place to get wrong.

  `sdks/CONTRACT.md` §12.1 rule 12a widened accordingly (contract 1.39) —
  additive and restrictive server-side only, exactly as 12a itself was. **No SDK
  code changes**: an SDK that passes the deployment's own callback URL is
  unaffected.

  Narrows T-219. `claude_dev/remediation-plan-2026-09-04.md` R-3.

- `ReactorAdminService` is rate-limited as administrative traffic, not as authz

  `GrpcMethodFamily::classify` maps unrecognised gRPC paths into the
  `AuthzCheck` family, so that adding a service without updating the classifier
  fails safe (throttled) rather than open. Correct as a default; wrong as an
  outcome for a service that *is* known. `ReactorAdminService` — reactor CRUD
  and `ListReactorEvents` — was being sized like the hot path at 100/s per IP,
  and **raised** by the `gateway` and `mesh` profiles, which exist to move mesh
  authorization capacity.

  It now maps to `Admin`, whose ceiling is the absolute
  `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` (10/s) that no profile raises. That is
  stricter than its CPU profile demands — it carries no Argon2 cost — and
  generous for reactor administration; an administrative surface that scales
  with authorization throughput is the thing being fixed. Pin the knob, or open
  a case with a benchmark, if `ListReactorEvents` needs more. The catch-all arm
  is unchanged.

  **Operators administering reactors over gRPC at more than 10 requests per
  second per IP will now be throttled** and should pin
  `AXIAM__GRPC__GRPC_ADMIN_PER_SEC`. The REST admin surface is unaffected.

  Closes the follow-up T-233 names. `claude_dev/remediation-plan-2026-09-04.md` R-5.

### Fixed

- Recover the real tenant slug on re-seed, and refuse expired certs

## [1.0.0-beta11] - 2026-09-04

### Changed

- Publish gRPC through the edge, and pin the release

- The Vault seeder's tests now run in CI

  `scripts/test_vault_seed_payload.py` guarded "a password reset for every user
  in every tenant" and ran nowhere. It is now part of the Architecture
  Invariants job, alongside a new `scripts/test_vault_seed_shell.py` that drives
  the real script against a Vault answering `500`, `503`, `403` and `404`, and
  asserts on what was written rather than on an exit code.

### Fixed

- Survive npm-registry outages and drop stale advisory suppressions

- Regenerate each SDK's §27 surface when the spec is re-vendored

- Stop `just prod-up` from rotating every Vault secret

- `just prod-up` could rotate every Vault secret on a running stack

  The seeder's one invariant — a secret already present is never regenerated —
  was enforced by a pure function that has always been correct, behind a shell
  line that was not: `curl --fail ... || echo '{}'` turned *every* failed read
  into "the Vault is empty". Vault with Raft storage returns from `sys/unseal`
  while the node is still a standby contending for leadership, and `prod-up`
  seeded immediately after unsealing — so on a restart-driven run the read could
  be refused, a full set of new keys minted, and the write land moments later
  over the live ones. It reported `→ Seeded` and exited 0. From then on every
  login answered `500` with

      Cryptography error: AES-GCM decrypt: aead::Error

  because `opaque_setup_key` no longer opened the OPAQUE records the datastore
  held. A revoked or write-only token produced the same outcome deterministically.

  `scripts/vault-seed.sh` now waits for an **active** node (not merely a
  listening or unsealed one), passes the read's HTTP status to the payload
  builder so that only `200` or `404` may be read as a statement about the
  contents, and pins the write with KV v2's `cas` to the version it read.
  Anything else stops the seeder with nothing written. `just prod-up` waits for
  `sys/health` to answer `200` after unsealing, before it seeds.

  A replaced key is usually recoverable: KV v2 keeps ten versions, and
  `docs/deployment/vault.md` §8.1 has the `vault kv patch` restore, which costs
  no password resets.

- `scripts/mass-tag.sh` now regenerates each SDK's CONTRACT §27 management
  surface after re-vendoring the spec into it, instead of copying the artifacts
  and leaving the code derived from them behind. A release that carries schema
  changes — as v1.0.0-beta09 did, with the WebAuthn user-verification policy —
  previously tagged every SDK with a surface its own `§27 management surface
  drift-check` rejects. Only the Swift, C and C++ SDKs surfaced it, because
  they are the only three whose drift-check runs on a tag push; the other eight
  gate that job to `pull_request` and published a stale surface.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Grant the server's Vault token the CA-key writes it needs (#412)

- Bump qs

- `just vault-status` reports missing capabilities, not only excess ones

  It probed two paths and called anything beyond `read` over-scoped, so a token
  that could not write a CA signing key reported `ok`. It now probes the CA-key
  paths too, knows what each path is supposed to grant, and prints `MISSING`
  with the capabilities a token lacks.

- A refused Vault call names the policy rule it needs

  A `403` from CA key custody now prints the missing stanza as HCL, addressed to
  the mount and prefix that deployment configured. Other statuses are unchanged:
  a sealed Vault is not a policy problem and is not reported as one.

### Fixed

- CA generation refused with `403 Forbidden` on a Vault-backed deployment

  The Vault policy `just prod-up` wrote — and the one documented as the
  production ceremony — granted `read` on `secret/data/axiam` and nothing on
  `secret/data/axiam/ca-keys/*`, where CA key custody writes one secret per CA.
  Since custody inherits `AXIAM__AUTH__VAULT_ADDR` / `_TOKEN` when no
  `AXIAM__PKI__VAULT_*` pair is set, every such stack booted cleanly, served
  every request, and then refused its first organization CA.

  The policy now lives in `docker/vault/axiam-policy.hcl` — one file, applied by
  `scripts/vault-policy.sh`, quoted by the docs and asserted against by the
  status reporter's tests. `just vault-policy` applies it to a **running**
  deployment: Vault evaluates policies per request, so nothing needs restarting,
  re-initialising or re-seeding, and nothing already stored is lost.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Pin the tenant a check is evaluated in

- Allow the ninth argument on start_registration_for_policy

- Regenerate the OpenAPI spec for the WebAuthn policy field

- Port the grpc 1.83.1 bump from #407 to unblock CI

- Gate that every COPY source survives .dockerignore

- Bump google.golang.org/grpc

### Fixed

- The effective-access preview evaluated in the wrong tenant

- Refresh against the tenant the caller lives in

- A scope grant inherits down the resource hierarchy

- The remaining test callsites the last pass missed

- The three gates the first push missed

- Make user verification a policy instead of a hard-coded constant

- An unscoped role assignment grants tenant-wide, not nothing

- Let Vault write its Raft volume in the prod Compose stack

- Bump x/net and x/text past the CVEs this PR surfaced

- Keep nginx.conf.template in the frontend build context

## [1.0.0-beta08] - 2026-09-01

### Added

- Raft-backed Vault, a scoped server token, and loopback binds

- Template the frontend's backend upstream so it can speak TLS

- Hot-reload the TLS leaf certificate, so ACME renewal needs no restart

- "Sign in with X" buttons, the SSO callback route, and the admin fields

- The public login-provider surface — buttons, OAuth2, handoff codes

- The OAuth2 variant, PKCE, Apple secrets and templated issuers

- Provider kinds, the OAuth2 variant, inheritance and claim mapping

### Changed

- Keep argon2 0.6 out of the wasm getrandom trap

- Migrate password hashing to the argon2 0.6 API

- Cover the reload mechanism, not just the pieces either side of it

- Say what the reload poll actually compares

- Six threats for the publicly exposed backend

- The path-split topology, TLS renewal, Raft, and the TRUSTED_HOPS off-by-one

- Rewrite the Pi runbook for the new topology, a real Vault and the buttons

- The public backend, its own TLS, and the hop that broke the limiter

- Bump the minor-patch group across 1 directory with 5 updates

- Cite the archived Phase 25 plan by path instead of linking it

- Drop response-derived values from assertion messages entirely

- Bump argon2 from 0.5.3 to 0.6.0

- Bump docker/setup-buildx-action from 4.2.0 to 4.3.0

- Bump github/codeql-action/upload-sarif

- Bump the minor-patch group in /frontend with 10 updates

- Bump actions/checkout from 4 to 7

- Bump hadolint/hadolint-action from 3.4.0 to 3.5.0

- Stop assertion messages printing cookies and response bodies

- Cover the OAuth2 failure paths, the handoff repo and the icon field

- Name the four login-provider operations in the §12.2 map

- Threat model, contract 1.37, roadmap and the icon design

- Design the "Sign in with X" login providers

- Record the beta07 website pass against its plans

- Re-verify the docs section and stamp it at 1.0.0-beta07

- Link the normative docs the site never pointed at

- A passkey is a factor, and lockout reads the tenant's policy

- Bring the PKI pages up to the tenant-CA and trust-anchor model

- Cover the management API, and correct the REST conventions

- Document organization-level principals

- Announce the beta phase, and stop calling beta future

- Regenerate the API index and contract anchors at beta07

### Fixed

- Record why the trust-store package is not version-pinned (DL3018)

- Stop trusting a forwarded client certificate by default

- TRUSTED_HOPS is proxies minus one, not proxies

- Confine handoff redirects to this deployment, and follow inheritance at the SAML ACS

## [1.0.0-beta07] - 2026-08-30

### Changed

- Archive phase directories from completed milestones

- Updated .gitignore

- Quick task — bench lockout policy neutralization

- Plan the cumulative beta06 docs catch-up pass

- Record the beta05…beta06 wave — T-200…T-211, model 2.10.0

### Fixed

- Name the k6 setup() exception in the dry-run verdict

- Neutralize the lockout POLICY, not just the deployment default

## [1.0.0-beta06] - 2026-08-30

### Added

- Assigning a role from a user or a group can name its scopes

### Changed

- Mint the child-tenant password into a static, like its two siblings

### Fixed

- The acting-tenant header is `X-Axiam-Tenant`, not `X-Tenant-ID`

- The admin UI was showing the wrong tenant's data, or none at all

## [1.0.0-beta05] - 2026-08-30

### Added

- A role assignment can name the tenants it reaches

- Tenant-scoped role assignments: an organization-level account can now be
  confined to particular tenants of its organization. `tenant_scope` on the
  three assignment endpoints names the tenants an assignment reaches;
  `reachable_tenant_ids` on `/auth/me` reports the result. Such an account is
  refused organization-level actions, sees only the tenants it reaches in the
  tenant roster, and is refused `X-Axiam-Tenant` for any other. Schema 51,
  additive with no backfill — every existing assignment stays unrestricted.

### Changed

- Creating an organization or a tenant needs an organization principal

- Revert "fix(authz): a tenant scope narrows reach across tenants, not within one"

- Undo a gratuitous reformat of the nav destination table

- The nav matrix has to know that one gate is not a permission

- Six suites need an organization principal, and a real trust anchor

- Track the matrix runbook, in claude_dev where it belongs

- The organization lifecycle tests need an organization principal

- Let the typecheck see the suite that reads the repo

- Record wave 4 — the four open items, and what closing them found

- Measure the in-page gates that only exist after a selection

- Read the mail publishers instead of quoting them

- Record wave 3 — the unverified half, and what closing it turned up

- Reuse the captured session instead of signing in mid-test

- Close three gaps where the matrix was measuring nothing

- Measure the mTLS handshake half of §4

- Assert no mail template leaves a placeholder standing

- Sharpen the mTLS and matrix assertions; wave 2 is clean

- Stop asserting one locale's number formatting; add the mTLS check

- Record wave-1 findings and the fixes applied

- Tenancy, group inheritance, service-account and PKI matrix + mail checks

- RBAC/PKI permission matrix harness against the prod stack

- Record the Sigstore half of H-1 as landed (T-148)

### Fixed

- User creation was the next ceiling, for the same reason

- The test stack was one login away from red

- B5's login failure was unreportable, not just failing

- A restricted organization principal can read its own reach

- A tenant scope narrows reach across tenants, not within one

- The preview proxy was swallowing /auth/mfa-setup

- Refresh the management registry's spec digest

- Clear the six failing gates on the E2E matrix branch

- A passkey is a factor, so enrolling one requires MFA

- Stop telling a tenant super-admin it can do everything

- Type the captured request bodies, and make tsc a gate over the specs

- Stop seeding organization-level actions into tenant roles

- Stop a second replica logging out the first, and recover when it happens

- Require a certificate to chain to a CA enabled as an mTLS trust anchor

- Gate the Audit Logs nav entry, and keep the selected tenant

- Make first-run and tenant provisioning idempotent and honest

- Stop demanding a CSRF cookie from a bearer-only caller

- Confine organization-level actions to organization-scoped principals

- Stop nginx swallowing /oauth2-clients into the OAuth2 proxy

- Organization scope, OPAQUE enrolment tenancy, settings inheritance, and RBAC for service accounts (#393)

- Enrolling a passkey or a security key now makes multi-factor authentication
  **required** at sign-in, the way confirming an authenticator app always did.
  The credential was listed on the profile page and accepted at
  `/auth/webauthn/authenticate`, but the login gate reads `mfa_enabled`, which
  only `confirm_mfa` ever set — so an account whose sole factor was a passkey
  signed in with a password and nothing else.

- The admin UI no longer renders organization-level controls to principals the
  server refuses them to. A tenant's `super-admin` holds the whole permission
  registry, so no permission check could have hidden "New Organization", the
  tenant lifecycle buttons or the CA controls; the gate is now the same
  standing the server checks.

- `GET /organizations/{org}/tenants` returns only the tenants the caller may act
  on. Every principal holding `tenants:list` previously saw every tenant of the
  organization, including a tenant administrator whose reach is one tenant.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Record what H-1 actually landed per repo, and the pinning gotcha

### Fixed

- Re-vendor the spec into every SDK repo as part of the release

- Keep secret names out of the response-derived data flow

## [1.0.0-beta03] - 2026-08-28

### Added

- Close T-118, make the Vault posture checkable, attest release artifacts

### Changed

- Answer the pre-beta03 question — no fix required, plan the hardening

- Plan the docs-section beta03 catch-up, wave by wave

- Record the beta01…beta03 wave — T-187…T-199, model 2.8.0

### Fixed

- Build each removal cookie from the setter it mirrors

- A removal cookie must mirror the cookie it clears

- Let an organization-level principal sign in again

- Re-stamp the spec digest the release bump invalidated (#387)

## [1.0.0-beta02] - 2026-08-27

### Added

- Search and paging on every list, and say what a grant reaches

- Organization-level principals

### Changed

- Say what "no body" has to be asserted on

- Contract 1.31 — the PR #383 surface, stated for the SDKs

- Pin filter parsing and the degenerate userName page

- Cover CA import validation and the SCIM token principal

- Cover the Groups collection and the PUT deprovisioning path

- Pin the CA custody decision the beta got wrong

- Cover the mTLS trust-anchor hot reload

- Record §27 as implemented in all eleven SDKs (#385)

- Update three assertions to the behaviour this PR ships

- Give every OpenAPI export a content digest, so two can be told apart (#384)

- Update three Playwright specs to the behaviour this PR ships

- Regenerate the OpenAPI spec and management registry

- Import SubjectScope where the suites construct it

- Thread TenantKind and SubjectScope through the suites

- Organization scope, Vault inheritance, mTLS hot reload

### Fixed

- A projected list element is not an anonymous type

- Stop migrating a CA into database custody from destroying its key

- Drop two unused SubjectScope imports

- Assign b6's tenant admin through the role, not the user

- Sign the fixture admin in by username, drop the new password literal

- Wire the tenant resolver and reseat the examples on organization scope

- Build clean under -D warnings, and cover the new frontend modules

- Satisfy oxlint on the paginated pages

- A resend button that says what happened

- Make cross-tenant reach a claim, not a coincidence

- Resend verification, unique seeded scopes, quiet shutdown

- Inherit the configured Vault for CA signing key custody

## [1.0.0-beta01] - 2026-08-26

### Added

- Classify PUT bodies as sparse update or full replacement

- Derive the §27 management vocabulary from openapi.json

- An organization CA can anchor mTLS, and its key can move to Vault

### Changed

- Add CONTRACT §27 — the management API

- Request 365, not 800 — a bigger number never reaches the issuer check

- Three suites were asserting the behaviour this PR set out to fix

- Generate fixture passwords instead of hard-coding them

- Document AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH

### Fixed

- Clippy errors, and use the lockout helper the tests were missing

- Erase a deleted user's personal data, and free their identifiers

- Guarantee no template placeholder ever renders literally

- Carry the CA's expiry into the certificate form's CA option

- Every template greeted the reader with "{{username}}"

- Stop the random logouts, the stale views, and the nameless scope chip

- Make Delete remove a user, seed a default scope, and sync the sidebar

- Send the activation mail, and make notification rules actually fire

- Lock accounts on the organization's threshold, not the deployment default

- RSA-4096 keygen, and refuse a certificate that outlives its issuer

## [1.0.0-alpha44] - 2026-08-25

### Added

- Hand over the certificate, and manage a tenant's signing CAs

- Tenant signing CAs, signed by the org CA and kept in Vault

- Sdk-dry-run — rehearse all eleven SDK benches in minutes

### Changed

- Cover the copy, focus-trap and revoke paths; sync openapi.json

- Bump scrypt from 0.11.0 to 0.12.0

- Bump the minor-patch group with 3 updates

- Bump github/codeql-action/upload-sarif

- Bump the minor-patch group in /frontend with 7 updates

- Bump softprops/action-gh-release from 2 to 3

- Bump actions/download-artifact from 4 to 8

- Bump actions/upload-artifact from 4 to 7

- Bump actions/setup-node from 6 to 7

### Fixed

- OPAQUE never ran in the browser; build the wasm from source

- A tty stdin let the Kotlin bench hang the whole SDK sweep

- Empty BENCH_ORG_ID made every token_refresh call a 400

- Box the DPoP error so the token path clears result_large_err

- Exempt the three form-seeding effects from set-state-in-effect

- Drop the removed length argument from scrypt::Params::new

## [1.0.0-alpha43] - 2026-08-24

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha42.

## [1.0.0-alpha42] - 2026-08-24

### Changed

- Update .gitignore

### Fixed

- Fold the pending [Unreleased] block into the release being cut

- Drain a rate-limited call's body so h2 stops killing the connection

- Retry the failed-login accrual when it loses a write conflict

## [1.0.0-alpha41] - 2026-08-24

### Added

- Let Vault generate the CA and its signing intermediate (#368)
- Put CA signing keys in Vault, and let an organization bring its own
- Working tenant switcher, opaque menus, a way out of the no-CA dead end
- Make the erasure window a setting and the tenant overrides visible

### Changed

- Exercise the Vault CA key store against a real HTTP server
- Document the six CA key custody variables

### Fixed

- Do not refuse to boot when no CA key custodian is configured
- Make enabling OPAQUE actually enable it
- Make the tenant cascade work, and let an operator prove delivery
- Page list endpoints to the end instead of taking the first 50

## [1.0.0-alpha40] - 2026-08-23

### Added

- Resource-scoped role assignment in the admin UI
- Expose role assignments with the resource they are scoped to
- Close the request-shape gaps an OpenAPI sweep found
- Make the OPAQUE policy settable from the admin UI

### Fixed

- Refuse a settings write that enables OPAQUE without server keys
- Give .glass-card the padding it never had
- Exempt the WebAuthn authentication ceremonies from CSRF

## [1.0.0-alpha39] - 2026-08-23

### Added

- Gate the configuration page against the keys the server reads

- Rate-limit the WebAuthn ceremony routes

### Changed

- Give federation a setup procedure and service accounts an audience warning

- Stamp docs pages per page, not per section

- Walk the code flow, and open the token up

- Show OPAQUE through an SDK, and how each one binds it

- Resolve one tree node by node on the authorization engine page

- Give the operate pages the data they were describing

- State what the config reference covers, and add the keys it lacked

- Add the tutorial that bridges quickstart and core concepts

- Turn SCIM into a walkthrough, and fix what it said about the token

- Show the AMQP topology and one signed message

- Deepen the gRPC page to the surface the server actually serves

- Back the compliance claims with links, and generate contract anchors

- Follow up on #362 — model carries T-182's clause, site documents the throttle

- Index the GDPR endpoints, and fix two summary-extraction bugs

- Say precisely what PUBLIC means on an OAuth2 route

- Generate the REST endpoint index from the OpenAPI document

- Add the missing pushed-authorization page

- Record the rate-limit gate T-182 did not re-establish

- Lead every code sample with Rust

- Bring the passkey, MFA and lifecycle pages up to contract 1.28

- Give the Client SDKs page the matrix and the code it lacked

- Correct and complete the webhook page

- Show the reactor registry instead of describing it

- Put coverage, the open risk register and the evidence on the page

- Make the threat model citable — IDs, deep links and filters

- Emit STRIDE, severity and open-risk data from the threat model

- Plan the docs-section deepening, page by page

- Record the contract 1.28 SDK surface and the passkey cookie fix

### Fixed

- Repair §14.1's link to the device_login heading

- Classify the GDPR paths for the route ↔ OpenAPI parity check

- Register the GDPR endpoints in the OpenAPI document

- Bring the harness and quick runbook up to alpha38

- Benchmark harness and quick runbook brought up to alpha38. The two `opaque_*`
  cells could not pass — missing from `AXIAM_ONLY_SCENARIOS`, so they ran
  against Keycloak and Zitadel and failed in `setup()`, and the bench tenant
  left `opaque_mode` disabled so they 404'd against AXIAM too. `bench-quick`'s
  reactor probe had gone stale into a false negative. `rl_prod_check.py` had
  rows for eleven of sixteen REST rate-limit families, with five absent rather
  than reported unchecked.

### Security

- Rate-limit the six `/api/v1/auth/webauthn/*` ceremony routes. They carried no
  limiter at all — no governor, no shared counter, and no `webauthn_per_min`
  knob existed — while the MFA routes directly above them and the OPAQUE routes
  directly below each carried one. Two of the six are the unauthenticated
  usernameless sign-in path. New `AXIAM__RATE_LIMIT__WEBAUTHN_PER_MIN`,
  defaulting to 10 and applying to each of the six routes independently —
  deliberately the same per-IP sign-in allowance `login_per_min` already
  grants passwords.

## [1.0.0-alpha38] - 2026-08-22

### Changed

- §8b names an enforcement point for Swift, C and C++
- §24.4 rule 1 does not license dumping a response body
- Split §24.6 into a JSON bridge and a linked-API helper
- Add §24 WebAuthn, §25 account lifecycle, §26 PAR; narrow §22.11
- Carry two review details into the Security section
- Record the alpha37 closures, and the passkey sign-in path

### Fixed

- Set session cookies when a passkey ceremony completes

## [1.0.0-alpha37] - 2026-08-21

### Added

- Close T-132, T-131, T-129 and T-153
- Enforce a default audit retention policy (T-119)

### Changed

- Re-export openapi.json for the T-153 metadata_stale deny reason
- Re-export openapi.json after the RefreshRequest org_id change
- Cover the two 0% model files, the settings diff, and the reactor bridge
- Bring the Security section up to alpha34
- Bring the STRIDE model up to alpha34

### Fixed

- Make usernameless passkey sign-in actually work
- Treat npmjs.com as bot-hostile in the website link check
- Repair four broken SDK doc links and check them on a schedule
- Apply the SEC-053 ingress policies, and close three stale threats
- Repair token refresh, passkey origin, and the login-page bounce
- Make prod teardown work and refuse to mint creds for live volumes

## [1.0.0-alpha35] - 2026-08-21

### Added

- `AXIAM__AUTH__VAULT_CA_CERT_PATH` — trust anchor for a Vault fronted by a
  private CA. rustls compiles its roots in, so an internal PKI (cert-manager,
  `just tls-certs`) was previously unverifiable and the server panicked at
  startup with a bare transport error.

### Changed

- Justfile prod-up to use official images instead of local builds.

- Threat model brought up to `1.0.0-alpha38`: the contract 1.28 SDK surface —
  WebAuthn (§24), account lifecycle (§25), PAR (§26) and the Swift/C/C++
  reactor protocol core (§22.11) — is recorded as four new mitigated threats on
  the SDK diagram (T-183…T-186, 186 threats total, 170 mitigated / 16 open),
  T-182 notes the passkey session-cookie fix, and the website Security section
  (`src/security.ts` plus the generated model files) is updated in step.

- Website Security section brought up to `1.0.0-alpha34` from
  `claude_dev/threat-modeling-and-security.md`: OPAQUE (RFC 9807) as an
  optional augmented PAKE, Vault as the production secret provider, TLS-only
  AMQP, purpose-bound SCIM provisioning tokens, sender-constrained OAuth2
  clients and tokens (mTLS, `private_key_jwt`, DPoP, RFC 9207), the WebAuthn
  MDS3 attestation policy, and the SurrealDB persistent-storage-engine
  requirement. Deny-override shipped (SEC-040, T-16/T-87), so it is no longer
  listed as an accepted trade-off.

### Fixed

- Make `just prod-up` able to bring the stack up

- `just prod-up` could not start any stack: `${AXIAM_IMAGE_TAG:latest}` is not
  valid Compose interpolation, the SurrealDB and RabbitMQ credentials the
  compose file requires were never generated, and `AXIAM__AUTH__VAULT_TOKEN`
  was demanded before the Vault that issues it existed.

- Vault's listener key was mode 0600, unreadable to uid 100 in the container,
  so the Vault service restart-looped on "error loading TLS cert".

- Vault's port is published on loopback, which `prod-up` needs to initialise,
  unseal and seed it from the host.

- A Vault init that failed mid-write left an empty `vault-init.json` that
  wedged every later run; initialisation is now driven by Vault's own
  `sys/init` status and validated before it replaces the state file.

## [1.0.0-alpha34] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha33.

## [1.0.0-alpha33] - 2026-08-21

### Added

- Seed every AXIAM secret into Vault, minting what is missing (#350)

### Changed

- Correct the SDK and HTTP samples against the real APIs
- Rebuild the documentation section for a production IAM
- The baseline resolved in step 3b is OPAQUE's, not SRP's
- Publish axiam-opaque via Trusted Publishing, not tokens

### Fixed

- Pin axiam-opaque's MSRV explicitly, and gate its vendored copy
- Cut axiam-opaque on the tag release-opaque.yml triggers on

## [1.0.0-alpha32] - 2026-08-20

### Added

- HashiCorp Vault in the stack, mandatory in production
- Pluggable secret provider for the OPAQUE keys, and a release pipeline
- Migrate the admin UI from SRP to OPAQUE
- C ABI and WebAssembly builds of the shared client core
- OPAQUE endpoints, enrolment rework and the shared client core
- Implement the OPAQUE protocol engine and persistence
- Replace the SRP domain model with OPAQUE (RFC 9807)
- `crates/axiam-opaque` (layer 0): the single definition of AXIAM's OPAQUE
  ciphersuite, key-stretching functions and client operations, bound by every
  SDK and the admin UI. OPAQUE is not a protocol it is reasonable to hand-write
  once per language, which is what SRP's eleven implementations required.
- Schema v42: `opaque_credential` and `opaque_server_setup` (per-tenant OPRF
  seed and AKE keypair, AES-256-GCM at rest); drops `srp_credential`.
- `opaque_login_start` and `opaque_register_start` benchmark scenarios. The
  second is new in kind: SRP enrolment cost the server nothing, whereas
  `register/start` is unauthenticated by necessity and needs its own budget.

### Changed

- Clear the last three CodeQL alerts, and prove the Go exception
- Mint test keys and passwords per run instead of hard-coding them
- Correct comments that still described the new columns as SRP
- Rewrite CONTRACT §23 from SRP-6a to OPAQUE (contract 1.26)
- Design document, conformance fixtures, benchmarks and runbook
- **BREAKING: replaced SRP-6a with OPAQUE (RFC 9807).** SRP is removed
  entirely — endpoints, domain model, storage, SDK surface and fixtures.
  Nothing migrates and nothing needs to: an SRP verifier cannot be converted
  into an OPAQUE record (both are sealed against a plaintext the server has
  never had), and AXIAM is unreleased.
  - `srp_mode`/`srp_group`/`srp_kdf` become
    `opaque_mode`/`opaque_suite`/`opaque_ksf`, keeping the org-baseline plus
    tenant-tighten-only shape and the `disabled` default.
  - `POST /auth/srp/challenge` and `/auth/srp/verify` become
    `POST /auth/opaque/login/start` and `/auth/opaque/login/finish`, joined by
    `POST /auth/opaque/register/start` — OPAQUE needs a server round trip for
    the OPRF, which a client-side SRP verifier did not.
  - `AXIAM__AUTH__SRP_SESSION_KEY` becomes `AXIAM__AUTH__OPAQUE_SESSION_KEY`
    **and** `AXIAM__AUTH__OPAQUE_SETUP_KEY`, split by what rotating them costs.

### Removed

- `server_proof` from the login response. RFC 9807's AKE authenticates the
  server during the handshake, so the client-side `M2` check that CONTRACT
  §23.3 rule 6 had to mandate in capitals no longer exists to be forgotten.
- Verifier invalidation on username change. OPAQUE binds to a random
  server-chosen credential identifier, so a rename is free.
- The account username from `GET /auth/reset/context`, which disclosed it only
  because SRP bound its key derivation to it.
- `pbkdf2_sha256` as a KSF option, and CONTRACT 1.25's errata about the four
  SDKs that could not compute Argon2id. One shared core makes it universal; the
  weaker rung is now scrypt, which is memory-hard.
- `num-bigint` and `num-traits` from `axiam-auth`, whose only consumer was
  SRP's modular exponentiation.

### Fixed

- Route every long-lived secret through the provider
- Place axiam-opaque-wasm in the crate-layering table
- A malformed OPAQUE message from a client returned `500`. Client-supplied
  input (`400`) is now separated from corrupt stored state (`500`) by
  `AuthError::OpaqueMalformed` and distinct hex decoders.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Cover the untested pure-logic seams in axiam-core (#345)

## [1.0.0-alpha30] - 2026-08-20

### Fixed

- Bump axiam-sdk-wasm/Cargo.toml with the rest of the rust SDK

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP login, enrolment on password change and reset
- CONTRACT.md §23, cross-language SRP vectors, OpenAPI, docs
- SRP challenge/verify endpoints, enrolment and bootstrap support
- SRP-6a core, domain model and org/tenant policy

### Changed

- Generate the frontend tests' password and refusal fixtures
- Give the 4096-bit group check a timeout that fits its cost
- Generate the enrolment salts in the REST tests
- Generate the auth crate's test key, salt and x
- Mint the login test's credentials per run
- §23.3 rule 4 errata and the §23.8 table, at contract 1.25
- Record the two SRP handler modules in the frontend coverage matrix
- Add srp_challenge scenario and register it in the harness

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Enforce the advisory ignore-list invariant instead of asserting it
- Patch h2 0.4 and document why 0.3 must be ignored
- Split AppState into seven cohesive sub-states (F3)
- Name the CI job correctly in the layering docs
- Enforce missing_docs, starting with axiam-authz (F6)
- AccessTokenSpec — one description, one signer (F4)
- One definition of a UNIQUE violation, and a gate (F5)
- Gate the crate dependency graph on pointing inward (F1)
- SOLID / clean-code / clean-architecture review of AXIAM + 11 SDKs
- Bump the minor-patch group with 4 updates
- Bump actions/upload-artifact from 4.6.2 to 7.0.1
- Bump taiki-e/install-action from 2.85.10 to 2.85.13
- Bump github/codeql-action/upload-sarif
- Bump the minor-patch group in /frontend with 5 updates
- Re-trigger CI after the 2026-08-17 GitHub outage
- Bump postcss

### Fixed

- Keep the /oauth2/jwks description byte-stable across F3
- Route every page error through getApiErrorMessage (F8)
- Thread the hash gate into the client-gated auth test
- Use numeric UIDs in USER directives (DL3066)
- Separate expected-throttle cells from genuine failures
- Gate ValidateCredentials' Argon2id verify (B1)

## [1.0.0-alpha27] - 2026-08-17

### Added

- AMQP is TLS-only, server side and in every stack
- Long-lived provisioning tokens, and two SCIM setup traps closed
- Close the residual admin-interface gaps before beta
- Nested-resource authorization depth sweep (N1)
- Nested-resource authorization depth benchmark — `just bench-nested` (N1)

### Changed

- §8b rules 7 and 8, and a gate that checks them (contract 1.23)
- Cover SAML claim extraction and attribute mapping
- Cover the WebAuthn state-token machinery and the SAML bearer-confirmation checks
- §22.14 declarative reactor handler binding (contract 1.22)
- Regenerate openapi.json for the SCIM token endpoints
- Cover the SCIM and MDS error taxonomies, and the token-exchange refusal codes
- **`AppState` split into seven cohesive sub-states (F3).** The REST
  composition root carried **75 public fields**, nearly all concrete
  `Surreal*Repository<C>` values, and every handler received all of them.
  A scan found that **46 of the 75 are referenced by exactly one handler module
  each**; those move into `PkiState`, `WebauthnState`, `GdprState`,
  `MailState`, `EventsState`, `OAuth2State` and `FederationState`, taking the
  root from 75 members to 36.

  **This is a field-grouping change, not a dispatch change.** Boxing the
  repositories behind `Arc<dyn …>` would have collapsed the `C` parameter too,
  and would have put vtable dispatch on the authorization hot path — what a
  service mesh calls on every request — for a cosmetic gain. Every type,
  monomorphisation and generated instruction is what it was; what changes is
  who can see what.

  `state.rs` becomes `state/mod.rs` + `state/bundles.rs`. Migration was
  mechanical and compiler-verified: `state.foo` → `state.<bundle>.foo` at 131
  call sites across 19 files. No handler logic, route, wire format or test
  expectation changed. Rationale in `claude_dev/appstate-substates.md`.

- **Documentation is enforced, one crate at a time (F6).**
  `[workspace.lints.rust] missing_docs = "warn"` now exists and `axiam-authz`
  opts into it, with its ten undocumented items written up. The lint is a
  warning locally and an error in CI (clippy runs `-D warnings`), so a local
  `cargo check` does not fail mid-thought while a pull request cannot merge
  without the sentence.

  Measured, so the next step can be planned rather than discovered:
  **`axiam-core` has 993 sites**. `missing_docs` fires on struct and enum
  *fields*, not only the items containing them, so that is roughly four times
  the number of public types. It is deliberately left for its own change —
  993 doc comments written in a hurry to clear a lint are 993 sentences nobody
  will trust.

- **`AccessTokenSpec`: one description of a token, one signer (F4).** Access-token
  issuance had grown into twelve public functions in three telescoping chains,
  each tier existing only to add one parameter to the tier below
  (`issue_access_token` -> `_bound` adds `cnf` -> `_enriched` adds `ext`). Five
  carried `#[allow(clippy::too_many_arguments)]`; `issue_id_token` takes ten
  positional parameters. Adding one claim meant adding one function per chain,
  so a module whose entire job is "describe a token and sign it" was closed to
  extension — and the signing tail was copied six times, which meant "AXIAM
  signs with EdDSA" could have changed in five of them.

  `AccessTokenSpec` describes a token once; `sign_claims` signs it once. The
  four constructors (`user`, `oauth2_client`, `service_account`, `exchanged`)
  each stamp the `aud`/`sub_kind` pairing that belongs to that principal, which
  is what §4.3 / SEC-006 route narrowing reads and what §17.2 residual 1 was a
  case of getting out of step.

  **All twelve names keep their signatures** as thin delegations, so no caller
  changes. Token bytes, claim order, `jti` policy and every default are
  unchanged, which is what the pre-existing token suites assert. Rationale in
  `claude_dev/token-issuance-spec.md`.

- **UNIQUE-violation detection lives in one place, and CI now says so (F5).**
  Deciding "was this a conflict?" means matching substrings in a SurrealDB
  error message, and that match is a security outcome: at the three replay
  guards it is the difference between refusing a replayed SAML assertion, AMQP
  nonce or DPoP proof and accepting it as fresh. `classify_write_error` had
  documented itself as the only place allowed to do it since D-09; five call
  sites carried their own copy of the marker set anyway, each with a comment
  pointing at one of the others.

  The markers now live once in `axiam_db::helpers`, behind `is_unique_violation`
  and three classifiers (`classify_replay_write_error`,
  `classify_conflict_write_error`, `classify_write_error`), and
  `scripts/check-conflict-markers.py` fails the build if a sixth inline copy
  appears. The three replay tables also share one `cleanup_expired_rows` sweep
  instead of a byte-identical copy each. No behaviour changes: the marker set,
  the fallthrough to 5xx, and every error variant are what they were.

- **BREAKING: AMQP is TLS-only.** `AXIAM__AMQP__URL` must be `amqps://`; every
  other scheme is refused before a socket is opened, in a debug build exactly
  as in a release one. `AXIAM__AMQP__ALLOW_PLAINTEXT` is **removed** — it is no
  longer read, and `scripts/check-amqp-transport.py` reports it as a stale
  leftover wherever it survives. The default `AXIAM__AMQP__URL` changes from
  `amqp://localhost:5672` to `amqps://localhost:5671`.

  The flag did what an escape hatch does. Four stacks reached for it — dev
  compose, the e2e stack, the benchmark target and CI — each with a sound local
  argument (throwaway data, an ephemeral broker carrying synthetic fixtures, a
  hop the harness is trying to measure rather than encrypt). The aggregate was
  that "AMQP is TLS-only" described the production compose file and the k8s
  manifests, and nothing else this repository runs. Broker traffic carries
  authorization requests, audit events and mail payloads across service
  boundaries, and HMAC signing (§8) gives those authenticity and replay
  protection but not confidentiality.

  **To upgrade:** point `AXIAM__AMQP__URL` at your broker's TLS listener and,
  for a privately-issued broker certificate, set
  `AXIAM__AMQP__TLS__CA_CERT_PATH`. `scripts/gen-broker-tls.sh` mints a CA and
  broker certificate if you have no PKI to hand; `just dev-up` and
  `just bench-up` now call it for you. There is still deliberately no
  verification-skip option.

- All four remaining plaintext stacks moved to an AMQPS broker: dev compose,
  the e2e stack, the benchmark target, and CI's test/coverage jobs. CI starts
  RabbitMQ with `docker run` rather than as a `services:` container, because a
  service container starts before any step could mint the certificate it would
  need to mount.

- **Benchmark comparability:** the AXIAM target's broker hop was plaintext
  through run 5 and is now TLS. AMQP-carrying figures (async authz, audit
  ingestion) are not directly comparable across this change, and the Keycloak
  comparison target is unaffected by it. Re-baseline rather than extending a
  trend line through it.

### Fixed

- Install the rustls CryptoProvider before dialling amqps://
- The listener assertion had its own fields backwards
- Assert the AMQPS listener bound, and bound the test that needs it
- The broker's TLS config was never valid Erlang args
- Copy the broker's TLS material in rather than bind-mounting it
- Configure the AMQPS broker with a file, not mangled erl args
- Stop error messages from rendering credentials
- Construct AppState with scim_token_repo, and record the new surface
- Define the scim_token table instead of relying on implicit creation

### Security

- **`h2` bumped to 0.4.16, and RUSTSEC-2026-0258 ignored for the copy that has
  no fix** (h2 queues empty DATA frames without limit — unbounded memory, or a
  panic on length overflow; upstream severity low).

  Two copies of `h2` resolve. The **0.4.x copy (reqwest / tonic / hyper) is
  patched**: `Cargo.lock` moves 0.4.15 → 0.4.16, a lockfile-only change with 91
  dependencies unchanged. The **0.3.27 copy cannot be**: it arrives via
  `actix-http` ← `actix-web` / `actix-governor`, the advisory patches `>=0.4.16`
  only with no 0.3.x backport, and `actix-http` 3.13.3 / `actix-web` 4.14.1 —
  both released 2026-08-09 — are the newest versions and predate the 2026-08-17
  advisory. There is nothing upstream to take.

  **That copy is the one serving the REST listener, so this suppression covers a
  reachable advisory** — unlike every other entry in the ignore list, which are
  never compiled, off by default, or off the reachable path. `tls.rs` advertises
  `h2` in ALPN and refuses to start rather than let ALPN be narrowed to
  HTTP/1.1. Neither the `server.h2` window knobs nor a stream cap bound it
  (empty DATA frames consume no flow-control credit, and `actix-http` never
  sends `SETTINGS_MAX_CONCURRENT_STREAMS`). It is availability-only — no key,
  token or data compromise — and an operator who needs the exposure gone before
  actix ships a fix can terminate TLS at an edge that does not offer HTTP/2
  (`docs/security-profiles.md`, `benchmarks/targets/axiam/tls/tls13-h1.conf`).

  The entry carries that reasoning in full in `deny.toml`, and is to be dropped
  the moment `actix-http` publishes a release built on h2 0.4.

- **The advisory ignore-list is now enforced to be written consistently in both
  places** — `scripts/check-audit-ignore-sync.py`, wired into the Architecture
  Invariants job. `cargo-deny` reads `deny.toml`; `cargo-audit` reads the
  workflow's `ignore:` input and never looks at `deny.toml`, so the list exists
  twice and "keep them in sync" was a comment with nothing behind it. Drift is
  silent in both directions: an ID only in `deny.toml` leaves `cargo audit` red
  for a reason nobody wrote down, and an ID only in the workflow means the
  rationale for suppressing it is recorded in no file at all. Like the other
  gates added here, it ships a `--self-test` that runs on fixtures rather than
  on the repository it guards, and it was verified by deleting an ID from the
  workflow and confirming it names the missing one.

## [1.0.0-alpha26] - 2026-08-16

### Added

- Implement the lapin reactor transport (X1 R2.4)

### Changed

- Close the reactor transport's coverage gaps

### Fixed

- Recover the shared connection from a broker restart
- Close the neutralized-posture holes the alpha25 dry run exposed
- Activate the AXIAM bench user after seeding it

## [1.0.0-alpha25] - 2026-08-16

### Added

- A host allowlist for same-network IdPs behind the SSRF guard (SEC-107)
- Give SCIM provisioning a real bucket (R5.2 tail)
- SDK-Q10 — reason supersedes deny_reason, deprecate-and-add (R5.6)
- GRPC admin service, health surface, integration tests and docs (R2.3, R2.4, R2.6)
- Wire the reactor gate into all five interceptor sites (R2.2, X1)
- Add the axiam-scim crate — SCIM 2.0 provisioning under /scim/v2 (R3.1, B4)
- Per-client logout settings — post_logout_redirect_uris and back-channel URI (R4.2d, B5)
- Scopes CRUD and the effective-access preview with deny cascade (R4.2c, R4.2e)
- Add the device verification page and the GDPR privacy console (R4.1, R4.2a)
- Give FormDialog an accessible error slot and thread mutation errors (R4.3)
- Carry sender-constraining, UMA and X4 provenance on the gRPC surface
- X5.1 second half — private_key_jwt and DPoP (contract 1.16)
- X4 — external-IdP token exchange (RFC 8693, cross-domain)
- X3 — attestation policy enforcement via FIDO MDS3
- X2d — resource registration, RPT introspection, provenance
- X2c — the UMA 2.0 HTTP surface
- X2b — permission endpoint and uma-ticket grant
- X2a — permission ticket domain model and store
- Reactor admin console (X1)
- X1b — REST CRUD, event registry endpoint, OpenAPI
- X1a — event registry, wire protocol and dispatch chain
- §19 config_clamped event — a clamp must be reported (1.9)
- Mount RP-initiated and back-channel logout (B5b)
- Logout-token issuance and session identity for B5
- Mount PAR and teach the authorize endpoint request_uri (B5)
- PAR core — request-URI issuance and single-use consumption (B5)
- Finish the token-exchange grant and wire B2/B3 into the server (B3)
- Wire the token-exchange grant into the REST surface (B3, WIP)
- Token-exchange core — the narrowing rules and their property test (B3, WIP)
- Mount the Device Authorization Grant's REST surface (B2)
- The three unblocked new-feature cells, and why the rest wait (E4)
- Bulk-seed tooling for the seed-size sensitivity cell (E3/J12)
- Device authorization grant — core, storage and state machine (B2, partial)
- A11y smoke suite, coverage matrix, and the deny-effect editor (C3, C4)
- Passkey and security-key enrolment and sign-in (C1, C2)
- RBAC deny-override — explicit deny that beats every allow (B1)
- TLS transport encryption for broker traffic (A6)
- Opt-in strict session-revocation mode + document the default (A4/J10)
- Read-replica routing primitive + staleness contract (A3/J11)
- Link the Coveralls coverage reports
- **WebAuthn attestation policy enforcement (X3).** Registration has always
  accepted any authenticator; tenants can now opt into "only FIDO-certified /
  non-revoked / explicitly-allowed authenticators may register," backed by
  the FIDO Alliance's Metadata Service (MDS3).

  `axiam-pki` gains an MDS3 ingestion pipeline: fetch (or load, air-gapped)
  the ~10 MB signed BLOB, verify its RS256 JWT signature chain against a
  **digest-pinned** vendored GlobalSign Root CA – R3 anchor — matching the
  pinned SHA-256 is the check, the anchor is never re-fetched at runtime —
  pin the leaf's SAN DNS identity (chaining to a public CA root by itself
  only proves "some GlobalSign EV customer," not "FIDO Alliance"), require
  every issuer in the chain to actually be a CA (closing an end-entity
  certificate splice a naive verifier would miss), reject a rollback to an
  older BLOB serial, and mark a BLOB stale past its own `nextUpdate` without
  ever hard-failing ingestion over it. Ingestion is opt-in
  (`AXIAM__PKI__MDS_ENABLED=false` by default — zero outbound calls) with a
  weekly background refresh, an admin-triggered `POST /api/v1/mds/refresh`,
  status via `GET /api/v1/mds/status`, and an `AXIAM__PKI__MDS_BLOB_PATH`
  escape hatch for air-gapped deployments (the BLOB itself is not vendored in
  git).

  Per-tenant policy (`GET|PUT /api/v1/tenants/{tenant_id}/webauthn/attestation-policy`)
  controls attestation mode, required certification level, AAGUID
  allow/block lists, and revoked-status blocking, evaluated by a pure,
  exhaustively-tested decision function
  (`axiam_core::models::webauthn_policy::evaluate`): blocklist beats
  allowlist, compromise/revocation status is sticky across the authenticator's
  whole history, and an AAGUID explicitly allow-listed by an admin is trusted
  even with no MDS entry for it. The default (`mode: none`) reproduces
  today's behavior byte-for-byte, with no MDS lookup at all.

  **Every non-`none` mode excludes synced passkeys** (iCloud Keychain, Google
  Password Manager) **and hybrid sign-in**, not only the strictest setting —
  `webauthn-rs` always requires user verification and always rejects
  synchronised authenticators once attestation is requested at all. AXIAM's
  `mode: indirect` still requests `direct` conveyance on the wire; it differs
  from `mode: direct_required` only in policy strictness afterwards. See
  [`docs/admin/authenticator-policies.md`](docs/admin/authenticator-policies.md)
  for the full trade-off before enabling it.

  Denials return a fixed, non-specific error and audit
  `webauthn.attestation_denied` with the AAGUID and machine-readable reason —
  never a raw library error to the end user. **Existing credentials are never
  auto-revoked** on a policy change: `GET
  /api/v1/tenants/{tenant_id}/webauthn/compliance-report` lists which
  registered credentials would now fail the current policy (a credential
  with no recorded AAGUID — every credential registered before X3 — is
  reported `unknown`, never as a violation), and revocation stays the
  existing admin credential-delete path, a deliberate human action.

  Known, documented limitation: `block_revoked_status` covers `REVOKED` and
  the three `*_COMPROMISE` statuses, not `USER_VERIFICATION_BYPASS` — an
  authenticator with only a UV-bypass advisory still passes that check.
  Operators who care should use `blocked_aaguids`.

- **SCIM 2.0 provisioning (RFC 7643/7644, B4).** A new `axiam-scim` crate mounts
  `/scim/v2`, so an IdP — Okta and Microsoft Entra are the two the scope was
  drawn from — can create, update, deactivate and delete users and groups in a
  tenant without anyone writing a bespoke sync job against `/api/v1`.

  `Users` and `Groups` get full CRUD plus the discovery endpoints
  (`/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`). It maps onto the
  **existing** `UserRepository`/`GroupRepository` — there is no parallel SCIM
  store, so a SCIM-provisioned user is an ordinary AXIAM user from the first
  request onward.

  The scope is deliberately the subset those two IdPs actually send, and the
  parts outside it fail loudly rather than silently doing something
  approximate: `PATCH` implements the RFC 7644 §3.5.2 add/replace/remove ops on
  standard attribute paths; filtering is `userName eq` and `externalId eq` with
  paging, and any more complex filter returns **400 `invalidFilter`**; bulk
  operations are not implemented and `POST /Bulk` returns **501**.

  Authorization is a dedicated `scim:provision` permission, checked per request.
  Tenant scoping is not a check SCIM adds but a channel it never opens: the
  tenant comes only from the validated JWT's `tenant_id` claim, never from the
  request path or body, and every repository call takes that tenant as a
  mandatory parameter. The contract tests exercise that adversarially — by UUID,
  cross-tenant, on GET/PUT/PATCH/DELETE/list — rather than only testing "no
  token".

  **Operator note:** the bearer principal must be a tenant *user* that holds
  `scim:provision` (create a `scim-provisioner` user and grant it a role through
  the existing `/api/v1` APIs), **not** a `service_account`. AXIAM's RBAC
  role-assignment edge is hard-scoped to the `user` table today, so a
  `service_account` subject can hold no RBAC permission at all. That predates
  this crate. See [`docs/api/scim-provisioning.md`](docs/api/scim-provisioning.md)
  for the Okta and Entra walkthroughs.

  Rate limiting: one bucket spans the whole `/scim/v2` scope — reads, writes and
  discovery alike — at `scim_per_min = 600` (`AXIAM__RATE_LIMIT__SCIM_PER_MIN`),
  the same 10/s the gRPC Admin family uses. Both surfaces are fully-privileged,
  machine-driven, and sized as a CPU guard on Argon2id, which is SCIM's real
  cost profile: `POST /Users` and a `password` PATCH both hash. The limiters sit
  *outside* the credential check so an unauthenticated flood is shed before it
  reaches Argon2id, which is also why the discovery endpoints share the bucket
  instead of going unmetered.

- **OIDC logout: RP-initiated and back-channel (B5).**
  `GET`/`POST /oauth2/end_session` ends the session named by a signed
  `id_token_hint`, and every client that participated in that session and
  registered a `backchannel_logout_uri` is POSTed a signed logout token.
  Advertised in discovery as `end_session_endpoint`,
  `backchannel_logout_supported` and `backchannel_logout_session_supported`.

  Both halves operate on a **session**, not a user: a user with a phone and a
  laptop who logs out on the laptop keeps the phone signed in. ID tokens now
  carry `sid`, and it survives refresh-token rotation so an RP that stored it
  at login can still match a logout token to its own session.

  The endpoint is unauthenticated by necessity — a user whose session already
  expired must still be able to complete a logout — so what identifies the
  target is the *signature* on the hint. Expiry on the hint is deliberately
  not checked (a logging-out user's ID token has usually expired already); the
  signature is. An unverifiable hint ends **nothing**: there is no fallback to
  "end every session for the named subject", which would be a
  denial-of-service primitive for anyone who knows a user id.

  `post_logout_redirect_uri` is honoured only on **exact match** against the
  client's new `post_logout_redirect_uris` allow-list — a separate list from
  `redirect_uris`, because one receives authorization codes and the other
  receives a browser after logout. A non-matching URI still logs the user out
  and renders AXIAM's own page: refusing to log someone out because their RP
  sent a bad parameter is the wrong failure.

  Logout tokens carry the mandatory `events` member, always name `sid`, live
  120 s, and can never carry `nonce` (the issuer takes no such parameter, so
  it cannot emit one by accident — its presence is how an ID token gets
  replayed as a logout token). Delivery is best-effort with a bounded retry
  and never blocks the logout.

  New: `AXIAM__RATE_LIMIT__END_SESSION_PER_MIN` (30). See
  [`docs/api/logout.md`](docs/api/logout.md) and CONTRACT.md §12.7.

- **Pushed Authorization Requests (RFC 9126, B5).** `POST /oauth2/par` accepts
  an authorization request over a direct, client-authenticated POST and returns
  an opaque single-use `request_uri` to put in the browser redirect instead of
  the parameters. `/oauth2/authorize` accepts it, refuses to mix it with inline
  parameters (where parameter confusion lives), and a client registered
  `require_par` may not send its parameters through the browser at all. New:
  `AXIAM__RATE_LIMIT__PAR_PER_MIN` (120). Required by FAPI 2.0.

- **OAuth2 Token Exchange (RFC 8693, B3).** A service holding a user's access
  token can exchange it for a *narrower* one —
  `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` on
  `POST /oauth2/token`, advertised in OIDC discovery. Previously a mesh caller
  had two options, both wrong: forward the user's token verbatim
  (over-privileged, and the second hop cannot tell the caller from the user)
  or use its own service credentials (right privileges, no user context).

  One rule governs the feature: **an exchange may only ever narrow.** No
  parameter, configuration or client grant makes the issued token permit
  something the subject token did not already permit. Concretely:

  - `granted = requested ∩ subject_scopes ∩ client_allowed_scopes`. A
    requested scope the subject does not hold is **refused** (`invalid_scope`),
    not silently dropped — silent narrowing produces a token that works for
    some calls and not others, and the caller finds out at the *next* service.
    The client's own registration bounds the result even when the subject token
    is broader, which is what stops a compromised low-privilege service holding
    an admin's token from minting an admin token.
  - `exp = now + min(subject_remaining, max_exchange_lifetime)`. The exchanged
    token never outlives its subject, so an exchange cannot launder lifetime.
    For the same reason **no refresh token is issued** — one would defeat the
    cap outright — and naming `requested_token_type=…:refresh_token` is
    refused rather than answered with an access token.
  - `audience`/`resource` must be registered to the exchanging client; an
    unconstrained `aud` is the mesh equivalent of an open redirect.

  **Delegation vs impersonation** is selected by the presence of `actor_token`,
  and the two are not equally available. Delegation adds an `act` claim naming
  the actor (nested on re-exchange, capped at depth 3 so a signed token cannot
  grow an unbounded field). Impersonation issues a token indistinguishable from
  one the user obtained directly, so it is **off by default** — a client needs
  the explicit `urn:axiam:params:oauth:grant-type:may-impersonate` grant, and
  one without it is refused (`unauthorized_client`) rather than quietly
  downgraded to delegation. Every exchange is audited with client, subject,
  actor, kind, requested and granted scopes, audience and outcome; for
  impersonation that record is the *only* evidence the acting party was not the
  subject.

  v1 accepts AXIAM-issued subject tokens only — accepting another IdP's token
  means accepting whatever it asserts about the subject, and the trust
  configuration that makes that safe is its own feature (X4). A cross-tenant
  subject token answers `invalid_grant` rather than a distinct error, because
  learning a token is valid *somewhere else* is a tenant-enumeration signal.

  New rate-limit bucket `AXIAM__RATE_LIMIT__TOKEN_EXCHANGE_PER_MIN` (120): an
  exchange verifies an inbound JWT, reads the client registration and writes an
  audit record, and it is what an attacker holding one stolen token would
  hammer looking for a widening path. See
  [`docs/api/token-exchange.md`](docs/api/token-exchange.md).

- **OAuth2 Device Authorization Grant is reachable (RFC 8628, B2).** The
  grant's core, storage and state machine landed earlier; nothing was mounted,
  so no device could use it. Now: `POST /oauth2/device_authorization` issues
  the code pair, `POST /oauth2/token` serves
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` with the full §3.5
  answer table (`authorization_pending`, `slow_down`, `expired_token`,
  `access_denied`, `invalid_grant`), and
  `GET /api/v1/device/verify` + `POST /api/v1/device/decide` back the
  verification page. The endpoint is advertised in OIDC discovery, because a
  device that can read discovery is exactly the client that cannot be told the
  URL out of band.

  The verification endpoints live under `/api/v1`, not `/oauth2`, and that is
  the design: approval records the approver as the subject the token is minted
  for (so the caller must be authenticated), and a short typed code is
  guessable from another origin (so CSRF double-submit is what stops a
  malicious page approving on a victim's session — RFC 8628 §5.4's phishing
  shape from the other direction). Unknown, expired and already-decided codes
  answer identically, so the page is not an oracle for which codes are live.

  Two new rate-limit buckets, neither sized from benchmark capacity:
  `AXIAM__RATE_LIMIT__DEVICE_AUTHORIZATION_PER_MIN` (12) because the endpoint
  is unauthenticated *and* allocates state, and
  `AXIAM__RATE_LIMIT__DEVICE_VERIFY_PER_MIN` (10), the user-code brute-force
  bound — `RateLimitConfig::validate` now **asserts** the OWASP condition
  against the grant lifetime, so raising it past the point where an
  8-character typed code becomes guessable fails at startup rather than in an
  incident review. See [`docs/api/device-flow.md`](docs/api/device-flow.md).

- **Passkeys and security keys in the admin UI.** The server had shipped the
  full WebAuthn registration and authentication ceremonies for releases, but
  the frontend had zero WebAuthn references — the MFA page advertised passkeys
  as "Coming soon" and the login page could not exercise them. Both are now
  wired: enrol a platform passkey or a cross-platform security key from
  Profile → MFA methods, and sign in with a passkey via browser autofill
  (conditional mediation), an explicit button, or as a second factor. The MFA
  list distinguishes `Passkey` from `Security key` rather than labelling both
  "WebAuthn". All ceremony policy stays server-side.
- **Deny-effect selector in the role editor**, with a distinct `DENY` badge on
  granted permissions. Deny rules were creatable over the API from the moment
  B1 landed and invisible in the console — the worst of both worlds.
- **Frontend coverage matrix** (`claude_dev/frontend-coverage-matrix.md`) plus
  a CI check that fails when a REST handler module has no row, so a new server
  surface cannot ship without someone recording whether it needs a UI.
- **axe-core accessibility smoke suite** over the main pages and the
  design-system components the audit fixed, wired into the fast frontend CI job.
- **RBAC deny-override (explicit deny).** A role→permission grant now carries
  `effect: "allow" | "deny"`, defaulting to `"allow"`. A deny grant overrides
  **every** allow, at any depth of the resource hierarchy and at equal
  specificity — deny-override, not most-specific-wins. Closes SEC-040 and the
  "no explicit deny" entry in the comparison page's cons list. Check responses
  gain `reason_code` (`allowed` | `no_grant` | `denied_by_rule`) so a caller
  can tell "ask an admin for access" apart from "an admin has already
  decided". Fully backward compatible: existing grants and `effect`-less
  requests both mean allow, and no migration is required beyond the additive
  schema field.

- **AMQP transport encryption (`amqps://`).** Broker traffic was plaintext in
  every deployment artifact. `AmqpConfig` now accepts `amqps://` URLs with an
  optional TLS block (custom CA bundle, optional client certificate for mutual
  TLS toward the broker), and the prod compose stack and k8s manifests speak
  TLS 1.3 on port 5671 with the plaintext listener switched off. There is
  deliberately no verification-skip option: `ca_cert_path` covers the
  legitimate reason to want one. HMAC signing stays mandatory — TLS is
  confidentiality in transit, HMAC is end-to-end authenticity across broker
  hops, and neither substitutes for the other. SDK contract §8b.
- **gRPC strict session-revocation mode** (`AXIAM__GRPC__STRICT_REVOCATION`).
  Opt-in per-request revocation enforcement on the gRPC data plane, matching
  REST. See "Changed" for the default this makes explicit.
- **Read-replica routing primitive** (`AXIAM__DB__READ_REPLICAS`, off by
  default) with a documented staleness contract; authorization, identity and
  JWKS reads are replica-eligible, session revocation and write-path reads are
  pinned to the primary and cannot be configured otherwise.
- Rate-limit scenarios for the three limiter families that had none (`revoke`,
  gRPC admin, gRPC infra), so all eight families appear in the enforcement
  verdict table.

### Changed

- Quick-run benchmark runbook for alpha25 (AXIAM-only, p0/p2/p3)
- Execution log update 5b — SEC-096..SEC-107, and a runbook row the fix invalidated
- Contract 1.20 and the SEC-096..SEC-107 dispositions
- Correct the CA-trust claim and the nonce backstop's reach (SEC-105, SEC-106)
- Execution log update 5 — the tracked follow-ups
- Make the frontend job print the coverage it achieved
- Provision the scim:provision principal the SCIM scenario needs
- Detect stale vendored artifacts across the SDK repos (R5.8b)
- Execution log update 4 — R5.8 fan-out, merges, R5.9, R5.2 tail
- Ratchet the Rust line-coverage floor 80 -> 88 (R5.9)
- The two authored k6 scenarios are no longer owed (R5.11)
- Execution log update 2 — final wave status, residuals and new findings
- Add the first coverage floor to vitest.config.ts (R5.9)
- F4-bis review of everything post-2026-08-10 (R6)
- Drop the on-failure server-log dump entirely (R5.1)
- Shrink the smoke failure dump to 40 lines (R5.1)
- Clear the two clippy findings in the reactor test code (R2.2)
- Rustfmt the gate wiring and drop a literal test credential (R2.2)
- Prove X4 token exchange against a real Keycloak (R5.4)
- Close the X2 test gaps — Keycloak RPT compat and a deny-override property test (R5.3)
- Supply the three mandatory startup secrets to the smoke stack (R5.1)
- Assert native constraint validation on the login form (R4.7)
- Make the runtime-smoke failure legible and supply b3's password (R5.1)
- Drop needless borrows in the contract tests (R3.1)
- Join the grants_by_role declaration onto one line (R1.3)
- Add the F3 examples tree with a two-tier CI smoke job (R5.1)
- State the SEC-089 audience allow-list where operators and callers read it (R1.1)
- Refresh the frontend coverage matrix for the R4 surfaces
- Add the execution log for the 2026-08-15 remediation pass
- Add §22 Reactors and bump the contract to 1.18 (R2.1)
- Record token exchange's revocation posture where F4 asked for it (R1.2)
- Add A1's owed sustained-flood integration test (R5.2)
- Run the limiter suite as a dedicated job (R5.2)
- Add the missing flood scenarios and the two unwritten R7 cells (R5.2, R7)
- Correct the stale permissions row in the coverage matrix (R4.9)
- Emit CycloneDX SBOMs for the Rust workspace and frontend (R5.10)
- Truth up stale status lines across five planning docs (R5.11)
- Benchmark Run5 changes
- Consolidated remediation plan from the 2026-08-15 full verification
- Drop the owned copies totp-rs 5.x's Secret::Encoded required
- Keep the RFC 9449 `ath` vector in exactly one place
- Regenerate openapi.json for the contract 1.16 client fields
- Bump totp-rs from 5.7.2 to 6.0.0
- X5 — FAPI 2.0 readiness, conformance harness, and contract 1.15 (#319)
- Contract 1.14 + STRIDE model for the X6 single-use guarantee
- Subject_token_type becomes required (contract 1.13)
- Add X6 — make single-use redemption a guarantee (closes the #302 residual)
- Bump the minor-patch group across 1 directory with 7 updates
- Allow BSL-1.0 for xxhash-rust
- Dispatch /oauth2 errors on the error field (contract 1.12)
- Lift the §12.6 Swift/C/C++ deferral (contract 1.11)
- §20 — the UMA 2.0 contract the SDK fan-out implements
- Shrink test-job target/ so the gRPC relinks stop exhausting runner disk
- Bump Swatinem/rust-cache from 2.9.1 to 2.9.2
- Bump dtolnay/rust-toolchain
- Bump github/codeql-action/upload-sarif
- Bump taiki-e/install-action from 2.85.5 to 2.85.10
- Bump the minor-patch group in /frontend with 6 updates
- Bump actions/attest-build-provenance from 4.1.1 to 4.2.2
- Fold the single-use suite into one test binary
- E2e specs for the reactor console (X1)
- Record the reactor console as a P1 gap (X1)
- Correct the deny-override claim across the live doc set (F2) (#288)
- F4 review of the B-track; fix SEC-088 sub_kind confusion
- §16 preamble rewritten from tests, not greps (1.8.3)
- §16 preamble errata — five SDKs diverged (1.8.2)
- §16 preamble errata — three SDKs diverged, not two (1.8.1)
- Contract 1.8 — retry policy, decision memo, close(), telemetry (D5) (#283)
- Contract 1.7 — device_login credential-adoption errata (D6)
- Contract §12.7 logout helpers; server logout guide (D4)
- Contract §14 device grant, §15 token exchange; B5 design (D4)
- Drive the device-flow suite green — all 14 pass
- Answer the two questions that decide X3's cost, before starting it
- One shared test-password helper; lint the AMQP transport posture
- Add extra B-track features doc (X1-X5) — Reactors, UMA 2.0, MDS3, external-IdP exchange, FAPI 2.0
- Cut refresh rotation from five datastore round trips to three (A2/J2)
- Add A6 — AMQP transport encryption (amqps/TLS)
- Post-run-5 improvement plan — fixes, competitor gaps, frontend/SDK completion
- Update benchmarks page to run 5, add SDK and §10 sections
- Benchmark run 5 — release image, full matrix, three mysteries closed (#275)
- Run 5 targets the published 1.0.0-alpha24 image, not a local build
- **BREAKING (release builds): a plaintext `amqp://` broker URL is now
  refused** unless `AXIAM__AMQP__ALLOW_PLAINTEXT=true`. Mirrors the existing
  fail-closed posture for the AMQP signing key. Debug builds are unaffected,
  so `cargo test` and `cargo run` keep working untouched — but note that the
  dev, e2e and benchmark compose stacks all run the *published release image*
  and so are subject to the guard like any deployment. All three now set
  `AXIAM__AMQP__ALLOW_PLAINTEXT=true` explicitly, each with a comment stating
  why plaintext is acceptable for that stack. Any other release-image stack
  with an `amqp://` URL must do the same or move to `amqps://`; it will
  otherwise refuse to start, by design.
- **Rate limiting: enforcement now matches configuration in both directions.**
  gRPC families were admitting 1/20–1/33 of their configured ceiling under a
  single-IP flood (the shared 60-second pre-check was charging requests the
  per-second governor then rejected), while REST machine endpoints
  over-admitted by up to +50% (fixed-window boundary doubling). The shared
  counter now uses a sliding window, counts admitted capacity rather than
  arrivals, and refunds downstream rejections; a newly seen key gets its
  pro-rata share of the window plus an explicit, documented 10% burst
  allowance — except below 20/min (every human endpoint, no machine one),
  where smoothing a five-request budget would cost a legitimate first-time
  user a whole request for no security benefit. Rollback:
  `AXIAM__RATE_LIMIT__SHARED_WINDOW=fixed`.
- **Refresh rotation is three datastore round trips instead of five**, via an
  atomic `consume_by_token_hash` (which also removes the read-then-delete
  window rather than tolerating it) and a TTL cache for the per-refresh tenant
  lookup. Single-use rotation, the user-status check, and consuming expired
  tokens are all unchanged.
- **Documented: gRPC does not check session revocation by default.** A user
  who logs out keeps passing gRPC authorization until their access token
  expires (up to 15 minutes). This was always true; it is now written down,
  and `AXIAM__GRPC__STRICT_REVOCATION=true` changes it.
- **gRPC `CheckAccessRequest.subject_id` is now optional**, the way the REST
  check body's has always been: an **empty** value means "the subject in the
  verified token" instead of being refused as a malformed UUID. A non-empty
  value must still equal the token's subject — gRPC has no `authz:check_as`
  cross-subject form. Empty carries the meaning rather than the field becoming
  proto3 `optional`, because that is a cardinality change `buf breaking`
  refuses. Purely a widening: every request that worked before still works.

### Deprecated

- **gRPC `CheckAccessResponse.deny_reason` — superseded by `reason`, removed at
  2.0.** The REST decision body has always called the human-readable reason
  `reason`; the gRPC one called the identical string `deny_reason`, so every SDK
  speaking both transports reconciled the two names itself, and not all of them
  reconciled them the same way (SDK-Q10). `CheckAccessResponse` now carries
  **`reason` (field 4)** with explicit presence — absent on an allow, present on
  every refusal, exactly the REST shape — and `deny_reason` is marked
  `[deprecated = true]` while continuing to carry the identical string.

  Nothing breaks today: both fields ship until **AXIAM 2.0**, where
  `deny_reason` is removed. Renaming it now would have broken every deployed
  gRPC client on the wire for no behavioural gain. Clients should read `reason`
  and fall back to `deny_reason` only when `reason` is absent *on a refusal*,
  which means the server predates this change. The rule, and the SDK-side
  obligations that go with it, are in `sdks/CONTRACT.md` §11.2 rule 9
  ("Amended 2026-08 (SDK-Q10)", contract 1.19).

### Fixed

- Normalize extension-less --scenario; read matrix trees in rl-prod-check
- Delete must report NotFound for a foreign or unknown id (SEC-104)
- Deprovisioning must revoke live sessions and refresh tokens (SEC-098)
- Correct the gate's deny paths and refuse an undispatchable registration (SEC-099, SEC-100, SEC-101)
- Stop token exchange stripping sender-constraining (SEC-096, SEC-097, SEC-102)
- B5 back-channel logout URI must be reachable from AXIAM (R5.1)
- B5 must send tenant_id on the RP-initiated logout URL (R5.1)
- Declare the containerized reactor test queue durable, not transient (R2.4)
- Close the three HIGH findings from the F4-bis review (SEC-093, SEC-094, SEC-095)
- Configure a real OIDC issuer URL for the compose stack (R5.1)
- Generate the reactor test fixture's password instead of hard-coding it (R2.3)
- B2 read tenant_id from the wrong path in the /auth/me response (R5.1)
- B2 must send tenant_id to /oauth2/device_authorization (R5.1)
- Correct the role-assignment status codes and stop carrying a literal test password (R5.1)
- B1 asserted 201 where the API returns 204 (R5.1)
- Use express-rate-limit in the B5 RP example (R5.1)
- Close the CodeQL findings in the B3 and B5 examples (R5.1)
- Allow registering the device-code and token-exchange grants
- Enforce bearer SubjectConfirmationData — Recipient, NotOnOrAfter, InResponseTo (R1.5, SEC-005)
- Key batch grants per tenant and document the widening fallback (R1.3)
- Stop claiming the RBAC engine has no deny-override (R4.4)
- Surface delete failures on the tenants page (R4.6)
- Gate every protected route and fail closed on a null /auth/me (R4.5, R4.7)
- Keep proof_replay_repo out of SamlFederationService::new
- Port TOTP to totp-rs 6.0's builder, struct Secret and Token
- The authorization-code grant joins the layered single-use mechanism
- X6 — single-use redemption becomes a guarantee (#302)
- Repair the db test build, split the frontend format helpers
- Commit the vendored MDS trust anchor, which .gitignore ate
- Give resource delete and child create a key to collide on
- Run the serialisation tests and both deployments on surrealkv
- Wire X2 into the server binary and regenerate the derived artifacts
- Stop device-grant and PAR single-use depending on conflict detection
- Decide the ticket race in `consume` instead of asking SurrealDB to
- Serialise single-use consumes for device grants and PAR
- Keep the FormDialog footer reachable on tall forms
- Register the reactor permissions and routes (X1b)
- Deny-override precedence pass — end-to-end tests + SEC-092 (#289)
- Box ClientOutcome::Found — B5's fields tripped large_enum_variant
- Classify the device verification paths; B5 registration groundwork
- Give the authorization test fixture B3's new `act` claim
- One authenticate_client, and use the J1-aware rate-limit check (B3)
- Apply SDK_BENCH_CONCURRENCY to the C++ client, not just its workers (D2/J6)
- Record the Python bench's event loop and prefer uvloop (D1/J5)
- Close the three SDK-harness audits — TS baseline, C# accounting, Rust CPU (D3/J7/J8/J8b)
- Make the required container env provable, and stop dropping investigation artifacts (E1/E2)
- Repair the two specs C1/C2 invalidated
- Set ALLOW_PLAINTEXT on the three release-image stacks A6 broke
- Generate the budget test's password; bump dev-only nanoid past GHSA-2v37-7h3g-55p8
- Exempt human-scale limits from the cold-entry seed (A1 follow-up)
- Pre-mint the refresh session pool inside the login budget (A5/J4)
- Close the two-layer starvation and boundary over-admission (A1/J1)
- Repair the dry-run matrix — teardown, seed idempotency, mTLS probe
- Realign rate-limit assertions with SEC-079; fix run-5 preflight
- Align the footer link columns

### Security

- **The authorization-code grant joins the layered single-use mechanism
  (schema v37).** `authorization_code.consume` was the fourth single-use
  consume in `axiam-db` and the only one X6 left alone — it was outside #302's
  scope. It was not broken: its redemption is a single statement, so it already
  ran in the storage engine's own transaction and two concurrent callers
  conflicted on one key. What it lacked was the second layer.

  It now carries both, identically to the other three: the guarded `UPDATE`
  inside an explicit `BEGIN`/`COMMIT`, and a per-attempt `redemption_id` read
  back in a **separate query after that transaction commits**. The read-back
  must stay outside the transaction — inside one, snapshot isolation shows
  every racer its own write and every racer believes it won.

  The reasoning is the same one that kept the nonce on the other three: a code
  redeemed twice is two token pairs from one authorization, conflict detection
  is not a documented SurrealDB guarantee, and the cost is one extra write and
  one extra read on an operation that happens once per login. A losing racer
  still answers `NotFound`, exactly as an unknown code does, so no caller can
  distinguish "someone else just redeemed this" from "no such code".

  `authorization_code_consume_serialises` now runs 50 rounds of 8 racers rather
  than one, and a new `an_authorization_code_redemption_stamps_its_nonce`
  asserts the second layer directly — a race test alone cannot tell a two-layer
  mechanism from a one-layer one when the engine arbitrates either way. Threat
  T-164 in the STRIDE model is updated accordingly.

- **Single-use redemption is now a guarantee, conditional on a persistent
  storage engine (X6, closes #302).** UMA permission tickets, RFC 8628 device
  grants and RFC 9126 PAR `request_uri`s could each admit a second concurrent
  redemption at a measured ~1 in 640 — two RPTs from one authorization
  decision, two token sets from one user approval, or a replayable
  authorization request. All three consume paths now run **two** layers rather
  than choosing between them: the guarded `UPDATE` is back inside an explicit
  transaction, so the storage engine arbitrates and aborts every loser, and the
  per-attempt redemption nonce is read back in a separate query *after* that
  transaction commits, catching any conflict the engine silently missed. The
  read-back must stay outside the transaction — inside one, snapshot isolation
  shows every racer its own write and all of them believe they won.

  A double redemption now needs two independent failures. The first layer is a
  measured property of the engine (`tools/surreal-race-probe`: zero double
  winners in 40 000 contended attempts on `surrealkv` and 9 600 on `rocksdb`,
  against 12–23 in 1 200 on the in-memory engine), so **a deployment MUST run
  `surrealkv:` or `rocksdb:` and MUST NOT run `memory:`** — see the new section
  at the top of `docs/deployment/README.md`. The shipped compose files and k8s
  StatefulSet already comply.

  `axiam-server` now attests the storage engine at startup. SurrealDB 3.2.4
  publishes no datastore identity over the wire — neither `/version`, nor
  `INFO FOR ROOT` including its `system`/`nodes`/`config` sections, nor any
  `session::*` function — so today that attestation logs a WARN saying the
  engine could not be attested. The hard guard is written and tested: when a
  SurrealDB release does expose the engine, startup refuses a `memory`
  datastore unless `AXIAM__DB__ALLOW_MEMORY_ENGINE=true`, and a unit test fails
  on the bump that makes the name available.

  The probe becomes a version-bump gate: `.github/workflows/surreal-race-probe.yml`
  re-measures `surrealkv` at 5000 × 8 in both shapes whenever `Cargo.lock` moves
  `surrealdb`, `surrealdb-core` or `surrealkv`, and fails on any double-winner
  round. Results are recorded, version-pinned, in
  `tools/surreal-race-probe/RESULTS.md`.

- **SEC-088 (fix): token exchange no longer mints a `sub_kind`/`sub` mismatch.**
  Exchanging to the machine audience rewrote `sub_kind` to `OAuth2Client` while
  leaving `sub` as the subject user's UUID — the one combination the
  `sub_kind`-tells-you-how-to-read-`sub` contract says cannot occur.
  `sub_kind` now always carries through unchanged from the subject token; the
  audience alone conveys "this token reached the M2M audience by exchange." A
  regression test exchanges a user token to `aud=axiam:m2m` and asserts
  `sub_kind == User` and `sub` unchanged.
- **SEC-089 (decision): the token-exchange audience allow-list stays
  `redirect_uris`, documented loudly instead of split into a dedicated field.**
  Adding a redirect URI to a client also authorises it as a token-exchange
  audience for that client; there is no separate audience allow-list in v1.
  This is now stated on `TokenExchangeRequest::audience`, at both allow-list
  check sites in `token_exchange.rs`, on the `redirect_uris` field docs in the
  client-management handler, in `docs/api/token-exchange.md#audience`, and in
  the generated OpenAPI schema. A dedicated `allowed_token_targets` field
  remains the intended eventual fix.
- **SEC-090 (decision): an impersonation exchange intentionally resets the
  actor-chain depth bound.** Impersonation produces a token indistinguishable
  from one the subject obtained directly, so it starts a new, unlinked chain
  rather than extending the delegation one it grew out of. No code change:
  impersonation already requires the dedicated `may-impersonate` grant, and
  the per-hop lifetime cap still bounds every chain regardless of depth.
  Recorded so the reset is not rediscovered as a surprise.
- **SEC-091 (doc): token exchange's revocation posture is now stated where an
  operator will find it.** Exchange does not consult session revocation — the
  same standing posture as non-strict access-token validation elsewhere in
  AXIAM — bounded by two properties already enforced in code: the exchanged
  token's lifetime can never exceed the subject token's remaining lifetime,
  and its granted privilege is always a subset of the subject's and the
  client's scopes. Documented in `docs/security-profiles.md` (Session-revocation
  posture) and cross-referenced from `docs/api/token-exchange.md#sec-091`.
- **SEC-092 (fix): an unrecognised permission-grant `effect` no longer reads
  back as `allow`.** `PermissionGrantRow::try_into_grant` used to default an
  unparseable `effect` to `Allow`; under deny-override that silently defeated
  every deny for the affected role during a rolling upgrade that wrote a newer
  effect value an older node could not parse. The row is now dropped instead
  — it contributes neither an allow nor a deny, decisions fall through to the
  remaining grants and ultimately to default-deny — and logged at `error`
  rather than `warn`, since reaching that branch means the datastore was
  written outside both the API validator and the schema `ASSERT`.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Add the Threat Modeling & Security section
- Service-account client_credentials grant + SEC review (#267)
- Cross-replica decision-cache invalidation over RabbitMQ fanout
- Install the client-secret hasher at startup (OBS-1 fail-closed gate)
- Key client-secret hashing with the server pepper (OBS-1)
- **Service accounts can now authenticate via OAuth2 client-credentials.**
  `POST /api/v1/service-accounts` and `rotate-secret` have always returned a
  `client_secret` to the operator — but **no flow accepted it**. A service
  account's only working authentication path was mTLS
  (`POST /api/v1/auth/device`); the client-credentials grant verified against
  the `oauth2_client` table only, and nothing ever compared
  `service_account.client_secret_hash` against a presented secret.

  The grant now dispatches on the `client_id` prefix — `oa_` for `oauth2_client`,
  `sa_` for `service_account`, both server-generated and disjoint, so one lookup
  still suffices. The prefix is **not** a security decision: it only selects the
  table, and the presented secret must still verify against the row found.

  Three deliberate properties:
  - **The secret is verified before the status check**, so a caller cannot
    distinguish "exists but disabled" from "does not exist" by timing. A
    non-Active account returns the same generic `invalid_client`.
  - **No scope may be requested.** A service account registers no scopes, and
    the subset rule leaves the empty set as the only valid request; its
    authorization comes from the roles assigned to it, as on the mTLS path.
  - **The token's `sub` is the service-account id**, not the client id, and its
    `aud` is `axiam:m2m`, so §4.3/`SEC-006` route narrowing keeps it off user
    routes. A service account is now the same principal however it authenticated
    — see the breaking device-audience change below, which makes the mTLS path
    stamp `axiam:m2m` as well.

- **Legacy client-secret hashes in `service_account` are now countable
  (§15.2).** `count_legacy_secret_hashes(tenant)` plus a startup warning.
  With the grant above in place these rows now migrate lazily on first
  authentication, exactly as `oauth2_client` rows do; the count covers the case
  migration cannot reach — a service account that never authenticates — which is
  what decides whether the legacy hash arm can be retired. **Rotation** clears
  such a row.
- **CI gate: remediation evidence must resolve on `main` (§11.2).**
  `scripts/check-remediation-evidence.py` parses the remediation tables in
  `claude_dev/security-analysis-*.md` and verifies every cited commit is
  reachable from `origin/main` in the repository it claims. A recorded commit
  hash is not evidence a fix shipped — a hash exists the moment a commit is
  authored, on any branch — and this pass caught a real instance of a fix
  recorded as remediated while still unmerged. Rows that cannot be verified are
  printed individually under an explicit `SKIPPED, NOT VERIFIED` banner rather
  than passing silently.

- **`sdks/CONTRACT.md` §10.1 — minimum local-verification set (normative).**
  States once, for every SDK, what a guard must check before turning a token
  into an identity: signature with `alg` pinned before key lookup, `exp`
  REQUIRED, `nbf` honoured when present, `tenant_id` asserted against the
  configured tenant, `iss`/`aud` checked when configured, and a named bounded
  clock skew — all fail-closed. Written because `SEC-071` and `SEC-080` were the
  same defect found independently in two SDKs: each verified a different subset,
  and each subset looked complete in isolation.

### Changed

- Close the review series; make the website section handoff-ready
- Fix the §22.3 residuals (#272)
- Verify §20/§21 — every finding closed
- Bump the minor-patch group across 1 directory with 3 updates
- Record the rule-8 guardrail tests as closed (§21)
- Close SEC-086 fully and SEC-087, fix the CHANGELOG inversion (#269)
- Verify d15878a2 — device audience narrowed; SEC-086 partial, SEC-087 new
- Close SEC-086 and the §17 residuals, narrow the device audience (#268)
- Verify §16 and review the new service-account grant
- Bump pem from 3.0.6 to 4.0.0
- Bump the minor-patch group with 2 updates
- Bump taiki-e/install-action from 2.85.2 to 2.85.5
- Bump github/codeql-action/upload-sarif
- Bump the minor-patch group in /frontend with 8 updates
- Bump docker/login-action from 4.5.1 to 4.6.0
- Bump hadolint/hadolint-action from 3.3.0 to 3.4.0
- Close the §15 partials and observations (#259)
- Verify §14 — SEC-085 closed, no open findings remain
- Close every open item from the 2026-08-02 security analysis (§13) (#258)
- Final verification pass — §12 claims confirmed; one new HIGH (SEC-085)
- Close §4 residual 2 — cross-replica cache invalidation shipped
- Record the CONTRACT §10.1 sweep — five new findings; correct §10.7
- Normative SDK local-verification set; close residual 10.4-3 as misdescribed
- Verify the SEC-079/080 remediation; all findings closed
- Record §10 remediation status as claims pending verification
- Independent re-verification pass; sync threat model for T-145
- Add exact-command reference to the run-5 runbook; fix three harness defects it exposed
- Generate the query-plan fixture password instead of hard-coding it
- Add run-5 runbook; add CONTRACT §13 webhook verification
- Record remediation status for SEC-071..078 and T-145
- Fix authz-path table scans, add session-validation cache and CC stage timings
- Add 2026-08-02 code-level security analysis
- Add public-facing Threat Modeling & Security website section
- Update benchmarks page to run 4 and add resource usage
- Run-4 analysis — post-fix matrix verified, resource usage, prod-limit guidance
- **⚠ BREAKING — a certificate-authenticated device now receives a machine
  token (`aud: axiam:m2m`), not a user token.** `POST /api/v1/auth/device`
  stamped `aud: axiam:user`, so any device that authenticated by mTLS passed
  **every** user-facing route guard. It now stamps `axiam:m2m`, matching the
  client-credentials grant: a service account is the same principal however it
  authenticated, and §4.3/`SEC-006` route narrowing finally applies to both.

  **What breaks.** A device token is no longer accepted on user-facing REST
  routes. It *is* accepted on the authorization-check endpoints — `POST
  /api/v1/authz/check` and `/api/v1/authz/check/batch` — which are the
  machine-facing surface and were widened in the same change so that no
  required device call started failing. Any other endpoint a fleet calls with a
  device token must be migrated deliberately; that access was implicit rather
  than designed.

  **Before upgrading**, check whether your devices call anything beyond the
  authz-check endpoints. SDK guards fronting a resource server that accepts
  device callers must be configured to expect `axiam:m2m` (`CONTRACT.md` §10.1
  rule 6, §12.1) — a guard set to `axiam:user` will now reject device tokens,
  which is the narrowing working as intended.

  gRPC is unchanged: its interceptor accepts both audiences on all services, so
  the m2m/user split is REST-only.

### Fixed

- Supply the mandatory auth pepper to release-mode stacks
- Propagate session-revocation failures; warn on mintable rate-limit key; verify remediation evidence
- Decouple gRPC admin ceiling from authz; bound infra family; tenant-filter member_of; reorder session-cache invalidation
- SDK bench correctness/telemetry + run-5 harness prep (I9-I19)
- Correct gRPC units, scope limits per method, revise internet defaults
- **The cache-invalidation publisher no longer serialises mutations behind a
  network round-trip (§15.3.4).** The channel-slot mutex was held across the
  broker confirm, so every access-narrowing mutation in the process queued on
  one lock while the heartbeat task contended for it — a throughput cliff under
  a slow broker, and a regression against the pre-§13.4 code, which shared the
  channel with no lock at all. The lock now covers only channel acquisition. The
  failure path clears the slot **only if it still holds the same channel**, so a
  concurrent reopen is not discarded.

- **`with_previous_pepper` now carries the weak-pepper warning (§15.3.7)** that
  `from_pepper` has always emitted. Lower impact — a previous key can only
  verify existing hashes, never produce one — but an operator rotating *away*
  from a weak pepper is precisely who should be told it was weak.

- **Cache-invalidation liveness heartbeats (§13.4 observation 1).** Decision-cache
  trust followed **consumer** liveness alone. A party with broker `configure`
  rights could `queue.unbind` a replica's queue from the fanout exchange and the
  replica would notice nothing: its consumer stays subscribed to a queue nothing
  routes to, so trust stays on and it keeps serving cached allows it will never
  be told to invalidate. The publisher sees nothing either — `mandatory` is off,
  so the broker acks an unroutable message. Invalidations were silently
  suppressed, bounded only by `decision_cache_ttl_secs`.

  Each replica now publishes a **self-addressed heartbeat** every
  `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_HEARTBEAT_SECS` (default `10`) and
  watches for its own to come back — a round trip that exercises the whole loop
  (publish → exchange → binding → queue → consumer), so an unbound queue breaks
  it immediately. After three consecutive missed intervals the cache is marked
  UNTRUSTED and the replica falls back to uncached evaluation.

  The watchdog can only **revoke** trust, never grant it: trust is still granted
  in exactly one place, by the consumer on a successful subscribe, so it can
  never resurrect trust on a replica whose consumer has died. Heartbeats never
  touch the cache and never enter the replay-nonce guard. Only applies when
  cross-replica broadcast is enabled. (Superseded below: heartbeats can no
  longer be disabled, and the interval is clamped to `1..=60`.)

- **Cached authorization decisions are now invalidated on user delete/update
  (§13.4 observation 9).** `users::update` and `users::delete` did not invalidate,
  so a deleted or deactivated user's cached `Allow` survived on every replica
  until the TTL expired. Nothing on the session-authenticated request path
  re-reads user status, so the cache was the only place the stale grant could be
  cleared. Both handlers now flush the affected subject.

- **Pepper rotation is no longer an unversioned hard break (§13.4 observation 3).**
  `AXIAM__AUTH__PEPPER` keys client-secret hashing, and the `v2.hs256$` tag
  versions the *algorithm*, not the *key* — so rotating the pepper invalidated
  **every** client secret at once, and every OAuth2 client and service account
  had to be re-issued in lockstep with the restart.

  Set the new `AXIAM__AUTH__PEPPER_PREVIOUS` to the outgoing value for the
  duration of a rotation: pre-rotation hashes still verify, and each secret is
  transparently rewritten under the new pepper the first time its owner
  authenticates, so the rotation drains itself with no downtime and no
  re-issuance. Nothing is ever *written* under the previous key. **See the
  rotation procedure in `docs/deployment/README.md` before rotating.**

  A stored key id was deliberately not used instead: it would hand anyone with a
  table dump an offline oracle for testing pepper guesses, which does not exist
  today. Both keys are tried unconditionally while a rotation is configured, so
  response time does not reveal which pepper era a row is in.

- **Service-account client secrets can now migrate hash schemes (§13.4
  observation 4).** `service_account` wrote the current scheme on create/rotate
  but had no `upgrade_client_secret_hash`, so an existing row never migrated no
  matter how often it authenticated — meaning the legacy v1 verifier arm could
  not be retired on the strength of "no v1 `oauth2_client` rows remain". The
  repository now exposes the same tenant-scoped compare-and-swap upgrade the
  OAuth2 client repository has, which also carries pepper-rotation rewrites.
  (Superseded above: the seam has no production caller because nothing verifies
  a service-account secret, so these rows migrate by **rotation**, not lazily.)

- **The cache-invalidation publisher recovers its channel (§13.4 observation 2).**
  It held one channel created at startup and never replaced, while the consumer
  side was fully supervised with backoff — so a single channel-level exception
  made every access-narrowing mutation return `503` for the rest of the process
  lifetime, clearing only on restart. The channel is now opened lazily and
  reopened after any failure.

- **Cross-replica authorization decision-cache invalidation over RabbitMQ (§4.2, threat-model `T-88`).**
  The decision cache invalidated **process-locally**: on a replica that did not
  handle the mutation, a revoked grant could stay `Allow` until its entry
  TTL-expired (default 5 s). That residual was documented and accepted; it is
  now closable. Setting `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`
  (on top of `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=true`) publishes every
  invalidation to the **fanout** exchange `axiam.authz.cache.invalidate`; each
  replica binds its own exclusive auto-delete queue
  `axiam.authz.cache.invalidate.<replica-uuid>` and applies what it receives,
  so a revocation reaches *all* replicas in broker-latency time. Fanout, not a
  work queue: a shared queue would deliver each invalidation to exactly one
  consumer and leave every other replica stale.

  **Default off, and inert when off.** With the switch unset, `invalidate_*` is
  local-only and infallible, no AMQP dependency is acquired by enabling the
  cache, and the previously documented TTL-bounded behaviour is unchanged.

  **Two deliberate behaviour changes when it is on**, both loud:
  - A mutation whose broadcast the broker does not confirm returns **503**
    (`"could not be broadcast to other replicas"`). The database write is
    durable but the fan-out did not happen, and reporting success would hand
    back the TTL window the operator enabled this to remove. These mutations are
    idempotent in the narrowing direction — retry is safe.
  - A replica whose invalidation consumer is not connected (startup, broker
    outage, partition) **stops serving from its cache** and evaluates every
    check against the database — correct, just slower — instead of serving
    allows it can no longer invalidate. Logged at ERROR
    (`AuthZ decision cache UNTRUSTED …`) and surfaced as `trusted` / `bypassed`
    on the periodic `AuthZ decision cache stats (D7)` line. Trust follows the
    consumer's connection liveness **only** — no inbound message can revoke it,
    so a captured broadcast cannot be used as a cache-disabling lever.

  Messages carry the existing §8 envelope (`CacheInvalidationMessage`):
  per-tenant HKDF-SHA256 subkey, `key_version >= 2` floor, per-message `nonce`,
  and an `issued_at` freshness window
  (`AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_SKEW_SECS`, default 30 s, tighter
  than the 5-minute AMQP default because an invalidation is only useful for
  about as long as the cache TTL). Nonce dedup is **per replica, in memory** —
  never the shared durable nonce store, which on a fanout would let one replica
  win and make all the others reject the invalidation as a replay. The
  publisher's own echo is a no-op, and cannot loop: a received message only ever
  reaches `DecisionCache`, never the publishing path. Granularity is exactly the
  cache's existing `invalidate_subject` / `invalidate_tenant`; no finer key is
  invented.

  Requires `AXIAM__AMQP__SIGNING_KEY` (already mandatory) to be shared by every
  replica. Documented in `docs/deployment/README.md`, `docs/admin/README.md` and
  `docs/deployment/authz-read-path.md`.

- **Client secrets are now hashed with HMAC-SHA256 keyed by the server pepper (OBS-1).**
  OAuth2 client secrets and service-account secrets were stored as an unsalted,
  single-round SHA-256 digest — safe only while every secret is 32 CSPRNG bytes with
  no operator-supplied path, an assumption held by nothing stronger than a code
  comment. The digest is now keyed, so a database dump is not offline-attackable
  without the pepper, and the guarantee no longer depends on secret entropy.
  HMAC rather than a KDF is deliberate: the client-credentials grant stays
  MAC-bound, not KDF-bound, and does not regress (verification is now
  allocation-free, where it previously allocated a `String` per request).

  **Operator action required.** `AXIAM__AUTH__PEPPER` is now **mandatory** — a
  release build fails closed at startup if it is unset, the same posture as
  `AXIAM__AUTH__SIGNING_KEY`/`AXIAM__AMQP__SIGNING_KEY` (SECHRD-08 / D-05c).
  There is no unkeyed fallback: silently degrading when unconfigured is exactly
  what OBS-1 objected to. A debug build resolves a documented dev-only pepper
  with a warning. Do not change the pepper after deployment without re-issuing
  every client secret — v2 hashes are not portable across peppers.

  Existing hashes cannot be re-derived (only the digest was stored), so the
  scheme is versioned and migrates lazily. Stored hashes are now tagged
  `v2.hs256$<hex>`; an untagged 64-hex value is verified against the legacy
  scheme and, **on a successful verification only**, rewritten in the new scheme
  with a compare-and-swap so a concurrent secret rotation is never clobbered. A
  failed verification never rehashes and never writes. No schema change and no
  backfill: migration completes as each client next authenticates.

  `axiam_db::hash_client_secret` is removed; hashing is a method on
  `axiam_auth::client_secret::ClientSecretHasher`, so no call site can hash
  without a key. `OAuth2ClientRepository` gains `upgrade_client_secret_hash`
  (breaking for out-of-tree implementors).

- **Session-revocation failures are no longer silently swallowed (OBS-3).**
  `invalidate`, `invalidate_user_sessions` and `cleanup_expired` never checked
  the DELETE result, so a statement-level database error was discarded and the
  method returned `Ok(())` — logout, password-reset revocation and MFA reset
  reported success when the statement may have failed. All five session-deleting
  methods now propagate a `DbError`. Cache invalidation is deliberately ordered
  *above* the newly-fallible step in every path, so a failing DELETE cannot
  strand a positive cache entry.

- **Startup advisory when the rate-limit bucket key is attacker-mintable (§4.1).**
  Under `AXIAM__RATE_LIMIT__KEY=client_id` the whole bucket key is read from the
  unauthenticated form body before the credential check, so a caller rotating
  `client_id` values mints fresh buckets. The shipped default (`ip`) is silent;
  `client_id` now emits a `warn!` naming the caveat and pointing at the sizing
  guide, and `ip_client_id` a softer `info!` — its unforgeable IP half confines
  the collateral to the attacker's own source.
- **gRPC admin ceiling no longer derives from the read-sized authz ceiling
  (SEC-079).** See the entry below for the units correction that made this
  necessary.

### Security

- **A client-existence oracle survived on the `authorization_code` grant
  (SEC-086, second pass).** The first pass unified every token-endpoint
  `error_description` behind one constant, but only two of the three grants
  ordered their checks safely. On `authorization_code` the client lookup ran
  *before* the secret-presence check and the grant-type check ran *before*
  secret verification, so an unauthenticated caller could still separate "no
  such client" from "client exists" — with no secret at all, and again with any
  dummy secret. Both checks now follow verification, matching
  `client_credentials` and `refresh_token`. `unauthorized_client` is now
  reachable only by a caller who has already proven possession of the secret.

- **The failed-client-auth audit row could be written into any tenant
  (SEC-087).** `/oauth2/token` is unauthenticated and takes `tenant_id` from a
  query parameter, so the audit row added in the previous change let an
  anonymous caller append rows to an arbitrary — or nonexistent — tenant's
  append-only log. The tenant is now resolved before the write; the
  caller-supplied `client_id` is truncated; and the recorded IP is the
  transport peer address, with the forgeable `X-Forwarded-For` value kept in
  metadata under a name marking it untrusted.

- **Neither half of the decision-cache staleness bound is operator-removable any
  more (§15.2).** Two gaps compounded: `decision_cache_ttl_secs` was an
  unbounded `u64` (unlike `cleanup_interval_secs`, clamped since T-04-35), and
  the cross-replica heartbeat that shortens the undelivered-invalidation window
  could be switched off with `..._HEARTBEAT_SECS=0` and only a warning. An
  operator could therefore set a multi-hour stale-allow window *and* disable the
  mechanism that detects a replica whose queue has been unbound.

  The TTL is now clamped to 300 s — in the accessor `build_decision_cache`
  calls, not in `main.rs`, so every construction path is covered. Heartbeats
  cannot be disabled while broadcast is on; out-of-range intervals clamp to
  `1..=60`. The `0` escape hatch was introduced in this same unreleased change,
  so removing it breaks nothing.

- **A replayed heartbeat can no longer satisfy the liveness watchdog (§15.2).**
  Heartbeats bypass the replay `NonceGuard` deliberately — they arrive on a
  fixed interval from every replica and would evict real invalidation nonces
  from its bounded capacity. That left a narrow path: a party with broker rights
  who captured one signed heartbeat could replay it inside the freshness window
  to keep a replica's watchdog satisfied while its queue was unbound, which is
  the exact adversary the heartbeat exists to detect. Acceptance is now bound to
  nonces the replica itself published and has not yet seen back.

## [1.0.0-alpha23] - 2026-08-02

### Added

- Rust benchmark improved release build optimizations
- Present the client certificate in the PHP SDK bench
- Wire TLS into the C# SDK bench (CA + client certificate)
- Present the client certificate in the TypeScript SDK bench
- Wire TLS into the Kotlin SDK bench (CA + client certificate)
- Present the client certificate in the Java SDK bench
- Present the client certificate in the Python SDK bench
- Present the client certificate in the Rust SDK bench
- Present the client certificate in the Go SDK bench

### Changed

- All eleven SDK benches now pass the client-cert gate
- Complete the STRIDE threat model in Threat Dragon format

### Fixed

- Make the p2-tls13 and p3-mtls SDK matrices pass
- Make the p3-mtls path actually reachable end to end

## [1.0.0-alpha22] - 2026-07-31

### Added

- Add a dry-run mode to rehearse the matrix in minutes
- Raised RAM resources in benchmarks to improve Keycloak performance (Axiam and Zitadel performs well even with 1024m)
- **OAuth2 Device Authorization Grant is reachable (RFC 8628, B2).** The
  grant's core, storage and state machine landed earlier; nothing was mounted,
  so no device could use it. Now: `POST /oauth2/device_authorization` issues
  the code pair, `POST /oauth2/token` serves
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` with the full §3.5
  answer table (`authorization_pending`, `slow_down`, `expired_token`,
  `access_denied`, `invalid_grant`), and
  `GET /api/v1/device/verify` + `POST /api/v1/device/decide` back the
  verification page. The endpoint is advertised in OIDC discovery, because a
  device that can read discovery is exactly the client that cannot be told the
  URL out of band.

  The verification endpoints live under `/api/v1`, not `/oauth2`, and that is
  the design: approval records the approver as the subject the token is minted
  for (so the caller must be authenticated), and a short typed code is
  guessable from another origin (so CSRF double-submit is what stops a
  malicious page approving on a victim's session — RFC 8628 §5.4's phishing
  shape from the other direction). Unknown, expired and already-decided codes
  answer identically, so the page is not an oracle for which codes are live.

  Two new rate-limit buckets, neither sized from benchmark capacity:
  `AXIAM__RATE_LIMIT__DEVICE_AUTHORIZATION_PER_MIN` (12) because the endpoint
  is unauthenticated *and* allocates state, and
  `AXIAM__RATE_LIMIT__DEVICE_VERIFY_PER_MIN` (10), the user-code brute-force
  bound — `RateLimitConfig::validate` now **asserts** the OWASP condition
  against the grant lifetime, so raising it past the point where an
  8-character typed code becomes guessable fails at startup rather than in an
  incident review. See [`docs/api/device-flow.md`](docs/api/device-flow.md).

- gRPC rate limits are now scoped **per method family** instead of server-wide (I2). One
  bucket each for authz-check (`axiam.v1.AuthorizationService`), identity-read
  (`axiam.v1.UserInfoService`, `axiam.v1.TokenService`) and admin
  (`axiam.v1.UserService`), with gRPC reflection and health explicitly never limited and
  an unrecognized path failing safe into the strictest bucket. Two new knobs,
  `AXIAM__GRPC__GRPC_IDENTITY_PER_SEC` (default 5x the authz ceiling = 500/s) and
  `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` (default a flat 10/s — see the posture note under
  *Security* below); leaving `GRPC_IDENTITY_PER_SEC` unset derives it from
  `AXIAM__GRPC__GRPC_AUTHZ_PER_SEC`, so a posture preset still moves that pair with one
  variable. Previously a `GetUserInfo` read — measured at 12 665/s — was throttled
  by the *authz* ceiling, because a single server-wide bucket made an authorization sizing
  decision into a userinfo sizing decision
- Startup advisory for mis-sized machine limits: when the shipped `internet` defaults are
  what a process is actually enforcing (no posture preset, no machine limit pinned by
  hand) and the sustained 429 ratio on the machine endpoints exceeds ~50% over a 5-minute
  interval, the server logs "your limits are throttling what looks like legitimate machine
  traffic; see rate-limit-sizing". Built on the write-behind rate-limit counter's existing
  flusher pass — no new background task, no new timer, and human endpoints are excluded
  from the ratio by construction (a 429 storm on `/auth/login` is a credential-stuffing
  signal, not a sizing signal)
- Benchmark dry-run mode (`just bench-dry-run`, `just dry=1 bench-run`) — rehearses the
  whole target × profile matrix over the same bring-up/seed/run/tear-down path in minutes,
  grading each cell on the k6 client contract (connect, request, expected response) instead
  of on performance, so a break surfaces before an hours-long matrix commits to it
- Optional **session-validation cache** (I6), `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS`
  (default `0` = off). Every authenticated REST request re-reads the `session` row behind
  the access token's `jti` to enforce D-15 revocation; that read is not covered by the
  authorization decision cache, which is why turning the decision cache on lifted gRPC
  authorization checks 13.1x but REST checks only 5% in benchmark run 4 — the gRPC
  interceptor has no equivalent read. The cache stores **positive answers only**, carries
  each session's own `expires_at` (so expiry is never extended), and is invalidated by every
  session-deleting method on the repository, so on a single replica a logout still takes
  effect immediately. Multi-replica deployments inherit the same bounded-staleness caveat as
  the decision cache and should leave it off or match its TTL
- `AXIAM__SERVER__TCP_NODELAY` (default `true`, I5) — actix-web leaves `TCP_NODELAY` unset
  unless asked, so the REST listener ran with Nagle's algorithm enabled while the gRPC
  listener (tonic, which defaults it on) did not. Set `false` to restore the previous
  behaviour for A/B measurement
- Per-stage timing instrumentation on the OAuth2 client-credentials path (I5) —
  `client_lookup_us`, `secret_verify_us`, `tenant_lookup_us`, `token_mint_us`,
  `handler_total_us` on the `oauth2.client_credentials` span, plus `exchange_us`,
  `serialize_us` and `response_body_bytes` from the token endpoint, re-emitted as DEBUG
  events on `target: "axiam::perf"`. Measurement is unconditional (five `Instant::now()`
  reads, well under 0.1% of the handler) and only reporting is gated by the tracing level
- `crates/axiam-db/tests/authz_query_plan_test.rs` — `EXPLAIN`-based query-plan pins for
  the authorization hot path, so a rewrite that reintroduces a table scan fails in CI rather
  than in production. Includes witness tests proving the removed forms really did scan
- [`docs/deployment/authz-read-path.md`](docs/deployment/authz-read-path.md) — what one
  authorization check costs against SurrealDB, which cache removes which round-trip, and a
  design note on read-replica topology for authorization reads (analysis only; not
  implemented)

### Changed

- Revised the shipped `internet` machine-endpoint rate-limit defaults (I3), sized from the
  run-4 measured capacity of each endpoint: `TOKEN_PER_MIN` 20 → **120**,
  `INTROSPECT_PER_MIN` 10 → **600**, `AUTHZ_CHECK_PER_MIN` 300 → **1800**,
  `REVOKE_PER_MIN` 10 → **60**. The old numbers sat four to five orders of magnitude below
  the machine's ceiling (token 20/min against ~163 000/min of capacity) and broke the first
  healthy integration behind a NAT without protecting anything the new ones fail to
  protect; every revised value still stays 25–2 700x below measured capacity. **Human
  endpoints (login, register, password-reset, MFA) are unchanged** — they are sized against
  credential guessing, never against capacity. The `gateway`/`mesh` presets are unchanged.
  If you pinned any of these with an env var, nothing changes for you: explicit env still
  beats both the preset and the shipped default

### Fixed

- Hold a live pool reference in repositories, not a boot-time clone
- Two **full table scans on the authorization hot path** (I7). Every uncached authorization
  check — REST, gRPC and AMQP alike — walked the whole `grants` table (every role-to-permission
  grant of every tenant) and the whole `has_role` table (every role assignment of every user
  of every tenant), because both predicates were written in forms the SurrealDB planner
  cannot serve from an index: `WHERE meta::id(in) IN $role_ids` wraps the indexed field in a
  function call, and `WHERE in IN (SELECT VALUE out FROM member_of WHERE ...)` leaves a
  correlated sub-select on the right-hand side. `EXPLAIN` reported
  `TableScan { pre_decode_filter: "no (unsupported predicate)" }` for both. They now compare
  against bound record ids and a pre-resolved `LET` binding respectively and plan as
  `IndexScan` over the existing `idx_grants_unique` / `idx_has_role_unique` composite indexes
  — no schema change, identical rows returned. The cost was invisible on a small seed and
  grew with total database size, which is consistent with SurrealDB showing up as the
  product's throughput ceiling in benchmark run 4
- gRPC rate limits were enforced at **1/60th of the configured rate** (I1). The gRPC
  ceiling is per second, but the cross-replica shared pre-check runs the same fixed
  60-second window as the REST limiter and was handed the per-second number verbatim; since
  the stricter of the two cooperating layers wins, `AXIAM__GRPC__GRPC_AUTHZ_PER_SEC=100`
  admitted ~100 requests per *minute*. The per-second → per-window conversion now happens
  once, at the layer boundary, with a saturating multiply, and the production constructor
  takes per-second ceilings so a caller cannot get the units wrong again. Found by benchmark
  run 4's production-posture pass. **Read the gRPC admin-ceiling entry under *Security*
  below before upgrading** — correcting these units raised every gRPC ceiling 60x, which is
  a posture change and not only a units fix
- Stale DB handles after a reconnect: every repository was built at boot from a one-time
  `pool.handle_for_repo()` **clone** of the pooled SurrealDB connection, so when the pool's
  reconnect loop evicted a poisoned connection (observed ~7 minutes into a sustained load
  run) every repository stayed pinned to the dead one and returned 401 permanently until
  the process restarted — while `/ready`, which probes through the pool slot, still
  reported healthy. Repositories now hold a live `DbHandle` over the pool slot and resolve
  the current connection per query, so a swap is picked up on the very next query. The REST
  `AppState.db` (bootstrap handler, tenant seeder) and the gRPC layer's handle held the same
  boot-time clone and were fixed the same way
- `meta.json` could be written as invalid JSON when a host fact spanned two lines — a
  `docker version` against an unreachable daemon prints an empty line and *then* fails, so
  the `|| echo unknown` fallback produced a literal newline mid-string and took `report.py`
  down with an "Invalid control character" for the whole run

### Security

- **gRPC admin/credential-check ceiling is now an absolute 10/s (600/min per IP), not the
  authz ceiling (SEC-079). This is a posture change — read it even if you skipped the
  units fix above.** Correcting the gRPC rate-limit units (I1, under *Fixed*) changed what
  every gRPC ceiling actually enforces from `N` per **minute** to `N` per **second**. The
  units bug had been accidentally supplying 60x more protection than the configuration
  said, so an operator who reads only "corrected gRPC units" will not realise their
  deployed gRPC ceiling rose 60x on upgrade. That matters most on
  `axiam.v1.UserService/ValidateCredentials`, which performs a real Argon2id password
  verification (~19 MiB of memory arena each): its per-IP ceiling would have gone from
  ~100/min to ~6 000/min — a 60x increase in online password-guessing throughput and in the
  Argon2id CPU a caller can conscript. The admin family therefore no longer derives from
  `AXIAM__GRPC__GRPC_AUTHZ_PER_SEC` at all; it takes a CPU-appropriate absolute default of
  10/s, unchanged by `AXIAM__RATE_LIMIT__PROFILE`, so raising the authz ceiling for
  service-mesh capacity can no longer widen credential guessing as a side effect. The
  family holds only `GetUser` and `ValidateCredentials`; the high-volume identity read is
  `GetUserInfo` on `UserInfoService`, which is in the identity-read family and unaffected.
  **Action:** if a provisioning or admin workload legitimately exceeds 600 `UserService`
  calls per minute from one source IP, pin `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` — explicit
  configuration still wins over both the default and any posture preset. Per-account
  lockout, the shared failure metering and the process-wide crypto semaphore are unchanged
- gRPC reflection and health are no longer an **unlimited pass-through**. The family is
  selected by prefix-matching the client-supplied gRPC `:path` (`/grpc.reflection.`,
  `/grpc.health.`) and used to bypass both limiter layers entirely. Neither service is
  registered today — requests terminate `Unimplemented`, so the practical effect was
  unmetered HTTP/2 stream churn rather than database work — but registering a health
  service would have made it a genuinely unmetered endpoint. It now has its own bucket at a
  fixed 100/s per IP: orders of magnitude above any real probe cadence, so a liveness probe
  still answers during an incident when every other family is saturated, while the surface
  stops being unbounded
- Group-membership traversal on the authorization read path now carries a read-time tenant
  predicate. `get_user_role_assignments` resolved `member_of` edges with no
  `out.tenant_id` filter; this was not exploitable — group membership is validated against
  the tenant at write time and the outer `has_role` predicate still confined the resulting
  role — but it left group-inherited roles as the one authorization edge with no read-time
  tenant check, so a migration or bulk import writing `member_of` directly would have
  bypassed it. The predicate is served by the existing `idx_member_of_unique` index; the
  query-plan pins confirm the plan is still an `IndexScan`
- Session-cache invalidation now runs immediately after the `DELETE` commits, before the
  deleted rows are deserialized, in `consume` and `invalidate_user_sessions_except`. The
  `DELETE` has already succeeded at the database once the await returns, so a deserialize
  failure of the returned BEFORE image used to return early and leave a **positive**
  session-validation cache entry live for up to the TTL — a deleted session that kept
  validating. Only reachable with the opt-in
  `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS` enabled
- **Session revocation no longer reports success when the `DELETE` failed (OBS-3).**
  `SessionRepository::invalidate`, `invalidate_user_sessions` and `cleanup_expired` awaited
  their `DELETE` and returned `Ok(())` without ever calling `.check()` or `.take()`, so a
  statement-level SurrealDB failure was discarded — logout, password-reset session
  revocation and MFA reset all told the caller sessions were revoked when the statement may
  never have run. All five session-deleting methods now `.check()` the response and
  propagate a `DbError`, which surfaces as `500` at `POST /api/v1/auth/logout` and the GDPR
  disable path rather than as a silent `204`. Cache invalidation deliberately still runs
  **before** the new fallible step, so the ordering fix above cannot be reintroduced: an
  erroring `DELETE` drops the cache entry (costing at most one avoidable re-read) instead of
  stranding a positive "still valid" entry
- Startup **warning** when `AXIAM__RATE_LIMIT__KEY=client_id` is active. In that mode the
  rate-limit bucket key for `/oauth2/{token,introspect,revoke}` is the `client_id` read from
  the unauthenticated form body (RFC 6749 §2.3.1) **before** any credential check, so a
  caller rotating `client_id` values mints a fresh bucket per value; under this mode those
  limits are a fairness control between cooperating clients, not an anti-abuse control, and
  the mode assumes an edge (mTLS / API gateway / WAF) that already authenticates callers.
  The warning names that and points at `docs/deployment/rate-limit-sizing.md` §5. The
  shipped default (`ip`) is not attacker-mintable and stays **silent**; the partially
  mintable `ip_client_id` gets a softer `info!` note, because its source-IP half still
  prevents a third party from exhausting a known `client_id`'s bucket from elsewhere. No
  behaviour or limit changes — advisory only, matching the I3 machine-traffic advisory and
  the session-validation cache's startup `warn!`
- CI now verifies that **remediation evidence actually shipped**
  (`scripts/check-remediation-evidence.py`, wired into `docs-ci.yml`). A remediation record
  citing a commit hash is not evidence a fix merged — a hash exists the moment a commit is
  authored, on any branch, and the 2026-08-03 review pass caught a real instance (a Swift
  fix recorded as remediated while still unmerged). Every `(finding id, repo, commit)`
  triple in a remediation table of `claude_dev/security-analysis-*.md` must now resolve to a
  commit reachable from the default branch of the repo it claims: locally via
  `git merge-base --is-ancestor`, and for the out-of-tree SDK repos via the GitHub API when
  the token can read them. Rows that cannot be verified are printed as **SKIPPED by name**
  rather than passing silently, and a row that cannot be parsed into a triple **fails** the
  check naming the row

## [1.0.0-alpha21] - 2026-07-30

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha20.

## [1.0.0-alpha20] - 2026-07-30

### Added

- Opt-in rate-limit posture presets + TLS/h2 tuning surface (G7, G8 in progress)
- G9 — throttle-aware metrics and the gRPC/REST authz analysis
- G2 harness countermeasures, G4 refresh fix, G5 cache-sweep scenario
- Per-task data-collection script for the pre-MVP plan
- Run-3 benchmark page refresh + benchmark-derived sizing docs

### Changed

- Add the run-4 execution runbook
- Bump the version marker to 1.6 and record the follow-up audit findings
- Add §9 rule 6 — single-flight guard implementation invariants (contract 1.6)
- Bump frontend/coverage/website-publish Node from 20 to 22
- Bump jsonwebtoken from 10.4.0 to 11.0.0
- Bump jsdom from 29.1.1 to 30.0.1 in /frontend
- Use the obviously-fake password fixture convention in the users split test
- Verify the write-behind clamp fix on a local rl-fix-local build
- Document the write-behind shared counter and its security bound
- Note why REST and gRPC each hold their own shared counter
- Adapt the shared-store middleware suite to write-behind counting
- Serve shared rate-limit decisions from the write-behind counter
- Add write-behind SharedRateLimitCounter + increment_by
- Mark the bench admin default in h5-revocation-check.sh as a throwaway fixture
- H10(5): finalize §6 execution record with the validated H10 outcome
- H10(4): report.py — settle_timeout refusal is now scenario-aware, not session-wide
- H10(3): consistency pass — methodology.md §12 + append §6 execution record
- H10(2): E4 — fourth public benchmark draft
- H10(1): consistency pass — reconcile PRIVATE_BENCH_ANALYSIS.md with H2/H3/H4/H5/H9 verdicts
- H8(5): profile-scope SDK result storage, README truthful status table, per-language TODO notes
- H8(4): wire BENCH_CA_CERT into 5 SDK benches for p2, integrate E1.3 overhead table into report.py
- H8(3): fix refresh-op concurrency in python/typescript benches (HARNESS-SPEC required conc=1, neither implemented it)
- H8(2): fix server CSRF header-echo + go bench org_slug — both blocked every SDK bench end-to-end
- H8(1): per-language SDK bench fixes — rust seed env, python venv, ts npm link, go.sum, java compile, csharp preflight, php minimum-stability
- H7(1): confirm the REST/gRPC classifier wiring live; correct the stale G9 note
- H7(3b,4): measure the gateway rate-limit preset live; close the Keycloak p0-vs-p2 login asymmetry
- H7(1,3a,5): protocol-variant label, maintainer sign-off block, H4 control-build fix
- H6(7): measure the CC clamp control instead of asserting it, and price the noise
- H6(6): publish the B2 position — TLS priced, HTTP/2 acquitted, CC still open
- H6(5): close B2 in the private analysis
- H6(4): document bench_http_proto in the methodology metric list
- H6(3): the h2 hypothesis is refuted by counting connections
- H6(2): h6-tls-proto task + a connection/worker-affinity probe
- H6(1): capture the negotiated HTTP protocol, and make the h1 control honest
- H5(4,5): decision-cache verdict — default STAYS opt-in, flip blocked on C1/C2/C4
- H5(3): automate the live-stack revocation check; run the K-sweep under TLS
- H5(1): fix the three decision-cache defects surfaced by the G5 review
- H9: DB-pool default decision — keep pool_size=1, close negative
- H2: G1 endgame — the "post-seed transient" is the shared rate-limit write
- H1: drain pause after settle gate to prevent straggler-traffic contamination
- H4: jemalloc as the release-container default allocator (executes G6 PASS)
- H1.5: report.py refuses cells whose meta records settle_timeout:true
- H1.2: fix bench-matrix results-dir clobber + fail-fast task-script guard
- H1.1: settle gate v2 — concurrent burst probe replaces serial canary
- H3: flip authz batch strategy default to coalesced (G3 decision)
- Phase H plan from the verified 2026-07-28 G-task results
- Use UUIDv7 for persisted record identifiers
- Amend CONTRACT to 1.5 from the cross-SDK §12 conformance review
- Add CONTRACT §12 OIDC/SSO relying-party helpers (contract 1.4)
- Add SDK OIDC/SSO relying-party helpers implementation plan
- Correct the published client_id rate-limit guidance with its security caveat
- G7 rate-limit posture decision record
- G8 security-profiles update + implementation status for the pre-MVP plan
- G8 — B2 HTTP/2 investigation and the ALPN knob fix
- Bump base64 from 0.22.1 to 0.23.0
- Bump the minor-patch group in /frontend with 12 updates
- Bump actions/download-artifact from 4.3.0 to 8.0.1
- Bump taiki-e/install-action from 2.83.2 to 2.85.2
- Bump bufbuild/buf-action from 1.4.0 to 1.5.0
- Bump coverallsapp/github-action from 2.3.7 to 2.3.8
- Bump docker/login-action from 3.4.0 to 4.5.1
- Use UUIDv7 for persisted record identifiers
- Amend CONTRACT to 1.5 from the cross-SDK §12 conformance review
- Add CONTRACT §12 OIDC/SSO relying-party helpers (contract 1.4)
- Add SDK OIDC/SSO relying-party helpers implementation plan
- Run-3 analysis, D9 experiment script, pre-MVP improvement plan

### Fixed

- Select jsonwebtoken 11's rust_crypto backend explicitly
- Stop charging GET /api/v1/users to the users_create limiter
- Make g1-dbdirect's direct SurrealDB probe actually run
- Resolve g1-dbdirect's DB credentials from the running stack
- Interrupt-safe teardown for every task that holds a stack
- Unwedge the G1 tasks' telemetry sampler
- Dial gRPC over TLS in p3-mtls; record real gRPC status
- Resolve p3-mtls client cert path from any CWD

## [1.0.0-alpha19] - 2026-07-25

### Fixed

- Migrate react-router-dom v7 -> react-router v8 (GHSA-qwww-vcr4-c8h2)

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Workspace coverage improvements toward >=90% (T2-T6), scanner-clean
- Plan to push Coveralls badge over 90% with per-task model picks
- Ratchet line-coverage floor 77 -> 80 and surface achieved total
- Runtime-generate the new-password arg in confirm_reset test
- Close residual gaps in password_reset and pgp
- Satisfy rustfmt, clippy, and CodeQL on the new coverage tests
- Exclude axiam-server binary composition root from coverage
- Cover SAML/OIDC non-xmlsec logic and negative paths
- Broker-free seams for authz/audit consumers + fix auth rand_core
- Cover residual repository CRUD/error paths + seeder + nonce-replay
- Cover cleanup.rs expiry sweeps and erasure pipeline branches
- Cover federation/auth/webhook/password-reset/rbac error paths
- Round-2 test-coverage plan for server + C SDK with per-task model picks
- Bump docker/build-push-action from 6.15.0 to 7.3.0 (#213)
- Bump @testing-library/jest-dom in /frontend (#216)
- Bump actions/setup-node from 6.4.0 to 7.0.0 (#214)
- Bump dtolnay/rust-toolchain (#212)
- Test-coverage improvement plan for server + 11 SDKs (2026-07-23 baseline) (#227)
- Bump the minor-patch group in /frontend with 8 updates (#215)
- Bump actions/checkout from 7.0.0 to 7.0.1 (#211)
- Bump actions/attest-build-provenance from 2.4.0 to 4.1.1 (#210)
- Correct model attribution and add phase dates to roadmap (#226)
- Rewrite laptop runbook for run 3 against released 1.0.0-alpha17

## [1.0.0-alpha17] - 2026-07-22

### Changed

- Updated dependencies for security fixes

## [1.0.0-alpha16] - 2026-07-22

### Added

- Add AXIAM gRPC userinfo scenario + protocol-efficiency pairing
- Implement UserInfoService and integration tests
- Add gRPC UserInfoService/GetUserInfo (contract 1.3)
- Add missing SDKs, gRPC + config docs, real benchmark data
- Implement run-2 follow-up tasks (A8, A9, D10, D11, report polish)

### Changed

- Use a random seeded-user password in userinfo tests
- Add gRPC userinfo implementation plan
- Run-2 analysis (1.0.0-alpha15) — update public/private bench docs + plan

### Fixed

- Make concurrent batch future boxable behind AuthzChecker trait

## [1.0.0-alpha15] - 2026-07-21

### Added

- F2 — DbPool of N independent handles, wire repositories, close CQ-B48
- F1 — connection-pool design doc + boundary instrumentation
- D7 — decision caching behind a flag (default off) with revocation invalidation
- D8 — configurable rate-limiter key (ip|client_id|ip_client_id)
- D3 — native mTLS (client-certificate) auth
- B1 — bound concurrent Argon2id hashing (perf + memory-DoS fix)
- AXIAM native (in-process) TLS for the p2-tls13 profile
- TLS profiles for keycloak + zitadel; RSA certs; port pre-flight
- Auto-provision Zitadel client via management API

### Changed

- Regression test for gRPC-over-TLS crypto provider
- Fix stale F1/F2 status rows (still showed "planned" post-merge)
- Mark E1.2 done (four stub SDK benches wired)
- Wire the four stub SDK benches (c, cpp, kotlin, swift)
- Cargo fmt F2 (DbPool)
- Cargo fmt F1 instrumentation wiring
- Laptop re-run runbook + Phase F (DB connection pooling)
- Cargo fmt (rustfmt CI fix)
- Per-task implementation status table
- D9 — optional jemalloc allocator for RSS-retention experiment
- Drive gRPC over TLS at p2 (native gRPC TLS wiring)
- B3 — JWKS in-process cache + HTTP caching headers (ETag/304)
- D1 — coalesce same-subject authz batches + tracing
- B2 — TLS 1.3 throughput diagnosis + fixes on token endpoints
- Zitadel gRPC benchmark coverage
- AMQP async-authz load harness design
- Real Zitadel login via session API v2 (password verification)
- SurrealDB tuning investigation — preliminary static analysis
- Re-run protocol — median-of-N, DB tuning, laptop runbook, prod posture
- Harness correctness & honesty (A1–A7)
- Expand plan E1 — implement & validate the SDK client benches
- Benchmark improvement implementation plan; refine throttling assessment
- Add public + private analysis of the first full benchmark run
- Re-enabled pepper and moved compose to latest AXIAM image version

### Fixed

- Make Keycloak and Zitadel seed users loginable
- Install ring rustls CryptoProvider so gRPC-over-TLS works
- Serialize F1 gauge tests against shared-static race (flaky CI)
- Give the E2E backend-startup step real timeout margin
- Correct actix test app-factory return type (D8 integration test)
- Fill new config fields in remaining test literals
- Clippy collapsible-if, grpc test field, OpenAPI drift
- Gate bench-up on target HTTP readiness

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Require organization context for login/refresh (#204)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- Add --changelog to summarize commits into CHANGELOG.md

### Changed

- Wire org context into the TypeScript bench; list all 11 SDKs in README (#199)

### Fixed

- Wire Keycloak TLS via entrypoint; stop passing empty KC_HTTPS_*
- Correct image labeling metadata for GHCR
- Drop --optimized from Keycloak first start
- Dial gRPC plaintext regardless of HTTP TLS profile
- Merge tlsOptions() into gRPC scenarios so cert-skip applies
- Skip k6 server-cert verify for private-CA TLS profiles
- Neutralize rate limits so p0 measures endpoint capacity
- Apply the configured password pepper when hashing the admin (#200)
- Don't set AXIAM__AUTH__PEPPER (breaks bootstrap-admin login)
- Write resource CSV rows; configure OAuth2/optional secrets; skip OAuth2 when unset
- Supply org context on login; make bench-down work without secrets
- Provide mandatory AMQP signing key for the AXIAM target
- Bootstrap AXIAM secrets in bench-up; auto-track image tag
- Correct just variable-override ordering so bench-matrix works

## [1.0.0-alpha3] - 2026-07-16

Third alpha. Build/release tuning and project-infrastructure changes only. No
server runtime or API behavior changes — the OpenAPI specification is
byte-for-byte identical apart from its `info.version` string.

### Added

- **Public marketing & documentation website**, deployed to GitHub Pages.

### Changed

- **Release build profile** — added `[profile.release]` to the workspace-root
  `Cargo.toml`, tuned for execution speed first and footprint second:
  `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`.
  Cargo only honors profiles at the workspace root, so this single section
  covers `axiam-server` and every crate it links. `panic = "abort"` is
  intentionally omitted to preserve per-request panic isolation on the
  long-running REST/gRPC/AMQP server. Release builds are slower in exchange for
  faster runtime.

## [1.0.0-alpha2] - 2026-07-16

Second alpha. Adds the SDK declarative-authorization contract and release-prep
polish; no server runtime/API behavior changes.

### Added

- **CONTRACT.md §11 — Declarative Authorization Helpers**: the canonical
  `require_auth` / `require_access(action, resource[, scope])` / `require_role`
  vocabulary layered on the §10 guard, with the per-language naming map and
  normative semantics (subject propagation, 401/403/400/503 error mapping,
  fail-closed on transport error, no decision caching). Marked SHOULD-level and
  recorded as non-breaking/additive; contract version bumped to 1.1.
- README build/coverage/license badges.

### Changed

- Roadmap "Development Progress": Phase 17 (SDKs) and Phase 18 (security audit)
  marked Done.

### Fixed / CI

- Added a free-disk-space step to the heavy Rust `test` and `cargo-llvm-cov`
  jobs to prevent the RabbitMQ disk-space alarm that intermittently failed CI.

## [1.0.0-alpha1] - 2026-07-16

Patch release over `1.0.0-alpha` that fixes the release pipeline so the
aarch64 server binary and the OpenAPI drift gate build cleanly. There are no
functional or API changes — the OpenAPI specification is byte-for-byte
identical apart from its `info.version` string.

### Fixed

- **aarch64 release build** — the *Build Release Binary (aarch64)* job failed
  at "Install build dependencies" because the native `ubuntu-24.04-arm` runner
  intermittently could not reach `ports.ubuntu.com` (IPv6 unreachable, IPv4
  timeouts). The apt step now forces IPv4, prefers Azure's in-network ports
  mirror, and retries with backoff, without changing the installed package set.
- **OpenAPI version drift** — the REST spec's `info.version` was a hardcoded
  literal that fell out of sync with the crate version and failed the OpenAPI
  drift gate. It is now bound to `CARGO_PKG_VERSION`, so it always tracks the
  workspace version and cannot drift on a future version bump.

[1.0.0-alpha1]: https://github.com/ilpanich/axiam/releases/tag/axiam-server/v1.0.0-alpha1

## [1.0.0-alpha] - 2026-07-15

First alpha release of AXIAM (Access eXtended Identity and Authorization
Management). This is an early, pre-production preview intended for evaluation
and feedback — APIs and data models may still change before the beta and
stable releases.

### Added

- **Multi-tenancy** — organizations as top-level entities containing fully
  data-isolated tenants; all domain entities (users, groups, roles,
  permissions, resources, certificates) are tenant-scoped.
- **Authentication** — username/password (Argon2id), MFA (TOTP), social login
  and certificate-based (mTLS) authentication; EdDSA (Ed25519) JWT access
  tokens with opaque, single-use, rotating refresh tokens.
- **Authorization** — additive, default-deny RBAC engine with role
  inheritance through hierarchical resources, scopes for sub-resource
  granularity, and group-inherited role assignments.
- **OAuth2 / OpenID Connect** — authorization server and OIDC provider
  (Authorization Code + PKCE, Client Credentials, Refresh Token).
- **Federation** — SAML SP and OpenID Connect federation for cross-domain SSO.
- **APIs** — REST (Actix-Web, OpenAPI-documented), gRPC (Tonic) for
  low-latency authz checks, and AMQP (Lapin) for async/deferred authz, audit
  ingestion and event notifications.
- **PKI** — per-tenant X.509 certificate management signed by an organization
  CA, with CA private keys encrypted at rest (AES-256-GCM); GnuPG/OpenPGP
  integration for audit signing and encrypted data exports.
- **Auditing** — append-only audit logging.
- **Webhooks** — real-time event notifications to external systems, signed
  with HMAC-SHA256.
- **Admin frontend** — React + TypeScript administration UI.
- **Packaging & deployment** — multi-arch (amd64/arm64) container images and
  standalone server binaries, Docker Compose and Kubernetes manifests.
- **Client SDKs** — Rust, TypeScript, Python, Java, C#, PHP and Go SDKs, each
  released in its own repository against the shared API contract.

[1.0.0-alpha]: https://github.com/ilpanich/axiam/releases/tag/axiam-server/v1.0.0-alpha
