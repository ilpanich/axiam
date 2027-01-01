# What Vault `sign-verbatim` puts into a leaf (#957)

Measured 2026-12-28 against `hashicorp/vault:1.20` (server 1.20.4, the version the
compose files and k8s manifest use) and `hashicorp/vault:1.18.3`. The results are
the same on both, except where noted.

## Verdict

- Every leaf AXIAM asks for, from each key type and profile, fits
  `LEAF_EXTENSION_ALLOW_LIST` (`crates/axiam-pki/src/cert.rs`), with and without
  URL settings on the mount.
- `sign-verbatim` copies **every** extension a CSR requests into the leaf, except
  `basicConstraints` (ignored, with a warning). That includes the authority key
  identifier, a foreign subject key identifier and private OIDs.
- AXIAM's CSR check refuses all of them before Vault. It lets through only
  `basicConstraints` and a `subjectKeyIdentifier` of the CSR's own key.
- Confirmed: the post-issue check would not notice a copied CRL distribution point,
  AIA or certificate policies extension. It would also miss a copied SAN, keyUsage,
  extendedKeyUsage, SKI, AKI or Freshest CRL. For all of these the CSR check is the
  only guard.

## How it was called

As `vault_pki.rs` does it: mounts `pki` and `pki_int` tuned as in
`docs/pki/README.md`, root by `root/generate/internal`, intermediate by
`intermediate/generate/internal`, `sign-intermediate` (`max_path_length: 0`,
`use_csr_values: false`) and `set-signed`, with a token holding only the documented
policy. Leaves by `pki_int/issuer/<id>/sign-verbatim`, no role, with `csr`, `ttl`
in seconds, `format`, `key_usage`, `ext_key_usage`, `ext_key_usage_oids` and
`exclude_cn_from_sans: true`. One CA per key algorithm (Ed25519, RSA-4096, P-384,
P-521), signing a leaf key of the same algorithm.

## 1. AXIAM's own leaves

| Extension | OID | Critical | Value | Present | Fits |
|---|---|---|---|---|---|
| keyUsage | 2.5.29.15 | yes | digitalSignature; plus keyEncipherment for RSA client and server leaves | always | yes |
| extendedKeyUsage | 2.5.29.37 | no | clientAuth, serverAuth or documentSigning (`1.3.6.1.5.5.7.3.36`), only the one asked | always | yes |
| subjectKeyIdentifier | 2.5.29.14 | no | computed by Vault | always | yes |
| authorityKeyIdentifier | 2.5.29.35 | no | the issuer's | always | yes |
| subjectAltName | 2.5.29.17 | no | the CSR's DNS and IP names | server leaf | yes |
| cRLDistributionPoints | 2.5.29.31 | no | from `config/urls` | when configured | yes |
| authorityInfoAccess | 1.3.6.1.5.5.7.1.1 | no | OCSP and CA issuers from `config/urls` | when configured | yes |
| freshestCRL | 2.5.29.46 | no | `delta_crl_distribution_points` | when configured; 1.20 only (1.18.3 ignores the setting) | yes |

No leaf carried `basicConstraints`, certificate policies or a repeated extension.

## 2. CSRs that ask for an extension

P-384 leaf, client profile. "CSR check" is `ca::inspect_csr` with
`CertService::sign_csr`; "post-check" is `assert_leaf_profile` on the leaf Vault
returned, had the CSR check let the request through.

| CSR asks for | What the leaf carries | Critical | CSR check | Post-check |
|---|---|---|---|---|
| cRLDistributionPoints | the CSR's, **instead of** the configured one | no | refuses | misses |
| authorityInfoAccess | the CSR's, **instead of** the configured one | no | refuses | misses |
| certificatePolicies | copied | no | refuses | misses |
| subjectAltName | copied | no | refuses | misses |
| keyUsage keyCertSign, cRLSign | the CSR's; the `key_usage` parameter is discarded (`ext_key_usage` still applies) | yes | refuses | misses |
| extendedKeyUsage serverAuth, codeSigning | the CSR's; `ext_key_usage` is discarded (`key_usage` still applies) | no | refuses | misses |
| basicConstraints CA:TRUE, pathlen | nothing; warning "ignored during issuance" | - | allows | accepts, rightly |
| subjectKeyIdentifier of its own key | copied | no | allows | accepts, rightly |
| subjectKeyIdentifier, foreign value | the CSR's value | no | refuses | misses |
| authorityKeyIdentifier, foreign value | the CSR's value, **instead of** the issuer's | no | refuses | misses |
| freshestCRL | copied | no | refuses | misses |
| nameConstraints | copied | yes | refuses | **refuses** |
| AD SID `1.3.6.1.4.1.311.25.2` (harmless value) | copied | no | refuses | **refuses** |

Other CSR shapes:

| CSR shape | Vault | AXIAM's CSR check |
|---|---|---|
| Microsoft extension-request attribute (`1.3.6.1.4.1.311.2.1.14`) | not copied | not relevant |
| second `extensionRequest` attribute | **copied** | reads every such attribute |
| second value inside one `extensionRequest` | not copied | not relevant |

## Could the post-check compare the values?

Since 1.10.0 (TA-33) it does, without a new Vault call: signature, issuer name,
subject, key, validity, names, usages, and the key identifiers of point 1 where
they are present. Certificate policies stay on the list, as an operator may have
Vault add them, and point 2 is still a proposal.

1. Without a new Vault call: require the leaf's authority key identifier to equal
   the issuing CA's subject key identifier, and its subject key identifier to be an
   identifier of the certified key (`is_key_identifier_of`). Drop certificate
   policies from what a remote signer may return: nothing here emitted them.
2. CRL distribution points, AIA and Freshest CRL can be compared with Vault's
   settings: `GET <mount>/issuer/<ref>` returns `crl_distribution_points`,
   `issuing_certificates`, `ocsp_servers` and (1.20) `delta_crl_distribution_points`;
   where these are empty, `GET <mount>/config/urls` applies, with `{{issuer_id}}`,
   `{{cluster_path}}` and `{{cluster_aia_path}}` expanded from `config/cluster`.
   This needs `read` on those paths, a change to the token policy that existing
   deployments would have to make before a fail-closed check could be turned on.
   The precedence between issuer and mount settings was not measured here.

## Repeat it

```sh
TOKEN=$(openssl rand -hex 16)
docker run -d --name vault-measure -e SKIP_SETCAP=true \
    -e VAULT_DEV_ROOT_TOKEN_ID="$TOKEN" -p 127.0.0.1:18200:8200 hashicorp/vault:1.20
sleep 5
VAULT_TOKEN="$TOKEN" python3 scripts/measure-vault-sign-verbatim.py http://127.0.0.1:18200
docker rm -f vault-measure
# then the same with hashicorp/vault:1.18.3
```

The script needs Python 3 and OpenSSL 3. It prints each leaf's extensions (OID,
critical flag, whether it fits the list, DER value) and the post-check's answer. Its
copy of the allow-list and of the profiles has to follow the code.

## Not covered

- AXIAM itself was not run against this Vault. The CSR check column comes from
  reading `ca.rs`; the post-check column applies the same OID list and CA test to
  the real leaves.
- CSRs were made with `openssl`, not with `rcgen` as AXIAM's generate path does.
- A CA imported into Vault (BYOK) and issuer-level URL settings were not tried.
- A CSR whose extension request AXIAM's parser cannot decode but Vault's can was
  not searched for.
