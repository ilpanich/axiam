//! Mutual-TLS client authentication and certificate-bound tokens
//! (RFC 8705) — X5.1.
//!
//! Two mechanisms live here, and RFC 8705 keeps them deliberately separate
//! because they answer different questions:
//!
//! - **§2, client authentication.** *Who is this client?* The certificate
//!   replaces the shared secret at the token endpoint. AXIAM implements both
//!   variants: `tls_client_auth` (PKI — the certificate chains to a CA the
//!   deployment's listener trusts, and AXIAM matches a registered subject DN
//!   or SAN) and `self_signed_tls_client_auth` (the certificate *is* the
//!   registered credential, matched by thumbprint).
//! - **§3, sender-constrained tokens.** *May this bearer use this token?* The
//!   access token carries a `cnf.x5t#S256` confirmation naming the
//!   certificate it was issued to, so a stolen token is inert without the
//!   corresponding private key.
//!
//! # Where the trust actually comes from
//!
//! Nothing in this module verifies a certificate chain, and it must not: by
//! the time a [`PresentedCertificate`] exists, rustls has already verified the
//! peer chain against the configured client-CA bundle during the TLS 1.3
//! handshake (`axiam-server`'s `on_connect` hook → `VerifiedClientCert`). This
//! module's job is the *matching* step — deciding whether the certificate the
//! transport verified is the one this particular client registered.
//!
//! That division is why the `X-Client-Certificate` proxy header, which the
//! device-auth extractor accepts as a fallback, is **not** accepted here. That
//! header is an assertion by a reverse proxy; for device authentication, where
//! the certificate is looked up against a per-tenant issued-certificate table,
//! a deployment can reasonably choose to trust its own proxy. For OAuth2
//! client authentication under a FAPI profile it cannot: FAPI 2.0 requires the
//! authorization server to authenticate the client, and a header is forgeable
//! by anything that can reach the server on a non-mTLS port. So the header path
//! is absent by construction rather than gated by configuration — there is no
//! setting that turns it on.
//!
//! # Self-signed certificates and the `x5t#S256` shortcut
//!
//! RFC 8705 §2.2 registers a self-signed client's certificates inside its
//! `jwks`/`jwks_uri`. AXIAM registers the SHA-256 thumbprint instead. The
//! comparison the spec performs against a self-signed certificate reduces to
//! an equality check against a registered key, and a thumbprint is that check
//! without a JWKS parser on the authentication path. What it costs is
//! JWKS-driven rotation: a self-signed client's new certificate must be
//! registered rather than merely published. The operator guide says so.
//!
//! # A certificate AXIAM revoked authenticates nothing (#565, T-102)
//!
//! A chain that verifies says the certificate was issued; it does not say the
//! certificate is still good, and neither listener's handshake consults a
//! revocation list. So after the match succeeds, the presented certificate is
//! looked up by fingerprint in AXIAM's own certificate inventory — the lookup
//! device sign-in by certificate makes (`DeviceAuthService::authenticate_der`)
//! — and refused when AXIAM issued it and it is no longer `Active`, or its
//! issuing CA or a CA above that one is no longer `Active` (TA-33). See [`IssuedCertificateLookup`]. A
//! certificate AXIAM did not issue is not in the inventory, and is decided as
//! before.
//!
//! # A `tls_client_auth` certificate belongs to the client's organization (R1W1-02)
//!
//! The listener is one per deployment and trusts every organization's flagged
//! anchors at once, and any organization administrator can flag one of their
//! CAs — an imported one whose key they hold included. A DN or SAN match under
//! *some* anchor therefore said nothing about *whose*: an administrator of one
//! organization could mint a certificate carrying another organization's client
//! DN and take that client's tokens. So under `tls_client_auth`, after the
//! status check, [`refuse_a_certificate_from_outside_the_clients_organization`]
//! requires a certificate AXIAM issued to have been issued in the client's
//! tenant, and any other certificate to have been verified through a chain
//! whose trust anchor is a CA of the client's organization, with every AXIAM CA
//! on that chain one the client's organization — and, for a tenant signing CA,
//! the client's tenant — holds. The chain is the one the TLS handshake built,
//! carried from the listener as fingerprints ([`PresentedCertificate::with_issuer_path`]).
//! `self_signed_tls_client_auth` is untouched: its credential is the pinned
//! thumbprint, not a CA's word.

use std::future::Future;
use std::pin::Pin;

use axiam_core::ca_chain::{self, CaChainStanding};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::certificate::{CaCertificate, CertTrust, CertificateStatus};
use axiam_core::models::oauth2_client::{ClientAuthMethod, OAuth2Client};
use axiam_core::repository::{CaCertificateRepository, CertificateRepository};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use x509_parser::asn1_rs::Tag;
use x509_parser::extensions::GeneralName;
use x509_parser::objects::{oid_registry, oid2abbrev};
use x509_parser::prelude::{RelativeDistinguishedName, X509Name, parse_x509_certificate};

use crate::error::OAuth2Error;

/// The single `error_description` every mTLS client-authentication failure
/// returns, whatever actually went wrong.
///
/// Same reasoning as `token::CLIENT_AUTH_FAILED`, which it deliberately
/// matches word for word: an unauthenticated caller must not be able to tell
/// "no certificate presented" from "certificate presented but the DN did not
/// match" from "this client does not use mTLS at all", because each of those
/// answers is a fact about a client id they have not authenticated as.
///
/// The distinctions are kept — they go to the tracing log, where an operator
/// debugging a genuine onboarding problem can see them and an attacker cannot.
pub(crate) const MTLS_AUTH_FAILED: &str = "invalid client credentials";

/// A client certificate that the TLS layer accepted on this connection.
///
/// Constructed only from a certificate rustls accepted — which, under
/// `client_auth = optional_self_signed`, includes one that chains to no
/// configured anchor. [`Self::trust`] records which, and
/// [`authenticate_mtls_client`] is where that distinction is spent.
///
/// # Why the X.509 parse is lazy
///
/// The thumbprint is computed eagerly, because it is one SHA-256 over bytes
/// already in memory and *every* certificate-bound token needs it. The subject
/// DN and SANs are not: they are needed only by the `tls_client_auth` variant
/// of client authentication, and parsing an X.509 structure to extract and
/// allocate strings nobody reads is real work on a hot path.
///
/// The distinction matters because these two costs land on different
/// populations. Certificate *binding* is what X5.1 advertises as cheap, and it
/// pays only the SHA-256. A deployment running mTLS with ordinary
/// `client_secret_post` clients — the IoT shape AXIAM targets — would
/// otherwise have paid for a DN parse on every token request in exchange for
/// nothing at all. Eager parsing was the first cut of this type; the
/// benchmark's A/B is what made the asymmetry visible.
#[derive(Debug, Clone)]
pub struct PresentedCertificate {
    /// DER encoding of the verified leaf certificate.
    der: Vec<u8>,
    /// Base64url (no padding) SHA-256 digest of [`Self::der`] — the
    /// `x5t#S256` value of RFC 8705 §3.1.
    pub thumbprint_s256: String,
    /// Whether the TLS layer built a chain for this certificate, or accepted
    /// it self-asserted (RFC 8705 §2.2).
    ///
    /// The distinction is what keeps §2.1 and §2.2 apart at the one point
    /// where it matters. It is *not* a property of the certificate — the same
    /// bytes would be [`CertTrust::ChainedToAnchor`] on a listener whose
    /// anchor set includes their issuer — so it has to be carried from the
    /// handshake rather than recomputed here.
    pub trust: CertTrust,
    /// SHA-256 fingerprints (lowercase hex of the DER) of the certificates the
    /// TLS handshake verified this one through, nearest issuer first and the
    /// trust anchor last (R1W1-02). Empty when the listener could not say —
    /// a self-asserted certificate, or a path it could not re-derive — which
    /// `tls_client_auth` refuses for a certificate AXIAM did not issue.
    issuer_path: Vec<String>,
}

/// The identity fields of a certificate, parsed on demand.
///
/// Separate from [`PresentedCertificate`] so the type system records which
/// operations need an X.509 parse and which do not: you cannot read a subject
/// DN without having called [`PresentedCertificate::identity`], and that call
/// is the parse.
#[derive(Debug, Clone)]
pub struct CertificateIdentity {
    /// Subject distinguished name as `x509_parser` renders it: attributes in
    /// **certificate (DER) order**, separated by `", "`.
    pub subject_dn: String,
    /// The same name in **RFC 2253** form: attributes in reverse order,
    /// separated by `","` with no space.
    ///
    /// Both are carried because both are correct renderings of one name, and a
    /// registration may legitimately hold either. RFC 2253 §2.1 specifies the
    /// reversed order, and it is what `openssl x509 -nameopt rfc2253` prints —
    /// which is what the operator guide tells operators to copy. `x509_parser`
    /// prints DER order with a space.
    ///
    /// Until this field existed, only the first was compared, so a DN copied by
    /// following the documentation could never match:
    ///
    /// ```text
    /// registered   O=axiam-conformance,CN=axiam-conformance-mtls
    /// compared to  CN=axiam-conformance-mtls, O=axiam-conformance
    /// ```
    ///
    /// Every `tls_client_auth` client onboarded that way authenticated nothing.
    /// It cost the FAPI 2.0 conformance lane 89 module failures, all at PAR,
    /// because every FAPI flow begins there.
    pub subject_dn_rfc2253: String,
    /// Every spelling of the subject a registered DN may equal; see
    /// [`accepted_subject_dns`].
    accepted_subject_dns: Vec<String>,
    /// `dNSName` SAN entries, in certificate order.
    pub san_dns: Vec<String>,
    /// `uniformResourceIdentifier` SAN entries, in certificate order.
    pub san_uri: Vec<String>,
}

impl PresentedCertificate {
    /// Wrap a DER leaf certificate and compute its `x5t#S256` thumbprint.
    ///
    /// `trust` says what the TLS handshake established about these bytes and
    /// has no default: the two levels authorise different things, so the caller
    /// states which one it observed. See [`CertTrust`].
    ///
    /// Infallible: a SHA-256 over arbitrary bytes always succeeds, and the
    /// bytes are not interpreted here. Anything that needs them to be a
    /// well-formed certificate goes through [`Self::identity`], which reports
    /// the parse failure at the point where it actually matters.
    pub fn from_der(der: &[u8], trust: CertTrust) -> Self {
        Self {
            der: der.to_vec(),
            thumbprint_s256: thumbprint_s256(der),
            trust,
            issuer_path: Vec::new(),
        }
    }

    /// Record the chain the TLS handshake verified this certificate through:
    /// the SHA-256 fingerprints (lowercase hex) of each issuer above it,
    /// nearest first, ending with the trust anchor (R1W1-02).
    ///
    /// Only the listener knows it, so only the code that lifts the certificate
    /// off the connection sets it; with none, `tls_client_auth` accepts only a
    /// certificate AXIAM issued in the client's own tenant.
    #[must_use]
    pub fn with_issuer_path(mut self, issuer_path: Vec<String>) -> Self {
        self.issuer_path = issuer_path;
        self
    }

    /// The chain set by [`Self::with_issuer_path`], nearest issuer first.
    pub fn issuer_path(&self) -> &[String] {
        &self.issuer_path
    }

    /// Parse the subject DN and SANs (RFC 8705 §2.1.2 matching inputs).
    ///
    /// Returns `Err` only when the bytes are not a parseable X.509
    /// certificate. In the native-mTLS path that cannot happen — rustls parsed
    /// the same bytes to verify the chain — but the fallible signature is kept
    /// so a future caller cannot introduce an unchecked `unwrap`.
    pub fn identity(&self) -> Result<CertificateIdentity, String> {
        let (_, cert) =
            parse_x509_certificate(&self.der).map_err(|e| format!("parse client cert DER: {e}"))?;

        let mut san_dns = Vec::new();
        let mut san_uri = Vec::new();
        if let Ok(Some(ext)) = cert.subject_alternative_name() {
            for name in &ext.value.general_names {
                match name {
                    GeneralName::DNSName(s) => san_dns.push((*s).to_owned()),
                    GeneralName::URI(s) => san_uri.push((*s).to_owned()),
                    _ => {}
                }
            }
        }

        // RFC 2253 §2.1: the RDNs are emitted in REVERSE of their encoded
        // order, joined by `,` with no space. Built from the parsed RDN
        // sequence rather than by rewriting the string above, because a DN
        // component may legitimately contain an escaped comma and splitting a
        // formatted DN on `,` would cut one in half.
        //
        // Each RDN is rendered by wrapping it in an `X509Name` of its own.
        // The library escapes NOTHING, so this string, like `subject_dn`,
        // does not identify the name when a value holds a separator: matching
        // goes through `accepted_subject_dns`.
        let subject_dn_rfc2253 = {
            let mut parts: Vec<String> = cert
                .subject()
                .iter_rdn()
                .map(|rdn| X509Name::new(vec![rdn.clone()], &[]).to_string())
                .collect();
            parts.reverse();
            parts.join(",")
        };

        Ok(CertificateIdentity {
            subject_dn: cert.subject().to_string(),
            subject_dn_rfc2253,
            accepted_subject_dns: accepted_subject_dns(cert.subject()),
            san_dns,
            san_uri,
        })
    }
}

/// The spellings of `subject` that a registered `tls_client_auth_subject_dn`
/// may equal: the encoded order joined with `", "`, and RFC 2253's reversed
/// order joined with `","`, each with its values escaped per RFC 4514 §2.4.
///
/// The same two with the values as they are, which is what registrations hold
/// today, are added only when no value could be read as something else
/// ([`reads_as_more_than_a_value`]). A certificate for `CN="gw,O=Partner"` is
/// not the one registered as `CN=gw,O=Partner`, whoever issued it.
///
/// Within that rule no two different subjects share a spelling, so an exact
/// string match on one of these is a match of the parsed names.
///
/// Empty, matching nothing, when a value is not text.
fn accepted_subject_dns(subject: &X509Name<'_>) -> Vec<String> {
    let mut plain: Vec<String> = Vec::new();
    let mut escaped: Vec<String> = Vec::new();
    let mut unambiguous = true;
    for rdn in subject.iter_rdn() {
        let mut plain_rdn: Vec<String> = Vec::new();
        let mut escaped_rdn: Vec<String> = Vec::new();
        for attribute in rdn.iter() {
            if !is_text(attribute.attr_value().tag()) {
                return Vec::new();
            }
            let single = X509Name::new(
                vec![RelativeDistinguishedName::new(vec![attribute.clone()])],
                &[],
            );
            let Ok(rendered) = single.to_string_with_registry(oid_registry()) else {
                return Vec::new();
            };
            // No attribute type renders with a `=` in it.
            let Some((kind, value)) = rendered.split_once('=') else {
                return Vec::new();
            };
            unambiguous &= !reads_as_more_than_a_value(value);
            escaped_rdn.push(format!("{kind}={}", escape_rfc4514(value)));
            plain_rdn.push(rendered);
        }
        plain.push(plain_rdn.join(" + "));
        escaped.push(escaped_rdn.join(" + "));
    }

    let mut accepted = Vec::with_capacity(4);
    for mut rdns in [Some(escaped), unambiguous.then_some(plain)]
        .into_iter()
        .flatten()
    {
        accepted.push(rdns.join(", "));
        rdns.reverse();
        accepted.push(rdns.join(","));
    }
    accepted
}

/// Whether an attribute value is of a type `x509_parser` renders as its text.
/// It renders any other as bare hexadecimal digits, which a text value could
/// spell too.
fn is_text(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::NumericString
            | Tag::VisibleString
            | Tag::PrintableString
            | Tag::GeneralString
            | Tag::ObjectDescriptor
            | Tag::GraphicString
            | Tag::T61String
            | Tag::VideotexString
            | Tag::Utf8String
            | Tag::Ia5String
            | Tag::BmpString
    )
}

/// Whether `value`, written unescaped into a DN, reads as something other than
/// one value: it holds a separator followed by an attribute type and `=`, or a
/// backslash where an escaped rendering would have one.
fn reads_as_more_than_a_value(value: &str) -> bool {
    let starts_an_attribute = |rest: &str| {
        rest.trim_start_matches(' ')
            .split_once('=')
            .is_some_and(|(kind, _)| is_attribute_type(kind))
    };
    value.char_indices().any(|(at, c)| match c {
        ',' | '+' => starts_an_attribute(&value[at + 1..]),
        '\\' => {
            let rest = &value[at + 1..];
            rest.is_empty() || rest.starts_with("00") || rest.starts_with(is_escaped)
        }
        _ => false,
    })
}

/// Whether `kind` is how `x509_parser` renders some attribute type: a name it
/// knows, or `OID(…)`.
fn is_attribute_type(kind: &str) -> bool {
    kind.starts_with("OID(")
        || oid_registry()
            .iter()
            .any(|(oid, _)| oid2abbrev(oid, oid_registry()).is_ok_and(|name| name == kind))
}

/// The characters [`escape_rfc4514`] writes a backslash before.
fn is_escaped(c: char) -> bool {
    matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\' | '#' | ' ')
}

/// RFC 4514 §2.4, as `openssl x509 -nameopt rfc2253` prints it for ASCII.
fn escape_rfc4514(value: &str) -> String {
    let last = value.chars().count().saturating_sub(1);
    let mut escaped = String::with_capacity(value.len());
    for (at, c) in value.chars().enumerate() {
        match c {
            // The hexadecimal form RFC 4514 gives a null.
            '\0' => escaped.push_str("\\00"),
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => escaped.extend(['\\', c]),
            '#' if at == 0 => escaped.extend(['\\', c]),
            ' ' if at == 0 || at == last => escaped.extend(['\\', c]),
            _ => escaped.push(c),
        }
    }
    escaped
}

/// RFC 8705 §3.1 `x5t#S256`: base64url-encoded, unpadded SHA-256 of the DER
/// certificate.
///
/// Base64url **without** padding is not a stylistic choice: the value travels
/// inside a JWT claim and an introspection response, and RFC 7515 §2 defines
/// base64url encoding in JOSE as omitting the `=` padding. A padded value
/// would not compare equal at a conforming resource server.
pub fn thumbprint_s256(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// Compare two thumbprints without leaking, through timing, how many leading
/// characters matched.
///
/// A thumbprint is a public value in most threat models — it is derived from a
/// certificate the client transmits in the clear during the handshake — so
/// this is belt-and-braces rather than load-bearing. It is cheap, it is the
/// same discipline `client_secret` verification already applies, and the one
/// case where it *is* load-bearing is `self_signed_tls_client_auth`, where the
/// registered thumbprint is the entire credential and an attacker who could
/// grind it character by character would be forging a client identity rather
/// than merely recognising one.
fn thumbprints_match(a: &str, b: &str) -> bool {
    // `ConstantTimeEq` on unequal-length inputs short-circuits, which leaks
    // only the length — and both operands are fixed-length base64url SHA-256
    // digests whenever either is well-formed.
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Authenticate a client by the certificate it presented (RFC 8705 §2).
///
/// Called *instead of* secret verification when the client's registered
/// [`ClientAuthMethod`] is an mTLS one. Returns `Ok(())` only when the
/// presented certificate matches what this specific client registered.
///
/// # The three ways this fails, and why they all look identical
///
/// 1. **No certificate on the connection.** The client reached a listener that
///    does not request client certificates, or presented none. This is the
///    failure an operator hits most often during onboarding, and the tracing
///    line says so explicitly.
/// 2. **The client registered no expectation.** A client whose method is
///    `tls_client_auth` but which has no `tls_client_auth_subject_dn`,
///    `…_san_dns` or `…_san_uri` cannot be authenticated by anything, and this
///    refuses rather than matching everything. Registration validation is meant
///    to make the state unreachable; this is the second line, because a row
///    edited directly in the database bypasses registration validation and the
///    failure mode of guessing here is *authenticating every certificate*.
/// 3. **The certificate does not match.** A real certificate, accepted by
///    rustls, belonging to somebody else.
/// 4. **The certificate is not trusted the way the method requires.** A
///    `tls_client_auth` (§2.1) client presenting a certificate that chains to
///    no configured anchor, which `client_auth = optional_self_signed` makes
///    reachable. §2.1 matches a name a CA vouched for; a self-signed
///    certificate vouches for itself.
///
/// All four answer `invalid_client` with [`MTLS_AUTH_FAILED`]. See that
/// constant for why.
pub fn authenticate_mtls_client(
    client: &OAuth2Client,
    presented: Option<&PresentedCertificate>,
) -> Result<(), OAuth2Error> {
    let method = client.token_endpoint_auth_method;
    debug_assert!(
        method.is_mtls(),
        "authenticate_mtls_client called for a non-mTLS auth method"
    );

    let Some(cert) = presented else {
        tracing::debug!(
            client_id = %client.client_id,
            method = method.as_str(),
            "mTLS client authentication failed: no verified client certificate on this \
             connection (is the client reaching the mTLS listener?)"
        );
        return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
    };

    let matched = match method {
        ClientAuthMethod::SelfSignedTlsClientAuth => {
            // Deliberately indifferent to `cert.trust`. §2.2's credential is
            // the certificate itself: the thumbprint comparison below *is* the
            // authentication, and it is no weaker for the certificate having
            // chained to a CA as well. This is the one branch a
            // `CertTrust::SelfAsserted` certificate can reach, and reaching it
            // still requires an administrator to have registered its exact
            // SHA-256.
            let registered = &client.self_signed_tls_client_auth_thumbprints;
            if registered.is_empty() {
                tracing::warn!(
                    client_id = %client.client_id,
                    "client is registered for self_signed_tls_client_auth but has no \
                     registered certificate thumbprint; it cannot authenticate"
                );
                return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
            }
            // Every candidate is compared even after a match, so the number of
            // comparisons does not reveal the matching thumbprint's position
            // in the list.
            registered.iter().fold(false, |found, t| {
                thumbprints_match(t, &cert.thumbprint_s256) | found
            })
        }
        ClientAuthMethod::TlsClientAuth => {
            // §2.1 is the PKI method, and its registered subject DN or SAN is
            // an assertion *by a certificate authority*. A certificate that
            // chains to nothing asserts its own subject, so matching a DN
            // against one would authenticate whoever typed that DN into
            // `openssl req -subj`.
            //
            // A no-op until `client_auth = optional_self_signed` existed —
            // rustls could not have produced an unchained certificate, so this
            // condition was unreachable. It is written as a guard rather than
            // left to that invariant precisely because the invariant has now
            // been made configurable, and the next thing to make it
            // configurable again would not come past this file.
            if !cert.trust.is_chained_to_anchor() {
                tracing::warn!(
                    client_id = %client.client_id,
                    "tls_client_auth (RFC 8705 §2.1) refused: the presented certificate \
                     chains to no configured trust anchor. §2.1 authenticates by a subject \
                     DN or SAN vouched for by a CA; a client whose certificate is \
                     self-signed must be registered for self_signed_tls_client_auth (§2.2) \
                     with its certificate thumbprint"
                );
                return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
            }

            match client.mtls_binding_count() {
                0 => {
                    tracing::warn!(
                        client_id = %client.client_id,
                        "client is registered for tls_client_auth but registered no expected \
                         subject DN or SAN; it cannot authenticate"
                    );
                    return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
                }
                // RFC 8705 §2.1.2 permits exactly one. Registration validation
                // rejects more, but a row that acquired two some other way must
                // not be authenticated by whichever happens to match — that is
                // an OR over credentials nobody intended to grant.
                n if n > 1 => {
                    tracing::error!(
                        client_id = %client.client_id,
                        registered = n,
                        "client has more than one tls_client_auth_* parameter registered, \
                         which RFC 8705 §2.1.2 forbids; refusing to guess which one \
                         authenticates"
                    );
                    return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
                }
                _ => {}
            }

            // The X.509 parse happens here and nowhere else — this is the one
            // branch that needs a DN or a SAN. A parse failure is an
            // authentication failure, never a pass: rustls verified these
            // bytes, so unparseable-here means something is deeply wrong and
            // the only safe reading is "this is not the registered client".
            let identity = match cert.identity() {
                Ok(identity) => identity,
                Err(e) => {
                    tracing::error!(
                        client_id = %client.client_id,
                        error = %e,
                        "could not parse a client certificate rustls had already verified; \
                         refusing the authentication"
                    );
                    return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
                }
            };

            if let Some(expected) = non_empty(client.tls_client_auth_subject_dn.as_deref()) {
                // An exact string match — no case folding, no whitespace
                // stripping, no normalisation, which is where DN-matching CVEs
                // live — against the spellings the server derives FROM THE
                // CERTIFICATE. Too strict fails an onboarding; it never
                // authenticates a stranger. The operator guide tells operators
                // to copy the DN out of
                // `openssl x509 -noout -subject -nameopt rfc2253`.
                identity
                    .accepted_subject_dns
                    .iter()
                    .any(|spelling| spelling == expected)
            } else if let Some(expected) = non_empty(client.tls_client_auth_san_dns.as_deref()) {
                // DNS names are case-insensitive (RFC 4343). No wildcard
                // handling: a wildcard registered here would authenticate
                // every certificate a CA issued under that suffix as this
                // client, which is not an authentication decision anybody
                // should be able to make by typing `*`.
                identity
                    .san_dns
                    .iter()
                    .any(|got| got.eq_ignore_ascii_case(expected))
            } else if let Some(expected) = non_empty(client.tls_client_auth_san_uri.as_deref()) {
                // URIs are compared exactly: unlike a DNS name, no component
                // of a URI is case-insensitive in a way that is safe to assume
                // here.
                identity.san_uri.iter().any(|got| got == expected)
            } else {
                // Unreachable: `mtls_binding_count()` returned 1 above, and it
                // counts exactly these three fields under the same
                // non-emptiness rule.
                false
            }
        }
        // None of these authenticates by certificate. Reaching here at all
        // means a caller routed a non-mTLS client into the mTLS path, which the
        // `debug_assert` above catches in tests; in release the answer is
        // "not authenticated", never "authenticated by default".
        ClientAuthMethod::ClientSecretPost
        | ClientAuthMethod::ClientSecretBasic
        | ClientAuthMethod::PrivateKeyJwt
        | ClientAuthMethod::None => false,
    };

    if !matched {
        tracing::debug!(
            client_id = %client.client_id,
            method = method.as_str(),
            "mTLS client authentication failed: the verified client certificate does not \
             match this client's registered expectation"
        );
        return Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()));
    }

    Ok(())
}

/// What AXIAM's own certificate inventory says about a presented certificate
/// (#565, T-102).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuedCertificateStanding {
    /// AXIAM issued no certificate with these bytes: a self-signed client
    /// certificate (RFC 8705 §2.2), or one an external CA issued and a listener
    /// anchor vouches for. Nothing in AXIAM records its status, so the status
    /// check cannot refuse it: under `self_signed_tls_client_auth` the match is
    /// the whole decision, and under `tls_client_auth` its chain must also end
    /// at a CA of the client's organization (R1W1-02).
    NotIssuedHere,
    /// AXIAM issued it, and it and every CA above it are active and in date.
    Active {
        /// The tenant AXIAM issued it in — under `tls_client_auth` it must be
        /// the client's (R1W1-02).
        tenant_id: Uuid,
    },
    /// AXIAM issued it and it or a CA above it is revoked or expired. The certificate still chains — that is a fact about bytes — and is
    /// refused anyway.
    NotActive,
}

/// Looks a presented certificate up in AXIAM's certificate inventory by its
/// SHA-256 fingerprint.
///
/// A port rather than a repository type parameter on `TokenService` so the
/// token service keeps its eight, and object-safe for the reason
/// `axiam_core::ca_keys::CaKeyStore` is: the composition root builds one and
/// every grant shares it. [`InventoryCertificateLookup`] is the implementation.
pub trait IssuedCertificateLookup: Send + Sync {
    /// The standing of the certificate whose DER encoding is `der`.
    ///
    /// An `Err` is a failed read, never a verdict: the caller answers it as a
    /// server error, not as "not issued here".
    fn standing<'a>(
        &'a self,
        der: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = AxiamResult<IssuedCertificateStanding>> + Send + 'a>>;

    /// Every CA record — any organization, any status — whose certificate has
    /// one of `fingerprints` (R1W1-02): whose CA each certificate of a verified
    /// chain is.
    ///
    /// Required, with no default, for the reason [`TokenService::new`] takes
    /// the lookup at all: a default answering "no records" would refuse every
    /// externally issued `tls_client_auth` certificate silently, and one
    /// answering anything else would admit them.
    ///
    /// [`TokenService::new`]: crate::token::TokenService::new
    fn ca_records<'a>(
        &'a self,
        fingerprints: &'a [String],
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<CaCertificate>>> + Send + 'a>>;
}

/// [`IssuedCertificateLookup`] over the certificate and CA repositories: the
/// certificate by fingerprint, its issuer by id, and the issuer's parent by id
/// when it has one. Nothing is cached, so a revocation counts at once.
#[derive(Clone)]
pub struct InventoryCertificateLookup<CR, CCR> {
    cert_repo: CR,
    ca_repo: CCR,
}

impl<CR, CCR> InventoryCertificateLookup<CR, CCR> {
    /// Look certificates up in `cert_repo`, and their issuers in `ca_repo`.
    pub fn new(cert_repo: CR, ca_repo: CCR) -> Self {
        Self { cert_repo, ca_repo }
    }
}

impl<CR, CCR> IssuedCertificateLookup for InventoryCertificateLookup<CR, CCR>
where
    CR: CertificateRepository,
    CCR: CaCertificateRepository,
{
    fn standing<'a>(
        &'a self,
        der: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = AxiamResult<IssuedCertificateStanding>> + Send + 'a>> {
        Box::pin(async move {
            // The inventory's key: lowercase hex SHA-256 of the DER, as
            // `axiam_pki` computes it at issuance.
            let fingerprint = hex::encode(Sha256::digest(der));
            let cert = match self.cert_repo.get_by_fingerprint_global(&fingerprint).await {
                Ok(cert) => cert,
                Err(AxiamError::NotFound { .. }) => {
                    return Ok(IssuedCertificateStanding::NotIssuedHere);
                }
                Err(e) => return Err(e),
            };
            let now = chrono::Utc::now();
            let tenant_id = cert.tenant_id;
            if cert.status != CertificateStatus::Active
                || now < cert.not_before
                || now > cert.not_after
            {
                return Ok(IssuedCertificateStanding::NotActive);
            }
            // The issuing CA, as `authenticate_der` reads it (SECHRD-05): a
            // revoked tenant signing CA leaves its leaves `Active` in the
            // inventory, and they still chain to the organization anchor above
            // it. So does a revoked organization CA its tenants' signing CAs
            // (TA-33). A CA row that is gone is not an issuer anybody vouches for.
            let issuer = match self.ca_repo.get_by_issuer_id(cert.issuer_ca_id).await {
                Ok(issuer) => issuer,
                Err(AxiamError::NotFound { .. }) => {
                    return Ok(IssuedCertificateStanding::NotActive);
                }
                Err(e) => return Err(e),
            };
            Ok(
                match ca_chain::standing(&self.ca_repo, &issuer, now).await? {
                    CaChainStanding::InForce => IssuedCertificateStanding::Active { tenant_id },
                    CaChainStanding::NotActive
                    | CaChainStanding::OutsideWindow
                    | CaChainStanding::Incomplete => IssuedCertificateStanding::NotActive,
                },
            )
        })
    }

    fn ca_records<'a>(
        &'a self,
        fingerprints: &'a [String],
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<CaCertificate>>> + Send + 'a>> {
        Box::pin(self.ca_repo.list_by_fingerprints(fingerprints))
    }
}

/// Refuse a certificate AXIAM issued and no longer stands behind (#565,
/// T-102).
///
/// Called by the token service after [`authenticate_mtls_client`] has matched
/// `presented` to `client`, under either mTLS method: a certificate AXIAM
/// revoked authenticates no client, whether the client registered its subject
/// (§2.1) or its thumbprint (§2.2). A certificate AXIAM did not issue —
/// [`IssuedCertificateStanding::NotIssuedHere`] — passes unchanged; see that
/// variant.
///
/// The refusal is `invalid_client` with [`MTLS_AUTH_FAILED`], like every other
/// mTLS failure; the reason goes to the log. A failed read is a server error,
/// never an authentication.
///
/// Returns the standing it read, for
/// [`refuse_a_certificate_from_outside_the_clients_organization`].
pub async fn refuse_a_certificate_axiam_revoked(
    client: &OAuth2Client,
    presented: &PresentedCertificate,
    lookup: &dyn IssuedCertificateLookup,
) -> Result<IssuedCertificateStanding, OAuth2Error> {
    match lookup.standing(&presented.der).await {
        Ok(
            standing @ (IssuedCertificateStanding::NotIssuedHere
            | IssuedCertificateStanding::Active { .. }),
        ) => Ok(standing),
        Ok(IssuedCertificateStanding::NotActive) => {
            tracing::warn!(
                client_id = %client.client_id,
                method = client.token_endpoint_auth_method.as_str(),
                "mTLS client authentication refused: the presented certificate was issued by \
                 AXIAM and it or a CA above it is revoked or expired"
            );
            Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()))
        }
        Err(e) => Err(OAuth2Error::ServerError(format!(
            "could not read the presented client certificate's status: {e}"
        ))),
    }
}

/// Refuse, under `tls_client_auth`, a certificate that does not belong to the
/// client's organization (R1W1-02).
///
/// Called by the token service after [`refuse_a_certificate_axiam_revoked`],
/// with the standing it returned and the organization of the client's tenant:
///
/// - **A certificate AXIAM issued** must have been issued in the client's
///   tenant. Its subject is a CN an administrator typed, and any tenant can be
///   issued any CN; that it is AXIAM's says nothing about whose.
/// - **Any other certificate** must have been verified through a chain
///   ([`PresentedCertificate::issuer_path`]) whose **trust anchor is a CA the
///   client's organization holds**, active and in date, and on which **every
///   certificate AXIAM records as a CA** has such a record in the client's
///   organization — for a tenant signing CA, in the client's tenant. A chain
///   the listener could not report, an anchor AXIAM records for no
///   organization (one an operator placed in a bundle by hand) and an anchor
///   only another organization holds are all refused: the listener trusts every
///   organization's anchors at once, so "it chained" alone says nothing about
///   whose CA vouched for the DN.
///
/// `self_signed_tls_client_auth` is not checked here: its credential is the
/// thumbprint the client registered. The refusal is `invalid_client` with
/// [`MTLS_AUTH_FAILED`]; a failed read is a server error.
pub async fn refuse_a_certificate_from_outside_the_clients_organization(
    client: &OAuth2Client,
    client_organization: Uuid,
    presented: &PresentedCertificate,
    standing: IssuedCertificateStanding,
    lookup: &dyn IssuedCertificateLookup,
) -> Result<(), OAuth2Error> {
    let refuse = |reason: &str| {
        tracing::warn!(
            client_id = %client.client_id,
            tenant_id = %client.tenant_id,
            reason,
            "tls_client_auth refused: the presented certificate does not belong to the \
             client's organization (R1W1-02)"
        );
        Err(OAuth2Error::InvalidClient(MTLS_AUTH_FAILED.into()))
    };
    if client.token_endpoint_auth_method != ClientAuthMethod::TlsClientAuth {
        return Ok(());
    }
    match standing {
        IssuedCertificateStanding::Active { tenant_id } if tenant_id == client.tenant_id => {
            return Ok(());
        }
        IssuedCertificateStanding::Active { .. } => {
            return refuse("AXIAM issued it in another tenant");
        }
        // Refused already by `refuse_a_certificate_axiam_revoked`; never a pass.
        IssuedCertificateStanding::NotActive => {
            return refuse("AXIAM issued it and no longer stands behind it");
        }
        IssuedCertificateStanding::NotIssuedHere => {}
    }

    let path = presented.issuer_path();
    let Some(anchor) = path.last() else {
        return refuse(
            "the listener reported no verified chain for a certificate AXIAM did not issue",
        );
    };
    let records = lookup
        .ca_records(path)
        .await
        .map_err(|e| OAuth2Error::ServerError(format!("could not read the chain's CAs: {e}")))?;
    let now = chrono::Utc::now();
    let in_scope = |ca: &CaCertificate| {
        ca.organization_id == client_organization
            && ca.tenant_id.is_none_or(|t| t == client.tenant_id)
            && ca.status == CertificateStatus::Active
            && now >= ca.not_before
            && now <= ca.not_after
    };
    for fingerprint in path {
        let mut held = records
            .iter()
            .filter(|ca| &ca.fingerprint == fingerprint)
            .peekable();
        if held.peek().is_none() {
            if fingerprint == anchor {
                return refuse("its trust anchor is no CA of the client's organization");
            }
            // An intermediate AXIAM does not record (an external sub-CA) adds
            // no claim; the anchor above it decides.
            continue;
        }
        if !held.any(&in_scope) {
            return refuse(if fingerprint == anchor {
                "its trust anchor is another organization's CA, or one the client's \
                 organization no longer stands behind"
            } else {
                "its chain runs through another organization's or another tenant's CA"
            });
        }
    }
    Ok(())
}

/// A registered value counts only when it is present *and* non-blank.
///
/// Mirrors `OAuth2Client::mtls_binding_count`'s rule exactly. The two must
/// agree: if the counter treated `Some("")` as registered and the matcher
/// treated it as absent, a client could reach the `else` branch with a count
/// of one and authenticate nothing — or, worse, the reverse.
fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::models::oauth2_client::AuthnRequestParamsMode;
    use axiam_core::models::oauth2_client::ClientProfile;
    use chrono::Utc;
    use uuid::Uuid;

    /// A client with no mTLS registration at all — each test adds what it needs.
    fn client(method: ClientAuthMethod) -> OAuth2Client {
        OAuth2Client {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            client_id: "oa_test".into(),
            client_secret_hash: String::new(),
            name: "test".into(),
            redirect_uris: vec![],
            grant_types: vec!["client_credentials".into()],
            scopes: vec![],
            post_logout_redirect_uris: vec![],
            backchannel_logout_uri: None,
            require_par: false,
            profile: ClientProfile::Standard,
            token_endpoint_auth_method: method,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: vec![],
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            allowed_resources: Vec::new(),
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            last_authorized_at: None,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        }
    }

    /// A real certificate, so the parser is exercised rather than mocked.
    ///
    /// Presented as [`CertTrust::ChainedToAnchor`], which is what every
    /// certificate reaching this function carried before
    /// `client_auth = optional_self_signed` existed. The bytes rcgen produces
    /// are self-signed, but that is a property of the *fixture*, not of the
    /// trust level: whether a certificate chained is a fact about the
    /// listener's anchor set, and these tests are about DN and SAN matching.
    /// The tests that care about the trust level state it explicitly through
    /// [`cert_with_sans_trusted_as`].
    fn cert_with_sans(sans: &[&str]) -> (Vec<u8>, PresentedCertificate) {
        cert_with_sans_trusted_as(sans, CertTrust::ChainedToAnchor)
    }

    /// The same fixture with the trust level spelled out.
    fn cert_with_sans_trusted_as(
        sans: &[&str],
        trust: CertTrust,
    ) -> (Vec<u8>, PresentedCertificate) {
        let generated = rcgen::generate_simple_self_signed(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .expect("generate self-signed cert");
        let der = generated.cert.der().to_vec();
        (der.clone(), PresentedCertificate::from_der(&der, trust))
    }

    /// The parsed identity of a generated certificate, for the tests that need
    /// to register the DN or SAN the certificate actually carries.
    fn identity_of(cert: &PresentedCertificate) -> CertificateIdentity {
        cert.identity()
            .expect("parse a certificate we just generated")
    }

    // -- parsing ---------------------------------------------------------

    #[test]
    fn from_der_extracts_dns_sans_and_thumbprint() {
        let (der, parsed) = cert_with_sans(&["client.example.com"]);
        assert_eq!(
            identity_of(&parsed).san_dns,
            vec!["client.example.com".to_string()]
        );
        assert_eq!(parsed.thumbprint_s256, thumbprint_s256(&der));
        // Base64url, unpadded, 32 bytes -> 43 chars.
        assert_eq!(parsed.thumbprint_s256.len(), 43);
        assert!(!parsed.thumbprint_s256.contains('='));
        assert!(!parsed.thumbprint_s256.contains('+'));
        assert!(!parsed.thumbprint_s256.contains('/'));
    }

    /// Wrapping garbage succeeds — a thumbprint is a digest over bytes, not an
    /// interpretation of them — but the moment anything asks for an identity,
    /// the parse failure surfaces. This is the seam the lazy parse introduced.
    #[test]
    fn garbage_der_yields_a_thumbprint_but_no_identity() {
        let cert = PresentedCertificate::from_der(b"not a certificate", CertTrust::ChainedToAnchor);
        assert_eq!(cert.thumbprint_s256.len(), 43);
        assert!(cert.identity().is_err());
    }

    /// ...and an unparseable certificate must fail authentication rather than
    /// slip through the `tls_client_auth` branch on a parse it never did.
    #[test]
    fn garbage_der_cannot_authenticate_a_tls_client_auth_client() {
        let cert = PresentedCertificate::from_der(b"not a certificate", CertTrust::ChainedToAnchor);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("client.example.com".into());
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    #[test]
    fn thumbprint_is_stable_and_distinguishes_certificates() {
        let (der_a, _) = cert_with_sans(&["a.example.com"]);
        let (der_b, _) = cert_with_sans(&["b.example.com"]);
        assert_eq!(thumbprint_s256(&der_a), thumbprint_s256(&der_a));
        assert_ne!(thumbprint_s256(&der_a), thumbprint_s256(&der_b));
    }

    // -- the binding-verification matrix (X5.5) --------------------------

    #[test]
    fn no_certificate_is_refused() {
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("client.example.com".into());
        let err = authenticate_mtls_client(&c, None).unwrap_err();
        assert!(matches!(err, OAuth2Error::InvalidClient(_)));
    }

    #[test]
    fn right_san_dns_authenticates() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("client.example.com".into());
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_ok());
    }

    #[test]
    fn san_dns_match_is_case_insensitive() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("CLIENT.Example.COM".into());
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_ok());
    }

    #[test]
    fn wrong_san_dns_is_refused() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("other.example.com".into());
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    /// A wildcard must not authenticate a sibling name. Registering `*` is how
    /// an operator would accidentally turn one client's credential into every
    /// certificate the CA ever issued.
    #[test]
    fn wildcard_san_dns_does_not_match_anything() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("*.example.com".into());
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    /// The DN an operator is TOLD to register must authenticate.
    ///
    /// `subject_dn_match_is_exact` below builds its expectation from
    /// `identity_of(&cert).subject_dn` — it compares the server against itself,
    /// so it passes no matter which rendering the server happens to use, and it
    /// passed throughout the period when no documented registration could work.
    ///
    /// This one hard-codes both strings. The first is what
    /// `openssl x509 -noout -subject -nameopt rfc2253` prints, which is what the
    /// operator guide says to copy; the second is what `x509_parser` renders.
    /// They differ in RDN order (RFC 2253 §2.1 reverses it) and in the
    /// separator, and both must authenticate.
    #[test]
    fn both_renderings_of_one_name_authenticate() {
        // TWO RDNs, deliberately: a one-attribute name renders identically in
        // both forms, so the single-RDN fixture the other tests use cannot
        // observe an ordering difference at all. This mirrors the conformance
        // client, whose subject is `/CN=axiam-conformance-mtls/O=axiam-conformance`.
        let mut params =
            rcgen::CertificateParams::new(vec!["client.example.com".to_string()]).unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "axiam-conformance-mtls");
        dn.push(rcgen::DnType::OrganizationName, "axiam-conformance");
        params.distinguished_name = dn;
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        let cert = PresentedCertificate::from_der(&der, CertTrust::ChainedToAnchor);
        let identity = identity_of(&cert);

        // Rendered by the library, DER order, ", " separated.
        assert!(
            identity.subject_dn.contains(", "),
            "expected the x509_parser rendering, got {:?}",
            identity.subject_dn
        );
        // RFC 2253: reversed, no space.
        assert!(
            !identity.subject_dn_rfc2253.contains(", "),
            "RFC 2253 form must not contain a space separator, got {:?}",
            identity.subject_dn_rfc2253
        );

        // The same attributes, in opposite orders.
        let mut a: Vec<&str> = identity.subject_dn.split(", ").collect();
        let mut b: Vec<&str> = identity.subject_dn_rfc2253.split(',').collect();
        assert_eq!(a.len(), b.len(), "same number of RDNs");
        b.reverse();
        assert_eq!(a, b, "the two renderings must name the same RDNs");
        a.reverse();

        // And a client registered with EITHER string authenticates.
        for dn in [&identity.subject_dn, &identity.subject_dn_rfc2253] {
            let mut c = client(ClientAuthMethod::TlsClientAuth);
            c.tls_client_auth_subject_dn = Some(dn.clone());
            assert!(
                authenticate_mtls_client(&c, Some(&cert)).is_ok(),
                "a client registered with {dn:?} must authenticate"
            );
        }
    }

    // -- A DN that reads as another one (S1 gate B F1) --------------------

    /// A certificate whose subject is `attributes`, in that order.
    fn cert_with_subject(attributes: &[(rcgen::DnType, &str)]) -> PresentedCertificate {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        for (kind, value) in attributes {
            dn.push(kind.clone(), *value);
        }
        params.distinguished_name = dn;
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        PresentedCertificate::from_der(&der, CertTrust::ChainedToAnchor)
    }

    fn authenticates(registered: &str, cert: &PresentedCertificate) -> bool {
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_subject_dn = Some(registered.into());
        authenticate_mtls_client(&c, Some(cert)).is_ok()
    }

    /// A value holding what separates attributes renders, unescaped, like the
    /// subject of somebody else. Whoever issued the certificate, it is not the
    /// registered one.
    #[test]
    fn a_value_that_reads_as_further_attributes_does_not_match() {
        use rcgen::DnType::{CommonName, CountryName, OrganizationName};
        for (registered, forged) in [
            (
                "C=IT, O=Partner, CN=gw",
                vec![(CountryName, "IT, O=Partner"), (CommonName, "gw")],
            ),
            (
                "CN=gw,O=Partner,C=IT",
                vec![(CommonName, "gw,O=Partner,C=IT")],
            ),
            (
                "CN=gw,O=Partner,C=IT",
                vec![(CountryName, "IT"), (CommonName, "gw,O=Partner")],
            ),
            (
                "O=Partner + CN=gw",
                vec![(OrganizationName, "Partner + CN=gw")],
            ),
            // An unknown type renders as its OID.
            (
                "CN=gw, OID(1.2.3)=x",
                vec![(CommonName, "gw, OID(1.2.3)=x")],
            ),
            // The unescaped rendering of a value holding backslashes is the
            // escaped rendering of another value.
            (r"CN=Acme\, Inc", vec![(CommonName, r"Acme\, Inc")]),
            (
                r"CN=gw\,O=Partner",
                vec![(OrganizationName, "Partner"), (CommonName, r"gw\")],
            ),
        ] {
            assert!(
                !authenticates(registered, &cert_with_subject(&forged)),
                "{forged:?} must not match {registered:?}"
            );
        }
    }

    /// Every registration that could be told from another one keeps matching:
    /// both orders, a comma in a value (written as it is, which is all that
    /// ever matched, or escaped per RFC 4514, as `openssl` prints it).
    #[test]
    fn unambiguous_registrations_keep_matching() {
        use rcgen::DnType::{CommonName, CountryName, OrganizationName};
        let plain = cert_with_subject(&[
            (CountryName, "IT"),
            (OrganizationName, "Partner"),
            (CommonName, "gw"),
        ]);
        assert!(authenticates("C=IT, O=Partner, CN=gw", &plain));
        assert!(authenticates("CN=gw,O=Partner,C=IT", &plain));
        assert!(!authenticates("CN=gw, O=Partner, C=IT", &plain));

        let comma = cert_with_subject(&[(OrganizationName, "Acme, Inc"), (CommonName, "gw")]);
        for registered in [
            "O=Acme, Inc, CN=gw",
            "CN=gw,O=Acme, Inc",
            r"O=Acme\, Inc, CN=gw",
            r"CN=gw,O=Acme\, Inc",
        ] {
            assert!(authenticates(registered, &comma), "{registered}");
        }

        // `=` without an attribute type before it, and a backslash that
        // escapes nothing.
        let odd = cert_with_subject(&[(CommonName, r"DOM\gw, id=7")]);
        assert!(authenticates(r"CN=DOM\gw, id=7", &odd));
        assert!(authenticates(r"CN=DOM\\gw\, id=7", &odd));

        let ambiguous = cert_with_subject(&[(CommonName, "gw,O=Partner")]);
        assert!(!authenticates("CN=gw,O=Partner", &ambiguous));
        assert!(authenticates(r"CN=gw\,O=Partner", &ambiguous));

        let accents = cert_with_subject(&[(OrganizationName, "Müller"), (CommonName, "gw")]);
        assert!(authenticates("CN=gw,O=Müller", &accents));
    }

    /// Every character RFC 4514 §2.4 escapes, in the places it does. (Not at
    /// the end of the DN: a registered value is trimmed.)
    #[test]
    fn the_escaped_form_is_rfc_4514s() {
        use rcgen::DnType::{CommonName, OrganizationName};
        let cert = cert_with_subject(&[
            (OrganizationName, r##"# a+"b"<c>;d\ "##),
            (CommonName, "gw"),
        ]);
        assert!(authenticates(
            r##"O=\# a\+\"b\"\<c\>\;d\\\ , CN=gw"##,
            &cert
        ));
    }

    // -- RFC 8705's two trust models (§2.1 vs §2.2) ----------------------
    //
    // These pin the OPERATOR-FACING contract — "a self-signed certificate
    // authenticates a §2.2 client and nothing else" — rather than the server's
    // own idea of what it did. `subject_dn_match_is_exact` below is the
    // cautionary example: it builds its expectation from `identity_of(&cert)`,
    // so it compares the server against itself and passed throughout a period
    // in which no documented registration could work.

    /// A `tls_client_auth` (§2.1) client is refused a self-asserted
    /// certificate **even when the DN matches exactly**.
    ///
    /// This is the guard, and the DN match is the whole point of the test: §2.1
    /// authenticates by a name a certificate authority vouched for, and the one
    /// thing an attacker can trivially do with a self-signed certificate is put
    /// any name they like in it. `openssl req -subj "/CN=..."` is the entire
    /// attack. So the registered DN matching must NOT be sufficient here — if
    /// this test ever passes by having chosen a non-matching DN, it is testing
    /// nothing.
    #[test]
    fn tls_client_auth_refuses_a_self_asserted_certificate_whose_dn_matches() {
        let (der, _) = cert_with_sans(&["client.example.com"]);

        let chained = PresentedCertificate::from_der(&der, CertTrust::ChainedToAnchor);
        let self_asserted = PresentedCertificate::from_der(&der, CertTrust::SelfAsserted);

        // One registration, used for both attempts, so the ONLY difference
        // between the two outcomes below is the trust level.
        let dn = identity_of(&chained).subject_dn_rfc2253;
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_subject_dn = Some(dn.clone());

        assert!(
            authenticate_mtls_client(&c, Some(&chained)).is_ok(),
            "control: the same certificate and the same registered DN {dn:?} must \
             authenticate when the certificate chained to an anchor — otherwise the \
             refusal below proves nothing"
        );
        assert!(
            matches!(
                authenticate_mtls_client(&c, Some(&self_asserted)),
                Err(OAuth2Error::InvalidClient(_))
            ),
            "tls_client_auth must refuse a certificate that chains to no anchor, however \
             exactly its subject DN matches what was registered"
        );
    }

    /// The same guard on the SAN branches, which are separate code paths.
    #[test]
    fn tls_client_auth_refuses_a_self_asserted_certificate_whose_san_matches() {
        let (_, cert) = cert_with_sans_trusted_as(&["client.example.com"], CertTrust::SelfAsserted);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_san_dns = Some("client.example.com".into());
        assert!(
            authenticate_mtls_client(&c, Some(&cert)).is_err(),
            "a SAN in a self-signed certificate is a name its holder chose"
        );
    }

    /// A `self_signed_tls_client_auth` (§2.2) client authenticates with a
    /// self-asserted certificate whose thumbprint is registered.
    ///
    /// The defect this whole change exists for: AXIAM accepts a §2.2 client
    /// registration, and before `client_auth = optional_self_signed` no such
    /// client could complete a TLS handshake — every conformance module
    /// INTERRUPTED with no HTTP status at all, because the connection died
    /// before AXIAM saw a request.
    ///
    /// The registered thumbprint is computed the way an ADMINISTRATOR computes
    /// it — `openssl x509 -outform der | sha256sum`, then base64url without
    /// padding — rather than by asking the certificate for its own
    /// `thumbprint_s256`. Reading it back off the value under test is exactly
    /// the self-comparison that let two defects survive on this branch.
    #[test]
    fn self_signed_tls_client_auth_accepts_a_self_asserted_certificate() {
        use base64::Engine as _;

        let (der, cert) =
            cert_with_sans_trusted_as(&["client.example.com"], CertTrust::SelfAsserted);

        let registered = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(<Sha256 as Digest>::digest(&der));

        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints = vec![registered];

        assert!(
            authenticate_mtls_client(&c, Some(&cert)).is_ok(),
            "a §2.2 client whose registered x5t#S256 matches must authenticate with a \
             certificate that chains to nothing — that is the entire method"
        );
    }

    /// ...and only that thumbprint. Accepting the certificate at the TLS layer
    /// must not have made §2.2 accept *any* self-signed certificate: the
    /// thumbprint comparison is the authentication.
    #[test]
    fn self_signed_tls_client_auth_refuses_an_unregistered_thumbprint() {
        let (_, registered_cert) =
            cert_with_sans_trusted_as(&["client.example.com"], CertTrust::SelfAsserted);
        let (_, stranger) =
            cert_with_sans_trusted_as(&["client.example.com"], CertTrust::SelfAsserted);

        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints = vec![registered_cert.thumbprint_s256.clone()];

        assert!(
            authenticate_mtls_client(&c, Some(&registered_cert)).is_ok(),
            "control: the registered certificate authenticates"
        );
        assert!(
            authenticate_mtls_client(&c, Some(&stranger)).is_err(),
            "a DIFFERENT self-signed certificate with the same SAN must not authenticate; \
             §2.2's credential is the thumbprint, not self-signedness"
        );
    }

    /// A §2.2 client may also present a CA-issued certificate. Nothing in RFC
    /// 8705 §2.2 requires the certificate to chain to nothing — it requires the
    /// server to match it against what the client registered, which is what
    /// this branch does either way.
    #[test]
    fn self_signed_tls_client_auth_also_accepts_a_chained_certificate() {
        let (_, cert) =
            cert_with_sans_trusted_as(&["client.example.com"], CertTrust::ChainedToAnchor);
        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints = vec![cert.thumbprint_s256.clone()];
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_ok());
    }

    #[test]
    fn subject_dn_match_is_exact() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_subject_dn = Some(identity_of(&cert).subject_dn);
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_ok());

        // A different DN does not match, and nothing normalises the two into
        // agreement — no case folding, no attribute reordering, no
        // whitespace-inside-the-value collapsing. Those are the normalisations
        // DN-matching CVEs are built from.
        let mut wrong = client(ClientAuthMethod::TlsClientAuth);
        wrong.tls_client_auth_subject_dn =
            Some(identity_of(&cert).subject_dn.to_ascii_uppercase() + ",OU=extra");
        assert!(authenticate_mtls_client(&wrong, Some(&cert)).is_err());
    }

    /// Surrounding whitespace on the *registered* value is trimmed, because a
    /// DN copied out of `openssl x509 -noout -subject` routinely arrives with
    /// a leading space and refusing that is an onboarding papercut with no
    /// security value — no certificate's real DN differs from another's only
    /// by outer whitespace. Trimming is applied by `non_empty`, the same
    /// helper `mtls_binding_count` uses, so the two cannot disagree about
    /// what counts as registered.
    #[test]
    fn registered_subject_dn_is_trimmed_before_comparison() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_subject_dn = Some(format!("  {}  ", identity_of(&cert).subject_dn));
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_ok());
    }

    #[test]
    fn tls_client_auth_with_no_registered_expectation_is_refused() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let c = client(ClientAuthMethod::TlsClientAuth);
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    /// A blank registration must not authenticate a certificate whose field is
    /// also absent — the emptiness rules in `mtls_binding_count` and
    /// `non_empty` have to agree, and this is the test that keeps them so.
    #[test]
    fn blank_registered_expectation_is_refused() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.tls_client_auth_subject_dn = Some("   ".into());
        assert_eq!(c.mtls_binding_count(), 0);
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    #[test]
    fn two_registered_expectations_are_refused_rather_than_or_ed() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        // One of them is correct. RFC 8705 §2.1.2 still forbids the pair, and
        // matching on the correct one would be an OR over two credentials.
        c.tls_client_auth_san_dns = Some("client.example.com".into());
        c.tls_client_auth_subject_dn = Some("CN=somebody else".into());
        assert_eq!(c.mtls_binding_count(), 2);
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    // -- self-signed variant ---------------------------------------------

    #[test]
    fn self_signed_right_thumbprint_authenticates() {
        let (der, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints = vec![thumbprint_s256(&der)];
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_ok());
    }

    #[test]
    fn self_signed_wrong_thumbprint_is_refused() {
        let (der_a, _) = cert_with_sans(&["a.example.com"]);
        let (_, cert_b) = cert_with_sans(&["b.example.com"]);
        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints = vec![thumbprint_s256(&der_a)];
        assert!(authenticate_mtls_client(&c, Some(&cert_b)).is_err());
    }

    /// Rotation: an overlap window registers both, and both authenticate.
    #[test]
    fn self_signed_accepts_any_registered_thumbprint() {
        let (der_a, cert_a) = cert_with_sans(&["a.example.com"]);
        let (der_b, cert_b) = cert_with_sans(&["b.example.com"]);
        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints =
            vec![thumbprint_s256(&der_a), thumbprint_s256(&der_b)];
        assert!(authenticate_mtls_client(&c, Some(&cert_a)).is_ok());
        assert!(authenticate_mtls_client(&c, Some(&cert_b)).is_ok());
    }

    #[test]
    fn self_signed_with_no_registered_thumbprint_is_refused() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    /// The DN registered for `tls_client_auth` must not be honoured when the
    /// client is registered as self-signed, and vice versa. The method selects
    /// the credential; the presence of a field does not.
    #[test]
    fn registered_dn_is_ignored_under_the_self_signed_method() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        c.tls_client_auth_subject_dn = Some(identity_of(&cert).subject_dn);
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    #[test]
    fn thumbprint_registered_for_self_signed_is_ignored_under_tls_client_auth() {
        let (der, cert) = cert_with_sans(&["client.example.com"]);
        let mut c = client(ClientAuthMethod::TlsClientAuth);
        c.self_signed_tls_client_auth_thumbprints = vec![thumbprint_s256(&der)];
        assert!(authenticate_mtls_client(&c, Some(&cert)).is_err());
    }

    // -- the error is uniform --------------------------------------------

    /// Every refusal returns the identical description, so a caller cannot
    /// distinguish "no certificate" from "wrong certificate" from "client
    /// registered nothing" — each of which is a fact about a client id they
    /// have not authenticated as.
    #[test]
    fn every_failure_reports_the_same_description() {
        let (der_a, _) = cert_with_sans(&["a.example.com"]);
        let (_, cert_b) = cert_with_sans(&["b.example.com"]);

        let mut wrong_cert = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        wrong_cert.self_signed_tls_client_auth_thumbprints = vec![thumbprint_s256(&der_a)];

        let unregistered = client(ClientAuthMethod::TlsClientAuth);

        let mut no_cert = client(ClientAuthMethod::TlsClientAuth);
        no_cert.tls_client_auth_san_dns = Some("a.example.com".into());

        let descriptions: Vec<String> = vec![
            authenticate_mtls_client(&wrong_cert, Some(&cert_b)).unwrap_err(),
            authenticate_mtls_client(&unregistered, Some(&cert_b)).unwrap_err(),
            authenticate_mtls_client(&no_cert, None).unwrap_err(),
        ]
        .into_iter()
        .map(|e| match e {
            OAuth2Error::InvalidClient(d) => d,
            _ => panic!("every mTLS failure must be invalid_client"),
        })
        .collect();

        assert!(
            descriptions.iter().all(|d| d == MTLS_AUTH_FAILED),
            "all mTLS auth failures must share one description"
        );
    }

    // -- the inventory's verdict (#565, T-102) ---------------------------

    /// A lookup that answers one verdict for every certificate, and holds the
    /// CA records it is given.
    struct Answers(Result<IssuedCertificateStanding, ()>, Vec<CaCertificate>);

    impl Answers {
        fn verdict(verdict: Result<IssuedCertificateStanding, ()>) -> Self {
            Self(verdict, Vec::new())
        }
    }

    impl IssuedCertificateLookup for Answers {
        fn standing<'a>(
            &'a self,
            _der: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = AxiamResult<IssuedCertificateStanding>> + Send + 'a>>
        {
            let verdict = self
                .0
                .map_err(|()| AxiamError::Database("the store is down".into()));
            Box::pin(async move { verdict })
        }

        fn ca_records<'a>(
            &'a self,
            fingerprints: &'a [String],
        ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<CaCertificate>>> + Send + 'a>> {
            let records = self
                .1
                .iter()
                .filter(|ca| fingerprints.contains(&ca.fingerprint))
                .cloned()
                .collect();
            Box::pin(async move { Ok(records) })
        }
    }

    /// A certificate AXIAM issued and revoked is refused under both methods,
    /// with the description every other mTLS failure carries.
    #[tokio::test]
    async fn a_certificate_axiam_revoked_authenticates_no_client() {
        let (der, cert) = cert_with_sans(&["client.example.com"]);
        let mut by_name = client(ClientAuthMethod::TlsClientAuth);
        by_name.tls_client_auth_san_dns = Some("client.example.com".into());
        let mut by_thumbprint = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        by_thumbprint.self_signed_tls_client_auth_thumbprints = vec![thumbprint_s256(&der)];

        for registered in [&by_name, &by_thumbprint] {
            authenticate_mtls_client(registered, Some(&cert)).expect("the certificate matches");
            match refuse_a_certificate_axiam_revoked(
                registered,
                &cert,
                &Answers::verdict(Ok(IssuedCertificateStanding::NotActive)),
            )
            .await
            {
                Err(OAuth2Error::InvalidClient(d)) => assert_eq!(d, MTLS_AUTH_FAILED),
                Ok(_) => panic!("a revoked certificate must be refused, and was accepted"),
                Err(_) => panic!("a revoked certificate must be refused with invalid_client"),
            }
        }
    }

    /// A certificate AXIAM did not issue — self-signed, or from an external CA
    /// — and an active one AXIAM did issue are decided by the match alone.
    #[tokio::test]
    async fn a_certificate_axiam_did_not_issue_or_still_stands_behind_passes() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let c = client(ClientAuthMethod::TlsClientAuth);
        for verdict in [
            IssuedCertificateStanding::NotIssuedHere,
            IssuedCertificateStanding::Active {
                tenant_id: c.tenant_id,
            },
        ] {
            assert!(
                refuse_a_certificate_axiam_revoked(&c, &cert, &Answers::verdict(Ok(verdict)))
                    .await
                    .is_ok_and(|read| read == verdict),
                "a certificate not issued here, or active, must pass and be returned"
            );
        }
    }

    /// A read that fails is a server error, never "not issued here".
    #[tokio::test]
    async fn a_failed_status_read_is_a_server_error_not_a_pass() {
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let c = client(ClientAuthMethod::TlsClientAuth);
        assert!(matches!(
            refuse_a_certificate_axiam_revoked(&c, &cert, &Answers::verdict(Err(()))).await,
            Err(OAuth2Error::ServerError(_))
        ));
    }
    // -- the client's organization (R1W1-02) -----------------------------

    /// A CA record of `organization`, optionally a tenant signing CA.
    fn ca_record(fingerprint: &str, organization: Uuid, tenant: Option<Uuid>) -> CaCertificate {
        CaCertificate {
            id: Uuid::new_v4(),
            organization_id: organization,
            tenant_id: tenant,
            parent_ca_id: None,
            subject: "CN=Test CA".into(),
            public_cert_pem: String::new(),
            chain_pem: None,
            fingerprint: fingerprint.into(),
            key_algorithm: axiam_core::models::certificate::KeyAlgorithm::Ed25519,
            not_before: Utc::now() - chrono::Duration::days(1),
            not_after: Utc::now() + chrono::Duration::days(365),
            status: CertificateStatus::Active,
            encrypted_private_key: None,
            key_custody: axiam_core::ca_keys::CaKeyCustody::External,
            key_locator: None,
            mtls_trust_anchor: true,
            created_at: Utc::now(),
        }
    }

    /// Whether the organization check admits `cert` for `client`.
    async fn admitted(
        client: &OAuth2Client,
        organization: Uuid,
        cert: &PresentedCertificate,
        standing: IssuedCertificateStanding,
        records: Vec<CaCertificate>,
    ) -> bool {
        match refuse_a_certificate_from_outside_the_clients_organization(
            client,
            organization,
            cert,
            standing,
            &Answers(Ok(standing), records),
        )
        .await
        {
            Ok(()) => true,
            Err(OAuth2Error::InvalidClient(d)) => {
                assert_eq!(d, MTLS_AUTH_FAILED);
                false
            }
            Err(_) => panic!("a refusal must be invalid_client"),
        }
    }

    /// The finding (R1W1-02): another organization's anchor vouches for a DN
    /// that matches this client's registration. Refused; the client's own
    /// organization's anchor, and its own tenant's signing CA beneath it, pass.
    #[tokio::test]
    async fn a_certificate_under_another_organizations_anchor_is_refused() {
        let mine = Uuid::new_v4();
        let theirs = Uuid::new_v4();
        let c = client(ClientAuthMethod::TlsClientAuth);
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let cert = cert.with_issuer_path(vec!["sub".into(), "root".into()]);
        let not_here = IssuedCertificateStanding::NotIssuedHere;

        assert!(
            !admitted(
                &c,
                mine,
                &cert,
                not_here,
                vec![ca_record("root", theirs, None)]
            )
            .await,
            "another organization's anchor"
        );
        assert!(
            admitted(
                &c,
                mine,
                &cert,
                not_here,
                vec![ca_record("root", mine, None)]
            )
            .await,
            "the client's organization's anchor, the sub-CA unrecorded"
        );
        assert!(
            admitted(
                &c,
                mine,
                &cert,
                not_here,
                vec![
                    ca_record("root", mine, None),
                    ca_record("sub", mine, Some(c.tenant_id)),
                ]
            )
            .await,
            "the client's tenant's signing CA under its organization's anchor"
        );
        assert!(
            admitted(
                &c,
                mine,
                &cert,
                not_here,
                vec![
                    ca_record("root", theirs, None),
                    ca_record("root", mine, None)
                ]
            )
            .await,
            "an anchor both organizations imported is the client's too"
        );
    }

    /// Every other shape of "not the client's" is refused: an anchor no
    /// organization records, no reported chain, a chain through a sibling
    /// tenant's signing CA or another organization's CA, and an anchor the
    /// client's organization revoked.
    #[tokio::test]
    async fn a_chain_the_clients_organization_does_not_hold_is_refused() {
        let mine = Uuid::new_v4();
        let c = client(ClientAuthMethod::TlsClientAuth);
        let (_, bare) = cert_with_sans(&["client.example.com"]);
        let cert = bare
            .clone()
            .with_issuer_path(vec!["sub".into(), "root".into()]);
        let not_here = IssuedCertificateStanding::NotIssuedHere;
        let root = || ca_record("root", mine, None);

        assert!(
            !admitted(&c, mine, &cert, not_here, vec![]).await,
            "unrecorded anchor"
        );
        assert!(
            !admitted(&c, mine, &bare, not_here, vec![root()]).await,
            "no chain"
        );
        assert!(
            !admitted(
                &c,
                mine,
                &cert,
                not_here,
                vec![root(), ca_record("sub", mine, Some(Uuid::new_v4()))]
            )
            .await,
            "a sibling tenant's signing CA"
        );
        assert!(
            !admitted(
                &c,
                mine,
                &cert,
                not_here,
                vec![root(), ca_record("sub", Uuid::new_v4(), None)]
            )
            .await,
            "another organization's sub-CA"
        );
        let mut revoked = root();
        revoked.status = CertificateStatus::Revoked;
        assert!(
            !admitted(&c, mine, &cert, not_here, vec![revoked]).await,
            "an anchor the organization revoked"
        );
    }

    /// A certificate AXIAM issued is the client's only when issued in the
    /// client's tenant, whatever its chain.
    #[tokio::test]
    async fn an_axiam_issued_certificate_from_another_tenant_is_refused() {
        let mine = Uuid::new_v4();
        let c = client(ClientAuthMethod::TlsClientAuth);
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        let cert = cert.with_issuer_path(vec!["root".into()]);
        let records = || vec![ca_record("root", mine, None)];
        let elsewhere = IssuedCertificateStanding::Active {
            tenant_id: Uuid::new_v4(),
        };
        let here = IssuedCertificateStanding::Active {
            tenant_id: c.tenant_id,
        };
        assert!(
            !admitted(&c, mine, &cert, elsewhere, records()).await,
            "another tenant"
        );
        assert!(
            admitted(&c, mine, &cert, here, records()).await,
            "the client's tenant"
        );
    }

    /// `self_signed_tls_client_auth` is not the CA's word but a pinned
    /// thumbprint: the organization check does not apply to it.
    #[tokio::test]
    async fn self_signed_tls_client_auth_is_not_bound_to_an_organization() {
        let c = client(ClientAuthMethod::SelfSignedTlsClientAuth);
        let (_, cert) = cert_with_sans(&["client.example.com"]);
        assert!(
            admitted(
                &c,
                Uuid::new_v4(),
                &cert,
                IssuedCertificateStanding::NotIssuedHere,
                vec![]
            )
            .await
        );
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The digest the registry names for `id`.
    fn digest(id: &str, input: &[u8]) -> Vec<u8> {
        match find(id).unwrap().current {
            Alg::Sha256 => Sha256::digest(input).to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_certificate_is_named_as_the_registry_says() {
        let der = b"stands for a certificate";
        assert_eq!(
            thumbprint_s256(der),
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(digest("certificate-fingerprint", der))
        );
    }
}
