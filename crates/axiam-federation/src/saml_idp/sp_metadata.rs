//! Importing a service provider's metadata — a **parse to a draft, never a
//! write** (G-2, T23.2.5, D-41).
//!
//! An SP's metadata document is attacker-influenced XML (an upload, or whatever
//! a URL serves) and it is usually unsigned. So this module only *suggests*: it
//! turns a document into a [`SpMetadataDraft`] — a
//! [`SamlServiceProviderInput`] the administrator reads and then submits through
//! the ordinary create or update, where the validator and the write-time
//! refusals apply as to a manual entry. Nothing here touches the registry.
//!
//! # How the XML is refused
//!
//! As the receiver refuses an `AuthnRequest` (`request.rs`), in the same order:
//!
//! 1. the size ([`MAX_SP_METADATA_BYTES`], 512 KiB) and UTF-8;
//! 2. [`admit_document`] on the bytes, before any parser sees them: another
//!    encoding, any `<!` other than a comment or CDATA section (with no DTD
//!    there is no entity, external or internal, to read or to expand), and an
//!    element with too many attributes are refused;
//! 3. libxml, without recovery, network or DTD defaults, which bounds the nesting
//!    depth and decides that the root really is `md:EntityDescriptor` (an
//!    `EntitiesDescriptor` aggregate is refused here, before `samael`'s
//!    recursive deserializer can be fed a deeply nested one);
//! 4. `samael`'s metadata types, which open no network, and exactly one
//!    `SPSSODescriptor` supporting SAML 2.0.
//!
//! Every refusal is one of three generic [`MetadataError`] categories. The
//! message never carries the document, a parser's text, a status line or an
//! address (T-356's lesson), so the route cannot be used to read an internal
//! response back.
//!
//! # What is taken, and what is trusted
//!
//! Taken, as a draft: `entityID`; the HTTP-POST `AssertionConsumerService`
//! endpoints with their `index` and `isDefault`; one `SingleLogoutService`
//! (HTTP-Redirect preferred over HTTP-POST — no signature to harvest, D-38);
//! the first signing `KeyDescriptor` as the request-signing certificate and an
//! `use="encryption"` one as the encryption certificate (**`encrypt_assertions`
//! is never set**, D-2); `AuthnRequestsSigned`; the first of persistent and
//! `emailAddress` among the `NameIDFormat`s; a display name.
//!
//! **Trusted from an unsigned document: nothing.** A `ds:Signature` in it is not
//! evaluated — there is no anchor, and evaluating it against a certificate the
//! same document carries would be circular — and its presence is reported as a
//! warning. `validUntil` and `cacheDuration` are ignored (D-54: a `cacheDuration` on the
//! `SPSSODescriptor` is dropped from the parsed tree before `samael` reads it, and an
//! `AssertionConsumerService` with no `index` is given the lowest unused one — each
//! with a warning). The SHA-256
//! fingerprints of the certificates are returned for the administrator to compare
//! out of band. AXIAM never re-reads an SP's metadata on its own.

use axiam_core::models::saml_sp::{
    AcsEndpoint, MAX_ACS_ENDPOINTS, MAX_DISPLAY_NAME_BYTES, NameIdFormat, SamlBinding,
    SamlServiceProviderInput,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use samael::metadata::{
    EntityDescriptor, EntityDescriptorType, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING, KeyDescriptor,
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::request::{admit_document, receiver_parser_options};

/// The largest metadata document accepted, in bytes — the cap the SP side's
/// `fetch_idp_metadata` already uses.
pub const MAX_SP_METADATA_BYTES: usize = 512 * 1024;

/// The metadata namespace.
const NS_METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// XML-DSig namespace, for noticing a document signature.
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
/// The SAML 2.0 protocol URN an `SPSSODescriptor` must support.
const PROTOCOL_SAML2: &str = "urn:oasis:names:tc:SAML:2.0:protocol";

/// Why metadata could not be imported: one of three generic categories, each
/// with a fixed message. Nothing about the document, the response or the
/// resolved address is in any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataError {
    /// The URL was refused before or while fetching: not `https`, carries
    /// credentials, does not resolve, resolves to an address the SSRF guard
    /// refuses, or redirects somewhere it refuses.
    UrlRefused,
    /// The fetch itself failed: a transport error, or a response that was not a
    /// success.
    FetchFailed,
    /// The document is not usable SP metadata: too large, not UTF-8, containing
    /// a DTD or entity declaration, not well-formed, not exactly one
    /// `EntityDescriptor` with one SAML 2.0 `SPSSODescriptor`.
    NotSpMetadata,
}

impl MetadataError {
    /// The message every caller gives — and the audit row records the category
    /// by [`Self::category`].
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UrlRefused => "metadata_url refused",
            Self::FetchFailed => "metadata fetch failed",
            Self::NotSpMetadata => "not SAML service-provider metadata",
        }
    }

    /// The category as a stable machine-readable word, for the audit row.
    #[must_use]
    pub const fn category(self) -> &'static str {
        match self {
            Self::UrlRefused => "url_refused",
            Self::FetchFailed => "fetch_failed",
            Self::NotSpMetadata => "not_sp_metadata",
        }
    }
}

impl std::fmt::Display for MetadataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for MetadataError {}

/// What importing produced: a suggestion and what the administrator needs to
/// judge it. Not a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpMetadataDraft {
    /// The registration the document suggests, as a create or update body.
    /// `encrypt_assertions` is `false`.
    pub service_provider: SamlServiceProviderInput,
    /// Lower-case hex SHA-256 of the signing certificate's DER the draft
    /// carries, or `None`.
    pub signing_certificate_fingerprint: Option<String>,
    /// Lower-case hex SHA-256 of the encryption certificate's DER the draft
    /// carries, or `None`.
    pub encryption_certificate_fingerprint: Option<String>,
    /// What the administrator should know before submitting it. Human text; a
    /// caller must not parse it.
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

/// Fetch the metadata at `url`: **one** request through
/// [`axiam_pki::ssrf::guarded_fetch`] — the name resolved once and the
/// connection pinned to the vetted address, private, loopback, link-local and
/// cloud-metadata addresses refused, every redirect hop re-validated, a
/// transport timeout and cap — then held to [`MAX_SP_METADATA_BYTES`].
///
/// `allow_private` is the guard's test seam and the production caller passes
/// **`false`**: it relaxes the address rule and the scheme rule for the first
/// hop only (never for a redirect), so a test can reach a loopback mock.
/// With it `false`, only `https` is accepted, and a URL with a user name or
/// password is refused (no credentials are ever sent).
///
/// No refresh, no retry, no cookies: a changed SP is re-imported by a person.
///
/// # Errors
///
/// [`MetadataError::UrlRefused`] for everything decided by the URL or the
/// address it resolves to — **one** category, so the answer cannot be used to map
/// internal DNS; [`MetadataError::FetchFailed`] for a transport failure or a
/// non-success status; [`MetadataError::NotSpMetadata`] for a response over the
/// cap.
pub async fn fetch_sp_metadata(url: &str, allow_private: bool) -> Result<Vec<u8>, MetadataError> {
    use axiam_pki::ssrf::{SsrfError, guarded_fetch, read_capped_body};

    let vetted = vet_sp_metadata_url(url, allow_private)?;
    let response = guarded_fetch(vetted.as_str(), allow_private, |client, target| {
        client.get(target)
    })
    .await
    .map_err(|error| match error {
        SsrfError::InvalidUrl
        | SsrfError::ResolveFailed
        | SsrfError::Blocked
        | SsrfError::InsecureScheme
        | SsrfError::TooManyRedirects => MetadataError::UrlRefused,
        SsrfError::ResponseTooLarge(_) => MetadataError::NotSpMetadata,
        SsrfError::ClientBuildFailed | SsrfError::RequestFailed(_) => MetadataError::FetchFailed,
    })?;
    if !response.status().is_success() {
        return Err(MetadataError::FetchFailed);
    }
    read_capped_body(response, MAX_SP_METADATA_BYTES)
        .await
        .map_err(|error| match error {
            SsrfError::ResponseTooLarge(_) => MetadataError::NotSpMetadata,
            _ => MetadataError::FetchFailed,
        })
}

/// The URL rules [`fetch_sp_metadata`] applies before anything is resolved: a
/// URL that parses, names a host, carries no user name or password, and —
/// unless `allow_private`, the test seam — is `https`. Split out so the scheme
/// refusal is decided, and tested, where no request can follow it.
///
/// # Errors
///
/// [`MetadataError::UrlRefused`], the one category every URL refusal shares.
pub fn vet_sp_metadata_url(url: &str, allow_private: bool) -> Result<url::Url, MetadataError> {
    let parsed = url::Url::parse(url).map_err(|_| MetadataError::UrlRefused)?;
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (!allow_private && parsed.scheme() != "https")
    {
        return Err(MetadataError::UrlRefused);
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse `document` into a draft.
///
/// # Errors
///
/// [`MetadataError::NotSpMetadata`] for every way the document is refused. Never
/// anything else, and never any text of the document.
pub fn parse_sp_metadata(document: &[u8]) -> Result<SpMetadataDraft, MetadataError> {
    let refused = MetadataError::NotSpMetadata;
    if document.len() > MAX_SP_METADATA_BYTES {
        return Err(refused);
    }
    let text = std::str::from_utf8(document).map_err(|_| refused)?;
    // R101W2-02: from here on `text` is the document without its one leading
    // byte-order mark, and it is what every reader below takes — libxml
    // included, never the raw `document` bytes.
    let text = admit_document(text).map_err(|_| refused)?;

    // libxml first: well-formedness, a bounded depth, and the root's identity.
    let doc = libxml::parser::Parser::default()
        .parse_string_with_options(text.as_bytes(), receiver_parser_options())
        .map_err(|_| refused)?;
    let root = doc.get_root_element().ok_or(refused)?;
    if root.get_name() != "EntityDescriptor"
        || !root
            .get_namespace()
            .is_some_and(|ns| ns.get_href() == NS_METADATA)
    {
        // Includes an `EntitiesDescriptor` aggregate.
        return Err(refused);
    }

    // D-54: two things `samael`'s types cannot read, normalised on the parsed
    // tree (never by rewriting bytes). A document needing neither goes to
    // `samael` exactly as it arrived.
    let (normalised, normalisation_warnings) = normalise_tree(&doc, &root);
    let parsed_text = normalised.as_deref().unwrap_or(text);

    let descriptor: EntityDescriptorType = parsed_text.parse().map_err(|_| refused)?;
    let EntityDescriptorType::EntityDescriptor(entity) = descriptor else {
        return Err(refused);
    };
    let mut draft = draft_from(&entity, text)?;
    draft.warnings.splice(0..0, normalisation_warnings);
    Ok(draft)
}

/// What `samael` cannot type, fixed on the libxml tree (D-54): the `cacheDuration`
/// of the `SPSSODescriptor` (an ISO-8601 duration where `samael` wants an
/// integer — D-41 never uses it, and the draft has no cache field) is dropped,
/// and an `AssertionConsumerService` with no `index` (`samael` requires one) gets
/// the lowest unused non-negative index in document order. An `index` that is
/// present is left alone: a malformed one is still refused by `samael`.
///
/// Returns the re-serialised document when something changed, else `None`, and a
/// warning for each change that names it, so the administrator sees what was
/// altered before saving.
fn normalise_tree(
    doc: &libxml::tree::Document,
    root: &libxml::tree::Node,
) -> (Option<String>, Vec<String>) {
    let in_metadata = |node: &libxml::tree::Node, name: &str| {
        node.get_name() == name
            && node
                .get_namespace()
                .is_some_and(|ns| ns.get_href() == NS_METADATA)
    };
    let mut warnings = Vec::new();
    let mut changed = false;
    for mut descriptor in root
        .get_child_elements()
        .into_iter()
        .filter(|n| in_metadata(n, "SPSSODescriptor"))
    {
        if descriptor.has_attribute("cacheDuration")
            && descriptor.remove_attribute("cacheDuration").is_ok()
        {
            changed = true;
            warnings.push(
                "the SPSSODescriptor's cacheDuration was ignored: AXIAM never re-reads an SP's \
                 metadata on its own"
                    .to_string(),
            );
        }
        let acs: Vec<libxml::tree::Node> = descriptor
            .get_child_elements()
            .into_iter()
            .filter(|n| in_metadata(n, "AssertionConsumerService"))
            .collect();
        let mut used: std::collections::BTreeSet<u64> = acs
            .iter()
            .filter_map(|n| n.get_attribute("index")?.trim().parse::<u64>().ok())
            .collect();
        // `used` only grows, so the lowest unused index never moves down: keep
        // it between elements. Searching from 0 each time is quadratic in a
        // count only the size cap bounds (TA-53).
        let mut next = 0u64;
        for mut endpoint in acs {
            if endpoint.has_attribute("index") {
                continue;
            }
            while used.contains(&next) {
                next += 1;
            }
            let index = next;
            if endpoint.set_attribute("index", &index.to_string()).is_ok() {
                used.insert(index);
                changed = true;
                warnings.push(format!(
                    "the AssertionConsumerService at {} has no index: it was given index \
                     {index}",
                    endpoint
                        .get_attribute("Location")
                        .map_or_else(|| "(no Location)".to_string(), |l| acs_location_label(&l)),
                ));
            }
        }
    }
    (changed.then(|| doc.to_string()), warnings)
}

/// A `Location` as it goes into a warning: trimmed, free of control characters,
/// cut to 200 characters. It is the SP's own text, shown to the administrator who
/// imported that SP's document.
fn acs_location_label(location: &str) -> String {
    location
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

/// Map one `EntityDescriptor` to a draft.
fn draft_from(entity: &EntityDescriptor, text: &str) -> Result<SpMetadataDraft, MetadataError> {
    let refused = MetadataError::NotSpMetadata;
    let entity_id = entity
        .entity_id
        .clone()
        .filter(|id| !id.is_empty())
        .ok_or(refused)?;
    let sp = match entity.sp_sso_descriptors.as_deref() {
        Some([only]) => only,
        _ => return Err(refused),
    };
    if !sp
        .protocol_support_enumeration
        .as_deref()
        .is_some_and(|list| list.split_whitespace().any(|p| p == PROTOCOL_SAML2))
    {
        return Err(refused);
    }

    let mut warnings = Vec::new();

    // --- the signature of the document itself: noticed, never evaluated ---
    if entity.signature.is_some() || text.contains(NS_DSIG) && text.contains("SignatureValue") {
        warnings.push(
            "metadata signature not verified: the document's own signature is not evaluated, \
             so nothing in this draft is trusted because the document carried it"
                .to_string(),
        );
    }

    // --- AssertionConsumerService: HTTP-POST only ---
    let mut dropped_bindings = 0usize;
    let mut acs_urls: Vec<AcsEndpoint> = Vec::new();
    let mut dropped_indexes = 0usize;
    for endpoint in &sp.assertion_consumer_services {
        if endpoint.binding != HTTP_POST_BINDING {
            dropped_bindings += 1;
            continue;
        }
        let Ok(index) = u16::try_from(endpoint.index) else {
            dropped_indexes += 1;
            continue;
        };
        if acs_urls.iter().any(|e| e.index == index) {
            dropped_indexes += 1;
            continue;
        }
        if acs_urls.len() == MAX_ACS_ENDPOINTS {
            dropped_indexes += 1;
            continue;
        }
        acs_urls.push(AcsEndpoint {
            url: endpoint.location.clone(),
            binding: SamlBinding::HttpPost,
            index,
            is_default: endpoint.is_default == Some(true),
        });
    }
    if dropped_bindings > 0 {
        warnings.push(format!(
            "{dropped_bindings} AssertionConsumerService endpoint(s) with a binding other than \
             HTTP-POST were not imported: AXIAM answers by HTTP-POST only"
        ));
    }
    if dropped_indexes > 0 {
        warnings.push(format!(
            "{dropped_indexes} AssertionConsumerService endpoint(s) were not imported: an \
             index that is out of range or repeated, or more than {MAX_ACS_ENDPOINTS} endpoints"
        ));
    }
    if acs_urls.is_empty() {
        warnings.push(
            "the metadata names no HTTP-POST AssertionConsumerService: add one before \
             registering"
                .to_string(),
        );
    }
    if let Some(first_default) = acs_urls.iter().position(|e| e.is_default) {
        let mut extra = 0usize;
        for (at, endpoint) in acs_urls.iter_mut().enumerate() {
            if endpoint.is_default && at != first_default {
                endpoint.is_default = false;
                extra += 1;
            }
        }
        if extra > 0 {
            warnings.push(
                "more than one AssertionConsumerService is marked default: only the first \
                 stays the default"
                    .to_string(),
            );
        }
    }

    // --- SingleLogoutService: one, HTTP-Redirect preferred ---
    let slo_services = sp.single_logout_services.as_deref().unwrap_or_default();
    let slo = slo_services
        .iter()
        .find(|e| e.binding == HTTP_REDIRECT_BINDING)
        .or_else(|| slo_services.iter().find(|e| e.binding == HTTP_POST_BINDING));
    let (slo_url, slo_binding) = match slo {
        Some(endpoint) => (
            Some(endpoint.location.clone()),
            Some(if endpoint.binding == HTTP_REDIRECT_BINDING {
                SamlBinding::HttpRedirect
            } else {
                SamlBinding::HttpPost
            }),
        ),
        None => (None, None),
    };
    if !slo_services.is_empty() && slo_url.is_none() {
        warnings.push(
            "the metadata's SingleLogoutService uses a binding AXIAM does not support (only \
             HTTP-Redirect and HTTP-POST): no logout endpoint was imported"
                .to_string(),
        );
    } else if slo_services.len() > 1 {
        warnings.push(
            "more than one SingleLogoutService: one was imported, HTTP-Redirect before HTTP-POST"
                .to_string(),
        );
    }

    // --- keys ---
    let keys = sp.key_descriptors.as_deref().unwrap_or_default();
    let signing_keys: Vec<&KeyDescriptor> = keys
        .iter()
        .filter(|k| k.key_use.as_deref().is_none_or(|u| u == "signing"))
        .collect();
    let encryption_keys: Vec<&KeyDescriptor> = keys
        .iter()
        .filter(|k| k.key_use.as_deref() == Some("encryption"))
        .collect();
    if signing_keys.len() > 1 {
        warnings.push("more than one signing certificate: only the first was imported".to_string());
    }
    let signing = signing_keys
        .first()
        .and_then(|k| certificate_of(k, "signing", &mut warnings));
    let encryption = encryption_keys
        .first()
        .and_then(|k| certificate_of(k, "encryption", &mut warnings));
    if encryption.is_some() {
        warnings.push(
            "an encryption certificate was imported, but assertion encryption is not supported \
             yet: encrypt_assertions stays false"
                .to_string(),
        );
    }

    // --- NameID format and display name ---
    let name_id_format = sp
        .name_id_formats
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find_map(|f| {
            [NameIdFormat::Persistent, NameIdFormat::EmailAddress]
                .into_iter()
                .find(|known| known.urn() == f)
        });
    if name_id_format.is_none() && !sp.name_id_formats.as_deref().unwrap_or_default().is_empty() {
        warnings.push(
            "the metadata lists no NameIDFormat AXIAM issues (persistent, emailAddress): \
             persistent was chosen"
                .to_string(),
        );
    }
    let display_name = display_name_of(sp.organization.as_ref(), &entity_id);

    let service_provider = SamlServiceProviderInput {
        enabled: true,
        display_name,
        entity_id,
        acs_urls,
        slo_url,
        slo_binding,
        name_id_format: name_id_format.unwrap_or_default(),
        sign_responses: true,
        // D-2: never set from a document.
        encrypt_assertions: false,
        sp_signing_cert_pem: signing.as_ref().map(|c| c.pem.clone()),
        sp_encryption_cert_pem: encryption.as_ref().map(|c| c.pem.clone()),
        want_authn_requests_signed: sp.authn_requests_signed == Some(true),
        allow_idp_initiated: false,
        attribute_mappings: Vec::new(),
        allowed_groups: Vec::new(),
    };

    // What a write of this draft would be refused for, said now: the same rules,
    // run on the draft, so the administrator is not told one thing here and
    // another on submit. (The rules that need the datastore are the write's.)
    for violation in crate::saml_sp::saml_sp_violations(&service_provider) {
        warnings.push(format!(
            "a write of this draft would be refused: {violation}"
        ));
    }
    for refusal in crate::saml_sp::saml_sp_write_refusals(&service_provider) {
        warnings.push(format!("a write of this draft would be refused: {refusal}"));
    }

    Ok(SpMetadataDraft {
        signing_certificate_fingerprint: signing.map(|c| c.fingerprint),
        encryption_certificate_fingerprint: encryption.map(|c| c.fingerprint),
        service_provider,
        warnings,
    })
}

/// A certificate lifted out of a `KeyDescriptor`.
struct ImportedCertificate {
    pem: String,
    fingerprint: String,
}

/// The first X.509 certificate of a `KeyDescriptor`, as PEM and fingerprint, or
/// `None` with a warning when it carries none that parses. An expired
/// certificate is imported and warned about: SAML trusts a registered key as a
/// key, not by its dates.
fn certificate_of(
    key: &KeyDescriptor,
    kind: &str,
    warnings: &mut Vec<String>,
) -> Option<ImportedCertificate> {
    let encoded = key
        .key_info
        .x509_data
        .as_ref()
        .and_then(|data| data.certificates.first());
    let Some(encoded) = encoded else {
        warnings.push(format!(
            "the {kind} KeyDescriptor carries no X509Certificate: it was not imported"
        ));
        return None;
    };
    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let der = STANDARD.decode(compact.as_bytes()).ok()?;
    let Ok((_, parsed)) = X509Certificate::from_der(&der) else {
        warnings.push(format!(
            "the {kind} certificate is not a parseable X.509 certificate: it was not imported"
        ));
        return None;
    };
    if parsed.validity().not_after.timestamp() < chrono::Utc::now().timestamp() {
        warnings.push(format!(
            "the {kind} certificate has expired; it is imported because SAML trusts a \
             registered key as a key, but the SP will need to rotate it"
        ));
    }
    // LF line endings, as every other certificate PEM in the registry.
    let pem = ::pem::encode_config(
        &::pem::Pem::new("CERTIFICATE", der.clone()),
        ::pem::EncodeConfig::new().set_line_ending(::pem::LineEnding::LF),
    );
    Some(ImportedCertificate {
        pem,
        fingerprint: hex::encode(Sha256::digest(&der)),
    })
}

/// A display name that satisfies the registry's own rule: the first
/// `OrganizationDisplayName`, else the entity id's host, else the entity id —
/// trimmed, free of control characters, at most
/// [`MAX_DISPLAY_NAME_BYTES`] bytes.
fn display_name_of(
    organization: Option<&samael::metadata::Organization>,
    entity_id: &str,
) -> String {
    let from_document = organization
        .and_then(|o| o.organization_display_names.as_ref())
        .and_then(|names| names.first())
        .map(|n| n.value.as_str());
    let host = url::Url::parse(entity_id)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned));
    let candidate = from_document
        .map(str::to_owned)
        .or(host)
        .unwrap_or_else(|| entity_id.to_owned());
    let mut cleaned: String = candidate.chars().filter(|c| !c.is_control()).collect();
    cleaned = cleaned.trim().to_owned();
    while cleaned.len() > MAX_DISPLAY_NAME_BYTES {
        cleaned.pop();
    }
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() {
        "service provider".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate generated now (no PEM literal in the source), as the body
    /// of a `X509Certificate` element.
    fn cert_b64() -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("key pair");
        let pem = rcgen::CertificateParams::new(vec!["sp.example.test".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("self-signed")
            .pem();
        let der = crate::cert::pem_cert_to_der(&pem).expect("der");
        (STANDARD.encode(&der), hex::encode(Sha256::digest(&der)))
    }

    fn key_descriptor(usage: Option<&str>, b64: &str) -> String {
        let use_attr = usage.map(|u| format!(" use=\"{u}\"")).unwrap_or_default();
        format!(
            "<md:KeyDescriptor{use_attr}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b64}\
             </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
        )
    }

    fn metadata(entity_attrs: &str, sp_attrs: &str, body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
             xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" \
             entityID=\"https://sp.example.test/metadata\"{entity_attrs}>\
             <md:SPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"\
             {sp_attrs}>{body}</md:SPSSODescriptor></md:EntityDescriptor>"
        )
    }

    const ACS_POST: &str = "<md:AssertionConsumerService \
        Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
        Location=\"https://sp.example.test/acs\" index=\"0\" isDefault=\"true\"/>";

    fn parse(xml: &str) -> Result<SpMetadataDraft, MetadataError> {
        parse_sp_metadata(xml.as_bytes())
    }

    #[test]
    fn a_good_document_becomes_the_draft_it_describes() {
        let (signing, signing_fp) = cert_b64();
        let (encryption, encryption_fp) = cert_b64();
        let xml = metadata(
            "",
            " AuthnRequestsSigned=\"true\"",
            &format!(
                "{}{}\
                 <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
                   Location=\"https://sp.example.test/slo-post\"/>\
                 <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" \
                   Location=\"https://sp.example.test/slo-redirect\"/>\
                 <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>\
                 {ACS_POST}\
                 <md:AssertionConsumerService \
                   Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
                   Location=\"https://sp.example.test/acs-2\" index=\"1\"/>\
                 <md:AssertionConsumerService \
                   Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\" \
                   Location=\"https://sp.example.test/artifact\" index=\"2\"/>",
                key_descriptor(Some("signing"), &signing),
                key_descriptor(Some("encryption"), &encryption),
            ),
        );
        let draft = parse(&xml).expect("a good document");
        let sp = &draft.service_provider;
        assert_eq!(sp.entity_id, "https://sp.example.test/metadata");
        assert_eq!(sp.display_name, "sp.example.test", "the entity id's host");
        assert_eq!(sp.acs_urls.len(), 2, "the artifact endpoint is dropped");
        assert_eq!(sp.acs_urls[0].url, "https://sp.example.test/acs");
        assert_eq!(sp.acs_urls[0].index, 0);
        assert!(sp.acs_urls[0].is_default);
        assert_eq!(sp.acs_urls[1].index, 1);
        assert!(!sp.acs_urls[1].is_default);
        assert_eq!(
            sp.slo_url.as_deref(),
            Some("https://sp.example.test/slo-redirect")
        );
        assert_eq!(
            sp.slo_binding,
            Some(SamlBinding::HttpRedirect),
            "Redirect preferred"
        );
        assert_eq!(sp.name_id_format, NameIdFormat::EmailAddress);
        assert!(sp.want_authn_requests_signed);
        assert!(sp.sp_signing_cert_pem.is_some());
        assert!(sp.sp_encryption_cert_pem.is_some());
        assert!(!sp.encrypt_assertions, "D-2: never set from a document");
        assert!(!sp.allow_idp_initiated);
        assert!(sp.enabled && sp.sign_responses);
        assert_eq!(
            draft.signing_certificate_fingerprint.as_deref(),
            Some(signing_fp.as_str())
        );
        assert_eq!(
            draft.encryption_certificate_fingerprint.as_deref(),
            Some(encryption_fp.as_str())
        );
        assert!(
            draft.warnings.iter().any(|w| w.contains("HTTP-POST")),
            "the dropped binding is reported: {:?}",
            draft.warnings
        );
        assert!(
            draft
                .warnings
                .iter()
                .any(|w| w.contains("encrypt_assertions stays false"))
        );
        // The draft is what a write would accept, bar the rules of the datastore.
        assert!(
            crate::saml_sp::validate_saml_service_provider_write(sp).is_ok(),
            "{:?}",
            draft.warnings
        );
    }

    #[test]
    fn the_imported_certificate_round_trips_through_the_sso_endpoint_decoder() {
        let (signing, fingerprint) = cert_b64();
        let draft = parse(&metadata(
            "",
            "",
            &format!("{ACS_POST}{}", key_descriptor(None, &signing)),
        ))
        .unwrap();
        let pem = draft.service_provider.sp_signing_cert_pem.expect("pem");
        let der = crate::cert::pem_cert_to_der(&pem).expect("the SSO endpoint's own decoder");
        assert_eq!(hex::encode(Sha256::digest(&der)), fingerprint);
        assert!(draft.service_provider.sp_encryption_cert_pem.is_none());
    }

    #[test]
    fn a_dtd_an_entity_and_a_declared_foreign_encoding_are_refused_on_the_bytes() {
        let base = metadata("", "", ACS_POST);
        let with_doctype = base.replacen(
            "<md:EntityDescriptor",
            "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><md:EntityDescriptor",
            1,
        );
        assert_eq!(parse(&with_doctype), Err(MetadataError::NotSpMetadata));
        let billion = base.replacen(
            "<md:EntityDescriptor",
            "<!DOCTYPE l [<!ENTITY a \"aaaa\"><!ENTITY b \"&a;&a;&a;&a;\">]><md:EntityDescriptor",
            1,
        );
        assert_eq!(parse(&billion), Err(MetadataError::NotSpMetadata));
        let bare_entity = base.replacen(
            "<md:EntityDescriptor",
            "<!ENTITY e \"x\"><md:EntityDescriptor",
            1,
        );
        assert_eq!(parse(&bare_entity), Err(MetadataError::NotSpMetadata));
        let utf16_declaration = base.replace("encoding=\"UTF-8\"", "encoding=\"UTF-16\"");
        assert_eq!(parse(&utf16_declaration), Err(MetadataError::NotSpMetadata));
        // #605: a byte-order mark no longer hides the declaration.
        let bom_utf16 = format!("\u{feff}{utf16_declaration}");
        assert_eq!(parse(&bom_utf16), Err(MetadataError::NotSpMetadata));
        // R101W2-02: one leading BOM is stripped — libxml, too, reads the
        // stripped text — and a second is refused.
        let bom = format!("\u{feff}{base}");
        assert_eq!(parse(&bom), parse(&base));
        assert!(parse(&bom).is_ok());
        let two_boms = format!("\u{feff}\u{feff}{base}");
        assert_eq!(parse(&two_boms), Err(MetadataError::NotSpMetadata));
        // UTF-16 on the wire: a NUL after every ASCII byte, not UTF-8 at all.
        let utf16: Vec<u8> = base.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(parse_sp_metadata(&utf16), Err(MetadataError::NotSpMetadata));
        // A comment and a CDATA section are not declarations.
        let harmless = base.replacen(
            "<md:SPSSODescriptor",
            "<!-- a note --><md:SPSSODescriptor",
            1,
        );
        assert!(parse(&harmless).is_ok());
    }

    // --- D-54: what samael cannot type, normalised on the parsed tree ---

    fn acs_with(attrs: &str, location: &str) -> String {
        format!(
            "<md:AssertionConsumerService \
             Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
             Location=\"{location}\"{attrs}/>"
        )
    }

    #[test]
    fn an_iso_8601_cache_duration_on_the_sp_descriptor_is_dropped_with_a_warning() {
        for duration in ["PT1H", "P0Y0M0DT1H0M0S"] {
            let xml = metadata(
                "",
                &format!(" cacheDuration=\"{duration}\""),
                &acs_with(
                    " index=\"0\" isDefault=\"true\"",
                    "https://sp.example.test/acs",
                ),
            );
            let draft = parse(&xml).expect("the document is read with the duration dropped");
            assert_eq!(draft.service_provider.acs_urls.len(), 1);
            assert_eq!(draft.service_provider.acs_urls[0].index, 0);
            assert!(
                draft
                    .warnings
                    .iter()
                    .any(|w| w.contains("cacheDuration") && w.contains("SPSSODescriptor")),
                "a warning names the attribute"
            );
            assert_eq!(draft.warnings.len(), 1, "and nothing else is warned");
        }
    }

    #[test]
    fn a_cache_duration_on_the_entity_descriptor_is_not_touched_and_not_warned() {
        let xml = metadata(
            " cacheDuration=\"PT1H\"",
            "",
            &acs_with(" index=\"0\"", "https://sp.example.test/acs"),
        );
        let draft = parse(&xml).expect("the entity-level duration was never a problem");
        assert!(draft.warnings.iter().all(|w| !w.contains("cacheDuration")));
    }

    #[test]
    fn a_missing_index_is_defaulted_around_the_existing_ones_and_warned() {
        let xml = metadata(
            "",
            "",
            &format!(
                "{}{}{}{}",
                acs_with(
                    " index=\"0\" isDefault=\"true\"",
                    "https://sp.example.test/a"
                ),
                acs_with("", "https://sp.example.test/b"),
                acs_with(" index=\"2\"", "https://sp.example.test/c"),
                acs_with("", "https://sp.example.test/d"),
            ),
        );
        let draft = parse(&xml).expect("the document is read with indexes supplied");
        let indexes: Vec<(String, u16)> = draft
            .service_provider
            .acs_urls
            .iter()
            .map(|e| (e.url.clone(), e.index))
            .collect();
        assert_eq!(
            indexes,
            vec![
                ("https://sp.example.test/a".to_string(), 0),
                ("https://sp.example.test/b".to_string(), 1),
                ("https://sp.example.test/c".to_string(), 2),
                ("https://sp.example.test/d".to_string(), 3),
            ],
            "the lowest unused index, in document order"
        );
        let warned: Vec<&String> = draft
            .warnings
            .iter()
            .filter(|w| w.contains("has no index"))
            .collect();
        assert_eq!(warned.len(), 2, "one warning per defaulted endpoint");
        assert!(warned[0].contains("https://sp.example.test/b") && warned[0].contains("index 1"));
        assert!(warned[1].contains("https://sp.example.test/d") && warned[1].contains("index 3"));
    }

    /// The defaulted indexes are part of what an import suggests: the lowest
    /// unused one each time, whatever gaps, duplicates and order the present
    /// ones have.
    #[test]
    fn mixed_present_and_absent_indexes_are_assigned_the_lowest_unused_in_order() {
        // `None` is an element without an index.
        type Case = (&'static [Option<&'static str>], &'static [u64]);
        let cases: [Case; 5] = [
            (&[None, None, None], &[0, 1, 2]),
            (&[None, Some("0"), None, Some("2"), None], &[1, 3, 4]),
            (&[Some("1"), Some("1"), None, None, None], &[0, 2, 3]),
            // A present index far above, padded, repeated or out of range for
            // the draft still counts as used or not exactly as written.
            (
                &[Some("70000"), Some(" 3 "), None, None, None, None, None],
                &[0, 1, 2, 4, 5],
            ),
            // Indexes declared after the elements that have none.
            (&[None, None, None, Some("1"), Some("0")], &[2, 3, 4]),
        ];
        for (present, expected) in cases {
            let body: String = present
                .iter()
                .map(|index| {
                    let attr = index.map(|i| format!(" index=\"{i}\"")).unwrap_or_default();
                    acs_with(&attr, "https://sp.example.test/acs")
                })
                .collect();
            let draft = parse(&metadata("", "", &body)).expect("readable");
            let assigned: Vec<u64> = draft
                .warnings
                .iter()
                .filter_map(|w| w.split_once("it was given index "))
                .map(|(_, index)| index.parse().expect("a number"))
                .collect();
            assert_eq!(assigned, expected, "present: {present:?}");
        }
    }

    /// TA-53: defaulting searched from 0 for every element, so one document
    /// under the size cap held a worker for many seconds.
    #[test]
    fn a_full_size_document_without_indexes_is_read_quickly() {
        let element = "<md:AssertionConsumerService/>";
        let room = MAX_SP_METADATA_BYTES - metadata("", "", "").len();
        let xml = metadata("", "", &element.repeat(room / element.len()));
        assert!(xml.len() > MAX_SP_METADATA_BYTES - element.len());
        let started = std::time::Instant::now();
        // No Binding or Location, so it is refused, after the work is done.
        assert_eq!(parse(&xml), Err(MetadataError::NotSpMetadata));
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
    }

    /// TA-58: libxml2 takes about 40 seconds for one element of this size.
    #[test]
    fn a_full_size_document_with_too_many_attributes_on_one_element_is_refused_quickly() {
        use crate::saml_idp::test_support::{attributes, namespaces};
        for extra in [attributes(257), namespaces(257), namespaces(129)] {
            let xml = metadata("", &extra, ACS_POST);
            assert_eq!(parse(&xml), Err(MetadataError::NotSpMetadata));
        }
        assert!(parse(&metadata("", &attributes(200), ACS_POST)).is_ok());

        let xml = metadata("", &attributes(45_000), ACS_POST);
        assert!((MAX_SP_METADATA_BYTES * 9 / 10..=MAX_SP_METADATA_BYTES).contains(&xml.len()));
        let started = std::time::Instant::now();
        assert_eq!(parse(&xml), Err(MetadataError::NotSpMetadata));
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
    }

    #[test]
    fn an_index_that_is_present_but_invalid_is_still_refused() {
        for bad in ["abc", "-1", "1.5", ""] {
            let xml = metadata(
                "",
                "",
                &acs_with(&format!(" index=\"{bad}\""), "https://sp.example.test/acs"),
            );
            assert_eq!(
                parse(&xml),
                Err(MetadataError::NotSpMetadata),
                "index {bad:?} is refused, not defaulted"
            );
        }
    }

    #[test]
    fn markup_and_foreign_encodings_are_still_refused_on_the_original_bytes_with_the_new_cases_present()
     {
        let acs = acs_with("", "https://sp.example.test/acs");
        let with_dtd = format!(
            "<!DOCTYPE x [<!ENTITY e \"v\">]>{}",
            metadata("", " cacheDuration=\"PT1H\"", &acs)
        );
        assert_eq!(parse(&with_dtd), Err(MetadataError::NotSpMetadata));
        let foreign = metadata("", " cacheDuration=\"PT1H\"", &acs).replace("UTF-8", "ISO-8859-1");
        assert_eq!(parse(&foreign), Err(MetadataError::NotSpMetadata));
        let entity = metadata("", " cacheDuration=\"PT1H\"", &acs)
            .replace("https://sp.example.test/acs", "&e;");
        assert_eq!(parse(&entity), Err(MetadataError::NotSpMetadata));
    }

    #[test]
    fn a_document_with_neither_attribute_is_read_exactly_as_before() {
        let (signing, _) = cert_b64();
        let xml = metadata(
            "",
            " AuthnRequestsSigned=\"true\"",
            &format!("{}{ACS_POST}", key_descriptor(Some("signing"), &signing)),
        );
        let draft = parse(&xml).expect("a good document");
        // What the code did before D-54: samael on the original text, nothing in front.
        let EntityDescriptorType::EntityDescriptor(entity) = xml.parse().unwrap() else {
            panic!("an entity descriptor");
        };
        let before = draft_from(&entity, &xml).expect("the draft as it was");
        assert_eq!(draft, before, "an identical draft");
        assert!(
            draft
                .warnings
                .iter()
                .all(|w| !w.contains("cacheDuration") && !w.contains("has no index")),
            "no spurious warning"
        );
    }

    #[test]
    fn an_aggregate_a_wrong_root_two_sp_descriptors_and_a_non_saml2_one_are_refused() {
        let inner = metadata("", "", ACS_POST);
        let body = inner.split_once("?>").unwrap().1;
        let aggregate = format!(
            "<md:EntitiesDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\">{body}\
             </md:EntitiesDescriptor>"
        );
        assert_eq!(parse(&aggregate), Err(MetadataError::NotSpMetadata));

        assert_eq!(parse("<root/>"), Err(MetadataError::NotSpMetadata));
        assert_eq!(parse("not xml at all"), Err(MetadataError::NotSpMetadata));
        assert_eq!(parse(""), Err(MetadataError::NotSpMetadata));
        // The right local name in the wrong namespace.
        let wrong_ns = inner.replace(NS_METADATA, "urn:example:not-metadata");
        assert_eq!(parse(&wrong_ns), Err(MetadataError::NotSpMetadata));

        let sp = "<md:SPSSODescriptor protocolSupportEnumeration=\
                  \"urn:oasis:names:tc:SAML:2.0:protocol\"></md:SPSSODescriptor>";
        let two = inner.replacen(
            "</md:EntityDescriptor>",
            &format!("{sp}</md:EntityDescriptor>"),
            1,
        );
        assert_eq!(parse(&two), Err(MetadataError::NotSpMetadata));

        let saml1 = inner.replace(
            "urn:oasis:names:tc:SAML:2.0:protocol",
            "urn:oasis:names:tc:SAML:1.1:protocol",
        );
        assert_eq!(parse(&saml1), Err(MetadataError::NotSpMetadata));

        let idp_only = "<?xml version=\"1.0\"?><md:EntityDescriptor \
            xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://idp.example.test\">\
            <md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\
            </md:IDPSSODescriptor></md:EntityDescriptor>";
        assert_eq!(parse(idp_only), Err(MetadataError::NotSpMetadata));

        let no_entity_id = inner.replace(" entityID=\"https://sp.example.test/metadata\"", "");
        assert_eq!(parse(&no_entity_id), Err(MetadataError::NotSpMetadata));
    }

    #[test]
    fn an_oversize_document_and_a_deeply_nested_one_are_refused() {
        let mut huge = metadata("", "", ACS_POST);
        huge.push_str(&" ".repeat(MAX_SP_METADATA_BYTES));
        assert_eq!(parse(&huge), Err(MetadataError::NotSpMetadata));

        let depth = 30_000;
        let nested = format!(
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
             entityID=\"https://x.test\">{}{}</md:EntityDescriptor>",
            "<a>".repeat(depth),
            "</a>".repeat(depth)
        );
        assert!(nested.len() < MAX_SP_METADATA_BYTES);
        assert_eq!(parse(&nested), Err(MetadataError::NotSpMetadata));
    }

    #[test]
    fn a_document_signature_is_reported_and_never_evaluated() {
        let signed = metadata("", "", ACS_POST).replacen(
            "<md:SPSSODescriptor",
            "<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod \
             Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod \
             Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference \
             URI=\"\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
             <ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>\
             <ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature><md:SPSSODescriptor",
            1,
        );
        let draft = parse(&signed).expect("parsed, though the signature cannot verify");
        assert!(
            draft
                .warnings
                .iter()
                .any(|w| w.starts_with("metadata signature not verified")),
            "{:?}",
            draft.warnings
        );
        assert!(
            parse(&metadata("", "", ACS_POST))
                .unwrap()
                .warnings
                .iter()
                .all(|w| !w.contains("signature"))
        );
    }

    #[test]
    fn an_expired_certificate_a_second_key_and_a_default_clash_are_warned() {
        let expired_pem = {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params =
                rcgen::CertificateParams::new(vec!["old.example.test".to_string()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2001, 1, 1);
            params.not_after = rcgen::date_time_ymd(2002, 1, 1);
            params.self_signed(&key).unwrap().pem()
        };
        let expired = STANDARD.encode(crate::cert::pem_cert_to_der(&expired_pem).unwrap());
        let (other, _) = cert_b64();
        let xml = metadata(
            "",
            "",
            &format!(
                "{}{}{ACS_POST}\
                 <md:AssertionConsumerService \
                   Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
                   Location=\"https://sp.example.test/acs-2\" index=\"1\" isDefault=\"true\"/>",
                key_descriptor(Some("signing"), &expired),
                key_descriptor(None, &other),
            ),
        );
        let draft = parse(&xml).unwrap();
        let all = draft.warnings.join(" | ");
        assert!(all.contains("has expired"), "{all}");
        assert!(all.contains("more than one signing certificate"), "{all}");
        assert!(
            all.contains("more than one AssertionConsumerService is marked default"),
            "{all}"
        );
        assert!(
            draft.service_provider.sp_signing_cert_pem.is_some(),
            "expired is imported"
        );
        let defaults = draft
            .service_provider
            .acs_urls
            .iter()
            .filter(|e| e.is_default)
            .count();
        assert_eq!(defaults, 1);
    }

    #[test]
    fn a_draft_that_a_write_would_refuse_says_so_and_is_still_returned() {
        // An http ACS, no HTTP-POST at all in another document.
        let xml = metadata(
            "",
            "",
            "<md:AssertionConsumerService \
             Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
             Location=\"http://sp.example.test/acs\" index=\"0\"/>",
        );
        let draft = parse(&xml).unwrap();
        assert!(
            draft
                .warnings
                .iter()
                .any(|w| w.starts_with("a write of this draft would be refused"))
        );
        // No ACS at all is not SP metadata (the schema requires one); one with
        // only an unsupported binding is, and the draft says what is missing.
        assert_eq!(
            parse(&metadata("", "", "")),
            Err(MetadataError::NotSpMetadata)
        );
        let none = parse(&metadata(
            "",
            "",
            "<md:AssertionConsumerService \
             Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\" \
             Location=\"https://sp.example.test/artifact\" index=\"0\"/>",
        ))
        .unwrap();
        assert!(none.service_provider.acs_urls.is_empty());
        assert!(
            none.warnings
                .iter()
                .any(|w| w.contains("no HTTP-POST AssertionConsumerService"))
        );
    }

    #[test]
    fn the_display_name_is_the_organization_then_the_host_and_always_acceptable() {
        let xml = metadata(
            "",
            "",
            &format!(
                "{ACS_POST}<md:Organization><md:OrganizationName xml:lang=\"en\">Acme</md:OrganizationName>\
                 <md:OrganizationDisplayName xml:lang=\"en\">  Acme Payroll  </md:OrganizationDisplayName>\
                 <md:OrganizationURL xml:lang=\"en\">https://acme.example.test</md:OrganizationURL>\
                 </md:Organization>"
            ),
        );
        let draft = parse(&xml).expect("an Organization block parses");
        assert_eq!(draft.service_provider.display_name, "Acme Payroll");
        assert_eq!(
            display_name_of(None, "https://sp.example.test/m"),
            "sp.example.test"
        );
        assert_eq!(display_name_of(None, "urn:sp:example"), "urn:sp:example");
        let long = format!("https://{}.test", "a".repeat(400));
        assert!(display_name_of(None, &long).len() <= MAX_DISPLAY_NAME_BYTES);
        assert_eq!(display_name_of(None, "\u{7}\u{8}"), "service provider");
    }

    #[test]
    fn the_messages_are_the_three_generic_ones() {
        assert_eq!(MetadataError::UrlRefused.message(), "metadata_url refused");
        assert_eq!(
            MetadataError::FetchFailed.message(),
            "metadata fetch failed"
        );
        assert_eq!(
            MetadataError::NotSpMetadata.message(),
            "not SAML service-provider metadata"
        );
        assert_eq!(
            MetadataError::UrlRefused.to_string(),
            "metadata_url refused"
        );
    }
}

/// The fetch path against a loopback server, through the guard's test seam.
/// Production passes `allow_private = false`; the route's HTTP tests prove that
/// refusal, and these prove what the fetch does once the guard has said yes —
/// including that an error never carries what the server said.
#[cfg(test)]
mod fetch_tests {
    use super::*;
    use axiam_test_support::MockServer;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    fn marker() -> String {
        format!("internal-{}", uuid::Uuid::new_v4().simple())
    }

    #[tokio::test]
    async fn without_the_seam_every_loopback_private_and_plain_http_url_is_refused() {
        for url in [
            "https://127.0.0.1/metadata",
            "https://localhost/metadata",
            "https://10.0.0.5/metadata",
            "https://192.168.1.10/metadata",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/metadata",
            // Parsed as host `no-host`, which does not resolve.
            "https:///no-host",
        ] {
            assert_eq!(
                fetch_sp_metadata(url, false).await,
                Err(MetadataError::UrlRefused),
                "{url}"
            );
        }
        // Decided by the URL alone, before anything resolves or connects.
        for url in [
            "http://sp.example.test/metadata",
            "ftp://sp.example.test/metadata",
            "https://user:pw@sp.example.test/metadata",
            "not a url",
        ] {
            assert_eq!(
                vet_sp_metadata_url(url, false),
                Err(MetadataError::UrlRefused),
                "{url}"
            );
        }
        assert!(vet_sp_metadata_url("https://sp.example.test/metadata", false).is_ok());
    }

    #[tokio::test]
    async fn a_success_is_the_body_and_a_failure_is_a_category_never_the_body() {
        let server = MockServer::start().await;
        let probe = marker();
        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<doc/>"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/boom"))
            .respond_with(ResponseTemplate::new(500).set_body_string(probe.clone()))
            .mount(&server)
            .await;
        let base = server.uri();
        assert_eq!(
            fetch_sp_metadata(&format!("{base}/ok"), true)
                .await
                .unwrap(),
            b"<doc/>"
        );
        let refused = fetch_sp_metadata(&format!("{base}/boom"), true)
            .await
            .unwrap_err();
        assert_eq!(refused, MetadataError::FetchFailed);
        assert!(!format!("{refused:?} {refused}").contains(&probe));
        let missing = fetch_sp_metadata(&format!("{base}/absent"), true)
            .await
            .unwrap_err();
        assert_eq!(
            missing,
            MetadataError::FetchFailed,
            "a 404 is a failed fetch"
        );
    }

    #[tokio::test]
    async fn the_response_is_capped_and_a_redirect_is_re_validated_strictly() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("x".repeat(MAX_SP_METADATA_BYTES + 1)),
            )
            .mount(&server)
            .await;
        // The first hop is admitted by the seam; the redirect target never is.
        Mock::given(method("GET"))
            .and(path("/bounce"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/ok", server.uri()).as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<doc/>"))
            .mount(&server)
            .await;
        let base = server.uri();
        assert_eq!(
            fetch_sp_metadata(&format!("{base}/big"), true).await,
            Err(MetadataError::NotSpMetadata),
            "over the cap is not metadata"
        );
        assert_eq!(
            fetch_sp_metadata(&format!("{base}/bounce"), true).await,
            Err(MetadataError::UrlRefused),
            "a redirect hop is held to the production rule, which refuses loopback and http"
        );
    }
}
