//! Receiving an `AuthnRequest` (T23.2.3): decoding, parsing and signature
//! verification for the SSO endpoint, on both bindings.
//!
//! Pure and synchronous, like the rest of this module: no I/O, no lookups. The
//! SSO endpoint calls these in order — decode, parse, find the SP by the parsed
//! `Issuer`, verify — and every refusal here happens **before** any service
//! provider is looked up, any row is written or any person is sent to a
//! sign-in page.
//!
//! # What is refused before XML parsing
//!
//! * **Size.** The encoded value is bounded ([`MAX_ENCODED_REQUEST_BYTES`]),
//!   and so is the document it decodes to ([`MAX_REQUEST_XML_BYTES`]). On the
//!   HTTP-Redirect binding the document is raw DEFLATE, and inflating stops one
//!   byte past the bound: a decompression bomb costs at most that much memory,
//!   however small its compressed form.
//! * **Any markup declaration.** An `AuthnRequest` has no use for a DTD, so a
//!   document containing `<!` other than a comment or a CDATA section —
//!   `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST` — is refused on its
//!   bytes, before libxml sees it. That is the whole defence against external
//!   entities and entity expansion ("billion laughs"): there is no entity to
//!   expand. libxml is then run without recovery and without network access, so
//!   a malformed document is refused rather than repaired into something the
//!   signature check and the field reader might read differently.
//!
//! # Signatures
//!
//! * **HTTP-POST** — an enveloped `ds:Signature`, and only one place may hold it:
//!   the child of the `AuthnRequest` root, with exactly one reference, naming the
//!   root's `ID`. Any other `ds:Signature` anywhere refuses the document (the
//!   placement rule D-23 gave the SP side). The one admitted signature may
//!   name only `enveloped-signature` and the canonicalizations without comments
//!   ([`signature_transforms_admitted`], R101W2-01), and is then verified by
//!   xmlsec against the SP's registered certificate, on its own node, with
//!   SHA-1 algorithms refused.
//! * **HTTP-Redirect** — the `Signature` query parameter over the octets SAML
//!   Bindings §3.4.4.1 names, **exactly as received**:
//!   `SAMLRequest=…[&RelayState=…]&SigAlg=…`, each value still percent-encoded
//!   the way the SP encoded it. Re-encoding the decoded values (what
//!   `samael`'s `UrlVerifier` does) would verify a string the SP never signed.
//!   Each of the four parameters may appear once; a repeated one is refused,
//!   since two readers could pick different copies. RSA with SHA-256, -384 or
//!   -512 only.
//!
//! An enveloped signature inside a Redirect-binding document is not a signature
//! of that binding (§3.4.4.1 says it must be removed); it is refused rather than
//! ignored, so no document carries a signature nobody checked.
//!
//! # Reused by single logout (T23.2.4)
//!
//! [`super::logout`] receives `LogoutRequest`s and `LogoutResponse`s with the same
//! decoding, the same refusals before libxml, the same placement rule —
//! [`signature_placement`] is a function over **any root element** — and the same
//! two signature verifiers. [`RedirectQuery`] carries either `SAMLRequest` or
//! `SAMLResponse` ([`MessageParam`]) and signs over whichever it was, exactly as
//! received. `verify_signed_xml`, which checks only the first signature, is never
//! called (D-23, D-38).

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Duration, Utc};
use samael::crypto::{
    AllowedSignatureAlgorithm, CertificateDer, CryptoProvider, ReduceMode, XmlSec,
};

use super::{NS_ASSERTION, NS_PROTOCOL};

/// XML-DSig namespace.
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// XML's whitespace (`S`).
const XML_BLANKS: [char; 4] = [' ', '\t', '\r', '\n'];

/// The largest `AuthnRequest` document accepted, in bytes. A real one is a
/// kilobyte or two; a signed one with a certificate in `KeyInfo` a few more.
pub const MAX_REQUEST_XML_BYTES: usize = 64 * 1024;

/// The most attributes, namespace declarations included, one element of a
/// received document may carry. Real messages and metadata stay below twenty.
pub const MAX_ELEMENT_ATTRIBUTES: usize = 256;

/// The most namespace declarations, a repeated prefix included, all open elements
/// of a received document may carry together. Real metadata and messages keep to
/// a few dozen: about twenty on the root, a few more where a nested part that was
/// made on its own declares its prefixes again. quick-xml 0.42 has the same default.
pub const MAX_NAMESPACES_IN_SCOPE: usize = 128;

/// The largest encoded `SAMLRequest` value accepted, in bytes (base64 of
/// [`MAX_REQUEST_XML_BYTES`], with room for line breaks on the POST binding).
pub const MAX_ENCODED_REQUEST_BYTES: usize = 96 * 1024;

/// How old an `IssueInstant` may be: five minutes, the assertion lifetime. With
/// the clock-skew allowance on either side, this is the window the pending
/// row's replay guard must outlive (it does: ten minutes).
pub const REQUEST_MAX_AGE_SECS: i64 = 300;

/// The HTTP-POST binding URN, the only `ProtocolBinding` a response is sent by.
pub const BINDING_HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/// `NameIDPolicy@Format` meaning "whatever the IdP chooses".
pub const NAME_ID_FORMAT_UNSPECIFIED: &str =
    "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

/// The `Issuer@Format` of an entity, the only one an `AuthnRequest`'s issuer
/// may carry (SAML Core §3.2.1, when present).
const NAME_ID_FORMAT_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

/// The signature algorithms an enveloped request signature may use: no SHA-1.
/// The SAML SP verifier takes the same list (#531).
pub(crate) const ALLOWED_XML_SIGNATURE_ALGORITHMS: [AllowedSignatureAlgorithm; 6] = [
    AllowedSignatureAlgorithm::RsaSha256,
    AllowedSignatureAlgorithm::RsaSha384,
    AllowedSignatureAlgorithm::RsaSha512,
    AllowedSignatureAlgorithm::EcdsaSha256,
    AllowedSignatureAlgorithm::EcdsaSha384,
    AllowedSignatureAlgorithm::EcdsaSha512,
];

/// Why an `AuthnRequest` was refused before any lookup.
///
/// Fixed strings with no value in them, so a refusal can be logged as is. None
/// of these is delivered to an SP: the request is not yet known to come from
/// one, so the endpoint answers with an error page that posts nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The message is larger than this endpoint reads.
    #[error("the SAML request is too large")]
    TooLarge,
    /// No `SAMLRequest`, or it is not base64.
    #[error("the SAML request is missing or not base64")]
    Encoding,
    /// The Redirect binding's DEFLATE stream is not valid.
    #[error("the SAML request does not inflate")]
    Inflate,
    /// The document contains a markup declaration (a DTD, an entity).
    #[error("the SAML request declares a DTD or an entity")]
    Dtd,
    /// An element carries more than [`MAX_ELEMENT_ATTRIBUTES`] attributes, or
    /// has more than [`MAX_NAMESPACES_IN_SCOPE`] namespace declarations in scope.
    #[error("an element of the SAML request carries too many attributes")]
    TooManyAttributes,
    /// The document is not well-formed UTF-8 XML.
    #[error("the SAML request is not well-formed XML")]
    Malformed,
    /// The root is not a SAML 2.0 `samlp:AuthnRequest`.
    #[error("the message is not a SAML 2.0 AuthnRequest")]
    NotAnAuthnRequest,
    /// `ID` is missing or not a request id this IdP will echo.
    #[error("the AuthnRequest ID is missing or invalid")]
    InvalidId,
    /// An attribute or child element is missing, repeated or malformed.
    #[error("the AuthnRequest is malformed")]
    InvalidField,
    /// `IssueInstant` is outside the accepted window.
    #[error("the AuthnRequest IssueInstant is outside the accepted window")]
    Stale,
    /// The request names a `Subject`, which this IdP does not honour.
    #[error("an AuthnRequest naming a Subject is not supported")]
    SubjectUnsupported,
    /// A query parameter of the Redirect binding appears more than once.
    #[error("a SAML query parameter is repeated")]
    DuplicateParameter,
    /// A signature sits somewhere a signature may not.
    #[error("a signature is placed where none may be")]
    SignaturePlacement,
    /// The SP requires signed requests and this one is not signed.
    #[error("the AuthnRequest is not signed")]
    SignatureMissing,
    /// The signature algorithm is not one this IdP accepts.
    #[error("the signature algorithm is not accepted")]
    SignatureAlgorithm,
    /// The root is not a SAML 2.0 `samlp:LogoutRequest` or `samlp:LogoutResponse`.
    #[error("the message is not a SAML 2.0 LogoutRequest or LogoutResponse")]
    NotALogoutMessage,
    /// A `LogoutRequest` that names no `NameID`, or more than one.
    #[error("the LogoutRequest does not name exactly one NameID")]
    NameIdMissing,
    /// A `LogoutRequest` naming its principal by `BaseID` or `EncryptedID`,
    /// neither of which this IdP issues.
    #[error("a BaseID or EncryptedID is not supported")]
    NameIdUnsupported,
    /// More `SessionIndex` elements than one request may carry.
    #[error("the LogoutRequest carries too many SessionIndex elements")]
    TooManySessionIndexes,
    /// The request's `NotOnOrAfter` has passed.
    #[error("the LogoutRequest has expired")]
    Expired,
    /// The message carries no `Destination`.
    #[error("the message has no Destination")]
    DestinationMissing,
    /// The signature does not verify against the SP's certificate.
    #[error("the AuthnRequest signature does not verify")]
    SignatureInvalid,
}

/// The fields of an `AuthnRequest` the SSO endpoint acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAuthnRequest {
    /// `ID`, already checked by [`super::check_request_id`].
    pub id: String,
    /// `IssueInstant`.
    pub issue_instant: DateTime<Utc>,
    /// `Destination`, when present.
    pub destination: Option<String>,
    /// The `Issuer` element's text: the SP's entity id.
    pub issuer: String,
    /// `ForceAuthn`.
    pub force_authn: bool,
    /// `IsPassive`.
    pub is_passive: bool,
    /// `AssertionConsumerServiceURL`.
    pub acs_url: Option<String>,
    /// `AssertionConsumerServiceIndex`.
    pub acs_index: Option<u16>,
    /// `ProtocolBinding`.
    pub protocol_binding: Option<String>,
    /// `NameIDPolicy@Format`.
    pub name_id_format: Option<String>,
    /// Whether the document carries the (one admissible) enveloped signature.
    pub enveloped_signature: bool,
}

/// Decode an HTTP-Redirect `SAMLRequest` value (already URL-decoded): base64,
/// then raw DEFLATE inflated to at most [`MAX_REQUEST_XML_BYTES`].
///
/// # Errors
///
/// [`RequestError::TooLarge`], [`RequestError::Encoding`],
/// [`RequestError::Inflate`], [`RequestError::Malformed`] (not UTF-8).
pub fn decode_redirect(value: &str) -> Result<String, RequestError> {
    let compressed = decode_base64(value, false)?;
    let mut inflated = Vec::with_capacity(4096);
    flate2::read::DeflateDecoder::new(compressed.as_slice())
        .take(MAX_REQUEST_XML_BYTES as u64 + 1)
        .read_to_end(&mut inflated)
        .map_err(|_| RequestError::Inflate)?;
    if inflated.len() > MAX_REQUEST_XML_BYTES {
        return Err(RequestError::TooLarge);
    }
    String::from_utf8(inflated).map_err(|_| RequestError::Malformed)
}

/// Decode an HTTP-POST `SAMLRequest` value: base64 of the document, line breaks
/// tolerated (some SPs wrap at 76 columns).
///
/// # Errors
///
/// [`RequestError::TooLarge`], [`RequestError::Encoding`],
/// [`RequestError::Malformed`] (not UTF-8).
pub fn decode_post(value: &str) -> Result<String, RequestError> {
    let bytes = decode_base64(value, true)?;
    if bytes.len() > MAX_REQUEST_XML_BYTES {
        return Err(RequestError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| RequestError::Malformed)
}

fn decode_base64(value: &str, allow_line_breaks: bool) -> Result<Vec<u8>, RequestError> {
    if value.len() > MAX_ENCODED_REQUEST_BYTES {
        return Err(RequestError::TooLarge);
    }
    let compact: String = if allow_line_breaks {
        value
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n' | ' ' | '\t'))
            .collect()
    } else {
        value.to_owned()
    };
    if compact.is_empty() {
        return Err(RequestError::Encoding);
    }
    STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| RequestError::Encoding)
}

/// Refuse a document that contains any markup declaration.
///
/// `<!--` (a comment) and `<![CDATA[` are the only two constructs beginning
/// `<!` that may appear in a document without a DTD; anything else beginning
/// `<!` — `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`, in
/// any case — is a declaration, and an `AuthnRequest` needs none.
///
/// # Errors
///
/// [`RequestError::Dtd`].
pub fn refuse_markup_declarations(document: &str) -> Result<(), RequestError> {
    let mut rest = document;
    while let Some(at) = rest.find("<!") {
        let tail = &rest[at..];
        if !(tail.starts_with("<!--") || tail.starts_with("<![CDATA[")) {
            return Err(RequestError::Dtd);
        }
        rest = &rest[at + 2..];
    }
    Ok(())
}

/// Refuse a document in which an element carries more than
/// [`MAX_ELEMENT_ATTRIBUTES`] attributes, or all open elements together more than
/// [`MAX_NAMESPACES_IN_SCOPE`] namespace declarations (T-604). libxml2 compares
/// each attribute of an element with the others, and looks for the prefix of each
/// name among all declarations in scope. Call after [`refuse_markup_declarations`]:
/// without a DTD, `<` begins a tag, a comment, a CDATA section or a processing
/// instruction.
///
/// This has to see every element the parsers see, and libxml2 reads on after an
/// error, from wherever it stood. So a `<` inside a tag is refused, and so is
/// whatever makes libxml2 leave a comment, a CDATA section or a processing
/// instruction before its end. Wherever a parser gives up on a construct, it is
/// then back in step at the next `<`. Nothing refused here is well-formed,
/// except a processing instruction with both a `<` and an unusual target.
///
/// The count of declarations is never below libxml2's. Every start tag it reads is
/// counted here, and every end tag closes exactly one element in both. Elements
/// that only libxml2 gives up, after an error in the start tag, stay open here, so
/// what it has open is always among `open`. Names are not compared for that: a
/// mismatched end tag closes an element in libxml2 too.
fn refuse_crowded_elements(document: &str) -> Result<(), RequestError> {
    let malformed = RequestError::Malformed;
    // Not an XML character: libxml2 leaves a comment or CDATA section at one.
    if document.contains(
        |c| matches!(c, '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}'),
    ) {
        return Err(malformed);
    }
    // The declarations of each open element, and their sum.
    let mut open: Vec<usize> = Vec::new();
    let mut in_scope = 0;
    let mut rest = document;
    while let Some((_, markup)) = rest.split_once('<') {
        rest = if let Some(comment) = markup.strip_prefix("!--") {
            comment.split_once("-->").ok_or(malformed)?.1
        } else if let Some(cdata) = markup.strip_prefix("![CDATA[") {
            cdata.split_once("]]>").ok_or(malformed)?.1
        } else if let Some(instruction) = markup.strip_prefix('?') {
            let (instruction, after) = instruction.split_once("?>").ok_or(malformed)?;
            if instruction.contains('<') && !has_plain_target(instruction) {
                return Err(malformed);
            }
            after
        } else if let Some(end_tag) = markup.strip_prefix('/') {
            let (name, after) = end_tag.split_once('>').ok_or(malformed)?;
            if name.contains('<') {
                return Err(malformed);
            }
            in_scope -= open.pop().ok_or(malformed)?;
            after
        } else {
            let tag = read_start_tag(markup)?;
            if in_scope + tag.declarations > MAX_NAMESPACES_IN_SCOPE {
                return Err(RequestError::TooManyAttributes);
            }
            if !tag.is_empty_element {
                open.push(tag.declarations);
                in_scope += tag.declarations;
            }
            tag.after
        };
    }
    Ok(())
}

/// Whether libxml2 is certain to read `instruction` to its end: it stops at a
/// target that is not a name or is too long, and at errors in an XML declaration.
fn has_plain_target(instruction: &str) -> bool {
    let target = instruction.split(XML_BLANKS).next().unwrap_or_default();
    target.len() <= 256
        && target.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && !target.eq_ignore_ascii_case("xml")
}

/// What the scan needs of one start tag.
struct StartTag<'a> {
    /// The text behind it.
    after: &'a str,
    /// How many of its attributes declare a namespace.
    declarations: usize,
    /// It ends `/>`, so no end tag follows.
    is_empty_element: bool,
}

/// Read the start tag whose text, after its `<`, begins `tag`.
fn read_start_tag(tag: &str) -> Result<StartTag<'_>, RequestError> {
    let malformed = RequestError::Malformed;
    let after_name = |text: &str| -> Result<usize, RequestError> {
        text.find(|c| XML_BLANKS.contains(&c) || matches!(c, '=' | '/' | '<' | '>' | '"' | '\''))
            .filter(|end| *end > 0)
            .ok_or(malformed)
    };
    let mut declarations = 0;
    let mut rest = &tag[after_name(tag)?..];
    // One round more than the limit: the last one has to close the tag.
    for _ in 0..=MAX_ELEMENT_ATTRIBUTES {
        let next = rest.trim_start_matches(XML_BLANKS);
        let empty = next.strip_prefix("/>");
        if let Some(after) = empty.or_else(|| next.strip_prefix('>')) {
            return Ok(StartTag {
                after,
                declarations,
                is_empty_element: empty.is_some(),
            });
        }
        let (name, value) = next.split_at(after_name(next)?);
        // A name cannot be written another way: it takes no character reference.
        if name == "xmlns" || name.starts_with("xmlns:") {
            declarations += 1;
        }
        let value = value
            .trim_start_matches(XML_BLANKS)
            .strip_prefix('=')
            .ok_or(malformed)?
            .trim_start_matches(XML_BLANKS);
        let quote = if value.starts_with('"') { '"' } else { '\'' };
        let (value, after) = value
            .strip_prefix(quote)
            .and_then(|value| value.split_once(quote))
            .ok_or(malformed)?;
        if value.contains('<') {
            return Err(malformed);
        }
        rest = after;
    }
    Err(RequestError::TooManyAttributes)
}

/// The one gate in front of every parser of a document AXIAM receives:
/// [`refuse_other_encodings`], [`refuse_markup_declarations`] and the limits on
/// attributes and namespaces, in the order they rely on each other. Returns the
/// text to parse, without its byte-order mark. Linear in the document's length.
///
/// # Errors
///
/// [`RequestError::Malformed`], [`RequestError::Dtd`] or
/// [`RequestError::TooManyAttributes`].
pub fn admit_document(document: &str) -> Result<&str, RequestError> {
    let document = refuse_other_encodings(document)?;
    refuse_markup_declarations(document)?;
    refuse_crowded_elements(document)?;
    Ok(document)
}

/// Refuse a document that is not plainly UTF-8: one containing a NUL (which is
/// how UTF-16 and UTF-32 spell ASCII, and would hide a `<!DOCTYPE` from
/// [`refuse_markup_declarations`]), one whose first character after XML
/// whitespace is not `<`, or one whose XML declaration names another encoding.
/// AXIAM's own parses force UTF-8 ([`receiver_parser_options`]), and xmlsec's
/// honours the declaration; refusing every other declaration keeps the two
/// reading the same characters.
///
/// #605 (R1W1-07): the declaration is read only where the parser reads it — at
/// the start of the document — so the start must be markup. Exactly one
/// leading byte-order mark is stripped first (R101W2-02: Microsoft Entra ID's
/// federation metadata begins with one, as .NET's UTF-8 writer emits by
/// default). In a validated `&str` a leading U+FEFF can only be the UTF-8 BOM
/// `ef bb bf` — a UTF-16 or UTF-32 BOM is not valid UTF-8, and a NUL is refused
/// — so the strip changes no encoding. After it the rules apply to the true
/// start: a second BOM, or any other leading text, is refused, and a
/// declaration naming another encoding is read and refused.
///
/// Returns the accepted document **without** that BOM. Every caller rebinds to
/// the returned slice before anything else reads the document, so the
/// byte-level scans, libxml, samael and xmlsec all read the same characters.
/// The BOM is never part of what a signature covers: canonicalisation works on
/// the parsed tree, which a BOM never enters.
///
/// # Errors
///
/// [`RequestError::Malformed`].
pub fn refuse_other_encodings(document: &str) -> Result<&str, RequestError> {
    if document.contains('\0') {
        return Err(RequestError::Malformed);
    }
    let document = document.strip_prefix('\u{feff}').unwrap_or(document);
    let trimmed = document.trim_start_matches(XML_BLANKS);
    if !trimmed.starts_with('<') {
        return Err(RequestError::Malformed);
    }
    if let Some(rest) = trimmed.strip_prefix("<?xml") {
        let declaration = rest.split("?>").next().unwrap_or_default();
        if let Some(at) = declaration.find("encoding") {
            let value = declaration[at + "encoding".len()..]
                .trim_start()
                .trim_start_matches('=')
                .trim_start()
                .trim_start_matches(['"', '\''])
                .split(['"', '\''])
                .next()
                .unwrap_or_default();
            if !value.eq_ignore_ascii_case("utf-8") {
                return Err(RequestError::Malformed);
            }
        }
    }
    Ok(document)
}

/// Parse an `AuthnRequest` and check what needs no SP: shape, `Version`, `ID`,
/// `IssueInstant` against `now`, `Issuer`, and where a signature sits.
///
/// # Errors
///
/// A [`RequestError`]; nothing about the document is in it.
pub fn parse_authn_request(
    document: &str,
    now: DateTime<Utc>,
) -> Result<ParsedAuthnRequest, RequestError> {
    let doc = parse_xml(document)?;
    let root = doc.get_root_element().ok_or(RequestError::Malformed)?;
    if !is_element(&root, NS_PROTOCOL, "AuthnRequest") {
        return Err(RequestError::NotAnAuthnRequest);
    }
    if root.get_attribute("Version").as_deref() != Some("2.0") {
        return Err(RequestError::NotAnAuthnRequest);
    }

    let id = root.get_attribute("ID").ok_or(RequestError::InvalidId)?;
    super::check_request_id(&id).map_err(|_| RequestError::InvalidId)?;

    let issue_instant = fresh_issue_instant(&root, now)?;

    let children = root.get_child_elements();
    let issuer = read_issuer(&children)?;
    if children
        .iter()
        .any(|c| is_element(c, NS_ASSERTION, "Subject"))
    {
        return Err(RequestError::SubjectUnsupported);
    }
    let policies: Vec<_> = children
        .iter()
        .filter(|c| is_element(c, NS_PROTOCOL, "NameIDPolicy"))
        .collect();
    let name_id_format = match policies.as_slice() {
        [] => None,
        [policy] => policy.get_attribute("Format"),
        _ => return Err(RequestError::InvalidField),
    };

    let enveloped_signature = signature_placement(&doc, &root, &id)?;

    Ok(ParsedAuthnRequest {
        id,
        issue_instant,
        destination: root.get_attribute("Destination"),
        issuer,
        force_authn: xs_boolean(root.get_attribute("ForceAuthn"))?,
        is_passive: xs_boolean(root.get_attribute("IsPassive"))?,
        acs_url: root.get_attribute("AssertionConsumerServiceURL"),
        acs_index: root
            .get_attribute("AssertionConsumerServiceIndex")
            .map(|raw| raw.trim().parse::<u16>())
            .transpose()
            .map_err(|_| RequestError::InvalidField)?,
        protocol_binding: root.get_attribute("ProtocolBinding"),
        name_id_format,
        enveloped_signature,
    })
}

/// The libxml options every document AXIAM receives is parsed with — an
/// `AuthnRequest` or logout message here, imported SP metadata, a `SAMLResponse`
/// at the ACS, IdP metadata: no recovery (`XML_PARSE_RECOVER` off: a document
/// that is not well-formed is refused, not repaired), no network access
/// (`XML_PARSE_NONET`), no entity substitution and no DTD loading, defaulting or
/// validation (`XML_PARSE_NOENT`, `DTDLOAD`, `DTDATTR`, `DTDVALID` all off), and
/// UTF-8 whatever the document declares (#605): `XML_PARSE_IGNORE_ENC` makes
/// libxml skip the declaration, and its own detection reads any text that
/// passed [`refuse_other_encodings`] — valid UTF-8, no NUL, no second
/// byte-order mark, beginning with `<` — as UTF-8. That function has already
/// refused any other declaration, so this changes no document that reaches the
/// parser; it removes the parser's freedom to read one differently.
///
/// `encoding` stays **`None`**. libxml-rs 0.3.3's `parse_string_with_options`
/// turns `Some(name)` into a `CString` that is dropped inside the `match` that
/// takes its pointer, so libxml2 read the encoding name from freed memory: a
/// use-after-free (found under valgrind on 2026-10-13). Whatever the allocator
/// had put there named the encoding the document was decoded with — usually
/// none, and the parse failed; sometimes a 7-bit national variant of ASCII,
/// and `#` in the XML-DSig namespace URI read as another character. Every
/// receiver parse set it from W2.1 (#605), the IdP receiver's since T23.2.3.
///
/// `no_def_dtd` stays **off**. libxml-rs 0.3 maps it to the value 4 for both
/// parsers, which is `HTML_PARSE_NODEFDTD` for the HTML parser but
/// `XML_PARSE_DTDLOAD` — *load the external DTD subset* — for the XML parser.
/// Until 2026-10-13 it was set here, asking libxml for the opposite of what the
/// comment said; [`refuse_markup_declarations`] refusing every `<!DOCTYPE` on
/// the bytes, and `no_net`, kept that from being reachable — as does, once
/// xmlsec is initialised, the process-wide external-entity loader xmlsec
/// installs, which refuses every input but the document itself. Public so the
/// `receiver_parser_options` integration test can parse with it in a process
/// where xmlsec never runs.
pub fn receiver_parser_options() -> libxml::parser::ParserOptions<'static> {
    libxml::parser::ParserOptions {
        recover: false,
        no_net: true,
        no_def_dtd: false,
        ignore_enc: true,
        encoding: None,
        ..Default::default()
    }
}

/// Parse a document the way every message this IdP receives is parsed: size
/// bound, then [`admit_document`] — all on the bytes, before libxml — then libxml
/// with [`receiver_parser_options`].
pub(super) fn parse_xml(document: &str) -> Result<libxml::tree::Document, RequestError> {
    if document.len() > MAX_REQUEST_XML_BYTES {
        return Err(RequestError::TooLarge);
    }
    // R101W2-02: from here on, `document` is the text without its BOM.
    let document = admit_document(document)?;

    libxml::parser::Parser::default()
        .parse_string_with_options(document.as_bytes(), receiver_parser_options())
        .map_err(|_| RequestError::Malformed)
}

/// `IssueInstant`, required, and inside the accepted window: at most
/// [`REQUEST_MAX_AGE_SECS`] old and no further ahead than the clock-skew
/// allowance.
pub(super) fn fresh_issue_instant(
    root: &libxml::tree::Node,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, RequestError> {
    let issue_instant = root
        .get_attribute("IssueInstant")
        .and_then(|raw| DateTime::parse_from_rfc3339(raw.trim()).ok())
        .map(|t| t.with_timezone(&Utc))
        .ok_or(RequestError::InvalidField)?;
    let skew = Duration::seconds(crate::oidc::CLOCK_SKEW_LEEWAY_SECS as i64);
    if issue_instant > now + skew
        || issue_instant < now - Duration::seconds(REQUEST_MAX_AGE_SECS) - skew
    {
        return Err(RequestError::Stale);
    }
    Ok(issue_instant)
}

/// The one `saml:Issuer` among `children`: its text, the SP's entity id. Exactly
/// one, non-empty, and when it carries a `Format` the entity one.
pub(super) fn read_issuer(children: &[libxml::tree::Node]) -> Result<String, RequestError> {
    let issuers: Vec<_> = children
        .iter()
        .filter(|c| is_element(c, NS_ASSERTION, "Issuer"))
        .collect();
    let [issuer] = issuers.as_slice() else {
        return Err(RequestError::InvalidField);
    };
    if issuer
        .get_attribute("Format")
        .is_some_and(|f| f != NAME_ID_FORMAT_ENTITY)
    {
        return Err(RequestError::InvalidField);
    }
    let issuer = issuer.get_content().trim().to_owned();
    if issuer.is_empty() {
        return Err(RequestError::InvalidField);
    }
    Ok(issuer)
}

/// `xs:boolean`, absent meaning `false`.
fn xs_boolean(raw: Option<String>) -> Result<bool, RequestError> {
    match raw.as_deref().map(str::trim) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(_) => Err(RequestError::InvalidField),
    }
}

/// Where the document's signatures sit: `Ok(false)` for none, `Ok(true)` for
/// exactly one enveloped child of the root referencing the root's `ID`, and
/// [`RequestError::SignaturePlacement`] for anything else — including an
/// element locally named `Signature` that is not an XML-DSig one, so a
/// namespace this check misreads refuses the document rather than reading it
/// as unsigned.
///
/// **A function over any root element** (D-38): `root` is whatever the caller
/// established the document's root to be — an `AuthnRequest` here, a
/// `LogoutRequest` or `LogoutResponse` in [`super::logout`] — and `root_id` its
/// `ID`. The rule never looks at the root's name, so it cannot differ between
/// message kinds.
pub(crate) fn signature_placement(
    doc: &libxml::tree::Document,
    root: &libxml::tree::Node,
    root_id: &str,
) -> Result<bool, RequestError> {
    let mut context = libxml::xpath::Context::new(doc).map_err(|()| RequestError::Malformed)?;
    let all = every_signature(&mut context)?;
    if all.is_empty() {
        return Ok(false);
    }
    let at_root: Vec<_> = root
        .get_child_elements()
        .into_iter()
        .filter(|c| is_element(c, NS_DSIG, "Signature"))
        .collect();
    let ([signature], 1) = (at_root.as_slice(), all.len()) else {
        return Err(RequestError::SignaturePlacement);
    };
    let references: Vec<_> = signature
        .get_child_elements()
        .into_iter()
        .filter(|c| is_element(c, NS_DSIG, "SignedInfo"))
        .flat_map(|info| info.get_child_elements())
        .filter(|c| is_element(c, NS_DSIG, "Reference"))
        .collect();
    let expected = format!("#{root_id}");
    match references.as_slice() {
        [reference] if reference.get_attribute("URI").as_deref() == Some(expected.as_str()) => {}
        _ => return Err(RequestError::SignaturePlacement),
    }
    // R101W2-01: before xmlsec, which evaluates a reference's transforms
    // before it checks the signature value.
    if signature_transforms_admitted(&mut context, signature)
        .map_err(|()| RequestError::Malformed)?
    {
        Ok(true)
    } else {
        Err(RequestError::SignaturePlacement)
    }
}

/// Exclusive XML canonicalization 1.0, without comments.
const C14N_EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// Canonical XML 1.0, without comments.
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
/// Canonical XML 1.1, without comments.
const C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
/// The enveloped-signature transform.
const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// The namespace of exclusive canonicalization's `InclusiveNamespaces`.
const NS_EXC_C14N: &str = C14N_EXCLUSIVE;
/// The most `Transform`s one `Reference` may name: `enveloped-signature` and a
/// canonicalization.
const MAX_REFERENCE_TRANSFORMS: usize = 2;

/// The one attribute named `Algorithm` on `method`, in any namespace — the
/// value xmlsec's `xmlGetProp` reads. `Ok(None)` when there is not exactly one;
/// `Err(())` when the XPath evaluation itself fails.
///
/// Shared by the transform allow-list ([`signature_transforms_admitted`]) and
/// the SP's SHA-1 escape-hatch check (#606), so both read an algorithm the
/// same way.
pub(crate) fn sole_algorithm(
    context: &mut libxml::xpath::Context,
    method: &libxml::tree::Node,
) -> Result<Option<String>, ()> {
    let attributes = context.findnodes("@*[local-name()='Algorithm']", Some(method))?;
    Ok(match attributes.as_slice() {
        [attribute] => Some(attribute.get_content()),
        _ => None,
    })
}

/// Whether `signature` names only the transforms and the canonicalization a
/// SAML signature needs (R101W2-01).
///
/// xmlsec admits every transform it registers for a `Reference` — XSLT, XPath,
/// XPath Filter 2, XPointer as this build links it — and evaluates them, and
/// the canonicalization, **before** it compares the signature value; samael
/// restricts neither. So whoever sends a document chooses how much work the
/// verifier does before it refuses an unsigned one. This allow-list runs on the
/// libxml tree the caller already holds, before samael, on every path (the SHA-2
/// default and the SP's SHA-1 escape hatch alike):
///
/// * exactly one `SignedInfo` with exactly one `CanonicalizationMethod`, whose
///   algorithm is exclusive c14n, c14n 1.0 or c14n 1.1 — never a
///   `#WithComments` variant;
/// * per `Reference` at most one `Transforms`, holding only `Transform`
///   elements, at most [`MAX_REFERENCE_TRANSFORMS`] of them, each
///   `enveloped-signature` or one of those canonicalizations;
/// * no `Transform` or `CanonicalizationMethod` anywhere else in the signature
///   (a `Manifest` or `RetrievalMethod` would carry one);
/// * each method with exactly one attribute named `Algorithm`
///   ([`sole_algorithm`]), compared exactly, and no element child except one
///   `ec:InclusiveNamespaces` carrying only `PrefixList`, under exclusive c14n.
///
/// Keycloak, samael, Microsoft Entra ID, Okta, Shibboleth and AXIAM's own
/// signer use `enveloped-signature` with exclusive c14n, so this admits them.
/// `Err(())` only when an XPath evaluation fails.
pub(crate) fn signature_transforms_admitted(
    context: &mut libxml::xpath::Context,
    signature: &libxml::tree::Node,
) -> Result<bool, ()> {
    fn dsig_children(node: &libxml::tree::Node, name: &str) -> Vec<libxml::tree::Node> {
        node.get_child_elements()
            .into_iter()
            .filter(|c| is_element(c, NS_DSIG, name))
            .collect()
    }
    let canonicalization = |uri: &str| [C14N_EXCLUSIVE, C14N_10, C14N_11].contains(&uri);

    let signed_infos = dsig_children(signature, "SignedInfo");
    let [signed_info] = signed_infos.as_slice() else {
        return Ok(false);
    };
    let methods = dsig_children(signed_info, "CanonicalizationMethod");
    let [c14n] = methods.as_slice() else {
        return Ok(false);
    };
    if !method_admitted(context, c14n, canonicalization)? {
        return Ok(false);
    }

    let mut transforms_seen = 0;
    for reference in dsig_children(signed_info, "Reference") {
        let containers = dsig_children(&reference, "Transforms");
        let transforms = match containers.as_slice() {
            [] => continue,
            [transforms] => transforms.get_child_elements(),
            _ => return Ok(false),
        };
        if transforms.len() > MAX_REFERENCE_TRANSFORMS {
            return Ok(false);
        }
        for transform in &transforms {
            if !is_element(transform, NS_DSIG, "Transform")
                || !method_admitted(context, transform, |uri| {
                    uri == TRANSFORM_ENVELOPED || canonicalization(uri)
                })?
            {
                return Ok(false);
            }
        }
        transforms_seen += transforms.len();
    }

    // Nothing the walk above did not judge: a `Transform` in a `Manifest` or a
    // `KeyInfo/RetrievalMethod`, or a second canonicalization. Counted by local
    // name in any namespace, so a `Transforms` or `Transform` the walk skipped
    // because its namespace did not read as XML-DSig refuses the signature
    // instead of escaping the count (fail closed).
    let everywhere = |context: &mut libxml::xpath::Context, name: &str| {
        context
            .findnodes(&format!(".//*[local-name()='{name}']"), Some(signature))
            .map(|nodes| nodes.len())
    };
    Ok(everywhere(context, "Transform")? == transforms_seen
        && everywhere(context, "CanonicalizationMethod")? == 1)
}

/// One method element of [`signature_transforms_admitted`]: exactly one
/// `Algorithm`, admitted by `admitted`, and no element child but exclusive
/// c14n's `InclusiveNamespaces` with only a `PrefixList`.
fn method_admitted(
    context: &mut libxml::xpath::Context,
    method: &libxml::tree::Node,
    admitted: impl Fn(&str) -> bool,
) -> Result<bool, ()> {
    let Some(algorithm) = sole_algorithm(context, method)? else {
        return Ok(false);
    };
    if !admitted(&algorithm) {
        return Ok(false);
    }
    Ok(match method.get_child_elements().as_slice() {
        [] => true,
        [inclusive] if algorithm == C14N_EXCLUSIVE => {
            // `@PrefixList` in XPath is the attribute in no namespace.
            is_element(inclusive, NS_EXC_C14N, "InclusiveNamespaces")
                && inclusive.get_child_elements().is_empty()
                && context.findnodes("@*", Some(inclusive))?.len() == 1
                && context.findnodes("@PrefixList", Some(inclusive))?.len() == 1
        }
        _ => false,
    })
}

pub(super) fn is_element(node: &libxml::tree::Node, namespace: &str, name: &str) -> bool {
    node.get_name() == name
        && node
            .get_namespace()
            .is_some_and(|ns| ns.get_href() == namespace)
}

/// Every element in the document locally named `Signature`, in any namespace,
/// each of which must be an XML-DSig `Signature`:
/// [`RequestError::SignaturePlacement`] otherwise. Searching by local name and
/// then checking the namespace — rather than searching for the namespace — is
/// what makes a namespace this reader gets wrong refuse the document instead
/// of hiding a signature from the checks while xmlsec, on its own parse, still
/// finds and verifies it.
fn every_signature(
    context: &mut libxml::xpath::Context,
) -> Result<Vec<libxml::tree::Node>, RequestError> {
    let all = context
        .findnodes("//*[local-name()='Signature']", None)
        .map_err(|()| RequestError::Malformed)?;
    if all.iter().all(|s| is_element(s, NS_DSIG, "Signature")) {
        Ok(all)
    } else {
        Err(RequestError::SignaturePlacement)
    }
}

/// Verify a POST-binding request's enveloped signature against the SP's
/// registered certificate (DER). Call only after [`parse_authn_request`]
/// answered `enveloped_signature: true`, which is what established that the one
/// signature in the document is the root's own.
///
/// # Errors
///
/// [`RequestError::SignaturePlacement`] — a `ds:Signature` in the document
/// names a transform or canonicalization outside
/// [`signature_transforms_admitted`]'s set (R101W2-01): checked here again, on
/// this very text, before xmlsec runs, so this function never hands xmlsec a
/// transform whatever its caller checked. [`RequestError::SignatureInvalid`] —
/// a wrong key, a changed byte, a SHA-1 algorithm, a document that does not
/// parse, or anything xmlsec refuses.
///
/// CPU-bound: the SSO and SLO endpoints call it off the async workers, under
/// the crypto semaphore.
pub fn verify_post_signature(document: &str, sp_cert_der: &[u8]) -> Result<(), RequestError> {
    // R101W2-02: xmlsec reads exactly the text `parse_xml` read — the same
    // function strips the same one BOM, so the two never see different
    // characters, whatever string the caller holds.
    let document = refuse_other_encodings(document).map_err(|_| RequestError::SignatureInvalid)?;
    // R101W2-01: the transform allow-list, on every signature of the very
    // text xmlsec is handed. (The placement rule is the parse's: this function
    // also verifies documents whose signature sits on a child, such as an
    // issued response's assertion.)
    let doc = parse_xml(document).map_err(|_| RequestError::SignatureInvalid)?;
    let mut context = libxml::xpath::Context::new(&doc).map_err(|()| RequestError::Malformed)?;
    let signatures = every_signature(&mut context)?;
    // Called only for a document whose parse found its signature: finding none
    // here means this read and that one disagree, and xmlsec would verify
    // whatever it finds with nothing checked first. Refused (fail closed).
    if signatures.is_empty() {
        return Err(RequestError::SignatureInvalid);
    }
    for signature in &signatures {
        if !signature_transforms_admitted(&mut context, signature)
            .map_err(|()| RequestError::Malformed)?
        {
            return Err(RequestError::SignaturePlacement);
        }
    }
    let cert = CertificateDer::from(sp_cert_der.to_vec());
    <XmlSec as CryptoProvider>::reduce_xml_to_signed_with_allowed_algorithms(
        document,
        &[cert],
        ReduceMode::PreDigest,
        Some(&ALLOWED_XML_SIGNATURE_ALGORITHMS),
    )
    .map(|_| ())
    .map_err(|_| RequestError::SignatureInvalid)
}

/// Which message parameter an HTTP-Redirect query carries (SAML Bindings
/// §3.4.4: exactly one of the two).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageParam {
    /// `SAMLRequest`.
    Request,
    /// `SAMLResponse`.
    Response,
}

impl MessageParam {
    /// The parameter's name, which is also the first octets of what a Redirect
    /// signature covers.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => "SAMLRequest",
            Self::Response => "SAMLResponse",
        }
    }
}

/// The HTTP-Redirect parameters, **as received** — still percent-encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectQuery<'q> {
    /// Which of `SAMLRequest` and `SAMLResponse` the query carries.
    pub param: MessageParam,
    /// The message parameter's value, raw.
    pub message: &'q str,
    /// `RelayState`, raw.
    pub relay_state: Option<&'q str>,
    /// `SigAlg`, raw.
    pub sig_alg: Option<&'q str>,
    /// `Signature`, raw.
    pub signature: Option<&'q str>,
}

impl<'q> RedirectQuery<'q> {
    /// Split a raw query string for the SSO endpoint, which takes a
    /// `SAMLRequest`. Parameters other than the four are ignored (a
    /// `SAMLResponse` among them); each of the four may appear at most once, and
    /// `SAMLRequest` must.
    ///
    /// # Errors
    ///
    /// [`RequestError::DuplicateParameter`], [`RequestError::Encoding`] (no
    /// `SAMLRequest`), [`RequestError::TooLarge`].
    pub fn parse(query: &'q str) -> Result<Self, RequestError> {
        Self::split(query, false)
    }

    /// Split a raw query string for the SLO endpoint, which takes **either**
    /// `SAMLRequest` or `SAMLResponse`, never both: a query naming both is
    /// ambiguous (two readers could pick different ones) and is refused. Each of
    /// the parameters may appear at most once.
    ///
    /// # Errors
    ///
    /// [`RequestError::DuplicateParameter`] (a repeated parameter, or both
    /// messages), [`RequestError::Encoding`] (neither), [`RequestError::TooLarge`].
    pub fn parse_logout(query: &'q str) -> Result<Self, RequestError> {
        Self::split(query, true)
    }

    fn split(query: &'q str, either: bool) -> Result<Self, RequestError> {
        if query.len() > MAX_ENCODED_REQUEST_BYTES * 3 {
            return Err(RequestError::TooLarge);
        }
        let (mut request, mut response, mut relay_state, mut sig_alg, mut signature) =
            (None, None, None, None, None);
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let slot = match name {
                "SAMLRequest" => &mut request,
                "SAMLResponse" if either => &mut response,
                "RelayState" => &mut relay_state,
                "SigAlg" => &mut sig_alg,
                "Signature" => &mut signature,
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(RequestError::DuplicateParameter);
            }
        }
        let request = request.filter(|v: &&str| !v.is_empty());
        let response = response.filter(|v: &&str| !v.is_empty());
        let (param, message) = match (request, response) {
            (Some(message), None) => (MessageParam::Request, message),
            (None, Some(message)) => (MessageParam::Response, message),
            (Some(_), Some(_)) => return Err(RequestError::DuplicateParameter),
            (None, None) => return Err(RequestError::Encoding),
        };
        Ok(Self {
            param,
            message,
            relay_state,
            sig_alg,
            signature,
        })
    }

    /// Whether the query carries a signature (or a half of one).
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.sig_alg.is_some() || self.signature.is_some()
    }

    /// The message parameter, URL-decoded. A base64 value contains no space, so a
    /// `+` an SP left unencoded (and form decoding turned into a space) is put
    /// back.
    #[must_use]
    pub fn message(&self) -> String {
        url_decode(self.message).replace(' ', "+")
    }

    /// `RelayState`, URL-decoded, as it will be echoed.
    #[must_use]
    pub fn relay_state(&self) -> Option<String> {
        self.relay_state.map(url_decode)
    }

    /// Verify the query signature against the SP's certificate (DER), over the
    /// octets SAML Bindings §3.4.4.1 names, exactly as received:
    /// `SAMLRequest=…` (or `SAMLResponse=…`)`[&RelayState=…]&SigAlg=…`.
    ///
    /// # Errors
    ///
    /// [`RequestError::SignatureMissing`] (no `SigAlg` or no `Signature`),
    /// [`RequestError::SignatureAlgorithm`], [`RequestError::SignatureInvalid`].
    pub fn verify_signature(&self, sp_cert_der: &[u8]) -> Result<(), RequestError> {
        let (Some(sig_alg_raw), Some(signature_raw)) = (self.sig_alg, self.signature) else {
            return Err(RequestError::SignatureMissing);
        };
        let digest = match url_decode(sig_alg_raw).as_str() {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => {
                openssl::hash::MessageDigest::sha256()
            }
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => {
                openssl::hash::MessageDigest::sha384()
            }
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => {
                openssl::hash::MessageDigest::sha512()
            }
            _ => return Err(RequestError::SignatureAlgorithm),
        };
        let signature = STANDARD
            .decode(url_decode(signature_raw).replace(' ', "+").as_bytes())
            .map_err(|_| RequestError::SignatureInvalid)?;

        let mut signed = format!("{}={}", self.param.name(), self.message);
        if let Some(relay_state) = self.relay_state {
            signed.push_str("&RelayState=");
            signed.push_str(relay_state);
        }
        signed.push_str("&SigAlg=");
        signed.push_str(sig_alg_raw);

        let public_key = openssl::x509::X509::from_der(sp_cert_der)
            .and_then(|cert| cert.public_key())
            .map_err(|_| RequestError::SignatureInvalid)?;
        if public_key.id() != openssl::pkey::Id::RSA {
            return Err(RequestError::SignatureAlgorithm);
        }
        let mut verifier = openssl::sign::Verifier::new(digest, &public_key)
            .map_err(|_| RequestError::SignatureInvalid)?;
        verifier
            .update(signed.as_bytes())
            .map_err(|_| RequestError::SignatureInvalid)?;
        match verifier.verify(&signature) {
            Ok(true) => Ok(()),
            _ => Err(RequestError::SignatureInvalid),
        }
    }
}

/// `application/x-www-form-urlencoded` decoding of one value.
fn url_decode(raw: &str) -> String {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Whether `requested` — an `AuthnRequest`'s `NameIDPolicy@Format` — can be
/// honoured by an SP configured for `configured`: absent, `unspecified`, or
/// the configured format's URN.
#[must_use]
pub fn name_id_format_compatible(
    requested: Option<&str>,
    configured: axiam_core::models::saml_sp::NameIdFormat,
) -> bool {
    match requested {
        None => true,
        Some(format) => format == NAME_ID_FORMAT_UNSPECIFIED || format == configured.urn(),
    }
}

#[cfg(test)]
pub(crate) mod tests;
