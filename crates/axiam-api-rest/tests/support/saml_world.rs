//! A SAML provider for the account-linking tests: its configuration, its
//! metadata and its signed answers. Belongs to `link_world.rs`.

#![allow(dead_code, unused_macros)]

use super::link_world::*;
use axiam_federation::saml_idp::test_support::{
    Material, rsa_material, sign_document, signature_template,
};
use base64::engine::general_purpose::STANDARD;

pub const SP: &str = "https://sp.example.com";
pub const POST: &str = "HTTP-POST";
pub const REDIRECT: &str = "HTTP-Redirect";
pub const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
pub const TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

pub fn material() -> &'static Material {
    static M: std::sync::OnceLock<Material> = std::sync::OnceLock::new();
    M.get_or_init(|| rsa_material(2048, "SAML link test", 30))
}

pub async fn create_saml(w: &World) -> String {
    let id = Uuid::new_v4();
    w.db.query(
        "CREATE type::record('federation_config', $id) SET \
         tenant_id = $tenant_id, provider = 'Corp', protocol = 'Saml', \
         metadata_url = 'https://idp.example.com/metadata', client_id = $sp, \
         client_secret = '', attribute_map = {}, enabled = true, \
         allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
         created_at = time::now(), updated_at = time::now()",
    )
    .bind(("id", id.to_string()))
    .bind(("tenant_id", w.tenant_id.to_string()))
    .bind(("sp", SP))
    .bind(("cert", material().cert_pem.clone()))
    .await
    .unwrap()
    .check()
    .unwrap();
    id.to_string()
}

/// IdP metadata naming an SSO endpoint per binding.
pub fn metadata(bindings: &[&str]) -> axiam_federation::saml_metadata::MetadataFetcher {
    let endpoints: String = bindings
        .iter()
        .map(|b| {
            format!(
                r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:{b}" Location="https://sso.idp.example.com/{b}"/>"#
            )
        })
        .collect();
    let text = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{endpoints}</md:IDPSSODescriptor></md:EntityDescriptor>"#
    );
    Arc::new(move |_url: String| {
        let text = text.clone();
        Box::pin(async move { Ok(text) })
    })
}

/// A signed response for `name_id`, answering the request of the row
/// `state` of a sign-in whose ACS is `acs`; `format` is the NameID's, and
/// `authn` the `AuthnInstant`, seconds from now.
pub async fn saml_answer(
    w: &World,
    acs: &str,
    state: &str,
    name_id: &str,
    format: &str,
    authn: Option<i64>,
) -> String {
    let mut res =
        w.db.query("SELECT VALUE request_id FROM federation_login_state WHERE state = $state")
            .bind(("state", state.to_owned()))
            .await
            .unwrap();
    let request = res.take::<Vec<String>>(0).unwrap().remove(0);
    let at = |seconds: i64| {
        (chrono::Utc::now() + chrono::Duration::seconds(seconds))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    };
    let (now, before, after) = (at(0), at(-60), at(300));
    let id = format!("_a{}", Uuid::new_v4().simple());
    let signature = signature_template(&id, &material().cert_der);
    // SAML requires the attribute; an absent statement is how a
    // provider says nothing about the sign-in.
    let statement = authn.map_or(String::new(), |seconds| {
        format!(
            r#"<saml:AuthnStatement AuthnInstant="{}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"#,
            at(seconds)
        )
    });
    let document = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{id}" Version="2.0" InResponseTo="{request}" Destination="{acs}" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="{id}" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer>{signature}<saml:Subject><saml:NameID Format="{format}">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{after}" Recipient="{acs}" InResponseTo="{request}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}"><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions>{statement}</saml:Assertion></samlp:Response>"#
    );
    STANDARD.encode(sign_document(&document, &material().pkcs8_der))
}

macro_rules! saml_app {
    ($w:expr, $bindings:expr) => {{
        let fetcher = metadata($bindings);
        app!(
            $w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher.clone());
            }
        )
    }};
}
