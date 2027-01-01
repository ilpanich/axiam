//! Algorithm-confusion forgeries of an AXIAM token (#1109), shared by the tests
//! of every kind of verifier (`#[path]`), in this crate and the others.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{Value, json};

/// `(private PEM, public PEM)`.
pub type Pair = (String, String);

fn generate(alg: &'static rcgen::SignatureAlgorithm) -> Pair {
    let pair = rcgen::KeyPair::generate_for(alg).expect("a key");
    (pair.serialize_pem(), pair.public_key_pem())
}

/// A fresh Ed25519 pair, which signs EdDSA.
pub fn ed25519() -> Pair {
    generate(&rcgen::PKCS_ED25519)
}

/// A fresh P-384 pair, which signs ES384.
pub fn p384() -> Pair {
    generate(&rcgen::PKCS_ECDSA_P384_SHA384)
}

fn name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::EdDSA => "EdDSA",
        Algorithm::ES384 => "ES384",
        other => panic!("{other:?} signs no AXIAM token"),
    }
}

/// `payload` signed by `pair`, under a header that claims what it likes.
fn sign(mut header: Value, claimed: &str, kid: Option<&str>, payload: &str, pair: &Pair) -> String {
    let key = EncodingKey::from_ed_pem(pair.0.as_bytes());
    let (key, alg) = match key {
        Ok(key) => (key, Algorithm::EdDSA),
        Err(_) => (
            EncodingKey::from_ec_pem(pair.0.as_bytes()).expect("Ed25519 or P-384"),
            Algorithm::ES384,
        ),
    };
    let input = signing_input(&mut header, claimed, kid, payload);
    let signature = jsonwebtoken::crypto::sign(input.as_bytes(), &key, alg).expect("signs");
    format!("{input}.{signature}")
}

fn signing_input(header: &mut Value, claimed: &str, kid: Option<&str>, payload: &str) -> String {
    header["alg"] = json!(claimed);
    match kid {
        Some(kid) => header["kid"] = json!(kid),
        None => {
            header.as_object_mut().expect("a header").remove("kid");
        }
    }
    format!("{}.{payload}", URL_SAFE_NO_PAD.encode(header.to_string()))
}

/// Tokens with the claims and `typ` of `genuine` that no verifier of a
/// deployment holding both keys may accept, each with what it tries.
///
/// `signer` signed `genuine`; `other` is the deployment's key of the other
/// algorithm and `other_kid` its published name.
pub fn forgeries(
    genuine: &str,
    signer: &Pair,
    other: &Pair,
    other_kid: &str,
) -> Vec<(String, String)> {
    let parts: Vec<&str> = genuine.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        panic!("not a compact JWS")
    };
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("base64url")).expect("JSON");
    let decoded = jsonwebtoken::decode_header(genuine).expect("a JWS header");
    let own = name(decoded.alg);
    let foreign = if own == "EdDSA" { "ES384" } else { "EdDSA" };
    let kid = decoded.kid.as_deref();
    let strangers = [ed25519(), p384()];
    // The names to try: the genuine one, the other key's, and none.
    let kids = [kid, Some(other_kid), None];

    let mut out = Vec::new();
    for named in kids {
        // `none`, and a public key used as an HMAC secret.
        let input = signing_input(&mut header.clone(), "none", named, payload);
        out.push((format!("none, kid {named:?}"), format!("{input}.")));
        out.push((
            format!("none with a signature, kid {named:?}"),
            format!("{input}.{signature}"),
        ));
        for hs in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
            for public in [&signer.1, &other.1] {
                let key = rcgen::KeyPair::from_pem(if public == &signer.1 {
                    &signer.0
                } else {
                    &other.0
                })
                .expect("a pair");
                for secret in [public.as_bytes(), key.public_key_raw()] {
                    let claimed = format!("{hs:?}");
                    let input = signing_input(&mut header.clone(), &claimed, named, payload);
                    let secret = EncodingKey::from_secret(secret).expect("a secret");
                    let mac = jsonwebtoken::crypto::sign(input.as_bytes(), &secret, hs).unwrap();
                    out.push((
                        format!("{claimed}, kid {named:?}"),
                        format!("{input}.{mac}"),
                    ));
                }
            }
        }
        // The right key under the other algorithm's name.
        out.push((
            format!("{own} key as {foreign}, kid {named:?}"),
            sign(header.clone(), foreign, named, payload, signer),
        ));
        // Keys that are not the deployment's.
        for stranger in &strangers {
            for claimed in [own, foreign] {
                out.push((
                    format!("a stranger's {claimed}, kid {named:?}"),
                    sign(header.clone(), claimed, named, payload, stranger),
                ));
            }
        }
    }
    // Each of the two keys under the other one's name.
    out.push((
        "the other key's name".into(),
        sign(header.clone(), own, Some(other_kid), payload, signer),
    ));
    if kid.is_some() {
        for claimed in [own, foreign] {
            out.push((
                format!("the other key under this name as {claimed}"),
                sign(header.clone(), claimed, kid, payload, other),
            ));
        }
    }
    out
}
