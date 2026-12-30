use super::*;

#[path = "../../tests/at_rest/release_1_8.rs"]
mod release_1_8;

use release_1_8::{fixtures, key_of, random_key};

const FORMATS: [AtRestFormat; 3] = [
    AtRestFormat::Compat18,
    AtRestFormat::Envelope,
    AtRestFormat::EnvelopeOnly,
];

fn ring(key: &[u8; 32], format: AtRestFormat) -> AtRestKeyring {
    AtRestKeyring::new(key, None, format)
}

fn uuids<const N: usize>() -> [Uuid; N] {
    std::array::from_fn(|_| Uuid::new_v4())
}

/// A location no field has.
fn named(table: &'static str, label: &'static str, bindings: &[&str]) -> Location {
    Location {
        table,
        label,
        bindings: bindings.iter().map(ToString::to_string).collect(),
    }
}

fn anywhere() -> Location {
    let [tenant, user] = uuids();
    Location::mfa_secret(tenant, user)
}

#[test]
fn the_envelope_matches_vectors_computed_outside_axiam() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/at_rest/envelope_vectors.json")).unwrap();
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
    let bytes = |value: &serde_json::Value| -> Vec<u8> {
        let hex = text(value);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    let ring = ring(
        &key_of(vectors["key_label"].as_str().unwrap()),
        AtRestFormat::EnvelopeOnly,
    );
    let kid = text(&vectors["kid"]);
    assert_eq!(ring.current_kid(), kid);

    // The constructors of `Location`, in the order of the file: every field that
    // has one, so that a renamed table or a swapped binding is noticed.
    let tenant: Uuid = text(&vectors["envelopes"][0]["bindings"][0])
        .parse()
        .unwrap();
    let other: Uuid = text(&vectors["envelopes"][0]["bindings"][1])
        .parse()
        .unwrap();
    let suite = OpaqueSuite::Ristretto255Sha512;
    let credential = text(&vectors["envelopes"][1]["bindings"][2]);
    let fingerprint = text(&vectors["envelopes"][6]["bindings"][1]);
    let locations = [
        Location::mfa_secret(tenant, other),
        Location::passkey(tenant, other, &credential),
        Location::opaque_setup(tenant, suite),
        Location::opaque_decoy_key(tenant, suite),
        Location::ca_private_key(tenant, other),
        Location::saml_idp_private_key(tenant, other),
        Location::pgp_private_key(tenant, &fingerprint),
        Location::webhook_secret(tenant, other),
        Location::federation_client_secret(tenant, other),
        Location::email_smtp_password("org", tenant),
        Location::email_api_key("tenant", tenant),
        Location::directory_bind_secret(tenant, other),
        Location::scim_target_credential(tenant, other),
        Location::ssf_stream_auth_header(tenant, other),
        Location::ciba_ping(tenant, other),
        Location::export_blob(tenant, other),
    ];
    let envelopes = vectors["envelopes"].as_array().unwrap();
    assert_eq!(envelopes.len(), locations.len());
    assert_eq!(
        Field::ALL.iter().map(|f| f.names()).collect::<Vec<_>>(),
        locations.each_ref().map(|at| (at.table, at.label)),
        "a field without a vector, or not in the order of the file"
    );

    for (vector, at) in envelopes.iter().zip(locations) {
        assert_eq!(text(&vector["table"]), at.table);
        assert_eq!(text(&vector["label"]), at.label);
        let aad = at.associated_data(&kid);
        assert_eq!(aad, bytes(&vector["associated_data"]), "{at}");

        let plaintext = text(&vector["plaintext"]);
        let nonce = bytes(&vector["nonce"]).try_into().unwrap();
        let sealed = ring
            .current()
            .encrypt_with(nonce, plaintext.as_bytes(), &aad)
            .unwrap();
        let envelope = text(&vector["envelope"]);
        assert_eq!(format_envelope(&kid, &sealed), envelope, "{at}");
        assert_eq!(
            *ring.open(&at, envelope.as_str()).unwrap(),
            plaintext.as_bytes()
        );
    }
}

#[test]
fn values_written_by_1_8_open_in_every_shape() {
    let old = fixtures();
    let at = anywhere();
    for ring in [
        ring(&old.key, AtRestFormat::Compat18),
        ring(&old.key, AtRestFormat::Envelope),
        // The key has since been changed.
        AtRestKeyring::new(&random_key(), Some(&old.key), AtRestFormat::Compat18),
        AtRestKeyring::new(&random_key(), Some(&old.key), AtRestFormat::Envelope),
    ] {
        let (plaintext, value) = &old.text;
        assert_eq!(
            *ring.open(&at, value.as_str()).unwrap(),
            plaintext.as_bytes()
        );
        let (plaintext, nonce, ciphertext) = &old.split;
        let stored = Stored::Split {
            nonce: Some(nonce),
            ciphertext,
        };
        assert_eq!(*ring.open(&at, stored).unwrap(), plaintext.as_bytes());
        let (plaintext, value) = &old.bytes;
        assert_eq!(
            *ring.open(&at, value.as_slice()).unwrap(),
            plaintext.as_bytes()
        );
    }
}

#[test]
fn release_1_8_reads_what_compat_1_8_writes() {
    let key = random_key();
    // A key change under way: only the current key writes.
    let ring = AtRestKeyring::new(&key, Some(&random_key()), AtRestFormat::Compat18);
    let at = anywhere();
    // From empty to longer than any block, for the length is part of the form.
    for length in [0, 1, 16, 300] {
        let plaintext = vec![b'x'; length];
        let text = ring.seal_text(&at, &plaintext).unwrap();
        assert_eq!(release_1_8::decrypt_text(&key, &text).unwrap(), plaintext);
        let split = ring.seal_split(&at, &plaintext).unwrap();
        let nonce = split.nonce.as_deref().unwrap();
        assert_eq!(
            release_1_8::decrypt_split(&key, nonce, &split.ciphertext).unwrap(),
            plaintext
        );
        let bytes = ring.seal_bytes(&at, &plaintext).unwrap();
        assert_eq!(release_1_8::decrypt_bytes(&key, &bytes).unwrap(), plaintext);
        // Not a byte more than 1.8 wrote.
        assert_eq!(bytes.len(), 12 + length + 16);
    }
}

#[test]
fn every_format_reads_the_envelope_in_every_shape() {
    let key = random_key();
    let at = anywhere();
    let writer = ring(&key, AtRestFormat::Envelope);
    let text = writer.seal_text(&at, b"value").unwrap();
    let split = writer.seal_split(&at, b"value").unwrap();
    let bytes = writer.seal_bytes(&at, b"value").unwrap();
    assert!(text.starts_with(&format!("axe1:{}:A256GCM:", writer.current_kid())));
    assert_eq!(split.nonce, None);
    assert!(bytes.starts_with(b"axe1:"));

    for format in FORMATS {
        let reader = ring(&key, format);
        assert_eq!(*reader.open(&at, text.as_str()).unwrap(), b"value");
        assert_eq!(*reader.open(&at, bytes.as_slice()).unwrap(), b"value");
        // `directory_config` has no optional nonce column and stores "".
        for nonce in [None, Some("")] {
            let stored = Stored::Split {
                nonce,
                ciphertext: &split.ciphertext,
            };
            assert_eq!(*reader.open(&at, stored).unwrap(), b"value");
        }
    }
}

#[test]
fn an_envelope_opens_only_where_it_belongs() {
    let [tenant, user, other] = uuids();
    let suite = OpaqueSuite::Ristretto255Sha512;
    // All under one key, as rows of one key really are. Each differs from another
    // one in the tenant, the row, the table or the field alone.
    let places = [
        Location::mfa_secret(tenant, user),
        Location::mfa_secret(tenant, other),
        Location::mfa_secret(other, user),
        Location::mfa_secret(user, tenant),
        Location::passkey(tenant, user, "one"),
        Location::passkey(tenant, user, "two"),
        Location::passkey(tenant, other, "one"),
        Location::opaque_setup(tenant, suite),
        Location::opaque_decoy_key(tenant, suite),
        Location::ca_private_key(tenant, user),
        Location::saml_idp_private_key(tenant, user),
        Location::pgp_private_key(tenant, "one"),
        Location::pgp_private_key(tenant, "two"),
        Location::webhook_secret(tenant, user),
        Location::federation_client_secret(tenant, user),
        Location::email_smtp_password("org", tenant),
        Location::email_smtp_password("tenant", tenant),
        Location::email_api_key("org", tenant),
        Location::directory_bind_secret(tenant, user),
        Location::scim_target_credential(tenant, user),
        Location::ssf_stream_auth_header(tenant, user),
        Location::ciba_ping(tenant, user),
        Location::export_blob(tenant, user),
        // Same text, cut elsewhere: the lengths keep these apart.
        named("t", "l", &["ab", "c"]),
        named("t", "l", &["a", "bc"]),
        named("t", "l", &["abc"]),
        named("t", "la", &["bc"]),
    ];
    let ring = ring(&random_key(), AtRestFormat::Envelope);
    for (i, from) in places.iter().enumerate() {
        let text = ring.seal_text(from, b"value").unwrap();
        let bytes = ring.seal_bytes(from, b"value").unwrap();
        for (j, to) in places.iter().enumerate() {
            if from == to {
                assert!(ring.open(to, text.as_str()).is_ok());
                continue;
            }
            for moved in [Stored::Text(&text), Stored::Bytes(&bytes)] {
                assert!(
                    matches!(ring.open(to, moved), Err(AtRestError::Refused { .. })),
                    "a value of place {i} opened at place {j}"
                );
            }
        }
    }
}

#[test]
fn a_changed_header_does_not_open() {
    let (current, previous) = (random_key(), random_key());
    let ring = AtRestKeyring::new(&current, Some(&previous), AtRestFormat::Envelope);
    let at = anywhere();
    let sealed = ring.seal_text(&at, b"value").unwrap();
    let other_kid = AtRestKey::new(&previous).kid;

    // Another configured key: found, and refused.
    let renamed = sealed.replace(ring.current_kid(), &other_kid);
    assert!(matches!(
        ring.open(&at, renamed.as_str()),
        Err(AtRestError::Refused { kid, .. }) if kid == other_kid
    ));
    let unreadable = [
        sealed.replace("A256GCM", "A128GCM"),
        sealed.replace("A256GCM", ""),
        sealed.replace("axe1:", "axe2:"),
        sealed.replace("axe1:", "axe10:"),
        sealed.replace(ring.current_kid(), &ring.current_kid().to_uppercase()),
        sealed.replace(ring.current_kid(), ""),
        "axe1:".into(),
        format!("axe1:{}", ring.current_kid()),
        format!("axe1:{}:A256GCM", ring.current_kid()),
        format!("axe1:{}:A256GCM:", ring.current_kid()),
        // Cut to fewer bytes than a nonce and a tag take.
        sealed[..sealed.len() - 8].into(),
        format!("{sealed}:"),
        format!("{sealed}\n"),
    ];
    // An upper-case id is another text only if the id has a letter.
    for changed in unreadable.iter().filter(|changed| **changed != sealed) {
        for stored in [
            Stored::Text(changed),
            Stored::Bytes(changed.as_bytes()),
            Stored::Split {
                nonce: None,
                ciphertext: changed,
            },
        ] {
            assert!(
                matches!(ring.open(&at, stored), Err(AtRestError::Unreadable { .. })),
                "{changed}"
            );
            assert_eq!(ring.state(stored), StoredState::Unreadable, "{changed}");
        }
    }
    // Cut or altered inside the content, with a header that is whole.
    let long = ring.seal_text(&at, &[7; 90]).unwrap();
    let cut = &long[..long.len() - 8];
    assert!(matches!(
        ring.open(&at, cut),
        Err(AtRestError::Refused { .. })
    ));
}

/// The way around the binding: make the server take an envelope's content for a
/// legacy value, which is bound to nothing.
#[test]
fn an_envelope_is_never_tried_as_a_legacy_value() {
    let key = random_key();
    let ring = ring(&key, AtRestFormat::Compat18);
    let at = anywhere();
    // A legacy value that opens, dressed with a header.
    let legacy = ring.seal_text(&at, b"value").unwrap();
    assert!(ring.open(&at, legacy.as_str()).is_ok());
    for (header, refused) in [
        (format!("axe1:{}:A256GCM:", ring.current_kid()), "Refused"),
        (format!("axe1:{}:A256GCM:", "0".repeat(16)), "UnknownKey"),
        ("axe1:".into(), "Unreadable"),
        ("axe9:".into(), "Unreadable"),
    ] {
        let dressed = format!("{header}{legacy}");
        for stored in [Stored::Text(&dressed), Stored::Bytes(dressed.as_bytes())] {
            let error = ring.open(&at, stored).unwrap_err();
            assert!(
                format!("{error:?}").starts_with(refused),
                "{header}: {error:?}"
            );
        }
    }
}

#[test]
fn legacy_bytes_may_begin_like_an_envelope() {
    let key = random_key();
    let ring = ring(&key, AtRestFormat::Compat18);
    let mut nonce = [0; 12];
    nonce.copy_from_slice(&Uuid::new_v4().as_bytes()[..12]);
    nonce[..5].copy_from_slice(b"axe1:");
    let sealed = ring.current().encrypt_with(nonce, &[0; 64], &[]).unwrap();
    assert_eq!(*ring.open(&anywhere(), sealed.as_slice()).unwrap(), [0; 64]);
    assert_eq!(ring.state(sealed.as_slice()), StoredState::Legacy);
}

#[test]
fn envelope_only_refuses_legacy_values_and_no_state_in_transit() {
    let old = fixtures();
    let ring = ring(&old.key, AtRestFormat::EnvelopeOnly);
    let at = anywhere();
    let (_, nonce, ciphertext) = &old.split;
    for stored in [
        Stored::Text(&old.text.1),
        Stored::Bytes(&old.bytes.1),
        Stored::Split {
            nonce: Some(nonce),
            ciphertext,
        },
    ] {
        assert_eq!(
            ring.open(&at, stored).unwrap_err(),
            AtRestError::LegacyRefused { at: at.clone() }
        );
    }
    let state = ring.seal_in_transit(b"state").unwrap();
    assert_eq!(*ring.open_in_transit(&state).unwrap(), b"state");
}

#[test]
fn state_in_transit_keeps_the_1_8_form_and_opens_under_the_previous_key() {
    let (old, new) = (random_key(), random_key());
    for format in FORMATS {
        let state = ring(&old, format).seal_in_transit(b"state").unwrap();
        assert_eq!(release_1_8::decrypt_bytes(&old, &state).unwrap(), b"state");
        let changed = AtRestKeyring::new(&new, Some(&old), format);
        assert_eq!(*changed.open_in_transit(&state).unwrap(), b"state");
        assert_eq!(
            ring(&new, format).open_in_transit(&state).unwrap_err(),
            AtRestError::InTransit
        );
    }
    let short = ring(&new, AtRestFormat::Compat18).open_in_transit(&[1; 5]);
    assert_eq!(short.unwrap_err(), AtRestError::InTransit);
}

/// The key change of the runbook: at each step, every replica reads what every
/// other one writes, in any mix of the formats that write.
#[test]
fn replicas_on_both_sides_of_a_key_change_read_each_other() {
    let (old, new) = (random_key(), random_key());
    let at = anywhere();
    for format in [AtRestFormat::Compat18, AtRestFormat::Envelope] {
        let steps = [
            (AtRestKeyring::new(&old, None, format), "before"),
            (AtRestKeyring::new(&old, Some(&new), format), "added"),
            (AtRestKeyring::new(&new, Some(&old), format), "swapped"),
        ];
        for (writer, reader) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
            let value = steps[writer].0.seal_text(&at, b"value").unwrap();
            assert!(
                steps[reader].0.open(&at, value.as_str()).is_ok(),
                "{} does not read {} in {format:?}",
                steps[reader].1,
                steps[writer].1
            );
        }
        // Without the first step this is what breaks.
        let value = steps[2].0.seal_text(&at, b"value").unwrap();
        assert!(steps[0].0.open(&at, value.as_str()).is_err());
    }
}

/// What `rekey` runs on: values already done are recognised in both directions.
#[test]
fn is_current_tells_what_a_rewrite_would_not_change() {
    let (old, new) = (random_key(), random_key());
    let at = anywhere();
    let compat = |key| {
        ring(key, AtRestFormat::Compat18)
            .seal_text(&at, b"v")
            .unwrap()
    };
    let envelope = |key| {
        ring(key, AtRestFormat::Envelope)
            .seal_text(&at, b"v")
            .unwrap()
    };
    let forward = AtRestKeyring::new(&new, Some(&old), AtRestFormat::Envelope);
    let back = forward.with_format(AtRestFormat::Compat18);
    assert_eq!(back.current_kid(), forward.current_kid());

    for (value, state, done_forward, done_back) in [
        (envelope(&new), StoredState::CurrentKey, true, false),
        (envelope(&old), StoredState::OtherKey, false, false),
        (envelope(&random_key()), StoredState::OtherKey, false, false),
        (compat(&new), StoredState::Legacy, false, true),
        (compat(&old), StoredState::Legacy, false, false),
        ("axe7:x".into(), StoredState::Unreadable, false, false),
    ] {
        let value = value.as_str();
        assert_eq!(forward.state(value), state);
        assert_eq!(back.state(value), state);
        assert_eq!(forward.is_current(value), done_forward, "{state:?}");
        assert_eq!(back.is_current(value), done_back, "{state:?}");
    }

    // And there and back again, in the shape with two columns.
    let sealed = forward.seal_split(&at, b"v").unwrap();
    let opened = back
        .open(
            &at,
            Stored::Split {
                nonce: sealed.nonce.as_deref(),
                ciphertext: &sealed.ciphertext,
            },
        )
        .unwrap();
    let legacy = back.seal_split(&at, &opened).unwrap();
    let nonce = legacy.nonce.as_deref().unwrap();
    assert_eq!(
        release_1_8::decrypt_split(&new, nonce, &legacy.ciphertext).unwrap(),
        b"v"
    );
}

#[test]
fn a_damaged_legacy_value_is_an_error() {
    let key = random_key();
    let ring = ring(&key, AtRestFormat::Compat18);
    let at = anywhere();
    let mut bytes = ring.seal_bytes(&at, b"authentic").unwrap();
    *bytes.last_mut().unwrap() ^= 0xff;
    assert!(matches!(
        ring.open(&at, bytes.as_slice()),
        Err(AtRestError::NoKeyOpens { .. })
    ));
    let split = ring.seal_split(&at, b"v").unwrap();
    for stored in [
        Stored::Text("not base64"),
        Stored::Text(""),
        Stored::Bytes(&[0; 5]),
        Stored::Bytes(&[0; 27]),
        // Half of a pair: the nonce of an envelope beside a legacy ciphertext.
        Stored::Split {
            nonce: None,
            ciphertext: &split.ciphertext,
        },
        Stored::Split {
            nonce: Some(&split.ciphertext),
            ciphertext: &split.ciphertext,
        },
    ] {
        assert!(matches!(
            ring.open(&at, stored),
            Err(AtRestError::Unreadable { .. })
        ));
        assert!(!ring.is_current(stored));
    }
}

#[test]
fn errors_and_debug_name_the_place_and_the_key_id_and_no_value() {
    let [tenant, user] = uuids();
    let at = Location::mfa_secret(tenant, user);
    let (sealer, key) = (random_key(), random_key());
    let ring = ring(&key, AtRestFormat::Compat18);
    let hex = |key: &[u8; 32]| key.iter().map(|b| format!("{b:02x}")).collect::<String>();

    let envelope = ring_of(&sealer).seal_text(&at, b"plaintext").unwrap();
    let legacy = ring_of(&sealer)
        .with_format(AtRestFormat::Compat18)
        .seal_text(&at, b"plaintext")
        .unwrap();
    let elsewhere = ring_of(&key).seal_text(&anywhere(), b"plaintext").unwrap();
    for (value, kid) in [
        (&envelope, ring_of(&sealer).current_kid().to_owned()),
        (&legacy, ring.current_kid().to_owned()),
        (&elsewhere, ring.current_kid().to_owned()),
    ] {
        let error = ring.open(&at, value.as_str()).unwrap_err();
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(shown.contains(&kid), "the key id is missing");
            assert!(shown.contains(&user.to_string()), "the row is missing");
            let content = value.rsplit(':').next().unwrap();
            for secret in [content, "plaintext", &hex(&sealer), &hex(&key)] {
                assert!(!shown.contains(secret), "an error shows a value");
            }
        }
    }
    let shown = format!("{ring:?}");
    assert!(shown.contains(ring.current_kid()));
    assert!(!shown.contains(&hex(&key)) && !shown.contains(&format!("{key:?}")));
}

fn ring_of(key: &[u8; 32]) -> AtRestKeyring {
    ring(key, AtRestFormat::Envelope)
}

#[test]
fn the_format_is_one_of_three_and_blank_is_the_default() {
    for (value, format) in [
        ("", AtRestFormat::Compat18),
        ("  ", AtRestFormat::Compat18),
        ("compat_1_8", AtRestFormat::Compat18),
        ("envelope", AtRestFormat::Envelope),
        (" envelope_only\n", AtRestFormat::EnvelopeOnly),
    ] {
        assert_eq!(value.parse(), Ok(format));
    }
    for value in ["legacy", "Envelope", "envelope-only", "true", "compat_1_7"] {
        let error = value.parse::<AtRestFormat>().unwrap_err();
        assert!(error.contains(AT_REST_FORMAT_VAR), "{error}");
    }
    assert_eq!(AtRestFormat::default(), AtRestFormat::Compat18);
}

/// The registry (CA-05) says of both forms, and of what an OPAQUE client carries,
/// what they are.
#[test]
fn the_registry_describes_what_is_sealed() {
    use crate::crypto_policy::{Alg, find};

    let key = random_key();
    let at = anywhere();
    let plaintext = b"thirteen byte";
    let sealed_text = |format| ring(&key, format).seal_text(&at, plaintext).unwrap();

    let legacy = STANDARD
        .decode(sealed_text(AtRestFormat::Compat18))
        .unwrap();
    let envelope = sealed_text(AtRestFormat::Envelope);
    let parts: Vec<_> = envelope.split(':').collect();
    let [_, kid, algorithm, body] = parts[..] else {
        panic!("not four parts");
    };
    assert_eq!(algorithm, "A256GCM", "RFC 7518 for AES-256-GCM");
    let in_transit = ring(&key, AtRestFormat::Envelope)
        .seal_in_transit(plaintext)
        .unwrap();

    for (id, sealed, aad) in [
        ("at-rest-legacy", legacy, Vec::new()),
        (
            "at-rest-envelope",
            STANDARD.decode(body).unwrap(),
            at.associated_data(kid),
        ),
        ("opaque-exchange-state", in_transit, Vec::new()),
    ] {
        let entry = find(id).unwrap();
        let nonce_len = entry.parameter("nonce_bytes").unwrap() as usize;
        let tag_len = entry.parameter("tag_bytes").unwrap() as usize;
        assert_eq!(sealed.len(), nonce_len + plaintext.len() + tag_len, "{id}");
        assert_eq!((nonce_len, tag_len), (NONCE_LEN, TAG_LEN), "{id}");

        assert_eq!(entry.allowed, [entry.current], "{id}");
        let cipher = match entry.current {
            Alg::Aes256Gcm => Aes256Gcm::new_from_slice(&key).unwrap(),
            other => panic!("{other:?}"),
        };
        let (nonce, ciphertext) = sealed.split_at(nonce_len);
        let opened = cipher.decrypt(
            &Nonce::<U12>::try_from(nonce).unwrap(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        );
        assert!(opened.is_ok_and(|opened| opened == plaintext), "{id}");
    }

    let entry = find("at-rest-key-id").unwrap();
    let mut mac = match entry.current {
        Alg::HmacSha256 => <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap(),
        other => panic!("{other:?}"),
    };
    mac.update(b"axiam/at-rest/kid/v1");
    let len = entry.parameter("output_bytes").unwrap() as usize;
    let mut expected = String::new();
    for byte in &mac.finalize().into_bytes()[..len] {
        write!(expected, "{byte:02x}").unwrap();
    }
    assert_eq!(kid, expected);
}
