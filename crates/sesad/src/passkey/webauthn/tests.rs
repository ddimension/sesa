//! A minimal relying party: parses what the authenticator produced and verifies it.

use std::fmt::Write as _;

use p256::ecdsa::VerifyingKey;
use p256::ecdsa::signature::Verifier;
use p256::pkcs8::DecodePublicKey;

use super::*;

fn new_credential<'a>() -> NewCredential<'a> {
    NewCredential {
        rp_id: "example.com",
        rp_name: Some("Example"),
        origin: "https://sso.example.com",
        challenge: "Y2hhbGxlbmdl",
        user_handle: b"user-1",
        user_name: "alice",
        user_display_name: None,
        now: Utc::now(),
    }
}

fn map(v: &Value) -> &[(Value, Value)] {
    v.as_map().expect("map")
}

fn get<'a>(m: &'a [(Value, Value)], k: &Value) -> &'a Value {
    &m.iter().find(|(key, _)| key == k).expect("key").1
}

#[test]
fn registration_verifies_like_a_relying_party_and_the_key_signs_assertions() {
    let r = register(&new_credential()).unwrap();
    assert_eq!(
        std::str::from_utf8(&r.client_data_json).unwrap(),
        r#"{"type":"webauthn.create","challenge":"Y2hhbGxlbmdl","origin":"https://sso.example.com","crossOrigin":false}"#
    );
    let att: Value = ciborium::from_reader(r.attestation_object.as_slice()).unwrap();
    let att = map(&att);
    assert_eq!(get(att, &Value::from("fmt")), &Value::from("none"));
    assert_eq!(map(get(att, &Value::from("attStmt"))).len(), 0);
    let data = get(att, &Value::from("authData")).as_bytes().unwrap();
    assert_eq!(data, &r.authenticator_data);
    assert_eq!(&data[..32], Sha256::digest(b"example.com").as_slice());
    assert_eq!(data[32], 0x5d, "UP, UV, BE, BS, AT");
    assert_eq!(&data[33..37], &[0, 0, 0, 0]);
    assert_eq!(&data[37..53], &[0; 16], "AAGUID");
    assert_eq!(&data[53..55], &[0, 16]);
    assert_eq!(&data[55..71], r.credential_id.as_slice());
    let cose: Value = ciborium::from_reader(&data[71..]).unwrap();
    let cose = map(&cose);
    assert_eq!(get(cose, &Value::from(1)), &Value::from(2));
    assert_eq!(get(cose, &Value::from(3)), &Value::from(-7));
    assert_eq!(get(cose, &Value::from(-1)), &Value::from(1));
    // The relying party stores this public key ...
    let mut sec1 = vec![4];
    sec1.extend_from_slice(get(cose, &Value::from(-2)).as_bytes().unwrap());
    sec1.extend_from_slice(get(cose, &Value::from(-3)).as_bytes().unwrap());
    let public = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
    assert_eq!(public, VerifyingKey::from_public_key_der(&r.public_key).unwrap());

    // ... and verifies an assertion of the stored passkey with it.
    let a = assert(&r.passkey, "bmV4dA", "https://sso.example.com").unwrap();
    assert_eq!(a.credential_id, r.credential_id);
    assert_eq!(a.user_handle.as_deref(), Some(b"user-1".as_slice()));
    assert_eq!(a.authenticator_data.len(), 37);
    assert_eq!(a.authenticator_data[32], 0x1d, "UP, UV, BE, BS");
    assert_eq!(
        std::str::from_utf8(&a.client_data_json).unwrap(),
        r#"{"type":"webauthn.get","challenge":"bmV4dA","origin":"https://sso.example.com","crossOrigin":false}"#
    );
    let mut signed = a.authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&a.client_data_json));
    public.verify(&signed, &Signature::from_der(&a.signature).unwrap()).unwrap();
}

#[test]
fn known_vectors() {
    // SHA-256("example.com"), the rpIdHash of the WebAuthn examples.
    assert_eq!(
        hex(&auth_data("example.com", GET_FLAGS, 7, &[])),
        "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947\
         1d00000007"
    );
    // RFC 6979 A.2.5 (P-256, SHA-256, message "sample").
    let key = SigningKey::from_slice(&unhex(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    ))
    .unwrap();
    let sig = Signature::from_der(&sign(&key, b"sample")).unwrap();
    assert_eq!(
        hex(&sig.to_bytes()),
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn origin_rules() {
    for (rp, origin) in [
        ("example.com", "https://example.com"),
        ("example.com", "https://sso.example.com:8443"),
        ("localhost", "http://localhost:8080"),
        ("127.0.0.1", "http://127.0.0.1"),
    ] {
        assert!(check_origin(rp, origin).is_ok(), "{rp} {origin}");
    }
    for (rp, origin) in [
        ("example.com", "http://example.com"),
        ("example.com", "https://evilexample.com"),
        ("example.com", "https://example.com.evil.net"),
        ("sso.example.com", "https://example.com"),
        ("example.com", "https://example.com/login"),
        ("example.com", "https://example.com/"),
        ("example.com", "https://example.com:443"),
        ("example.com", "https://user@example.com"),
        ("com", "https://example.com"),
        ("Example.com", "https://example.com"),
        ("0.0.1", "https://127.0.0.1"),
        ("example.com", "file:///etc"),
    ] {
        assert!(check_origin(rp, origin).is_err(), "{rp} {origin}");
    }
}

#[test]
fn credential_id_forms_and_inputs() {
    let u = Uuid::new_v4();
    assert_eq!(raw_credential_id(&u.to_string()), Some(u.as_bytes().to_vec()));
    assert_eq!(raw_credential_id("b64.AQID"), Some(vec![1, 2, 3]));
    assert_eq!(raw_credential_id("nonsense"), None);
    assert_eq!(challenge("AQIDBA==").unwrap(), "AQIDBA");
    assert!(challenge("").is_err() && challenge("a b").is_err());
    assert!(user_handle(&b64(&[0; 65])).is_err());
    assert!(credential_ids(&["!".into()]).is_err());
}

#[test]
fn foreign_key_types_are_refused() {
    let mut p = register(&new_credential()).unwrap().passkey;
    p.key_curve = "P-384".into();
    assert!(assert(&p, "AQID", "https://example.com").is_err());
    p.key_curve = "P-256".into();
    p.key_value = SecretString::from("AAAA".to_owned());
    assert!(assert(&p, "AQID", "https://example.com").is_err());
}
