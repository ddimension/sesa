//! Seeding (idempotent). `seed` = alice@sso instance (items + org); `seed --instance nosso` = bob@no-SSO instance
//! (item "Service API (test)" + TOTP 2FA, secret stored in .testenv/.env).
use anyhow::{Result, bail};
use bitwarden_api_api::models::CipherRequestModel;
use bitwarden_crypto::{KeyEncryptable, SymmetricCryptoKey, UserKey};
use bitwarden_encoding::B64;
use bitwarden_vault::{CipherView, VaultClientExt};
use rand::Rng;
use reqwest::Method;
use serde_json::{Value, json};
use spike_a_sdk::*;

const EMAIL: &str = "alice@sesa.test";
const SSH_KEY_ITEM: &str = "testenv-ssh-key";
const ATTACH_ITEM: &str = "attachment-demo (test)";
/// Dummy PEM-like content; the e2e script recomputes its hash from the same text.
const ATTACH_PEM: &str = "-----BEGIN DUMMY CERTIFICATE-----\nZHVtbXktY2VydC1saW5lLW9uZS0wMDAx\nZHVtbXktY2VydC1saW5lLXR3by0wMDAy\n-----END DUMMY CERTIFICATE-----\n";

/// Encrypts `data` with the SDK and uploads it with the v2 attachment API.
async fn upload_attachment(
    sdk: &bitwarden_core::Client,
    h: &reqwest::Client,
    tok: &str,
    id: &str,
    name: &str,
    data: &[u8],
) -> Result<()> {
    use bitwarden_api_api::models::CipherDetailsResponseModel;
    use bitwarden_vault::{AttachmentView, Cipher};
    let raw = api_ok(h, tok, Method::GET, &format!("/ciphers/{id}"), None).await?;
    let model: CipherDetailsResponseModel = serde_json::from_value(raw.clone())?;
    let cipher = Cipher::try_from(model)?;
    let view = AttachmentView {
        id: None,
        url: None,
        size: None,
        size_name: None,
        file_name: Some(name.into()),
        key: None,
    };
    let enc = sdk.vault().attachments().encrypt_buffer(cipher, view, data)?;
    let (Some(key), Some(fname)) = (&enc.attachment.key, &enc.attachment.file_name) else {
        bail!("no key/name")
    };
    let resp = api_ok(
        h,
        tok,
        Method::POST,
        &format!("/ciphers/{id}/attachment/v2"),
        Some(&json!({
            "key": key.to_string(), "fileName": fname.to_string(), "fileSize": enc.contents.len(),
            "adminRequest": false, "lastKnownRevisionDate": raw["revisionDate"],
        })),
    )
    .await?;
    let att = resp["attachmentId"]
        .as_str()
        .or(resp["AttachmentId"].as_str())
        .ok_or_else(|| anyhow::anyhow!("no attachment id"))?
        .to_string();
    let boundary = "sesaseedboundary0123456789";
    let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
    body.extend_from_slice(&enc.contents);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let r = h
        .post(format!("{}/api/ciphers/{id}/attachment/{att}", base()))
        .bearer_auth(tok)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(body)
        .send()
        .await?;
    if !r.status().is_success() {
        bail!("attachment upload -> {}", r.status());
    }
    Ok(())
}

async fn register(h: &reqwest::Client, email: &str, pw: &str) -> Result<()> {
    let sdk = sdk_client();
    let kdf = bitwarden_crypto::Kdf::default_pbkdf2();
    let email = email.to_string();
    let k = sdk.auth().make_register_keys(email.clone(), pw.into(), kdf.clone())?;
    let tok = h.post(format!("{}/identity/accounts/register/send-verification-email", base()))
        .json(&json!({"email": email, "name": email.split('@').next().unwrap(), "receiveMarketingEmails": false}))
        .send().await?.error_for_status()?.text().await?;
    let tok = tok.trim().trim_matches('"').to_string();
    let kj = kdf_json(&kdf);
    let body = json!({
        "email": email,
        "emailVerificationToken": tok,
        "masterPasswordAuthentication": {"kdf": kj, "salt": email, "masterPasswordAuthenticationHash": k.master_password_hash.to_string()},
        "masterPasswordUnlock": {"kdf": kj, "salt": email, "masterKeyWrappedUserKey": k.encrypted_user_key.to_string()},
        "userAsymmetricKeys": {"publicKey": k.keys.public.to_string(), "encryptedPrivateKey": k.keys.private.to_string()},
    });
    let r =
        h.post(format!("{}/identity/accounts/register/finish", base())).json(&body).send().await?;
    let st = r.status();
    if !st.is_success() {
        bail!("register/finish {st}: {}", r.text().await?);
    }
    println!("  registered (endpoint /identity/accounts/register/finish, HTTP {st})");
    Ok(())
}

fn view(name: &str, typ: u8, extra: Value) -> Value {
    let mut v = json!({
        "collectionIds": [], "name": name, "type": typ, "favorite": false, "reprompt": 0,
        "organizationUseTotp": false, "edit": true, "viewPassword": true,
        "creationDate": "2026-12-10T12:00:00Z", "revisionDate": "2026-12-10T12:00:00Z",
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

async fn create(
    sdk: &bitwarden_core::Client,
    h: &reqwest::Client,
    tok: &str,
    v: Value,
    org_cols: Option<Vec<String>>,
) -> Result<Value> {
    let cv: CipherView = serde_json::from_value(v)?;
    let ctx = sdk.vault().ciphers().encrypt(cv).await?;
    let req: CipherRequestModel = ctx.into();
    let body = serde_json::to_value(&req)?;
    match org_cols {
        None => api_ok(h, tok, Method::POST, "/ciphers", Some(&body)).await,
        Some(c) => {
            api_ok(
                h,
                tok,
                Method::POST,
                "/ciphers/create",
                Some(&json!({"cipher": body, "collectionIds": c})),
            )
            .await
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let env = Env::load()?;
    let inst = instance(&env, &arg_instance())?;
    BASE.scope(inst.url.clone(), async {
        if inst.name == "nosso" { seed_nosso(&env, &inst).await } else { seed_sso(&env).await }
    })
    .await
}

const BOB_ITEM: &str = "Service API (test)";

/// bob on the no-SSO instance: user, login item with Hidden field `token`, TOTP 2FA (authenticator).
async fn seed_nosso(env: &Env, inst: &Inst) -> Result<()> {
    let (email, pw) = (inst.email.as_str(), inst.pw.as_str());
    let h = http(false)?;
    let dev = "5b3f0000-0000-4000-8000-00000000b001";
    println!("[1] User {email} @ {}", inst.url);
    let secret = env.0.get("VW_BOB_TOTP_SECRET").cloned().unwrap_or_default();
    let (mut st, mut tokj, mut kdf) = login_password_raw(&h, email, pw, dev, vec![])
        .await
        .unwrap_or((0, Value::Null, bitwarden_crypto::Kdf::default_pbkdf2()));
    if st == 400 && tokj.get("TwoFactorProviders2").is_some() {
        if secret.is_empty() {
            bail!("2FA already enabled but VW_BOB_TOTP_SECRET is empty in .env");
        }
        println!("  2FA already enabled, logging in with TOTP");
        (st, tokj, kdf) = login_totp(&h, email, pw, dev, &secret, false).await?;
    } else if st != 200 {
        println!("  login failed (HTTP {st}), registering");
        register(&h, email, pw).await?;
        (st, tokj, kdf) = login_password_raw(&h, email, pw, dev, vec![]).await?;
    } else {
        println!("  exists, no 2FA yet");
    }
    if st != 200 {
        bail!("login HTTP {st}: {}", mask(&tokj.to_string()));
    }
    let tok = tokj["access_token"].as_str().unwrap().to_string();
    let sdk = sdk_client();
    let s = sync(&h, &tok).await?;
    unlock(&sdk, &s, email, pw, &kdf).await?;

    println!("[2] Item {BOB_ITEM}");
    let mut have = false;
    for c in s["ciphers"].as_array().unwrap() {
        let cm: bitwarden_api_api::models::CipherDetailsResponseModel =
            serde_json::from_value(c.clone())?;
        have |= sdk.vault().ciphers().decrypt(bitwarden_vault::Cipher::try_from(cm)?).await?.name
            == BOB_ITEM;
    }
    if have {
        println!("  exists");
    } else {
        let v = view(
            BOB_ITEM,
            1,
            json!({
                "login": {"username": "svc-api", "password": "bob-Dummy-pw-1", "uris": [{"uri": "https://api.service.test"}]},
                "fields": [{"name": "token", "value": "hidden-dummy-token-1", "type": 1}],
            }),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!("  created: {}", r["id"]);
    }

    println!("[3] TOTP 2FA (authenticator)");
    let mh = hash_password(pw, email, &kdf)?;
    let g0 = api_ok(
        &h,
        &tok,
        Method::POST,
        "/two-factor/get-authenticator",
        Some(&json!({"masterPasswordHash": mh})),
    )
    .await?;
    // response is flat in some versions, nested under "authenticator" in others
    let mut g = g0.get("authenticator").cloned().unwrap_or(g0.clone());
    if g.get("userVerificationToken").is_none() {
        g["userVerificationToken"] = g0["userVerificationToken"].clone();
    }
    let g = g;
    if g["enabled"].as_bool() == Some(true) {
        println!("  already enabled");
        if secret.is_empty() {
            bail!("2FA enabled but VW_BOB_TOTP_SECRET empty");
        }
    } else {
        let key = g["key"].as_str().ok_or(anyhow::anyhow!("no key in {g}"))?.to_string();
        let uvt = g["userVerificationToken"]
            .as_str()
            .ok_or(anyhow::anyhow!("no userVerificationToken"))?;
        let r = api_ok(
            &h,
            &tok,
            Method::PUT,
            "/two-factor/authenticator",
            Some(&json!({"key": key, "token": totp_code(&key)?, "userVerificationToken": uvt})),
        )
        .await?;
        set_env_value("VW_BOB_TOTP_SECRET", &key)?;
        println!("  enabled={} (secret stored in .env as VW_BOB_TOTP_SECRET)", r["enabled"]);
    }
    println!("done");
    Ok(())
}

async fn seed_sso(env: &Env) -> Result<()> {
    let pw = env.get("VW_ALICE_MASTER_PASSWORD")?;
    let h = http(false)?;
    let dev = "5b3f0000-0000-4000-8000-00000000a001";

    println!("[1] User {EMAIL}");
    let login = match login_password(&h, EMAIL, &pw, dev).await {
        Ok(x) => {
            println!("  already exists, skipped");
            x
        }
        Err(e) => {
            println!(
                "  login failed ({}), registering",
                e.to_string().chars().take(80).collect::<String>()
            );
            register(&h, EMAIL, &pw).await?;
            login_password(&h, EMAIL, &pw, dev).await?
        }
    };
    let (tokj, kdf) = login;
    let tok = tokj["access_token"].as_str().unwrap().to_string();
    let sdk = sdk_client();
    let s = sync(&h, &tok).await?;
    unlock(&sdk, &s, EMAIL, &pw, &kdf).await?;
    println!("  SDK-Unlock ok");

    // existing items (decrypted names)
    let mut have: Vec<String> = vec![];
    let mut ssh_public: Option<String> = None;
    for c in s["ciphers"].as_array().unwrap() {
        let cm: bitwarden_api_api::models::CipherDetailsResponseModel =
            serde_json::from_value(c.clone())?;
        let cipher = bitwarden_vault::Cipher::try_from(cm)?;
        let view = sdk.vault().ciphers().decrypt(cipher).await?;
        if view.name == SSH_KEY_ITEM {
            ssh_public = view.ssh_key.as_ref().map(|k| k.public_key.clone());
        }
        have.push(view.name);
    }
    println!("  existing items: {have:?}");

    println!("[2] Personal items");
    if !have.iter().any(|n| n == "DB prod (test)") {
        let v = view(
            "DB prod (test)",
            1,
            json!({
                "notes": "Testnotiz am Login",
                "login": {"username": "dbadmin", "password": "s3cret-Dummy-pw", "totp": "JBSWY3DPEHPK3PXP",
                          "uris": [{"uri": "postgres://db.prod.test:5432/app"}]},
                "fields": [
                    {"name": "api_secret", "value": "hidden-dummy-api-secret", "type": 1},
                    {"name": "region", "value": "eu-central-1", "type": 0}],
            }),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!(
            "  login created: {} (key field: {})",
            r["id"],
            if r["key"].is_null() { "null" } else { "present" }
        );
    } else {
        println!("  DB prod (test) exists");
    }
    if !have.iter().any(|n| n == "testenv-ssh") {
        // Dummy password of the sshd test container (testenv/.env.example: SSH_TEST_PASSWORD).
        let v = view(
            "testenv-ssh",
            1,
            json!({
                "login": {"username": "sesa", "password": "sesa-ssh-dummy-pw-1", "uris": [{"uri": "ssh://127.0.0.1:18022"}]},
            }),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!("  ssh login created: {}", r["id"]);
    } else {
        println!("  testenv-ssh exists");
    }
    // SSH-key item (cipher type 5) for the ssh-agent e2e test (P2.10). The key pair is generated here
    // (throwaway, dummy); its public half goes to .testenv/ssh/authorized_keys of the sshd test server.
    if !have.iter().any(|n| n == SSH_KEY_ITEM) {
        use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
        let private = key.to_openssh(LineEnding::LF)?.to_string();
        let public = key.public_key().to_openssh()?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let v = view(
            SSH_KEY_ITEM,
            5,
            json!({
                "sshKey": {"privateKey": private, "publicKey": public, "fingerprint": fingerprint},
            }),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!("  ssh key item created: {} ({fingerprint})", r["id"]);
        ssh_public = Some(public);
    } else {
        println!("  {SSH_KEY_ITEM} exists");
    }
    if let Some(public) = ssh_public {
        // Re-written on every run, so a purged `.testenv/ssh` is restored from the vault item.
        let data = std::path::Path::new(
            &std::env::var("SESA_ENV_FILE").unwrap_or_else(|_| "/data/.env".into()),
        )
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| "/data".into());
        std::fs::create_dir_all(data.join("ssh"))?;
        std::fs::write(data.join("ssh/authorized_keys"), format!("{public} sesa-testenv\n"))?;
        println!(
            "  authorized_keys for the sshd test server written to {}",
            data.join("ssh/authorized_keys").display()
        );
    }
    if !have.iter().any(|n| n == "Note (test)") {
        let v = view(
            "Note (test)",
            2,
            json!({"notes": "Line 1\nLine 2 (dummy)", "secureNote": {"type": 0}}),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!("  note created: {}", r["id"]);
    } else {
        println!("  Note (test) exists");
    }

    // TOTP e2e test: login of the Keycloak user `otp-user` (testenv/keycloak/realm-sesa.json). The seed
    // is the base32 form of the realm's OTP secret `sesa-test-only-totp1`.
    if !have.iter().any(|n| n == "keycloak-otp (test)") {
        let v = view(
            "keycloak-otp (test)",
            1,
            json!({
                "login": {"username": "otp-user", "password": "sesa-test-only-otp-user",
                          "totp": "ONSXGYJNORSXG5BNN5XGY6JNORXXI4BR",
                          "uris": [{"uri": "http://localhost:18081/realms/sesa"}]},
            }),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!("  otp login created: {}", r["id"]);
    } else {
        println!("  keycloak-otp (test) exists");
    }

    // Passkey e2e test (ADR 0046): login of the Keycloak user `passkey-user`; the e2e registers
    // its passkey into this item.
    if !have.iter().any(|n| n == "keycloak-passkey (test)") {
        let v = view(
            "keycloak-passkey (test)",
            1,
            json!({
                "login": {"username": "passkey-user", "password": "sesa-test-only-passkey-user",
                          "uris": [{"uri": "http://localhost:18081/realms/sesa"}]},
            }),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        println!("  passkey login created: {}", r["id"]);
    } else {
        println!("  keycloak-passkey (test) exists");
    }

    // P2.10b: card, identity and URI-match items (dummy data). Each registrable domain is used by one
    // item only (for unknown TLDs like `.test` the public suffix rule `*` makes `<label>.test` the base domain).
    let extra: Vec<(&str, u8, Value)> = vec![
        (
            "Visa (test)",
            3,
            json!({"card": {"cardholderName": "Alice Tester", "brand": "Visa",
            "number": "4111111111111111", "expMonth": "12", "expYear": "2031", "code": "123"}}),
        ),
        (
            "Identity (test)",
            4,
            json!({"identity": {"title": "Dr", "firstName": "Alice", "middleName": "Q",
            "lastName": "Tester", "email": "alice@sesa.test", "phone": "+49 30 1234567",
            "address1": "1 Test Street", "city": "Testville", "postalCode": "12345", "country": "DE",
            "ssn": "000-00-0000"}}),
        ),
        (
            "uri-domain (test)",
            1,
            json!({
            "login": {"username": "uri-domain-user", "password": "uri-domain-pw-Dummy-1",
                      "uris": [{"uri": "https://app.netbox-uri.test"}]},
            "fields": [{"name": "login password", "type": 3, "linkedId": 101},
                       {"name": "login user", "type": 3, "linkedId": 100}]}),
        ),
        (
            "uri-host (test)",
            1,
            json!({"login": {"username": "uri-host-user", "password": "uri-host-pw-Dummy-1",
            "uris": [{"uri": "https://host.hostonly-uri.test:8443", "match": 1}]}}),
        ),
        (
            "uri-never (test)",
            1,
            json!({"login": {"username": "uri-never-user", "password": "uri-never-pw-Dummy-1",
            "uris": [{"uri": "https://app.never-uri.test", "match": 5}]}}),
        ),
        (
            "uri-multi-a (test)",
            1,
            json!({"login": {"username": "uri-multi-a-user", "password": "uri-multi-a-pw-Dummy-1",
            "uris": [{"uri": "https://multi-uri.test/a"}]}}),
        ),
        (
            "uri-multi-b (test)",
            1,
            json!({"login": {"username": "uri-multi-b-user", "password": "uri-multi-b-pw-Dummy-1",
            "uris": [{"uri": "https://www.multi-uri.test/b"}]}}),
        ),
        (
            "uri-exact (test)",
            1,
            json!({"login": {"username": "uri-exact-user", "password": "uri-exact-pw-Dummy-1",
            "uris": [{"uri": "https://exact-uri.test/login", "match": 3}]}}),
        ),
        (
            "uri-regex (test)",
            1,
            json!({"login": {"username": "uri-regex-user", "password": "uri-regex-pw-Dummy-1",
            "uris": [{"uri": "^https://[a-z]+\\.regex-uri\\.test/", "match": 4}]}}),
        ),
        (
            "uri-starts (test)",
            1,
            json!({"login": {"username": "uri-starts-user", "password": "uri-starts-pw-Dummy-1",
            "uris": [{"uri": "https://starts-uri.test/admin", "match": 2}]}}),
        ),
    ];
    for (name, typ, body) in extra {
        if have.iter().any(|n| n == name) {
            println!("  {name} exists");
            continue;
        }
        let r = create(&sdk, &h, &tok, view(name, typ, body), None).await?;
        println!("  {name} created: {}", r["id"]);
    }

    // P2.11: a login with a text attachment (dummy PEM-like) and a small binary attachment.
    if have.iter().any(|n| n == ATTACH_ITEM) {
        println!("  {ATTACH_ITEM} exists");
    } else {
        let v = view(
            ATTACH_ITEM,
            1,
            json!({"login": {"username": "attach-user", "password": "attach-pw-Dummy-1"}}),
        );
        let r = create(&sdk, &h, &tok, v, None).await?;
        let id = r["id"].as_str().unwrap().to_string();
        println!("  {ATTACH_ITEM} created: {id}");
        let mut bin = vec![0u8; 64];
        bin.extend(std::iter::repeat(0xffu8).take(64));
        for (name, data) in [("dummy.pem", ATTACH_PEM.as_bytes().to_vec()), ("dummy.bin", bin)] {
            upload_attachment(&sdk, &h, &tok, &id, name, &data).await?;
            println!("  attachment {name} uploaded ({} bytes)", data.len());
        }
    }

    println!("[3] Organization sesa-test-org");
    let mut org_id = s["profile"]["organizations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["name"] == "sesa-test-org")
        .map(|o| o["id"].as_str().unwrap().to_string());
    if org_id.is_none() {
        let mut raw = [0u8; 64];
        rand::rng().fill_bytes(&mut raw);
        let org_key = SymmetricCryptoKey::try_from(B64::from(raw.to_vec()))?;
        let kp = UserKey::new(org_key.clone()).make_key_pair()?;
        let keys = api_ok(&h, &tok, Method::GET, "/accounts/keys", None).await?;
        let pub_der = B64::try_from(keys["publicKey"].as_str().unwrap().to_string())?;
        let pk = bitwarden_crypto::PublicKey::from_der(&pub_der.as_bytes().to_vec().into())?;
        #[expect(
            deprecated,
            reason = "`encapsulate` needs a key in a key store; the new org key is a raw key"
        )]
        let enc_key = bitwarden_crypto::UnsignedSharedKey::encapsulate_key_unsigned(&org_key, &pk)?;
        let coll = "agents".encrypt_with_key(&org_key)?;
        let o = api_ok(&h, &tok, Method::POST, "/organizations", Some(&json!({
            "name": "sesa-test-org", "billingEmail": EMAIL, "planType": 0,
            "key": enc_key.to_string(), "collectionName": coll.to_string(),
            "keys": {"encryptedPrivateKey": kp.private.to_string(), "publicKey": kp.public.to_string()},
        }))).await?;
        org_id = Some(o["id"].as_str().unwrap().to_string());
        println!("  org created: {}", o["id"]);
    } else {
        println!("  org exists");
    }
    let org_id = org_id.unwrap();

    // sync again (org key), unlock again including org
    let s = sync(&h, &tok).await?;
    let sdk = sdk_client();
    unlock(&sdk, &s, EMAIL, &pw, &kdf).await?;
    let col = s["collections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["organizationId"] == org_id.as_str())
        .cloned();
    let col_id = col.map(|c| c["id"].as_str().unwrap().to_string());
    println!("  collection (encrypted) id: {col_id:?}");
    // second collection `lab` (P2.7a: placing into one of several collections)
    {
        use bitwarden_collections::collection::{Collection, CollectionType, CollectionView};
        use bitwarden_collections::collection_client::CollectionsClient;
        use bitwarden_core::FromClient;
        let cc = CollectionsClient::from_client(&sdk);
        let mut names = vec![];
        for c in s["collections"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["organizationId"] == org_id.as_str())
        {
            let m: bitwarden_api_api::models::CollectionDetailsResponseModel =
                serde_json::from_value(c.clone())?;
            names.push(cc.decrypt(Collection::try_from(m)?)?.name);
        }
        if names.iter().any(|n| n == "lab") {
            println!("  collection lab exists");
        } else {
            let view = CollectionView {
                id: None,
                organization_id: bitwarden_core::OrganizationId::new(org_id.parse()?),
                name: "lab".into(),
                external_id: None,
                hide_passwords: false,
                read_only: false,
                manage: true,
                r#type: CollectionType::SharedCollection,
                has_enabled_access_rule: None,
            };
            let enc = cc.encrypt(view)?;
            let r = api_ok(&h, &tok, Method::POST, &format!("/organizations/{org_id}/collections"),
                Some(&json!({"name": enc.name.to_string(), "groups": [], "users": [], "externalId": null}))).await?;
            println!("  collection lab created: {}", r["id"]);
        }
    }
    let has_org_item =
        s["ciphers"].as_array().unwrap().iter().any(|c| c["organizationId"] == org_id.as_str());
    if !has_org_item {
        let v = view(
            "Org-Login (test)",
            1,
            json!({
                "organizationId": org_id,
                "login": {"username": "orguser", "password": "org-Dummy-pw", "uris": [{"uri": "https://org.test"}]},
            }),
        );
        let r = create(&sdk, &h, &tok, v, Some(vec![col_id.unwrap()])).await?;
        println!("  org item created: {}", r["id"]);
    } else {
        println!("  org item exists");
    }
    println!("done");
    Ok(())
}
