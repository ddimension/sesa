//! Probe: login paths (password, SSO, API key), read, write (GrantMirror), websocket.
use anyhow::{Result, anyhow, bail};
use bitwarden_api_api::models::{CipherDetailsResponseModel, CipherRequestModel};
use bitwarden_vault::{Cipher, CipherView, FieldType, VaultClientExt, generate_totp};
use futures_util::StreamExt;
use reqwest::Method;
use serde_json::{Value, json};
use spike_a_sdk::*;
use tokio::sync::mpsc;

const EMAIL: &str = "alice@sesa.test";

fn ok(step: &str, d: impl std::fmt::Display) {
    println!("[OK]   {step}: {d}");
}
fn fail(step: &str, d: impl std::fmt::Display) {
    println!("[FAIL] {step}: {}", mask(&d.to_string()));
}

fn hdr(r: &reqwest::Response, n: &str) -> Option<String> {
    r.headers().get(n).and_then(|v| v.to_str().ok()).map(String::from)
}

/// SSO: authorization code + PKCE, Keycloak login form headless.
async fn sso_login(env: &Env, dev: &str) -> Result<Value> {
    let h = http(true)?;
    let (verifier, challenge) = pkce();
    let state = "sesa-state-1";
    let redirect = "http://localhost:8065";
    let url = format!(
        "{}/identity/connect/authorize?client_id=cli&redirect_uri={redirect}&response_type=code&scope=api%20offline_access&state={state}&code_challenge={challenge}&code_challenge_method=S256&domain_hint=sesa",
        base()
    );
    let mut next = url;
    let mut form_done = false;
    let mut hops = 0;
    let code = loop {
        hops += 1;
        if hops > 15 {
            bail!("too many redirects");
        }
        let r = h.get(&next).send().await?;
        let st = r.status();
        if st.is_redirection() {
            let loc = hdr(&r, "location").ok_or(anyhow!("redirect without Location"))?;
            let loc = url::Url::parse(&next)?.join(&loc)?.to_string();
            println!("       hop {hops}: {st} -> {}", loc.split('?').next().unwrap());
            if loc.starts_with(redirect) {
                let u = url::Url::parse(&loc)?;
                let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
                if q.get("state").map(String::as_str) != Some(state) {
                    bail!("state mismatch");
                }
                break q.get("code").cloned().ok_or(anyhow!("no code: {loc}"))?;
            }
            next = loc;
            continue;
        }
        let html = r.text().await?;
        if form_done || !html.contains("kc-form-login") {
            bail!(
                "unexpected response {st} at {next}: {}",
                html.chars().take(200).collect::<String>()
            );
        }
        let re = regex::Regex::new(r#"<form[^>]*id="kc-form-login"[^>]*action="([^"]+)""#)?;
        let re2 = regex::Regex::new(r#"<form[^>]*action="([^"]+)"[^>]*id="kc-form-login""#)?;
        let action = re
            .captures(&html)
            .or_else(|| re2.captures(&html))
            .ok_or(anyhow!("form action not found"))?[1]
            .replace("&amp;", "&");
        println!("       hop {hops}: 200 Keycloak login form");
        let r = h
            .post(&action)
            .form(&[
                ("username", EMAIL.to_string()),
                ("password", env.get("KC_ALICE_PASSWORD").unwrap_or("sesa-test-only-alice".into())),
                ("credentialId", String::new()),
            ])
            .send()
            .await?;
        form_done = true;
        let st = r.status();
        let loc = hdr(&r, "location")
            .ok_or(anyhow!("login POST {st} without redirect (wrong credentials?)"))?;
        println!("       hop {hops}: POST {st} -> {}", loc.split('?').next().unwrap());
        if loc.starts_with(redirect) {
            bail!("unexpected");
        }
        next = loc;
    };
    let mut f = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("code_verifier", verifier),
        ("redirect_uri", redirect.into()),
        ("client_id", "cli".into()),
        ("scope", "api offline_access".into()),
    ];
    f.extend(device_fields(dev));
    token_request(&h, f).await
}

async fn decrypt_all(sdk: &bitwarden_core::Client, s: &Value) -> Result<Vec<(Value, CipherView)>> {
    let mut out = vec![];
    for c in s["ciphers"].as_array().ok_or(anyhow!("keine ciphers"))? {
        let cm: CipherDetailsResponseModel = serde_json::from_value(c.clone())?;
        let v = sdk.vault().ciphers().decrypt(Cipher::try_from(cm)?).await?;
        out.push((c.clone(), v));
    }
    Ok(out)
}

fn print_view(raw: &Value, v: &CipherView) {
    println!(
        "       - {} (type {:?}, org={:?}, per-item-key={}, id={})",
        v.name,
        v.r#type as u8,
        v.organization_id.map(|o| o.to_string()),
        !raw["key"].is_null(),
        v.id.map(|i| i.to_string()).unwrap_or_default()
    );
    if let Some(l) = &v.login {
        println!(
            "         username={:?} password={:?} uris={:?}",
            l.username,
            l.password,
            l.uris.as_ref().map(|u| u.iter().map(|x| x.uri.clone()).collect::<Vec<_>>())
        );
        if let Some(t) = l.totp.as_ref().filter(|t| !t.is_empty()) {
            match generate_totp(t.clone(), None) {
                Ok(c) => {
                    println!("         totp-secret={t} code={} (period {}s)", c.code, c.period)
                }
                Err(e) => println!("         totp error {e}"),
            }
        }
    }
    if let Some(n) = &v.notes {
        println!("         notes={n:?}");
    }
    for f in v.fields.iter().flatten() {
        println!("         field {:?} (type {}) = {:?}", f.name, f.r#type as u8, f.value);
    }
    println!(
        "         passwordHistory={}",
        v.password_history.as_ref().map(|p| p.len()).unwrap_or(0)
    );
}

async fn put_cipher(
    sdk: &bitwarden_core::Client,
    h: &reqwest::Client,
    tok: &str,
    id: &str,
    view: CipherView,
    lkrd: &str,
) -> Result<(u16, Value)> {
    let ctx = sdk.vault().ciphers().encrypt(view).await?;
    let req: CipherRequestModel = ctx.into();
    let mut body = serde_json::to_value(&req)?;
    body["lastKnownRevisionDate"] = json!(lkrd);
    api(h, tok, Method::PUT, &format!("/ciphers/{id}"), Some(&body)).await
}

const GRANT: &str = "grant: 7c1e0000-0000-4000-8000-000000000001\nreason: Migrate the prod DB to Postgres 17\nfields: DB_USER=username, DB_PASS=password\ngranted: 2026-12-10 14:03 +01:00 by andre@laptop-av\nexpires: unlimited\nrenew: 1h\nstatus: active";

#[tokio::main]
async fn main() -> Result<()> {
    let env = Env::load()?;
    let a: Vec<String> = std::env::args().collect();
    if a.iter().any(|x| x == "--multi") {
        return probe_multi(&env).await;
    }
    if arg_instance() == "nosso" {
        let inst = instance(&env, "nosso")?;
        return BASE.scope(inst.url.clone(), probe_nosso(&env, &inst)).await;
    }
    let pw = env.get("VW_ALICE_MASTER_PASSWORD")?;
    let h = http(false)?;
    let dev = "5b3f0000-0000-4000-8000-00000000a002";

    println!("== 3a password login");
    let (tokj, kdf) = login_password(&h, EMAIL, &pw, dev).await?;
    let tok = tokj["access_token"].as_str().unwrap().to_string();
    ok(
        "3a prelogin+token",
        format!(
            "kdf={kdf:?}, token_type={}, scope={}, Key-in-token={}, UserDecryptionOptions={}",
            tokj["token_type"],
            tokj["scope"],
            tokj["Key"].is_string(),
            tokj.get("UserDecryptionOptions")
                .map(|u| mask(&u.to_string()).chars().take(120).collect::<String>())
                .unwrap_or_default()
        ),
    );
    let sdk = sdk_client();
    let s = sync(&h, &tok).await?;
    match unlock(&sdk, &s, EMAIL, &pw, &kdf).await {
        Ok(()) => ok("3a SDK unlock (initialize_user_crypto + org)", "ok"),
        Err(e) => {
            fail("3a unlock", e);
            return Ok(());
        }
    }
    // SDK's own login (bonus)
    {
        let c2 = sdk_client();
        match c2.auth().prelogin(EMAIL.into()).await {
            Ok(k) => ok("3a SDK auth().prelogin", format!("{k:?}")),
            Err(e) => fail("3a SDK prelogin", e),
        }
        // auth().login_password panics without a TokenHandler (Client::new => NoopTokenHandler: "Cannot set tokens"); we log in ourselves.
    }

    println!("== 3b SSO login");
    match sso_login(&env, dev).await {
        Ok(t) => {
            let st = t["access_token"].as_str().unwrap().to_string();
            ok(
                "3b SSO token",
                format!(
                    "Key-in-token={} (master password needed for decryption: {})",
                    t["Key"].is_string(),
                    t["Key"].is_string()
                ),
            );
            let s2 = sync(&h, &st).await?;
            let (_, kdf2) = (0, prelogin(&h, EMAIL).await?);
            let c3 = sdk_client();
            match unlock(&c3, &s2, EMAIL, &pw, &kdf2).await {
                Ok(()) => {
                    let n = decrypt_all(&c3, &s2).await?.len();
                    ok(
                        "3b unlock after SSO with master password",
                        format!(
                            "{n} items decrypted, same profile.id: {}",
                            s2["profile"]["id"] == s["profile"]["id"]
                        ),
                    )
                }
                Err(e) => fail("3b Unlock", e),
            }
        }
        Err(e) => fail("3b SSO", e),
    }

    println!("== 3c API key login");
    let ak = api_ok(
        &h,
        &tok,
        Method::POST,
        "/accounts/api-key",
        Some(&json!({"masterPasswordHash": hash_password(&pw, EMAIL, &kdf)?})),
    )
    .await;
    match ak {
        Ok(a) => {
            let secret = a["apiKey"].as_str().unwrap().to_string();
            let cid = format!("user.{}", s["profile"]["id"].as_str().unwrap());
            let mut f = vec![
                ("grant_type", "client_credentials".to_string()),
                ("client_id", cid),
                ("client_secret", secret),
                ("scope", "api".into()),
            ];
            f.extend(device_fields(dev));
            match token_request(&h, f).await {
                Ok(t) => {
                    let at = t["access_token"].as_str().unwrap();
                    let s3 = sync(&h, at).await?;
                    ok(
                        "3c API-Key token+sync",
                        format!(
                            "Key-in-token={}, refresh_token={}, sync-ciphers={}, profile.key present={}",
                            t["Key"].is_string(),
                            t["refresh_token"].is_string(),
                            s3["ciphers"].as_array().unwrap().len(),
                            s3["profile"]["key"].is_string()
                        ),
                    );
                }
                Err(e) => fail("3c token", e),
            }
        }
        Err(e) => fail("3c fetch api-key", e),
    }

    println!("== 4 Read");
    let items = decrypt_all(&sdk, &s).await?;
    for (raw, v) in &items {
        print_view(raw, v);
    }

    println!("== 6 Websocket (parallel to 5)");
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    {
        let url = format!(
            "ws://{}/notifications/hub?access_token={tok}",
            base().trim_start_matches("http://")
        );
        match tokio_tungstenite::connect_async(url).await {
            Ok((mut ws, _)) => {
                use futures_util::SinkExt;
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}".into(),
                ))
                .await?;
                tokio::spawn(async move {
                    while let Some(Ok(m)) = ws.next().await {
                        let d = m.into_data();
                        let s = String::from_utf8_lossy(&d).into_owned();
                        let _ = tx.send(format!(
                            "{} Bytes, ReceiveMessage={}, hex-prefix={}",
                            d.len(),
                            s.contains("ReceiveMessage"),
                            d.iter().take(6).map(|b| format!("{b:02x}")).collect::<String>()
                        ));
                    }
                });
            }
            Err(e) => fail("6 ws connect", e),
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    println!("== 5 Write (GrantMirror)");
    let (raw, view) = items
        .iter()
        .find(|(_, v)| v.name == "DB prod (test)")
        .ok_or(anyhow!("DB prod missing, run seed first"))?
        .clone();
    let id = view.id.unwrap().to_string();
    let rev0 = raw["revisionDate"].as_str().unwrap().to_string();
    let hist0 = view
        .password_history
        .as_ref()
        .map(|p| p.iter().map(|x| x.password.clone()).collect::<Vec<_>>())
        .unwrap_or_default();
    let fname = format!("agent_testagent_{}", uuid::Uuid::new_v4());
    // remove leftovers (if earlier runs aborted)
    let mut v1 = view.clone();
    v1.fields
        .get_or_insert_with(Vec::new)
        .retain(|f| !f.name.as_deref().unwrap_or("").starts_with("agent_testagent_"));
    v1.fields.get_or_insert_with(Vec::new).push(bitwarden_vault::FieldView {
        name: Some(fname.clone()),
        value: Some(GRANT.into()),
        r#type: FieldType::Text,
        linked_id: None,
    });
    let (st, resp) = put_cipher(&sdk, &h, &tok, &id, v1, &rev0).await?;
    if st != 200 {
        fail("5 PUT append field", format!("{st} {resp}"));
        return Ok(());
    }
    ok("5 PUT /api/ciphers/{id} append field", format!("HTTP {st}"));
    let s = sync(&h, &tok).await?;
    let items = decrypt_all(&sdk, &s).await?;
    let (raw1, v1r) = items.iter().find(|(_, v)| v.name == "DB prod (test)").unwrap();
    let f = v1r.fields.iter().flatten().find(|f| f.name.as_deref() == Some(&fname));
    let hist1 = v1r
        .password_history
        .as_ref()
        .map(|p| p.iter().map(|x| x.password.clone()).collect::<Vec<_>>())
        .unwrap_or_default();
    let rev1 = raw1["revisionDate"].as_str().unwrap().to_string();
    ok(
        "5 field present, type Text, value identical (multiline)",
        format!(
            "{} / type={} / {}",
            f.is_some(),
            f.map(|f| f.r#type as u8).unwrap_or(99),
            f.and_then(|f| f.value.as_deref()) == Some(GRANT)
        ),
    );
    ok(
        "5 password history unchanged",
        format!("{} (before {} entries, after {})", hist0 == hist1, hist0.len(), hist1.len()),
    );
    ok("5 revisionDate changed", format!("{} ({rev0} -> {rev1})", rev0 != rev1));
    ok(
        "5 password/username/per-item key unchanged",
        format!(
            "{}",
            v1r.login.as_ref().unwrap().password == view.login.as_ref().unwrap().password
                && !raw1["key"].is_null()
        ),
    );

    // conflict test: stale lastKnownRevisionDate
    let mut v2 = v1r.clone();
    v2.fields.get_or_insert_with(Vec::new).retain(|f| f.name.as_deref() != Some(&fname));
    let (st, resp) = put_cipher(&sdk, &h, &tok, &id, v2.clone(), &rev0).await?;
    ok(
        "5 conflict: PUT with stale lastKnownRevisionDate",
        format!("HTTP {st} {}", resp.to_string().chars().take(160).collect::<String>()),
    );
    // remove using the current revision
    let (st, _) = put_cipher(&sdk, &h, &tok, &id, v2, &rev1).await?;
    let s = sync(&h, &tok).await?;
    let items = decrypt_all(&sdk, &s).await?;
    let (raw2, v2r) = items.iter().find(|(_, v)| v.name == "DB prod (test)").unwrap();
    ok(
        "5 remove field",
        format!(
            "PUT {st}, field gone={}, rev {} -> {}",
            !v2r.fields.iter().flatten().any(|f| f.name.as_deref() == Some(&fname)),
            rev1,
            raw2["revisionDate"]
        ),
    );

    // websocket result
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let mut n = 0;
    while let Ok(m) = rx.try_recv() {
        n += 1;
        println!("       ws frame: {m}");
    }
    if n > 0 {
        ok("6 Websocket", format!("{n} frames received"));
    } else {
        fail("6 Websocket", "no frames");
    }
    Ok(())
}

fn keys(v: &Value) -> String {
    v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>().join(",")).unwrap_or_default()
}

fn find_item<'a>(items: &'a [(Value, CipherView)], name: &str) -> Result<&'a (Value, CipherView)> {
    items
        .iter()
        .find(|(_, v)| v.name == name)
        .ok_or(anyhow!("item {name:?} missing, run seed --instance nosso first"))
}

fn hist_len(v: &CipherView) -> usize {
    v.password_history.as_ref().map(|p| p.len()).unwrap_or(0)
}

/// Instance without SSO: password login, TOTP 2FA, remember token, SDK unlock, password history.
async fn probe_nosso(env: &Env, inst: &Inst) -> Result<()> {
    let (email, pw) = (inst.email.as_str(), inst.pw.as_str());
    let secret = env.get("VW_BOB_TOTP_SECRET")?;
    let h = http(false)?;
    let dev = "5b3f0000-0000-4000-8000-00000000b002";

    println!("== 4a password login without 2FA code ({})", inst.url);
    let (st, v, _) = login_password_raw(&h, email, pw, dev, vec![]).await?;
    ok("4a HTTP status", st);
    ok("4a body keys", keys(&v));
    ok(
        "4a TwoFactorProviders / TwoFactorProviders2 / MasterPasswordPolicy",
        format!(
            "{} / {} / {}",
            v["TwoFactorProviders"], v["TwoFactorProviders2"], v["MasterPasswordPolicy"]
        ),
    );
    ok(
        "4a error / error_description / message",
        format!("{} / {} / {}", v["error"], v["error_description"], v["message"]),
    );
    ok("4a access_token absent", v.get("access_token").is_none());

    println!("== 4b password login with TOTP + remember");
    let (st, v, kdf) = login_totp(&h, email, pw, dev, &secret, true).await?;
    if st != 200 {
        fail("4b", format!("{st} {v}"));
        return Ok(());
    }
    ok("4b HTTP", st);
    ok("4b TwoFactorToken (remember token) returned", v["TwoFactorToken"].is_string());
    let tok = v["access_token"].as_str().unwrap().to_string();
    ok("4b token keys", keys(&v));
    if let Some(rt) = v["TwoFactorToken"].as_str() {
        let x =
            vec![("two_factor_provider", "5".to_string()), ("two_factor_token", rt.to_string())];
        let (st2, v2, _) = login_password_raw(&h, email, pw, dev, x).await?;
        ok(
            "4b login with remember token (provider 5, same device id)",
            format!(
                "HTTP {st2}, access_token={}, new TwoFactorToken={}",
                v2["access_token"].is_string(),
                v2["TwoFactorToken"].is_string()
            ),
        );
        let x =
            vec![("two_factor_provider", "5".to_string()), ("two_factor_token", rt.to_string())];
        let (st3, v3, _) =
            login_password_raw(&h, email, pw, "5b3f0000-0000-4000-8000-00000000b0ff", x).await?;
        ok(
            "4b remember token with a DIFFERENT device id",
            format!("HTTP {st3}, access_token={}", v3["access_token"].is_string()),
        );
    }

    println!("== 4c SDK unlock + read");
    let sdk = sdk_client();
    let s = sync(&h, &tok).await?;
    unlock(&sdk, &s, email, pw, &kdf).await?;
    ok("4c SDK unlock", "ok");
    let items = decrypt_all(&sdk, &s).await?;
    let (raw, view) = find_item(&items, "Service API (test)")?.clone();
    print_view(&raw, &view);

    println!("== 4d password history (encrypt() + PUT path, no client history logic)");
    let id = view.id.unwrap().to_string();
    let h0 = hist_len(&view);
    let mut rev = raw["revisionDate"].as_str().unwrap().to_string();
    // (1) change Hidden field `token`
    let mut v1 = view.clone();
    for f in v1.fields.iter_mut().flatten().filter(|f| f.name.as_deref() == Some("token")) {
        f.value = Some(format!("hidden-dummy-token-{}", uuid::Uuid::new_v4()));
    }
    let (st, _) = put_cipher(&sdk, &h, &tok, &id, v1, &rev).await?;
    let items = decrypt_all(&sdk, &sync(&h, &tok).await?).await?;
    let (r1, c1) = find_item(&items, "Service API (test)")?.clone();
    rev = r1["revisionDate"].as_str().unwrap().to_string();
    ok(
        "4d (1) Hidden field value changed via PUT",
        format!("HTTP {st}, passwordHistory {h0} -> {}", hist_len(&c1)),
    );
    // (2) add Text field agent_*
    let fname = format!("agent_testagent_{}", uuid::Uuid::new_v4());
    let mut v2 = c1.clone();
    v2.fields.get_or_insert_with(Vec::new).push(bitwarden_vault::FieldView {
        name: Some(fname.clone()),
        value: Some(GRANT.into()),
        r#type: FieldType::Text,
        linked_id: None,
    });
    let (st, _) = put_cipher(&sdk, &h, &tok, &id, v2, &rev).await?;
    let items = decrypt_all(&sdk, &sync(&h, &tok).await?).await?;
    let (r2, c2) = find_item(&items, "Service API (test)")?.clone();
    rev = r2["revisionDate"].as_str().unwrap().to_string();
    ok(
        "4d (2) Text field agent_* added via PUT",
        format!("HTTP {st}, passwordHistory {} -> {}", hist_len(&c1), hist_len(&c2)),
    );
    // (3) change the Text field value (renewal)
    let mut v3 = c2.clone();
    for f in v3.fields.iter_mut().flatten().filter(|f| f.name.as_deref() == Some(&fname)) {
        f.value = Some(GRANT.replace("active", "renewed"));
    }
    let (st, _) = put_cipher(&sdk, &h, &tok, &id, v3, &rev).await?;
    let items = decrypt_all(&sdk, &sync(&h, &tok).await?).await?;
    let (r3, c3) = find_item(&items, "Service API (test)")?.clone();
    rev = r3["revisionDate"].as_str().unwrap().to_string();
    ok(
        "4d (3) Text field value changed",
        format!("HTTP {st}, passwordHistory {} -> {}", hist_len(&c2), hist_len(&c3)),
    );
    // (4) the SDK's high-level edit() path (client logic) needs a repository -> not usable with the bare Client
    // cleanup: remove the Text field
    let mut v4 = c3.clone();
    v4.fields.get_or_insert_with(Vec::new).retain(|f| f.name.as_deref() != Some(&fname));
    let (st, _) = put_cipher(&sdk, &h, &tok, &id, v4, &rev).await?;
    ok("4d cleanup: agent_* field removed", format!("HTTP {st}"));
    Ok(())
}

/// Two independent SDK clients in one process: alice@sso (18080) + bob@nosso (18082).
async fn probe_multi(env: &Env) -> Result<()> {
    println!("== 4e multi-instance");
    let mut clients = vec![];
    for (name, item) in [("sso", "DB prod (test)"), ("nosso", "Service API (test)")] {
        let inst = instance(env, name)?;
        let url = inst.url.clone();
        let c = BASE
            .scope(url.clone(), async {
                let h = http(false)?;
                let dev = "5b3f0000-0000-4000-8000-00000000c001";
                let (st, v, kdf) = if name == "nosso" {
                    login_totp(
                        &h,
                        &inst.email,
                        &inst.pw,
                        dev,
                        &env.get("VW_BOB_TOTP_SECRET")?,
                        false,
                    )
                    .await?
                } else {
                    login_password_raw(&h, &inst.email, &inst.pw, dev, vec![]).await?
                };
                if st != 200 {
                    bail!("{name} login {st}: {}", mask(&v.to_string()));
                }
                let tok = v["access_token"].as_str().unwrap().to_string();
                let sdk = sdk_client();
                let s = sync(&h, &tok).await?;
                unlock(&sdk, &s, &inst.email, &inst.pw, &kdf).await?;
                Ok::<_, anyhow::Error>((h, tok, sdk, s, kdf))
            })
            .await?;
        clients.push((name, url, item, inst, c));
    }
    for (name, url, item, inst, (h, tok, sdk, s0, _kdf)) in &clients {
        // second sync inside the own scope proves the base URL stays per instance
        let s = BASE.scope(url.clone(), sync(h, tok)).await?;
        let items = decrypt_all(sdk, &s).await?;
        let (raw, v) = find_item(&items, item)?;
        ok(
            &format!("4e {name} ({url}) {}", inst.email),
            format!("profile.email={}, {} items", s0["profile"]["email"], items.len()),
        );
        print_view(raw, v);
    }
    let ids: Vec<_> = clients.iter().map(|c| c.4.3["profile"]["id"].to_string()).collect();
    ok("4e distinct profiles / independent SDK clients", ids[0] != ids[1]);
    Ok(())
}
