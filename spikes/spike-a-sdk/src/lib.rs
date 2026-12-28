//! Spike A: shared helpers (HTTP against Vaultwarden, SDK crypto).
//! Dummy credentials from .testenv/.env only.
use anyhow::{Context, Result, anyhow, bail};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bitwarden_core::key_management::{
    MasterPasswordUnlockData,
    account_cryptographic_state::WrappedAccountCryptographicState,
    crypto::{InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest},
};
use bitwarden_core::{Client, ClientSettings, DeviceType};
use bitwarden_crypto::{EncString, HashPurpose, Kdf, MasterKey};
use serde_json::{Value, json};
use std::{collections::HashMap, str::FromStr};

pub const CLIENT_VERSION: &str = "2026.6.0";

pub struct Env(pub HashMap<String, String>);
impl Env {
    pub fn load() -> Result<Self> {
        let path = std::env::var("SESA_ENV_FILE").unwrap_or_else(|_| "/data/.env".into());
        let txt = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
        let mut m = HashMap::new();
        for l in txt.lines() {
            if l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                m.insert(k.trim().into(), v.trim().into());
            }
        }
        Ok(Env(m))
    }
    pub fn get(&self, k: &str) -> Result<String> {
        self.0.get(k).cloned().ok_or_else(|| anyhow!("{k} missing in .env"))
    }
}

tokio::task_local! {
    /// Per-task Vaultwarden base URL (multi-instance: each instance runs in its own `BASE.scope`).
    pub static BASE: String;
}

/// Base URL: task-local override, else `SESA_VW_URL`, else the SSO instance on port 18080.
pub fn base() -> String {
    BASE.try_with(|b| b.clone()).unwrap_or_else(|_| {
        std::env::var("SESA_VW_URL").unwrap_or_else(|_| "http://localhost:18080".into())
    })
}

/// A test instance: `sso` (alice, port 18080) or `nosso` (bob, port 18082, TOTP 2FA).
pub struct Inst {
    pub name: &'static str,
    pub url: String,
    pub email: String,
    pub pw: String,
}

pub fn instance(env: &Env, name: &str) -> Result<Inst> {
    match name {
        "sso" => Ok(Inst {
            name: "sso",
            url: std::env::var("SESA_VW_URL").unwrap_or_else(|_| "http://localhost:18080".into()),
            email: "alice@sesa.test".into(),
            pw: env.get("VW_ALICE_MASTER_PASSWORD")?,
        }),
        "nosso" => Ok(Inst {
            name: "nosso",
            url: env.0.get("VW2_URL").cloned().unwrap_or_else(|| "http://localhost:18082".into()),
            email: env.0.get("VW_BOB_EMAIL").cloned().unwrap_or_else(|| "bob@sesa.test".into()),
            pw: env.get("VW_BOB_MASTER_PASSWORD")?,
        }),
        o => bail!("unknown instance {o:?} (sso|nosso)"),
    }
}

/// Value of `--instance <name>` (default `sso`).
pub fn arg_instance() -> String {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == "--instance")
        .and_then(|i| a.get(i + 1).cloned())
        .unwrap_or_else(|| "sso".into())
}

/// Sets `KEY=value` in the env file (replaces an existing line or appends).
pub fn set_env_value(key: &str, value: &str) -> Result<()> {
    let path = std::env::var("SESA_ENV_FILE").unwrap_or_else(|_| "/data/.env".into());
    let txt = std::fs::read_to_string(&path)?;
    let mut found = false;
    let mut out: Vec<String> = txt
        .lines()
        .map(|l| {
            if l.starts_with(&format!("{key}=")) {
                found = true;
                format!("{key}={value}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        out.push(format!("{key}={value}"));
    }
    std::fs::write(&path, out.join("\n") + "\n")?;
    Ok(())
}

/// `reqwest` is built without a provider and panics when none is installed.
#[expect(deprecated, reason = "the main workspace uses the ring provider as well")]
fn install_tls_provider() {
    // Fails only when a provider is already installed, which is just as good.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn http(cookies: bool) -> Result<reqwest::Client> {
    install_tls_provider();
    let mut h = reqwest::header::HeaderMap::new();
    h.insert("Bitwarden-Client-Name", "cli".parse()?);
    h.insert("Bitwarden-Client-Version", CLIENT_VERSION.parse()?);
    h.insert("Device-Type", "25".parse()?);
    Ok(reqwest::Client::builder()
        .default_headers(h)
        .cookie_store(cookies)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("sesa-spike-a")
        .build()?)
}

pub fn kdf_from(v: &Value) -> Result<Kdf> {
    let t = v["kdf"].as_i64().or(v["Kdf"].as_i64()).unwrap_or(0);
    let it = v["kdfIterations"].as_u64().or(v["KdfIterations"].as_u64()).unwrap_or(600000) as u32;
    let nz = |x: u32| std::num::NonZeroU32::new(x).unwrap();
    Ok(if t == 0 {
        Kdf::PBKDF2 { iterations: nz(it) }
    } else {
        Kdf::Argon2id {
            iterations: nz(it),
            memory: nz(v["kdfMemory"].as_u64().or(v["KdfMemory"].as_u64()).unwrap_or(64) as u32),
            parallelism: nz(v["kdfParallelism"]
                .as_u64()
                .or(v["KdfParallelism"].as_u64())
                .unwrap_or(4) as u32),
        }
    })
}

pub fn kdf_json(k: &Kdf) -> Value {
    match k {
        Kdf::PBKDF2 { iterations } => json!({"kdfType":0,"iterations":iterations.get()}),
        Kdf::Argon2id { iterations, memory, parallelism } => {
            json!({"kdfType":1,"iterations":iterations.get(),"memory":memory.get(),"parallelism":parallelism.get()})
        }
    }
}

pub async fn prelogin(h: &reqwest::Client, email: &str) -> Result<Kdf> {
    let r: Value = h
        .post(format!("{}/identity/accounts/prelogin", base()))
        .json(&json!({"email": email}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    kdf_from(&r)
}

pub fn hash_password(pw: &str, email: &str, kdf: &Kdf) -> Result<String> {
    let mk = MasterKey::derive(pw, &email.trim().to_lowercase(), kdf)?;
    Ok(mk.derive_master_key_hash(pw.as_bytes(), HashPurpose::ServerAuthorization).to_string())
}

pub fn device_fields(id: &str) -> Vec<(&'static str, String)> {
    vec![
        ("device_identifier", id.to_string()),
        ("device_name", "sesa-spike-a".into()),
        ("device_type", "25".into()),
    ]
}

pub fn pkce() -> (String, String) {
    use rand::Rng;
    use sha2::{Digest, Sha256};
    let mut b = [0u8; 48];
    rand::rng().fill_bytes(&mut b);
    let verifier = URL_SAFE_NO_PAD.encode(b);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Token request without status check (e.g. to inspect the 2FA-required response).
pub async fn token_request_raw(
    h: &reqwest::Client,
    form: Vec<(&str, String)>,
) -> Result<(u16, Value)> {
    let r = h.post(format!("{}/identity/connect/token", base())).form(&form).send().await?;
    let st = r.status().as_u16();
    Ok((st, r.json().await.unwrap_or(Value::Null)))
}

pub async fn token_request(h: &reqwest::Client, form: Vec<(&str, String)>) -> Result<Value> {
    let (st, v) = token_request_raw(h, form).await?;
    if !(200..300).contains(&st) {
        bail!("token {st}: {}", mask(&v.to_string()));
    }
    Ok(v)
}

pub fn mask(s: &str) -> String {
    // never print tokens/keys
    let re = regex::Regex::new(
        r#"("(?:access_token|refresh_token|Key|PrivateKey|TwoFactorToken)"\s*:\s*")[^"]{8,}"#,
    )
    .unwrap();
    re.replace_all(s, "${1}***").into_owned()
}

pub async fn login_password(
    h: &reqwest::Client,
    email: &str,
    pw: &str,
    dev: &str,
) -> Result<(Value, Kdf)> {
    let (st, v, kdf) = login_password_raw(h, email, pw, dev, vec![]).await?;
    if !(200..300).contains(&st) {
        bail!("token {st}: {}", mask(&v.to_string()));
    }
    Ok((v, kdf))
}

/// Password login with optional extra form fields (`two_factor_*`); returns status + body unchecked.
pub async fn login_password_raw(
    h: &reqwest::Client,
    email: &str,
    pw: &str,
    dev: &str,
    extra: Vec<(&'static str, String)>,
) -> Result<(u16, Value, Kdf)> {
    let kdf = prelogin(h, email).await?;
    let hash = hash_password(pw, email, &kdf)?;
    let mut f = vec![
        ("grant_type", "password".to_string()),
        ("username", email.to_string()),
        ("password", hash),
        ("scope", "api offline_access".into()),
        ("client_id", "cli".into()),
    ];
    f.extend(device_fields(dev));
    f.extend(extra);
    let (st, v) = token_request_raw(h, f).await?;
    Ok((st, v, kdf))
}

/// Authenticated API call.
pub async fn api(
    h: &reqwest::Client,
    tok: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let mut rb = h.request(method, format!("{}/api{}", base(), path)).bearer_auth(tok);
    if let Some(b) = body {
        rb = rb.json(b);
    }
    let r = rb.send().await?;
    let st = r.status().as_u16();
    let txt = r.text().await?;
    Ok((st, serde_json::from_str(&txt).unwrap_or(Value::String(txt))))
}

pub async fn api_ok(
    h: &reqwest::Client,
    tok: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value> {
    let (st, v) = api(h, tok, method, path, body).await?;
    if !(200..300).contains(&st) {
        bail!("API {path} -> {st}: {v}");
    }
    Ok(v)
}

pub async fn sync(h: &reqwest::Client, tok: &str) -> Result<Value> {
    api_ok(h, tok, reqwest::Method::GET, "/sync?excludeDomains=true", None).await
}

pub fn sdk_client() -> Client {
    Client::new(Some(ClientSettings {
        identity_url: format!("{}/identity", base()),
        api_url: format!("{}/api", base()),
        user_agent: "sesa-spike-a".into(),
        device_type: DeviceType::LinuxCLI,
        device_identifier: None,
        bitwarden_client_version: Some(CLIENT_VERSION.into()),
        bitwarden_package_type: None,
        ..Default::default()
    }))
}

/// Unlocks the SDK client (user key + org keys) from the sync response and master password.
pub async fn unlock(client: &Client, sync: &Value, email: &str, pw: &str, kdf: &Kdf) -> Result<()> {
    let p = &sync["profile"];
    let user_id: bitwarden_core::UserId = serde_json::from_value(p["id"].clone())?;
    let req = InitUserCryptoRequest {
        user_id: Some(user_id),
        kdf_params: kdf.clone(),
        email: email.to_string(),
        account_cryptographic_state: WrappedAccountCryptographicState::V1 {
            private_key: EncString::from_str(
                p["privateKey"].as_str().ok_or(anyhow!("no privateKey"))?,
            )?,
        },
        method: InitUserCryptoMethod::MasterPasswordUnlock {
            password: pw.to_string(),
            master_password_unlock: MasterPasswordUnlockData {
                kdf: kdf.clone(),
                master_key_wrapped_user_key: EncString::from_str(
                    p["key"].as_str().ok_or(anyhow!("no key"))?,
                )?,
                salt: email.trim().to_lowercase(),
                contained_key_id: None,
            },
        },
        upgrade_token: None,
    };
    client.crypto().initialize_user_crypto(req).await?;
    let mut keys = serde_json::Map::new();
    for o in p["organizations"].as_array().into_iter().flatten() {
        if let (Some(id), Some(k)) = (o["id"].as_str(), o["key"].as_str()) {
            keys.insert(id.into(), k.into());
        }
    }
    if !keys.is_empty() {
        let organization_keys = serde_json::from_value(Value::Object(keys))?;
        client.crypto().initialize_org_crypto(InitOrgCryptoRequest { organization_keys }).await?;
    }
    Ok(())
}

/// Password login with TOTP (`two_factor_provider=0`). Vaultwarden rejects a code of an already used
/// 30 s step (replay protection), so on "Invalid TOTP" we wait for the next step and retry once.
pub async fn login_totp(
    h: &reqwest::Client,
    email: &str,
    pw: &str,
    dev: &str,
    secret: &str,
    remember: bool,
) -> Result<(u16, Value, Kdf)> {
    for attempt in 0..2 {
        let mut x = vec![
            ("two_factor_provider", "0".to_string()),
            ("two_factor_token", totp_code(secret)?),
        ];
        if remember {
            x.push(("two_factor_remember", "1".into()));
        }
        let r = login_password_raw(h, email, pw, dev, x).await?;
        if r.0 == 400 && r.1.to_string().contains("Invalid TOTP") && attempt == 0 {
            println!("       (TOTP step already used, waiting 31 s for the next step)");
            tokio::time::sleep(std::time::Duration::from_secs(31)).await;
            continue;
        }
        return Ok(r);
    }
    unreachable!()
}

/// Current TOTP code for a base32 secret (SDK implementation).
pub fn totp_code(secret: &str) -> Result<String> {
    Ok(bitwarden_vault::generate_totp(secret.to_string(), None)?.code)
}

pub fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
