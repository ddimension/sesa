//! OIDC workload identity (H2, ADR 0029): validation of a JWT against the configured issuers
//! (signature with the issuer's JWKS, then the claim rules of `sesa_core::oidc`), the replay
//! cache, and the mapping of a validated token to a workload agent.
//!
//! The only network access is an outbound HTTPS GET of the discovery document and the key set
//! (timeouts, size limit, no redirects, bounded refetching); there is no listener. A token is
//! never logged or stored: audit entries and logs carry issuer, identity and the reason of a
//! rejection only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use serde_json::Value;
use sesa_core::ids::AgentId;
use sesa_core::model::{Agent, AgentAuthKind, AuditKind, CallerContext};
use sesa_core::oidc::{
    OidcCaller, OidcError, OidcIssuerConfig, check_claims, parse_header, parse_payload, split_jwt,
    unverified_issuer,
};
use sesa_ipc::proto::{ErrorCode, OidcIssuerInfo, OidcTestInfo, Response, WorkloadInfo};

use crate::Inner;
use crate::broker::Outcome;

/// How long a fetched key set is used before it is fetched again.
const JWKS_TTL_SECS: i64 = 600;
/// Shortest time between two fetches of one issuer (an unknown `kid` cannot be used to make the
/// daemon hammer the issuer).
const JWKS_COOLDOWN_SECS: i64 = 30;
/// A key set that cannot be refreshed is still used for this long.
const JWKS_STALE_SECS: i64 = 24 * 3600;
/// Largest key set or discovery document.
const MAX_DOC_BYTES: usize = 1 << 20;
/// Most keys kept per issuer.
const MAX_KEYS: usize = 32;
/// Most entries of the replay cache.
const MAX_JTI: usize = 10_000;
/// Smallest accepted RSA modulus in bytes (2048 bits).
const MIN_RSA_BYTES: usize = 256;

/// One key of a JWKS (only the members sesa uses).
#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    /// Key type.
    kty: String,
    /// Key id.
    #[serde(default)]
    kid: Option<String>,
    /// Algorithm.
    #[serde(default)]
    alg: Option<String>,
    /// Intended use (`use`).
    #[serde(default, rename = "use")]
    use_: Option<String>,
    /// RSA modulus, base64url.
    #[serde(default)]
    n: Option<String>,
    /// RSA exponent, base64url.
    #[serde(default)]
    e: Option<String>,
    /// EC curve.
    #[serde(default)]
    crv: Option<String>,
    /// EC x coordinate.
    #[serde(default)]
    x: Option<String>,
    /// EC y coordinate.
    #[serde(default)]
    y: Option<String>,
}

/// Cached key set of an issuer.
struct JwksSet {
    /// Usable keys.
    keys: Vec<Jwk>,
    /// Last successful fetch.
    fetched_at: DateTime<Utc>,
    /// Last fetch attempt, for the cooldown.
    last_attempt: DateTime<Utc>,
}

/// OIDC state of the daemon: key sets and the replay cache. Nothing here is persisted.
#[derive(Default)]
pub struct OidcState {
    /// Key sets by issuer name.
    jwks: tokio::sync::Mutex<HashMap<String, JwksSet>>,
    /// Seen `jti` values with their expiry.
    jti: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl std::fmt::Debug for OidcState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcState").finish_non_exhaustive()
    }
}

/// Supported signature algorithms; no HMAC or `none`.
fn algorithm(alg: &str) -> Option<Algorithm> {
    Some(match alg {
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "ES256" => Algorithm::ES256,
        "ES384" => Algorithm::ES384,
        "PS256" => Algorithm::PS256,
        "PS384" => Algorithm::PS384,
        "PS512" => Algorithm::PS512,
        _ => None?,
    })
}

/// RSA signature families.
fn is_rsa_alg(alg: &str) -> bool {
    alg.starts_with("RS") || alg.starts_with("PS")
}

/// Decoded length of a base64url value.
fn b64url_len(s: &str) -> Option<usize> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
        .map(|b| b.len())
}

/// The key of `keys` that may verify a token with this header, as a verification key.
fn select_key(keys: &[Jwk], kid: Option<&str>, alg: &str) -> Option<DecodingKey> {
    let rsa = is_rsa_alg(alg);
    let want_crv = match alg {
        "ES256" => "P-256",
        "ES384" => "P-384",
        _ => "",
    };
    let fits = |k: &&Jwk| {
        k.use_.as_deref().is_none_or(|u| u == "sig")
            && k.alg.as_deref().is_none_or(|a| a == alg)
            && if rsa {
                k.kty == "RSA"
            } else {
                k.kty == "EC" && k.crv.as_deref() == Some(want_crv)
            }
    };
    let cands: Vec<&Jwk> = keys.iter().filter(fits).collect();
    let key = match kid {
        Some(id) => cands.into_iter().find(|k| k.kid.as_deref() == Some(id))?,
        // Without a `kid` only an unambiguous key set works.
        None if cands.len() == 1 => cands[0],
        None => return None,
    };
    if rsa {
        let (n, e) = (key.n.as_deref()?, key.e.as_deref()?);
        if b64url_len(n)? < MIN_RSA_BYTES {
            return None;
        }
        DecodingKey::from_rsa_components(n, e).ok()
    } else {
        DecodingKey::from_ec_components(key.x.as_deref()?, key.y.as_deref()?).ok()
    }
}

/// Whether the URL points to this machine.
fn is_loopback_url(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|u| match u.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        None => false,
    })
}

/// GETs a JSON document: timeouts, no redirects, size limit.
async fn fetch_json(url: &str) -> Result<Value, OidcError> {
    let jerr = |m: &str| OidcError::Jwks(m.to_owned());
    let tls =
        sesa_core::tls::http_client_config().map_err(|_| jerr("cannot build the HTTP client"))?;
    let mut b = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(StdDuration::from_secs(5))
        .timeout(StdDuration::from_secs(10))
        .user_agent("sesa-oidc");
    if is_loopback_url(url) {
        b = b.no_proxy();
    }
    let client = b.build().map_err(|_| jerr("cannot build the HTTP client"))?;
    let mut resp = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|_| jerr("the issuer's key service is not reachable"))?;
    if !resp.status().is_success() {
        return Err(OidcError::Jwks(format!(
            "the key service answered HTTP {}",
            resp.status().as_u16()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) =
        resp.chunk().await.map_err(|_| jerr("the key service answer was cut off"))?
    {
        if body.len() + chunk.len() > MAX_DOC_BYTES {
            return Err(jerr("the key service answer is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| jerr("the key service answer is not JSON"))
}

/// Fetches and parses the key set of an issuer (discovery unless `jwks_url` is set).
async fn fetch_jwks(cfg: &OidcIssuerConfig) -> Result<Vec<Jwk>, OidcError> {
    let url = if let Some(u) = &cfg.jwks_url {
        u.clone()
    } else {
        let disc = format!("{}/.well-known/openid-configuration", cfg.issuer.trim_end_matches('/'));
        let doc = fetch_json(&disc).await?;
        if doc.get("issuer").and_then(Value::as_str) != Some(cfg.issuer.as_str()) {
            return Err(OidcError::Jwks("the discovery document names another issuer".into()));
        }
        let u = doc
            .get("jwks_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| OidcError::Jwks("the discovery document has no jwks_uri".into()))?;
        sesa_core::oidc::check_url(u).map_err(|m| OidcError::Jwks(format!("jwks_uri: {m}")))?;
        u.to_owned()
    };
    let doc = fetch_json(&url).await?;
    let list = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| OidcError::Jwks("the key set has no `keys`".into()))?;
    // Unusable entries (other key types, malformed members) are skipped, not fatal.
    let keys: Vec<Jwk> = list
        .iter()
        .filter_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
        .take(MAX_KEYS)
        .collect();
    if keys.is_empty() {
        return Err(OidcError::Jwks("the key set holds no usable key".into()));
    }
    Ok(keys)
}

impl OidcState {
    /// The key for `kid`/`alg`: from the cache, fetching when it is missing, older than the TTL
    /// or does not know the `kid` (at most once per cooldown).
    async fn key_for(
        &self,
        cfg: &OidcIssuerConfig,
        kid: Option<&str>,
        alg: &str,
        now: DateTime<Utc>,
    ) -> Result<DecodingKey, OidcError> {
        let mut sets = self.jwks.lock().await;
        let age = |s: &JwksSet| (now - s.fetched_at).num_seconds();
        if let Some(set) = sets.get(&cfg.name)
            && age(set) < JWKS_TTL_SECS
            && let Some(k) = select_key(&set.keys, kid, alg)
        {
            return Ok(k);
        }
        // Fetch when there is nothing, the set is stale, or an unknown kid asks for news.
        let may_fetch = sets
            .get(&cfg.name)
            .is_none_or(|s| (now - s.last_attempt).num_seconds() >= JWKS_COOLDOWN_SECS);
        if may_fetch {
            let prev = sets.remove(&cfg.name);
            match fetch_jwks(cfg).await {
                Ok(keys) => {
                    let set = JwksSet { keys, fetched_at: now, last_attempt: now };
                    let key = select_key(&set.keys, kid, alg);
                    sets.insert(cfg.name.clone(), set);
                    return key.ok_or(OidcError::Signature);
                }
                Err(e) => {
                    // A set that cannot be refreshed keeps serving for a while.
                    if let Some(mut p) = prev {
                        p.last_attempt = now;
                        let usable = age(&p) < JWKS_STALE_SECS;
                        let key = usable.then(|| select_key(&p.keys, kid, alg)).flatten();
                        sets.insert(cfg.name.clone(), p);
                        return key.ok_or(e);
                    }
                    sets.insert(
                        cfg.name.clone(),
                        JwksSet {
                            keys: Vec::new(),
                            fetched_at: now - Duration::seconds(JWKS_TTL_SECS + 1),
                            last_attempt: now,
                        },
                    );
                    return Err(e);
                }
            }
        }
        // Within the cooldown: the cached set is all there is.
        sets.get(&cfg.name).and_then(|s| select_key(&s.keys, kid, alg)).ok_or(OidcError::Signature)
    }

    /// Remembers `jti` until `until`; false if it was already seen.
    fn remember(
        &self,
        issuer: &str,
        jti: &str,
        now: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool, OidcError> {
        use sha2::{Digest, Sha256};
        let key = hex(&Sha256::digest(format!("{issuer}\0{jti}")));
        let mut m = self.jti.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() >= MAX_JTI {
            m.retain(|_, u| *u > now);
            if m.len() >= MAX_JTI {
                return Err(OidcError::Jwks("the replay cache is full".into()));
            }
        }
        if m.get(&key).is_some_and(|u| *u > now) {
            return Ok(false);
        }
        m.insert(key, until);
        Ok(true)
    }
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

impl Inner {
    /// Validates a token: signature against the issuer's keys, then the claims. `issuer_name`
    /// selects the issuer (Vault API role); without it the (unverified) `iss` claim does.
    /// `consume` marks the `jti` as used where the issuer asks for replay protection.
    pub(crate) async fn oidc_validate(
        &self,
        jwt: &str,
        issuer_name: Option<&str>,
        consume: bool,
    ) -> Result<OidcCaller, OidcError> {
        let parts = split_jwt(jwt)?;
        let header = parse_header(parts.header_b64)?;
        let cfg = self.cfg();
        let issuer = match issuer_name {
            Some(n) => cfg.oidc.issuer(n),
            None => {
                unverified_issuer(parts.payload_b64).and_then(|iss| cfg.oidc.issuer_by_url(&iss))
            }
        }
        .ok_or(OidcError::UnknownIssuer)?;
        if !issuer.allows_alg(&header.alg) {
            return Err(OidcError::Alg(header.alg));
        }
        let alg = algorithm(&header.alg).ok_or_else(|| OidcError::Alg(header.alg.clone()))?;
        let now = self.clock.now();
        let key = self.oidc.key_for(issuer, header.kid.as_deref(), &header.alg, now).await?;
        let valid = jsonwebtoken::crypto::verify(
            parts.signature_b64,
            parts.signing_input.as_bytes(),
            &key,
            alg,
        )
        .unwrap_or(false);
        if !valid {
            return Err(OidcError::Signature);
        }
        let payload = parse_payload(parts.payload_b64)?;
        let checked = check_claims(issuer, &payload, now)?;
        if consume
            && issuer.jti_replay
            && let Some(jti) = &checked.jti
        {
            let until = checked.caller.exp
                + Duration::seconds(i64::try_from(issuer.clock_skew_secs).unwrap_or(60));
            if !self.oidc.remember(&issuer.name, jti, now, until)? {
                return Err(OidcError::Replay);
            }
        }
        Ok(checked.caller)
    }

    /// Audit entry of a token presented to the daemon.
    pub(crate) fn oidc_audit(
        &self,
        outcome: &str,
        who: Option<&OidcCaller>,
        why: Option<&OidcError>,
        caller: &CallerContext,
    ) {
        let mut ev = self.ev(AuditKind::OidcLogin);
        ev.caller = Some(caller.summary());
        ev.detail = Some(match (who, why) {
            (Some(w), _) => {
                format!("outcome={outcome} issuer={} identity={}", w.issuer, w.identity)
            }
            (None, Some(e)) => format!("outcome={outcome} reason={e}"),
            (None, None) => format!("outcome={outcome}"),
        });
        self.audit.record(ev);
    }

    /// The workload agent of a validated identity (created after an approval the first time).
    ///
    /// A second job of the same identity that arrives while the approval is open waits for the
    /// same decision. The pairing request shows issuer, claims, gateway host and process chain;
    /// no secret exists for the agent.
    pub(crate) async fn oidc_agent(
        self: &Arc<Self>,
        who: &OidcCaller,
        caller: &CallerContext,
    ) -> Result<AgentId, (ErrorCode, String)> {
        let find = |inner: &Self| {
            inner.store.agents().ok().and_then(|v| {
                v.into_iter().find(|a| {
                    a.relay.is_none()
                        && matches!(&a.auth, AgentAuthKind::Oidc { issuer, identity }
                            if *issuer == who.issuer && *identity == who.identity)
                })
            })
        };
        if let Some(a) = find(self) {
            return Ok(a.id);
        }
        let mut caller = caller.clone();
        caller.oidc = Some(who.clone());
        let id = if let Some(id) = self.broker.pending_workload(&who.issuer, &who.identity) {
            id
        } else {
            if self.broker.pending_pairings() >= crate::handler::MAX_PENDING_PAIRINGS {
                return Err((ErrorCode::RateLimited, "too many pending pairing requests".into()));
            }
            {
                // One new identity per interval and uid, like `pair_start`.
                let mut lim =
                    self.pair_limiter.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let min = self.opts.pairing_min_interval;
                if lim.get(&caller.uid).is_some_and(|t| t.elapsed() < min) {
                    return Err((
                        ErrorCode::RateLimited,
                        "pairing requests are rate limited".into(),
                    ));
                }
                lim.insert(caller.uid, std::time::Instant::now());
            }
            let (id, _code) = self.submit_pairing(
                who.agent_name(),
                None,
                None,
                Some("ci".to_owned()),
                (Vec::new(), Vec::new()),
                None,
                Some(WorkloadInfo { issuer: who.issuer.clone(), identity: who.identity.clone() }),
                caller.clone(),
            );
            id
        };
        let Some(rx) = self.broker.subscribe(id, None) else {
            return Err((ErrorCode::NotFound, "pairing request vanished".into()));
        };
        match crate::broker::wait_outcome(rx).await {
            Outcome::Approved { agent_id: Some(agent_id), .. } => Ok(agent_id),
            Outcome::TimedOut => {
                Err((ErrorCode::Unauthorized, "workload pairing timed out".into()))
            }
            _ => match find(self) {
                // Another waiter of the same request may have won the race.
                Some(a) => Ok(a.id),
                None => Err((ErrorCode::Unauthorized, "workload pairing denied".into())),
            },
        }
    }

    /// `Request::OidcIssuers`.
    pub(crate) fn oidc_issuers(&self) -> Response {
        let cfg = self.cfg();
        let agents = self.store.agents().unwrap_or_default();
        let count = |name: &str| {
            agents
                .iter()
                .filter(|a| matches!(&a.auth, AgentAuthKind::Oidc { issuer, .. } if issuer == name))
                .count()
        };
        Response::OidcIssuers {
            issuers: cfg
                .oidc
                .issuers
                .iter()
                .map(|i| OidcIssuerInfo {
                    name: i.name.clone(),
                    issuer: i.issuer.clone(),
                    audiences: i.audiences.clone(),
                    jwks_url: i.jwks_url.clone(),
                    allowed_algs: i.allowed_algs.clone(),
                    max_token_age_secs: i.max_token_age_secs,
                    clock_skew_secs: i.clock_skew_secs,
                    claims_display: i.claims_display.clone(),
                    identity: i.identity.clone(),
                    agents: count(&i.name),
                })
                .collect(),
            max_grant_secs: cfg.oidc.max_grant_secs,
        }
    }

    /// `Request::OidcTest`: what a valid token means here; creates nothing, consumes no `jti`.
    pub(crate) async fn oidc_test(&self, issuer: Option<&str>, jwt: &str) -> Response {
        match self.oidc_validate(jwt, issuer, false).await {
            Ok(w) => {
                let agent = self.store.agents().ok().and_then(|v| {
                    v.into_iter()
                        .find(|a| {
                            matches!(&a.auth, AgentAuthKind::Oidc { issuer, identity }
                                if *issuer == w.issuer && *identity == w.identity)
                        })
                        .map(|a| a.id)
                });
                let shown = w.display_rows();
                let mut claims = shown.clone();
                for (k, v) in &w.claims {
                    if !shown.iter().any(|(s, _)| s == k) {
                        claims.push((k.clone(), v.clone()));
                    }
                }
                Response::OidcTested {
                    info: Box::new(OidcTestInfo {
                        issuer: w.issuer.clone(),
                        subject: w.subject.clone(),
                        identity: w.identity.clone(),
                        agent_name: w.agent_name(),
                        expires_at: w.exp,
                        claims,
                        agent,
                        proposed: sesa_core::oidc::proposed_constraints(&w.claims)
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    }),
                }
            }
            Err(e) => crate::err(ErrorCode::Unauthorized, e.to_string()),
        }
    }
}

/// Agent-level facts of a workload agent (used by listings).
pub(crate) fn workload_of(a: &Agent) -> Option<WorkloadInfo> {
    match &a.auth {
        AgentAuthKind::Oidc { issuer, identity } => {
            Some(WorkloadInfo { issuer: issuer.clone(), identity: identity.clone() })
        }
        _ => None,
    }
}
