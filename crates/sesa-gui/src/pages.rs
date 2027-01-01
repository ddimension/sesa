//! Backend of the dashboard pages beyond approvals: field picker output and profiles, servers
//! and accounts (config edits), the login dialog, agents, settings and autostart.
//!
//! Secrets: nothing here returns field values. The master password and TOTP code flow from the
//! frontend into [`login_input`] only, are wrapped into a `SecretValue` immediately (zeroized on
//! drop) and are never logged, stored or echoed back.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use sesa_client::config_edit::{
    ConfigFile, FieldError, SettingChange, SettingsSnapshot, predict_held, reload_daemon,
};
use sesa_client::conntest::{self, Probe};
use sesa_client::profile::{self, Profile};
use sesa_client::proto::{
    ListedItem, LoginPromptKind, PROTOCOL_VERSION, QuickUnlockOutcome, SecretValue,
};
use sesa_client::{LoginStream, Resolved, sso_relay};
use sesa_core::config::{
    AccountConfig, AuthMethod, InstanceConfig, LockConfig, QuickMethod, QuickUnlockConfig,
    UnlockMethod,
};
use sesa_core::duration::check_renew;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput};
use sesa_core::policy::Policy;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::core::Core;
use crate::logic::{self, MapEntry};

/// Command result; the error is the message shown in the UI.
type Res<T> = Result<T, String>;
/// The managed connection core.
type Ctx<'a> = State<'a, Arc<Core>>;

/// Turns an error into its UI message.
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

// --- field picker output and profiles ------------------------------------------------------

/// Quotes a string for a POSIX shell (only when needed).
#[must_use]
pub fn sh_quote(s: &str) -> String {
    let plain =
        !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_-./:=,@%+".contains(c));
    if plain { s.to_owned() } else { format!("'{}'", s.replace('\'', "'\\''")) }
}

/// Ready-to-use texts for a picked item and mapping (names and selectors only).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PickOutput {
    /// Reference of the picked item.
    pub item_ref: String,
    /// Canonical mapping string.
    pub map: String,
    /// `sesa run` command line.
    pub run: String,
    /// Arguments of the MCP tool `request_access`.
    pub mcp: serde_json::Value,
}

/// # Errors
/// The entries do not form a valid mapping.
pub fn build_pick(item_ref: &str, entries: &[MapEntry], reason: &str) -> Res<PickOutput> {
    let map = logic::mapping_build(entries)?;
    let reason = if reason.trim().is_empty() { "TODO: why" } else { reason.trim() };
    let run = format!(
        "sesa run --item {} --map {} --reason {} -- <command>",
        sh_quote(item_ref),
        sh_quote(&map),
        sh_quote(reason)
    );
    let mcp = serde_json::json!({ "item": item_ref, "mapping": map, "reason": reason });
    Ok(PickOutput { item_ref: item_ref.to_owned(), map, run, mcp })
}

/// Full id-based reference of a listed item (needs the instance of its account).
#[must_use]
pub fn item_reference(li: &ListedItem, instance: &str) -> String {
    ItemRef {
        instance: instance.into(),
        account: li.account.clone(),
        scope: li.item.scope.clone(),
        item: ItemKey::Id(li.item.id),
    }
    .to_string()
}

/// Texts to use a picked item and mapping.
///
/// # Errors
/// The source is unreachable, the item or account is unknown or the mapping is invalid.
#[tauri::command]
pub async fn pick_output(
    core: Ctx<'_>,
    account: AccountId,
    item_id: Uuid,
    entries: Vec<MapEntry>,
    reason: String,
    source: Option<String>,
) -> Res<PickOutput> {
    let client = core.client_for(source.as_deref()).await?;
    let items = client.list_items(Some(account.clone())).await.map_err(err)?;
    let li = items
        .iter()
        .find(|li| li.item.id == item_id)
        .ok_or("item not found (is the account unlocked?)")?;
    let status = client.status().await.map_err(err)?;
    let instance = status
        .iter()
        .find(|s| s.account == account)
        .map(|s| s.instance.to_string())
        .ok_or("unknown account")?;
    build_pick(&item_reference(li, &instance), &entries, &reason)
}

/// Directory of `config.toml`, where the profiles live.
fn config_dir(paths: &Resolved) -> PathBuf {
    paths.config_file.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// A saved profile prepared for the editor.
#[derive(Debug, Serialize)]
pub struct ProfileView {
    /// Profile name.
    pub name: String,
    /// Item reference as stored.
    pub item: String,
    /// Mapping as stored.
    pub map: String,
    /// Stored reason.
    pub reason: Option<String>,
    /// Account named by the reference.
    pub account: Option<String>,
    /// Item id if the reference is id-based.
    pub item_id: Option<String>,
    /// The mapping as editor entries.
    pub entries: Vec<MapEntry>,
}

/// # Errors
/// The item reference or the mapping does not parse.
pub fn profile_view(name: &str, p: Profile) -> Res<ProfileView> {
    let input: ItemRefInput = p.item.parse().map_err(err)?;
    let (item_id, prefix) = match &input.item {
        ItemKey::Id(u) => (Some(u.hyphenated().to_string()), None),
        ItemKey::Name(n) => (None, Some(n.clone())),
    };
    Ok(ProfileView {
        name: name.to_owned(),
        entries: logic::mapping_parse(&p.map, prefix.as_deref())?,
        account: input.account.map(|a| a.to_string()),
        item_id,
        item: p.item,
        map: p.map,
        reason: p.reason,
    })
}

/// Names of the saved profiles.
#[must_use]
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn profile_list(core: Ctx) -> Vec<String> {
    profile::list(&config_dir(&core.paths))
}

/// Loads a saved profile for the editor.
///
/// # Errors
/// The profile is missing or invalid.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn profile_load(core: Ctx, name: String) -> Res<ProfileView> {
    let p = profile::load(&config_dir(&core.paths), &name).map_err(err)?;
    profile_view(&name, p)
}

/// Saves a profile under `name`.
///
/// # Errors
/// The name is invalid or the file cannot be written.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn profile_save(
    core: Ctx,
    name: String,
    item: String,
    map: String,
    reason: Option<String>,
) -> Res<()> {
    let reason = reason.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    profile::save(&config_dir(&core.paths), &name, &Profile { item, map, reason })
        .map(|_| ())
        .map_err(err)
}

/// Deletes a saved profile.
///
/// # Errors
/// The name is invalid or the file cannot be removed.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn profile_delete(core: Ctx, name: String) -> Res<()> {
    profile::remove(&config_dir(&core.paths), &name).map_err(err)
}

// --- agents ---------------------------------------------------------------------------------

/// Sets the renew interval (seconds) of an agent.
///
/// # Errors
/// The interval is out of range, the source is unreachable or the daemon refuses.
#[tauri::command]
pub async fn agent_set_renew(
    core: Ctx<'_>,
    agent_id: AgentId,
    renew_secs: u64,
    source: Option<String>,
) -> Res<()> {
    check_renew(renew_secs).map_err(err)?;
    core.client_for(source.as_deref())
        .await?
        .set_renew_interval(agent_id, renew_secs)
        .await
        .map_err(err)
}

/// Changes the trust level of a paired relay (`shared` | `personal`); audited by the daemon.
///
/// # Errors
/// Unknown level, unreachable source or the daemon refuses.
#[tauri::command]
pub async fn agent_set_relay_trust(
    core: Ctx<'_>,
    agent_id: AgentId,
    trust: String,
    source: Option<String>,
) -> Res<()> {
    let trust = sesa_core::model::RelayTrust::parse(&trust)
        .ok_or_else(|| format!("unknown relay trust level `{trust}`"))?;
    core.client_for(source.as_deref()).await?.set_relay_trust(agent_id, trust).await.map_err(err)
}

/// Sets (`personal` | `shared`) or clears (`inherit`) the trust override of an agent for requests
/// through a relay (ADR 0033); audited by the daemon.
///
/// # Errors
/// Unknown level, unreachable source or the daemon refuses.
#[tauri::command]
pub async fn agent_set_remote_trust(
    core: Ctx<'_>,
    agent_id: AgentId,
    trust: String,
    source: Option<String>,
) -> Res<()> {
    let trust = match trust.as_str() {
        "inherit" => None,
        t => Some(
            sesa_core::model::RelayTrust::parse(t)
                .ok_or_else(|| format!("unknown remote trust level `{t}`"))?,
        ),
    };
    core.client_for(source.as_deref()).await?.set_remote_trust(agent_id, trust).await.map_err(err)
}

/// Removes the agent; the daemon revokes its grants.
///
/// # Errors
/// The source is unreachable or the daemon refuses.
#[tauri::command]
pub async fn agent_remove(core: Ctx<'_>, agent_id: AgentId, source: Option<String>) -> Res<()> {
    core.client_for(source.as_deref()).await?.remove_agent(agent_id).await.map_err(err)
}

// --- servers and accounts ---------------------------------------------------------------------

/// The configured servers and accounts.
#[derive(Debug, Serialize)]
pub struct ServersView {
    /// Path of the config file.
    pub config_file: String,
    /// Configured servers.
    pub instances: Vec<InstanceConfig>,
    /// Configured accounts.
    pub accounts: Vec<AccountConfig>,
    /// The config file could not be read or is invalid.
    pub error: Option<String>,
}

/// Reads servers and accounts from the config file; a failure is reported in `error`.
#[must_use]
pub fn servers_view(path: &Path) -> ServersView {
    let cfg = ConfigFile::load(path).and_then(|c| c.config());
    let (instances, accounts, error) = match cfg {
        Ok(c) => (c.instances, c.accounts, None),
        Err(e) => (vec![], vec![], Some(e.to_string())),
    };
    ServersView { config_file: path.display().to_string(), instances, accounts, error }
}

/// Servers and accounts of this computer.
#[must_use]
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn servers_list(core: Ctx) -> ServersView {
    servers_view(&core.paths.config_file)
}

/// Result of testing a server URL.
#[derive(Debug, Serialize)]
pub struct ProbeView {
    /// What the server answered.
    pub probe: Probe,
    /// Proposed server id, derived from the URL.
    pub suggested_id: String,
}

/// Tests whether a URL is a usable server.
#[tauri::command]
pub async fn server_probe(url: String) -> ProbeView {
    let probe = conntest::probe(&url).await;
    ProbeView { suggested_id: conntest::suggest_id(&probe.url), probe }
}

/// Applies `edit` to the config file, saves it (validated) and asks the daemon to reload.
/// Returns a note about the reload.
async fn edit_config(
    core: &Core,
    edit: impl FnOnce(&mut ConfigFile) -> sesa_client::Result<()>,
) -> Res<String> {
    let mut cf = ConfigFile::load(&core.paths.config_file).map_err(err)?;
    edit(&mut cf).map_err(err)?;
    cf.save().map_err(err)?;
    Ok(reload_daemon(&core.paths.socket).await)
}

/// Adds a server and returns the reload note.
///
/// # Errors
/// The change is invalid or the file cannot be saved.
#[tauri::command]
pub async fn server_add(core: Ctx<'_>, id: String, url: String, sso: bool) -> Res<String> {
    let url = conntest::normalize_url(&url);
    edit_config(&core, |cf| cf.add_instance(&id, &url, sso)).await
}

/// Changes URL or SSO flag of a server.
///
/// # Errors
/// The change is invalid or the file cannot be saved.
#[tauri::command]
pub async fn server_edit(
    core: Ctx<'_>,
    id: String,
    url: Option<String>,
    sso: Option<bool>,
) -> Res<String> {
    let url = url.map(|u| conntest::normalize_url(&u));
    edit_config(&core, |cf| cf.edit_instance(&id, url.as_deref(), sso)).await
}

/// Removes a server.
///
/// # Errors
/// The change is invalid or the file cannot be saved.
#[tauri::command]
pub async fn server_remove(core: Ctx<'_>, id: String) -> Res<String> {
    edit_config(&core, |cf| cf.remove_instance(&id)).await
}

/// Adds an account.
///
/// # Errors
/// The change is invalid or the file cannot be saved.
#[tauri::command]
pub async fn account_add(
    core: Ctx<'_>,
    id: String,
    instance: String,
    email: String,
    auth: Option<AuthMethod>,
    default: bool,
) -> Res<String> {
    edit_config(&core, |cf| cf.add_account(&id, &instance, email.trim(), auth, default)).await
}

/// Edits an account by replacing it (remove + add in one atomic save).
///
/// # Errors
/// The change is invalid or the file cannot be saved.
#[tauri::command]
pub async fn account_edit(
    core: Ctx<'_>,
    id: String,
    instance: String,
    email: String,
    auth: Option<AuthMethod>,
    default: bool,
) -> Res<String> {
    edit_config(&core, |cf| {
        cf.remove_account(&id)?;
        cf.add_account(&id, &instance, email.trim(), auth, default)
    })
    .await
}

/// Removes an account.
///
/// # Errors
/// The change is invalid or the file cannot be saved.
#[tauri::command]
pub async fn account_remove(core: Ctx<'_>, id: String) -> Res<String> {
    edit_config(&core, |cf| cf.remove_account(&id)).await
}

// --- login dialog -----------------------------------------------------------------------------

/// Progress of a login as sent to the dialog (`sesa://login`). Never contains secrets.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LoginEvent {
    /// Account being unlocked.
    pub account: String,
    /// `master_password`, `totp`, `open_browser`, `choose_method`, `device_approval`, `done` or
    /// `failed`.
    pub kind: &'static str,
    /// Prompt session to answer or cancel.
    pub session: Option<String>,
    /// Sign-in page opened in the browser.
    pub url: Option<String>,
    /// Why the login failed.
    pub message: Option<String>,
    /// `choose_method`: the allowed unlock methods (`password`, `device`).
    pub methods: Option<Vec<String>>,
    /// `device_approval`: fingerprint phrase to compare on the other device.
    pub fingerprint: Option<String>,
    /// `device_approval`: how long the daemon waits for the other device.
    pub timeout_secs: Option<u64>,
}

impl LoginEvent {
    /// Event of `kind` without details.
    fn new(account: &str, kind: &'static str) -> Self {
        Self {
            account: account.to_owned(),
            kind,
            session: None,
            url: None,
            message: None,
            methods: None,
            fingerprint: None,
            timeout_secs: None,
        }
    }
    /// `failed` event with its reason.
    fn failed(account: &str, message: String) -> Self {
        Self { message: Some(message), ..Self::new(account, "failed") }
    }
}

/// Pending input prompts of running logins, keyed by prompt session.
#[derive(Default)]
pub struct Logins {
    /// One channel per prompt that awaits input.
    waiters: Mutex<HashMap<Uuid, oneshot::Sender<SecretValue>>>,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins").finish_non_exhaustive()
    }
}

impl Logins {
    /// Registers the channel of a prompt.
    fn put(&self, session: Uuid, tx: oneshot::Sender<SecretValue>) {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).insert(session, tx);
    }
    /// Removes and returns the channel of a prompt.
    fn take(&self, session: Uuid) -> Option<oneshot::Sender<SecretValue>> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&session)
    }
    /// Hands the answer to the waiting login task.
    ///
    /// # Errors
    /// No prompt is waiting or the login task is gone.
    pub fn answer(&self, session: Uuid, value: SecretValue) -> Res<()> {
        self.take(session)
            .ok_or("no login prompt is waiting for input")?
            .send(value)
            .map_err(|_| "the login was cancelled".to_owned())
    }
}

/// How long a login prompt waits for the user.
const LOGIN_INPUT_TIMEOUT: Duration = Duration::from_secs(300);

/// Aborts its task when dropped.
struct AbortOnDrop(tauri::async_runtime::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Waits for the browser's redirect and sends its query to the hub as `login_input`. The query
/// carries the authorization code: it is not logged. A failure cancels the login.
async fn relay_callback(c: sso_relay::Catcher, client: sesa_client::Client, session: Uuid) {
    let ok = match c.wait(sso_relay::TIMEOUT).await {
        Ok(q) => client.login_input(session, sso_relay::relay_input(&q)).await.is_ok(),
        Err(_) => false,
    };
    if !ok {
        let _ = client.login_cancel(session).await;
    }
}

/// Drives one login: forwards prompts to `emit`, waits for answers via `logins`.
pub async fn run_login(
    account: String,
    mut stream: LoginStream,
    logins: Arc<Logins>,
    emit: impl Fn(LoginEvent),
) {
    // The listener of a relayed SSO login lives as long as this login.
    let mut _catcher: Option<AbortOnDrop> = None;
    loop {
        let (session, kind) = match stream.next().await {
            Ok(x) => x,
            Err(e) => return emit(LoginEvent::failed(&account, e.to_string())),
        };
        let mut methods = None;
        let ask = match kind {
            LoginPromptKind::MasterPassword => Some("master_password"),
            LoginPromptKind::ChooseMethod { methods: m } => {
                methods = Some(
                    m.iter()
                        .map(|m| match m {
                            UnlockMethod::Password => "password".to_owned(),
                            UnlockMethod::Device => "device".to_owned(),
                        })
                        .collect(),
                );
                Some("choose_method")
            }
            LoginPromptKind::DeviceApproval { fingerprint, timeout_secs } => {
                // No input expected: the next prompt is `done` or `failed`. The session lets the
                // dialog cancel the wait.
                let mut ev = LoginEvent::new(&account, "device_approval");
                ev.session = Some(session.to_string());
                ev.fingerprint = Some(fingerprint);
                ev.timeout_secs = Some(timeout_secs);
                emit(ev);
                None
            }
            LoginPromptKind::Totp => Some("totp"),
            LoginPromptKind::OpenBrowser { url, relay } => {
                if relay {
                    // Hub login: the redirect to localhost must be caught here and relayed
                    // (ADR 0028 amendment). Without the listener the sign-in cannot finish.
                    match sso_relay::Catcher::bind(&url).await {
                        Ok(c) => {
                            let client = stream.client();
                            _catcher = Some(AbortOnDrop(tauri::async_runtime::spawn(async move {
                                relay_callback(c, client, session).await;
                            })));
                        }
                        Err(m) => {
                            let _ = stream.client().login_cancel(session).await;
                            return emit(LoginEvent::failed(&account, m));
                        }
                    }
                }
                open_url_best_effort(&url);
                let mut ev = LoginEvent::new(&account, "open_browser");
                ev.url = Some(url);
                // The session lets the dialog cancel the wait (closes the listener on the hub).
                ev.session = Some(session.to_string());
                emit(ev);
                None
            }
            LoginPromptKind::Done => return emit(LoginEvent::new(&account, "done")),
            LoginPromptKind::Failed { message } => {
                return emit(LoginEvent::failed(&account, message));
            }
        };
        let Some(kind) = ask else { continue };
        let (tx, rx) = oneshot::channel();
        logins.put(session, tx);
        let mut ev = LoginEvent::new(&account, kind);
        ev.session = Some(session.to_string());
        ev.methods = methods;
        emit(ev);
        #[expect(clippy::single_match_else, reason = "the fallback arm returns; kept as a match")]
        match tokio::time::timeout(LOGIN_INPUT_TIMEOUT, rx).await {
            Ok(Ok(value)) => {
                if let Err(e) = stream.input(session, value).await {
                    return emit(LoginEvent::failed(&account, e.to_string()));
                }
            }
            _ => {
                logins.take(session);
                return emit(LoginEvent::failed(&account, "login cancelled".into()));
            }
        }
    }
}

/// Starts unlocking an account; prompts arrive as `sesa://login` events.
///
/// # Errors
/// The source is unreachable or the daemon refuses the login.
#[tauri::command]
pub async fn login_start(
    app: AppHandle,
    core: Ctx<'_>,
    logins: State<'_, Arc<Logins>>,
    account: AccountId,
    source: Option<String>,
) -> Res<()> {
    // `source`: unlock an account of an attached hub through the local daemon (ADR 0028).
    let client = core.client_for(source.as_deref()).await?;
    let stream = client.login_start(account.clone()).await.map_err(err)?;
    let logins = logins.inner().clone();
    tauri::async_runtime::spawn(run_login(account.to_string(), stream, logins, move |ev| {
        let _ = app.emit("sesa://login", ev);
    }));
    Ok(())
}

/// Answers a master password / TOTP prompt. The value is moved into a zeroizing wrapper at once.
///
/// # Errors
/// No prompt is waiting for this session.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn login_input(logins: State<'_, Arc<Logins>>, session: Uuid, value: String) -> Res<()> {
    logins.answer(session, SecretValue::new(value))
}

/// Abandons a prompt (dialog closed): the login task ends with "login cancelled". Also tells the
/// daemon to stop waiting for the other device ("login with device").
///
/// # Errors
/// Never fails; the daemon cancellation is best effort.
#[tauri::command]
pub async fn login_cancel(
    core: Ctx<'_>,
    logins: State<'_, Arc<Logins>>,
    session: Uuid,
    source: Option<String>,
) -> Res<()> {
    drop(logins.take(session));
    if let Ok(c) = core.client_for(source.as_deref()).await {
        let _ = c.login_cancel(session).await;
    }
    Ok(())
}

/// Quick unlock of a locked account (PIN, or polkit / fingerprint when `pin` is `None`). The
/// PIN is wrapped into a zeroizing value at once; the answer carries no key material.
///
/// # Errors
/// The local daemon is unreachable or the unlock fails.
#[tauri::command]
pub async fn quick_unlock(
    core: Ctx<'_>,
    account: AccountId,
    pin: Option<String>,
) -> Res<QuickUnlockOutcome> {
    let client = core.client()?;
    // Windows Hello: the daemon shows the dialog; let it come to the front.
    #[cfg(windows)]
    if pin.is_none()
        && let Some(pid) = client.daemon_pid()
    {
        crate::os::allow_foreground(pid);
    }
    client.quick_unlock(account, pin.map(SecretValue::new)).await.map_err(err)
}

/// Enables/disables quick unlock, changes method or lifetime; a `pin` wraps the key now.
///
/// # Errors
/// Unknown method, unreachable daemon or the daemon refuses.
#[tauri::command]
pub async fn set_quick_unlock(
    core: Ctx<'_>,
    account: AccountId,
    enable: bool,
    method: Option<String>,
    pin: Option<String>,
    lifetime_secs: Option<u64>,
) -> Res<()> {
    let method = method.as_deref().map(str::parse::<QuickMethod>).transpose().map_err(err)?;
    core.client()?
        .set_quick_unlock(account, enable, method, pin.map(SecretValue::new), lifetime_secs)
        .await
        .map_err(err)
}

/// Opens an http(s) URL in the system browser (`xdg-open` / `open`; Windows: the shell).
#[expect(clippy::must_use_candidate, reason = "the login flow opens a browser best effort")]
pub fn open_url_best_effort(url: &str) -> bool {
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.contains(['\n', '\0']) {
        return false;
    }
    #[cfg(windows)]
    {
        crate::os::shell_open(url)
    }
    #[cfg(not(windows))]
    {
        for prog in ["xdg-open", "open"] {
            if std::process::Command::new(prog)
                .arg(url)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok()
            {
                return true;
            }
        }
        false
    }
}

/// Opens a link from the UI in the system browser.
///
/// # Errors
/// The URL is not http(s) or no opener can be started.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn open_url(url: String) -> Res<()> {
    open_url_best_effort(&url)
        .then_some(())
        .ok_or_else(|| "cannot open the URL (only http/https, needs xdg-open)".to_owned())
}

// --- settings and autostart -------------------------------------------------------------------

/// Location of the autostart entry: `$XDG_CONFIG_HOME` or `~/.config` + `autostart/sesa-gui.desktop`.
pub fn autostart_path(xdg_config_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    let base = xdg_config_home.filter(|p| Path::new(p).is_absolute()).map(PathBuf::from).or_else(
        || home.filter(|h| Path::new(h).is_absolute()).map(|h| Path::new(h).join(".config")),
    )?;
    Some(base.join("autostart/sesa-gui.desktop"))
}

/// Desktop entry content; `exe` is quoted per the Desktop Entry `Exec` rules.
#[must_use]
pub fn autostart_entry(exe: &str) -> String {
    let quoted = if exe.contains([' ', '\t', '"', '\'', '\\', '$', '`']) {
        format!(
            "\"{}\"",
            exe.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`")
        )
    } else {
        exe.to_owned()
    };
    format!(
        "[Desktop Entry]\nType=Application\nName=sesa\nComment=Approval-based secret access for AI agents\n\
         Exec={quoted} --background\nIcon=sesa\nTerminal=false\nCategories=Utility;Security;\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

/// macOS: content of the launch agent that starts the GUI in the menu bar at login.
#[cfg(any(target_os = "macos", test))]
fn launch_agent_plist(exe: &str) -> String {
    let exe = exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         <key>Label</key>\n<string>org.sesa.gui</string>\n\
         <key>ProgramArguments</key>\n<array>\n<string>{exe}</string>\n\
         <string>--background</string>\n</array>\n\
         <key>RunAtLoad</key>\n<true/>\n\
         <key>LimitLoadToSessionType</key>\n<string>Aqua</string>\n\
         </dict>\n</plist>\n"
    )
}

/// Where this user's autostart entry lives.
#[cfg(target_os = "macos")]
fn autostart_file() -> Res<PathBuf> {
    crate::os::home_dir()
        .filter(|h| h.is_absolute())
        .map(|h| h.join("Library/LaunchAgents/org.sesa.gui.plist"))
        .ok_or_else(|| "cannot determine the LaunchAgents directory (no HOME)".to_owned())
}

/// Where this user's autostart entry lives.
#[cfg(not(any(windows, target_os = "macos")))]
fn autostart_file() -> Res<PathBuf> {
    autostart_path(
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
    .ok_or_else(|| "cannot determine the autostart directory (no HOME)".to_owned())
}

/// Whether the autostart entry exists.
#[must_use]
#[tauri::command]
pub fn autostart_get() -> bool {
    #[cfg(windows)]
    {
        crate::os::autostart_enabled()
    }
    #[cfg(not(windows))]
    {
        autostart_file().is_ok_and(|p| p.is_file())
    }
}

/// Creates or removes the autostart entry (Windows: the `HKCU` Run key). Only called when the
/// user toggles it in the GUI.
///
/// # Errors
/// The registry entry cannot be written or removed.
#[cfg(windows)]
#[tauri::command]
pub fn autostart_set(enabled: bool) -> Res<()> {
    crate::os::set_autostart(enabled).map_err(err)
}

/// Creates or removes the autostart entry. Only called when the user toggles it in the GUI.
///
/// # Errors
/// The directory or path cannot be determined, or the file cannot be written or removed.
#[cfg(not(windows))]
#[tauri::command]
pub fn autostart_set(enabled: bool) -> Res<()> {
    let path = autostart_file()?;
    if enabled {
        let exe = std::env::current_exe().map_err(err)?;
        // macOS reports the path that was started, which can be a symlink into the app bundle
        #[cfg(target_os = "macos")]
        let exe = exe.canonicalize().map_err(err)?;
        let exe = exe.to_str().ok_or("executable path is not valid UTF-8")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        #[cfg(target_os = "macos")]
        if let Some(why) = sesa_platform::app_bundle::temporary_location(exe) {
            return Err(why.to_owned());
        }
        #[cfg(target_os = "macos")]
        let entry = launch_agent_plist(exe);
        #[cfg(not(target_os = "macos"))]
        let entry = autostart_entry(exe);
        std::fs::write(&path, entry).map_err(err)
    } else {
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(err(e)),
        }
    }
}

/// `[ssh_agent]` as shown in the settings (ADR 0012).
#[derive(Debug, Serialize)]
pub struct SshAgentView {
    /// `ssh_agent.enabled`.
    pub enabled: bool,
    /// Effective socket path.
    pub socket: String,
    /// Which keys the agent offers.
    pub expose: String,
}

/// Enables or disables the ssh-agent in the config file and reloads the daemon; returns a note
/// about the reload.
///
/// # Errors
/// The config cannot be changed or saved.
#[tauri::command]
pub async fn ssh_agent_set_enabled(core: Ctx<'_>, enabled: bool) -> Res<String> {
    edit_config(&core, |cf| cf.set_ssh_agent_enabled(enabled)).await
}

/// The schema of `config.toml` (sections and settings) the settings page renders (ADR 0025).
#[must_use]
#[tauri::command]
pub fn settings_schema() -> sesa_core::config_schema::Schema {
    sesa_core::config_schema::schema()
}

/// Effective values, explicitly set keys and the file hash for the settings page.
///
/// # Errors
/// The config cannot be read or the hub cannot be reached.
#[tauri::command]
pub async fn settings_get(core: Ctx<'_>, source: Option<String>) -> Res<SettingsSnapshot> {
    match crate::source::Source::parse(source.as_deref())? {
        crate::source::Source::Local => {
            Ok(ConfigFile::load(&core.paths.config_file).map_err(err)?.get_settings())
        }
        crate::source::Source::Hub(h) => {
            let view =
                core.client_for(source.as_deref()).await?.settings_get().await.map_err(err)?;
            Ok(hub_settings_snapshot(&h, view))
        }
    }
}

/// The read-only settings of a hub in the shape of the settings page. There is no file on this
/// computer: `set` is empty and the hash is not used (nothing can be written).
#[must_use]
pub fn hub_settings_snapshot(
    hub: &str,
    view: sesa_client::proto::SettingsView,
) -> SettingsSnapshot {
    SettingsSnapshot {
        file: format!("config of the hub {hub} (read-only)"),
        config_error: None,
        values: view.values,
        set: Vec::new(),
        hash: String::new(),
        relay_mode: view.relay_mode,
    }
}

/// Result of [`settings_apply`].
#[derive(Debug, Serialize)]
pub struct ApplyOutcome {
    /// Field level problems; when not empty nothing was written.
    pub errors: Vec<FieldError>,
    /// Hash of the file bytes that were written.
    pub hash: Option<String>,
    /// What happened to the daemon reload.
    pub note: Option<String>,
    /// The change the daemon holds for a confirmation because it weakens guarded settings
    /// (ADR 0024), if it is the one just written.
    pub pending: Option<sesa_client::proto::PendingConfigInfo>,
}

/// How long to wait for the daemon to announce a held change after the reload (ms).
#[expect(clippy::match_same_arms, reason = "each case is listed in order of precedence")]
const fn hold_wait_ms(predicted: Option<usize>, guarded_changed: bool) -> u64 {
    match predicted {
        Some(n) if n > 0 => 3000,
        Some(_) => 0,
        None if guarded_changed => 1500,
        None => 0,
    }
}

/// Waits (bounded) until the daemon announces the held change `hash` after a reload; `None` if
/// nothing is held for that file.
async fn await_held(
    core: &Core,
    hash: &str,
    predicted: Option<usize>,
    guarded_changed: bool,
) -> Option<sesa_client::proto::PendingConfigInfo> {
    let wait = hold_wait_ms(predicted, guarded_changed);
    let mut waited = 0;
    while waited < wait {
        if let Ok(client) = core.client()
            && let Ok(Some(p)) = client.config_pending().await
            && p.hash == hash
        {
            return Some(p);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 100;
    }
    None
}

/// Writes setting changes (validated, comments kept), reloads the daemon and reports a change
/// that the daemon holds as weakening (the caller confirms it with `config_decide`).
///
/// # Errors
/// The config file cannot be loaded.
#[tauri::command]
pub async fn settings_apply(core: Ctx<'_>, changes: Vec<SettingChange>) -> Res<ApplyOutcome> {
    let mut cf = ConfigFile::load(&core.paths.config_file).map_err(err)?;
    let hash = match cf.apply_settings(&changes) {
        Ok(h) => h,
        Err(errors) => {
            return Ok(ApplyOutcome { errors, hash: None, note: None, pending: None });
        }
    };
    let note = reload_daemon(&core.paths.socket).await;
    let guarded_changed =
        changes.iter().any(|c| sesa_core::config_guard::guard_key_of(&c.key).is_some());
    let predicted = cf.config().ok().and_then(|c| predict_held(&core.paths.state_dir, &c));
    let pending = await_held(&core, &hash, predicted.as_ref().map(Vec::len), guarded_changed).await;
    Ok(ApplyOutcome { errors: Vec::new(), hash: Some(hash), note: Some(note), pending })
}

// --- settings export and import (ADR 0034) ----------------------------------------------------------

/// Options of an import as the dialog sends them.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(default)]
pub struct ImportOpts {
    /// Replace values that already exist.
    pub overwrite: bool,
    /// Also take settings that only fit the exporting computer.
    pub include_host_specific: bool,
    /// Skip unknown keys instead of failing.
    pub ignore_unknown: bool,
}

impl From<ImportOpts> for sesa_client::settings_transfer::ImportOptions {
    fn from(o: ImportOpts) -> Self {
        Self {
            overwrite: o.overwrite,
            include_host_specific: o.include_host_specific,
            ignore_unknown: o.ignore_unknown,
        }
    }
}

/// What was exported, for the confirmation line of the dialog.
#[derive(Debug, Serialize)]
pub struct ExportOutcome {
    /// File written.
    pub path: String,
    /// Number of servers exported.
    pub servers: usize,
    /// Number of accounts exported.
    pub accounts: usize,
    /// Number of settings exported.
    pub settings: usize,
}

/// Writes the settings export to `path` (mode 0600). Settings only, nothing secret.
///
/// # Errors
/// No file name, or the config cannot be read or the file written.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn settings_export(core: Ctx, path: String, include_host_specific: bool) -> Res<ExportOutcome> {
    let path = path.trim();
    if path.is_empty() {
        return Err("enter a file name".into());
    }
    let rest = path.strip_prefix("~/");
    #[cfg(windows)]
    let rest = rest.or_else(|| path.strip_prefix("~\\"));
    let path = match rest {
        Some(rest) => crate::os::home_dir().map(|h| h.join(rest)).ok_or("HOME is not set")?,
        None => PathBuf::from(path),
    };
    let cf = ConfigFile::load(&core.paths.config_file).map_err(err)?;
    let data = sesa_client::settings_transfer::export_data(
        &cf,
        sesa_client::settings_transfer::ExportOptions { include_host_specific },
        env!("CARGO_PKG_VERSION"),
        chrono::Utc::now(),
        &sesa_client::settings_transfer::local_host_name(),
    )
    .map_err(err)?;
    let text = data.to_toml().map_err(err)?;
    sesa_client::fsutil::write_private(&path, text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(ExportOutcome {
        path: path.display().to_string(),
        servers: data.servers.len(),
        accounts: data.accounts.len(),
        settings: data.settings.len(),
    })
}

/// The preview of importing the export file `text`: what is added, changed, unchanged or skipped.
/// Writes nothing.
///
/// # Errors
/// The export or the config file cannot be parsed.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn settings_import_preview(
    core: Ctx,
    text: String,
    opts: ImportOpts,
) -> Res<sesa_client::settings_transfer::ImportPlan> {
    let imp = sesa_client::settings_transfer::parse_export(&text).map_err(err)?;
    let cf = ConfigFile::load(&core.paths.config_file).map_err(err)?;
    sesa_client::settings_transfer::plan_import(&cf, &imp, opts.into(), Some(&core.paths.state_dir))
        .map_err(err)
}

/// Result of [`settings_import_apply`].
#[derive(Debug, Serialize)]
pub struct ImportOutcome {
    /// The merge that was applied.
    pub plan: sesa_client::settings_transfer::ImportPlan,
    /// Backup of the previous file, if there was one.
    pub backup: Option<String>,
    /// What happened to the daemon reload.
    pub note: String,
    /// False if the reload found no daemon.
    pub daemon_running: bool,
    /// The change the daemon holds because it weakens guarded settings (ADR 0024).
    pub pending: Option<sesa_client::proto::PendingConfigInfo>,
}

/// Imports the export file `text` (the same merge as the preview, computed again), reloads the
/// daemon and reports a held change like [`settings_apply`].
///
/// # Errors
/// The export or config cannot be parsed or the file cannot be written.
#[tauri::command]
pub async fn settings_import_apply(
    core: Ctx<'_>,
    text: String,
    opts: ImportOpts,
) -> Res<ImportOutcome> {
    let imp = sesa_client::settings_transfer::parse_export(&text).map_err(err)?;
    let cf = ConfigFile::load(&core.paths.config_file).map_err(err)?;
    let plan = sesa_client::settings_transfer::plan_import(
        &cf,
        &imp,
        opts.into(),
        Some(&core.paths.state_dir),
    )
    .map_err(err)?;
    let backup =
        sesa_client::settings_transfer::commit(&core.paths.config_file, &plan, chrono::Utc::now())
            .map_err(err)?;
    let note = reload_daemon(&core.paths.socket).await;
    let daemon_running = !note.contains("not running");
    let hash = sesa_core::config_guard::hash_bytes(plan.new_text.as_bytes());
    let guarded_changed = plan.items.iter().any(|i| {
        i.guarded
            && matches!(
                i.status,
                sesa_client::settings_transfer::Status::Added
                    | sesa_client::settings_transfer::Status::Changed
            )
    });
    let pending = if plan.changed && daemon_running {
        await_held(&core, &hash, plan.held.as_ref().map(Vec::len), guarded_changed).await
    } else {
        None
    };
    Ok(ImportOutcome {
        plan,
        backup: backup.map(|b| b.display().to_string()),
        note,
        daemon_running,
        pending,
    })
}

/// Values of the settings page.
#[derive(Debug, Serialize)]
pub struct SettingsView {
    /// Path of the config file.
    pub config_file: String,
    /// Why the config could not be loaded; the values are then defaults.
    pub config_error: Option<String>,
    /// `[policy]` section.
    pub policy: Policy,
    /// `[lock]` section.
    pub lock: LockConfig,
    /// `[quick_unlock]` section.
    pub quick_unlock: QuickUnlockConfig,
    /// `[ssh_agent]` section.
    pub ssh_agent: SshAgentView,
    /// How long "login with device" waits, in seconds.
    pub device_login_timeout_secs: u64,
    /// Whether the GUI starts at login.
    pub autostart: bool,
    /// Version of this GUI.
    pub gui_version: &'static str,
    /// Output of `sesad --version`, if found.
    pub sesad_version: Option<String>,
    /// Protocol version this GUI speaks.
    pub protocol_version: u32,
}

/// Version printed by the installed `sesad`.
fn sesad_version() -> Option<String> {
    let exe = crate::commands::locate_sesad()?;
    let out = crate::os::command(exe).arg("--version").output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Effective settings of this computer.
#[must_use]
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn settings_info(core: Ctx) -> SettingsView {
    let cfg = ConfigFile::load(&core.paths.config_file).and_then(|c| c.config());
    let (config, config_error) = match cfg {
        Ok(c) => (c, None),
        Err(e) => (sesa_core::config::Config::default(), Some(e.to_string())),
    };
    let ssh_agent = SshAgentView {
        enabled: config.ssh_agent.enabled,
        socket: config.ssh_socket(&core.paths.socket).display().to_string(),
        expose: config.ssh_agent.expose.as_str().to_owned(),
    };
    SettingsView {
        config_file: core.paths.config_file.display().to_string(),
        config_error,
        policy: config.policy,
        lock: config.lock,
        quick_unlock: config.quick_unlock,
        ssh_agent,
        device_login_timeout_secs: config.device_login_timeout_secs,
        autostart: autostart_get(),
        gui_version: env!("CARGO_PKG_VERSION"),
        sesad_version: sesad_version(),
        protocol_version: PROTOCOL_VERSION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(t: &str, s: &str) -> MapEntry {
        MapEntry { target: t.into(), selector: s.into() }
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("abc-1.2"), "abc-1.2");
        assert_eq!(sh_quote("a b"), "'a b'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        assert_eq!(sh_quote(""), "''");
    }

    #[test]
    fn pick_output_texts() {
        let o = build_pick(
            "vw://home/alice/personal/x",
            &[e("GH_USER", "username"), e("GH_PW", "password")],
            "deploy it",
        )
        .unwrap();
        assert_eq!(o.map, "GH_USER=username, GH_PW=password");
        assert_eq!(
            o.run,
            "sesa run --item vw://home/alice/personal/x --map 'GH_USER=username, GH_PW=password' --reason 'deploy it' -- <command>"
        );
        assert_eq!(o.mcp["mapping"], o.map);
        assert_eq!(o.mcp["reason"], "deploy it");
        // Invalid or duplicate targets and agent_* fields are refused.
        assert!(build_pick("x", &[e("1BAD", "username")], "r").is_err());
        assert!(build_pick("x", &[e("A", "username"), e("A", "password")], "r").is_err());
        assert!(build_pick("x", &[e("A", "field:agent_x")], "r").is_err());
        assert!(build_pick("x", &[], "r").is_err());
        // Empty reason gets a placeholder.
        assert!(build_pick("x", &[e("A", "username")], " ").unwrap().run.contains("TODO: why"));
    }

    #[test]
    fn profile_roundtrip_through_view() {
        let dir = tempfile::tempdir().unwrap();
        let p = Profile {
            item: "vw://home/alice/personal/6f1d3a64-5f6c-4c1e-9d0e-3f4c0f3a9b11".into(),
            map: "GH=password".into(),
            reason: Some("ci".into()),
        };
        profile::save(dir.path(), "gh", &p).unwrap();
        assert_eq!(profile::list(dir.path()), vec!["gh".to_owned()]);
        let v = profile_view("gh", profile::load(dir.path(), "gh").unwrap()).unwrap();
        assert_eq!(v.account.as_deref(), Some("alice"));
        assert_eq!(v.item_id.as_deref(), Some("6f1d3a64-5f6c-4c1e-9d0e-3f4c0f3a9b11"));
        assert_eq!(v.entries, vec![e("GH", "password")]);
        profile::remove(dir.path(), "gh").unwrap();
        assert_eq!(profile::list(dir.path()), Vec::<String>::new());
        assert!(profile::save(dir.path(), "../x", &p).is_err());
    }

    #[test]
    fn servers_view_reads_config_and_reports_errors() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("config.toml");
        let v = servers_view(&f);
        assert!(v.error.is_none() && v.instances.is_empty());
        let mut cf = ConfigFile::load(&f).unwrap();
        cf.add_instance("home", "https://vault.example", false).unwrap();
        cf.add_account("alice", "home", "a@x.example", Some(AuthMethod::Password), true).unwrap();
        cf.save().unwrap();
        let v = servers_view(&f);
        assert_eq!((v.instances.len(), v.accounts.len()), (1, 1));
        std::fs::write(&f, "not = [valid").unwrap();
        assert!(servers_view(&f).error.is_some());
    }

    #[test]
    fn autostart_entry_and_path() {
        assert_eq!(
            autostart_path(Some("/x/cfg"), Some("/h")).unwrap(),
            PathBuf::from("/x/cfg/autostart/sesa-gui.desktop")
        );
        assert_eq!(
            autostart_path(None, Some("/h")).unwrap(),
            PathBuf::from("/h/.config/autostart/sesa-gui.desktop")
        );
        assert!(autostart_path(Some("rel"), None).is_none());
        let t = autostart_entry("/home/u/bin/sesa-gui");
        assert!(t.contains("Exec=/home/u/bin/sesa-gui --background\n"));
        assert!(autostart_entry("/a b/sesa-gui").contains("Exec=\"/a b/sesa-gui\" --background"));
    }

    #[test]
    fn launch_agent_starts_in_the_background() {
        let p = launch_agent_plist("/Applications/a&b<.app/Contents/MacOS/sesa-gui");
        assert!(
            p.contains("<string>/Applications/a&amp;b&lt;.app/Contents/MacOS/sesa-gui</string>")
        );
        assert!(p.contains("<string>--background</string>"));
        assert!(p.contains("<key>RunAtLoad</key>\n<true/>"));
    }

    #[test]
    fn urls_are_restricted() {
        assert!(!open_url_best_effort("file:///etc/passwd"));
        assert!(!open_url_best_effort("javascript:alert(1)"));
    }

    #[test]
    fn answer_needs_a_waiting_prompt() {
        let l = Logins::default();
        let s = Uuid::new_v4();
        assert!(l.answer(s, SecretValue::new("x")).is_err());
        let (tx, mut rx) = oneshot::channel();
        l.put(s, tx);
        l.answer(s, SecretValue::new("pw")).unwrap();
        assert_eq!(rx.try_recv().unwrap().expose(), "pw");
        assert!(l.answer(s, SecretValue::new("x")).is_err());
    }
}
