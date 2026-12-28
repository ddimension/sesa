//! Interactive login: prompts travel over the approver connection that sent `LoginStart`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use sesa_backend::{BackendError, BackendStatus, LoginInteractor};
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use std::sync::atomic::{AtomicBool, Ordering};

use sesa_core::config::UnlockMethod;
use sesa_ipc::proto::{
    ErrorCode, Event, LoginPromptKind, ReconnectOutcome, ReconnectResult, Response,
    ResponseEnvelope, ServerMessage,
};
use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;

use crate::{Inner, err};

/// A running login: input channel and cancel flag.
pub(crate) struct Session {
    /// Delivers `login_input` values.
    tx: mpsc::Sender<String>,
    /// Set to abort.
    cancel: Arc<AtomicBool>,
}

/// Prefix of the `login_input` value that relays the SSO redirect query.
const SSO_CALLBACK_PREFIX: &str = "sso_callback:";

/// Login prompts over the approver connection.
struct Ui {
    /// Abort flag.
    cancel: Arc<AtomicBool>,
    /// Longest wait for device approval.
    device_timeout: Duration,
    /// Login session id.
    session: Uuid,
    /// Request that the prompts answer.
    request_id: u64,
    /// Connection to the approver.
    out: mpsc::UnboundedSender<ServerMessage>,
    /// Answers from the approver.
    input: Mutex<mpsc::Receiver<String>>,
    /// Longest wait for an answer.
    timeout: Duration,
    /// The master password was asked and answered (a login on a terminal proves presence).
    password_given: AtomicBool,
    /// The approver is a remote one (other machine): it catches the SSO redirect and relays it.
    relay: bool,
}

impl Ui {
    /// Sends a prompt.
    fn prompt(&self, kind: LoginPromptKind) {
        let _ = self.out.send(ServerMessage::Response(ResponseEnvelope {
            id: self.request_id,
            body: Response::LoginPrompt { session: self.session, kind },
        }));
    }

    /// Prompts and waits for the answer.
    async fn ask(&self, kind: LoginPromptKind) -> Result<String, BackendError> {
        self.prompt(kind);
        let mut rx = self.input.lock().await;
        match tokio::time::timeout(self.timeout, rx.recv()).await {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err(BackendError::Auth("login cancelled".into())),
            Err(_) => Err(BackendError::Auth("login timed out".into())),
        }
    }
}

#[async_trait]
impl LoginInteractor for Ui {
    async fn master_password(&self, _account: &AccountId) -> Result<SecretString, BackendError> {
        let pw = self.ask(LoginPromptKind::MasterPassword).await?;
        self.password_given.store(true, Ordering::SeqCst);
        Ok(SecretString::from(pw))
    }
    async fn totp_code(&self, _account: &AccountId) -> Result<String, BackendError> {
        self.ask(LoginPromptKind::Totp).await
    }
    async fn open_browser(&self, url: &str) -> Result<(), BackendError> {
        self.prompt(LoginPromptKind::OpenBrowser { url: url.to_owned(), relay: self.relay });
        Ok(())
    }
    fn sso_relay(&self) -> bool {
        self.relay
    }
    async fn sso_callback(&self) -> Result<String, BackendError> {
        // Only a remote approver gets here; its answer is `sso_callback:<query>`. The query is
        // never logged (it carries the authorization code) and is validated by the backend.
        let mut rx = self.input.lock().await;
        loop {
            match tokio::time::timeout(self.timeout, rx.recv()).await {
                Ok(Some(v)) => {
                    if let Some(q) = v.strip_prefix(SSO_CALLBACK_PREFIX) {
                        return Ok(q.to_owned());
                    }
                }
                Ok(None) => return Err(BackendError::Auth("login cancelled".into())),
                Err(_) => return Err(BackendError::Auth("login timed out".into())),
            }
        }
    }
    async fn choose_unlock_method(
        &self,
        _account: &AccountId,
        allowed: &[UnlockMethod],
    ) -> Result<UnlockMethod, BackendError> {
        let answer = self.ask(LoginPromptKind::ChooseMethod { methods: allowed.to_vec() }).await?;
        let m = match answer.trim() {
            "device" => UnlockMethod::Device,
            "password" | "" => UnlockMethod::Password,
            _ => return Err(BackendError::Auth("unknown unlock method".into())),
        };
        if allowed.contains(&m) {
            Ok(m)
        } else {
            Err(BackendError::Auth("unlock method not allowed".into()))
        }
    }
    async fn device_login_started(
        &self,
        _account: &AccountId,
        fingerprint: &str,
    ) -> Result<(), BackendError> {
        self.prompt(LoginPromptKind::DeviceApproval {
            fingerprint: fingerprint.to_owned(),
            timeout_secs: self.device_timeout.as_secs(),
        });
        Ok(())
    }
    fn device_login_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || self.out.is_closed()
    }
    fn device_login_timeout(&self) -> Duration {
        self.device_timeout
    }
}

impl Inner {
    /// Runs the login of `account`; prompts are sent as responses to request `request_id`.
    ///
    /// The flag is true if the login asked for and received the master password and finished
    /// successfully (so it proves that someone typed the password).
    pub async fn login_start(
        self: &Arc<Self>,
        account: AccountId,
        request_id: u64,
        out: mpsc::UnboundedSender<ServerMessage>,
        relay: bool,
    ) -> (Response, bool) {
        let Some(entry) = self.accounts.get(&account) else {
            return (
                err(ErrorCode::NotFound, format!("account `{account}` is not configured")),
                false,
            );
        };
        let session = Uuid::new_v4();
        let (tx, rx) = mpsc::channel(4);
        let cancel = Arc::new(AtomicBool::new(false));
        self.login_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session, Session { tx, cancel: cancel.clone() });
        let ui = Ui {
            cancel,
            device_timeout: Duration::from_secs(self.cfg().device_login_timeout_secs.max(1)),
            session,
            request_id,
            out,
            input: Mutex::new(rx),
            timeout: self.opts.login_timeout,
            password_given: AtomicBool::new(false),
            relay,
        };
        let res = entry.backend.login_and_unlock(&ui).await;
        self.login_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session);
        match res {
            Ok(()) => {
                self.grant_keys_open(&account).await;
                self.quick_full_unlock(&account).await;
                let mut ev = self.ev(AuditKind::Unlocked);
                ev.detail = Some(format!("account={account}"));
                self.audit.record(ev);
                let _ = self.events.send(Event::LockStateChanged {
                    account,
                    status: entry.backend.status().await,
                });
                (
                    Response::LoginPrompt { session, kind: LoginPromptKind::Done },
                    ui.password_given.load(Ordering::SeqCst),
                )
            }
            Err(e) => {
                tracing::warn!(%account, "login failed: {e}");
                (
                    Response::LoginPrompt {
                        session,
                        kind: LoginPromptKind::Failed { message: e.to_string() },
                    },
                    false,
                )
            }
        }
    }

    /// Passes an approver's answer to the login.
    pub async fn login_input(&self, session: Uuid, value: String) -> Response {
        let tx = self
            .login_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
            .map(|s| s.tx.clone());
        match tx {
            Some(tx) if tx.send(value).await.is_ok() => Response::Ok,
            _ => err(ErrorCode::NotFound, "no such login session"),
        }
    }

    /// Aborts the wait of a running login (device approval).
    pub fn login_cancel(&self, session: Uuid) -> Response {
        match self
            .login_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
        {
            Some(s) => {
                s.cancel.store(true, Ordering::SeqCst);
                Response::Ok
            }
            None => err(ErrorCode::NotFound, "no such login session"),
        }
    }

    /// Starts the next live update attempt of one or all accounts now.
    pub async fn reconnect_accounts(&self, account: Option<AccountId>) -> Response {
        let targets = match account {
            Some(a) => match self.accounts.get(&a) {
                Some(e) => vec![(a, e)],
                None => {
                    return err(ErrorCode::NotFound, format!("account `{a}` is not configured"));
                }
            },
            None => self.accounts.all(),
        };
        let mut accounts = Vec::new();
        for (account, e) in targets {
            let outcome = match e.backend.reconnect_notifications().await {
                Ok(true) => ReconnectOutcome::Reconnecting,
                Ok(false) => ReconnectOutcome::Connected,
                Err(BackendError::SessionExpired(_)) => ReconnectOutcome::SessionExpired,
                Err(BackendError::NotUnlocked) => match e.backend.status().await {
                    BackendStatus::LoggedOut => ReconnectOutcome::SignedOut,
                    _ => ReconnectOutcome::Locked,
                },
                Err(BackendError::Unsupported) => ReconnectOutcome::Unsupported,
                Err(er) => return crate::access::backend_err(&er),
            };
            accounts.push(ReconnectResult { account, outcome });
        }
        Response::Reconnected { accounts }
    }

    /// Locks one account, or all with `None`, with the default lock reason.
    pub async fn lock_accounts(&self, account: Option<AccountId>) -> Response {
        self.lock_accounts_with(account, None).await
    }

    /// Locks accounts; `cause` (e.g. `screen-lock`) is recorded in the audit event.
    pub async fn lock_accounts_with(
        &self,
        account: Option<AccountId>,
        cause: Option<&str>,
    ) -> Response {
        let targets: Vec<_> = match &account {
            Some(a) => match self.accounts.get(a) {
                Some(e) => vec![(a.clone(), e)],
                None => {
                    return err(ErrorCode::NotFound, format!("account `{a}` is not configured"));
                }
            },
            None => self.accounts.all(),
        };
        // Locking the vault ends every CLI approver session (ADR 0023).
        self.end_all_sessions(crate::presence::EndReason::Vault);
        for (id, e) in targets {
            // Automatic locks only touch unlocked accounts (no audit noise).
            if cause.is_some() && e.backend.status().await != BackendStatus::Unlocked {
                continue;
            }
            // Quick unlock: keep the wrapped user key (keyless methods are armed here).
            self.quick_before_lock(&id, e.backend.as_ref()).await;
            if let Err(er) = e.backend.lock().await {
                tracing::warn!(account = %id, "lock failed: {er}");
                self.quick_wipe(&id, "lock failed").await;
                continue;
            }
            self.grant_keys_drop(&id);
            let mut ev = self.ev(AuditKind::Locked);
            ev.detail = Some(match cause {
                Some(c) => format!("account={id} cause={c}"),
                None => format!("account={id}"),
            });
            self.audit.record(ev);
            let _ = self
                .events
                .send(Event::LockStateChanged { account: id, status: e.backend.status().await });
        }
        Response::Ok
    }
}
