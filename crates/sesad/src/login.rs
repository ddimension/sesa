//! Interactive login: prompts travel over the approver connection that sent `LoginStart`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use sesa_backend::{BackendError, LoginInteractor};
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use std::sync::atomic::{AtomicBool, Ordering};

use sesa_core::config::UnlockMethod;
use sesa_ipc::proto::{
    ErrorCode, Event, LoginPromptKind, Response, ResponseEnvelope, ServerMessage,
};
use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;

use crate::{Inner, err};

/// A running login: input channel and cancel flag.
pub(crate) struct Session {
    tx: mpsc::Sender<String>,
    cancel: Arc<AtomicBool>,
}

struct Ui {
    cancel: Arc<AtomicBool>,
    device_timeout: Duration,
    session: Uuid,
    request_id: u64,
    out: mpsc::UnboundedSender<ServerMessage>,
    input: Mutex<mpsc::Receiver<String>>,
    timeout: Duration,
}

impl Ui {
    fn prompt(&self, kind: LoginPromptKind) {
        let _ = self.out.send(ServerMessage::Response(ResponseEnvelope {
            id: self.request_id,
            body: Response::LoginPrompt {
                session: self.session,
                kind,
            },
        }));
    }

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
        self.ask(LoginPromptKind::MasterPassword)
            .await
            .map(SecretString::from)
    }
    async fn totp_code(&self, _account: &AccountId) -> Result<String, BackendError> {
        self.ask(LoginPromptKind::Totp).await
    }
    async fn open_browser(&self, url: &str) -> Result<(), BackendError> {
        self.prompt(LoginPromptKind::OpenBrowser {
            url: url.to_owned(),
        });
        Ok(())
    }
    async fn choose_unlock_method(
        &self,
        _account: &AccountId,
        allowed: &[UnlockMethod],
    ) -> Result<UnlockMethod, BackendError> {
        let answer = self
            .ask(LoginPromptKind::ChooseMethod {
                methods: allowed.to_vec(),
            })
            .await?;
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
    pub async fn login_start(
        self: &Arc<Self>,
        account: AccountId,
        request_id: u64,
        out: mpsc::UnboundedSender<ServerMessage>,
    ) -> Response {
        let Some(entry) = self.accounts.get(&account) else {
            return err(
                ErrorCode::NotFound,
                format!("account `{account}` is not configured"),
            );
        };
        let session = Uuid::new_v4();
        let (tx, rx) = mpsc::channel(4);
        let cancel = Arc::new(AtomicBool::new(false));
        self.login_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                session,
                Session {
                    tx,
                    cancel: cancel.clone(),
                },
            );
        let ui = Ui {
            cancel,
            device_timeout: Duration::from_secs(self.cfg().device_login_timeout_secs.max(1)),
            session,
            request_id,
            out,
            input: Mutex::new(rx),
            timeout: self.opts.login_timeout,
        };
        let res = entry.backend.login_and_unlock(&ui).await;
        self.login_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session);
        match res {
            Ok(()) => {
                self.quick_full_unlock(&account).await;
                let mut ev = self.ev(AuditKind::Unlocked);
                ev.detail = Some(format!("account={account}"));
                self.audit.record(ev);
                let _ = self.events.send(Event::LockStateChanged {
                    account,
                    status: entry.backend.status().await,
                });
                Response::LoginPrompt {
                    session,
                    kind: LoginPromptKind::Done,
                }
            }
            Err(e) => {
                tracing::warn!(%account, "login failed: {e}");
                Response::LoginPrompt {
                    session,
                    kind: LoginPromptKind::Failed {
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    pub async fn login_input(&self, session: Uuid, value: String) -> Response {
        let tx = self
            .login_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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
            .unwrap_or_else(|e| e.into_inner())
            .get(&session)
        {
            Some(s) => {
                s.cancel.store(true, Ordering::SeqCst);
                Response::Ok
            }
            None => err(ErrorCode::NotFound, "no such login session"),
        }
    }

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
                    return err(
                        ErrorCode::NotFound,
                        format!("account `{a}` is not configured"),
                    );
                }
            },
            None => self.accounts.all(),
        };
        for (id, e) in targets {
            // Automatic locks only touch unlocked accounts (no audit noise).
            if cause.is_some() && e.backend.status().await != sesa_backend::BackendStatus::Unlocked
            {
                continue;
            }
            // Quick unlock: keep the wrapped user key (keyless methods are armed here).
            self.quick_before_lock(&id, e.backend.as_ref()).await;
            if let Err(er) = e.backend.lock().await {
                tracing::warn!(account = %id, "lock failed: {er}");
                self.quick_wipe(&id, "lock failed").await;
                continue;
            }
            let mut ev = self.ev(AuditKind::Locked);
            ev.detail = Some(match cause {
                Some(c) => format!("account={id} cause={c}"),
                None => format!("account={id}"),
            });
            self.audit.record(ev);
            let _ = self.events.send(Event::LockStateChanged {
                account: id,
                status: e.backend.status().await,
            });
        }
        Response::Ok
    }
}
