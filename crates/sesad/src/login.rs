//! Interactive login: prompts travel over the approver connection that sent `LoginStart`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use sesa_backend::{BackendError, LoginInteractor};
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::{
    ErrorCode, Event, LoginPromptKind, Response, ResponseEnvelope, ServerMessage,
};
use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;

use crate::{Inner, err};

struct Ui {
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
        self.login_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session, tx);
        let ui = Ui {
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
            .cloned();
        match tx {
            Some(tx) if tx.send(value).await.is_ok() => Response::Ok,
            _ => err(ErrorCode::NotFound, "no such login session"),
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
            if let Err(er) = e.backend.lock().await {
                tracing::warn!(account = %id, "lock failed: {er}");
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
