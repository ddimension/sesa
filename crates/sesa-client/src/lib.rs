//! Async client for `sesad`: connection, request/response correlation, event stream, typed
//! request methods, path/token resolution and the output [`masker`].
//!
//! Used by the `sesa` CLI and the MCP server. Secrets are only exposed where a method hands
//! out [`SecretValue`]s the caller asked for.
//!
//! Windows (ADR 0040): connections are named pipes, commands run in Job Objects ([`sys`]); the
//! ssh tools and hub attach are not supported yet.

pub mod agent_key;
pub mod askpass;
pub mod client;
pub mod config_edit;
pub mod conntest;
pub mod daemon;
pub mod doctor;
/// Errors of this crate.
pub mod error;
pub mod exec;
pub mod fsutil;
pub mod hub_attach;
pub mod local_agent;
pub mod logon_task;
pub mod masker;
pub mod passkey;
pub mod paths;
pub mod profile;
pub mod project;
pub mod proxy_connect;
pub mod relay_probe;
pub mod route;
pub mod session;
pub mod settings_transfer;
pub mod shell;
pub mod ssh_copy;
pub mod ssh_exec;
pub mod ssh_windows;
pub mod sshconf;
pub mod sso_relay;
pub mod su;
pub mod su_secrets;
pub mod sys;
pub mod token;
pub mod update;
pub mod valuefile;
pub mod verify;

pub use agent_key::{AgentCreds, AgentKey, CredSources, ENV_AGENT, load_creds, load_oidc_token};
pub use client::{
    AccessOutcome, AccessParams, CaptureApproval, Client, CreateGrantParams, CreateSecretParams,
    CreatedSecret, DecideParams, HelperParams, LoginStream, PairOutcome, REPROMPT_NOTE, Reload,
    ResponseStream, SearchPage, SearchParams, SendApproved, ShareOutcome, ShareParams,
    SshAgentStatus, SshExecAgent, SshExecOpen, SshExecOpenParams, VerifyOutcome, VerifyParams,
};
pub use error::{Error, Result};
pub use passkey::{PasskeyCreateParams, PasskeyGetParams, PasskeyOutcome};
pub use paths::{ENV_SOCKET, ENV_STATE_DIR, Resolved, read_approver_secret, resolve};
pub use sesa_ipc::forward;
pub use token::{ENV_TOKEN, ENV_TOKEN_FILE, default_token_file, load_token};

// Re-exports so dependents need only this crate for the wire types.
pub use sesa_backend::SESSION_EXPIRED_MARK;
pub use sesa_backend::{
    BackendStatus, CollectionInfo, FolderInfo, ItemKind, ItemSummary, NotificationsReason,
    NotificationsState, OrgInfo, SyncMode,
};
pub use sesa_ipc::proto::{
    self, AccessPart, Event, GrantedPart, PickGroup, Request, Response, Role, SecretValue,
};
