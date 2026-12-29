//! Passkey requests (ADR 0046): the daemon computes WebAuthn responses with the passkeys of
//! Bitwarden login items; the private key never reaches the client.

use sesa_core::secret::PlacementHints;
use sesa_ipc::proto::{PasskeyAssertion, PasskeyRegistration, Request, Response};

use crate::client::Client;
use crate::error::{Error, Result};

/// Parameters of a WebAuthn assertion.
#[derive(Debug, Clone, Default)]
pub struct PasskeyGetParams {
    /// Relying party id.
    pub rp_id: String,
    /// Origin of the page.
    pub origin: String,
    /// Challenge (base64url).
    pub challenge: String,
    /// Allowed credential ids (base64url); empty = any.
    pub allow_credentials: Vec<String>,
    /// Item holding the passkey; `None`: sesa searches.
    pub item: Option<String>,
    /// Shown to the approver.
    pub reason: String,
}

/// Parameters of a passkey registration.
#[derive(Debug, Clone, Default)]
pub struct PasskeyCreateParams {
    /// Relying party id.
    pub rp_id: String,
    /// Relying party name.
    pub rp_name: Option<String>,
    /// Origin of the page.
    pub origin: String,
    /// Challenge (base64url).
    pub challenge: String,
    /// User handle (base64url).
    pub user_id: String,
    /// User name.
    pub user_name: String,
    /// User display name.
    pub user_display_name: Option<String>,
    /// Credential ids that must not exist yet (base64url).
    pub exclude_credentials: Vec<String>,
    /// Existing login item; `None`: a new one.
    pub item: Option<String>,
    /// Name of the new item.
    pub name: Option<String>,
    /// Placement suggestions for the new item.
    pub placement: PlacementHints,
    /// Shown to the approver.
    pub reason: String,
}

/// Result of a passkey request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyOutcome<T> {
    /// The response for the relying party.
    Done(T),
    /// Refused (policy, approver, timeout, no passkey).
    Denied {
        /// Why.
        reason: String,
    },
}

impl Client {
    /// A WebAuthn assertion; blocks while the approval is pending.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn passkey_get(
        &self,
        p: PasskeyGetParams,
    ) -> Result<PasskeyOutcome<PasskeyAssertion>> {
        let r = self
            .call(Request::PasskeyGet {
                rp_id: p.rp_id,
                origin: p.origin,
                challenge: p.challenge,
                allow_credentials: p.allow_credentials,
                item: p.item,
                reason: p.reason,
            })
            .await?;
        match r {
            Response::PasskeyAssertion(a) => Ok(PasskeyOutcome::Done(a)),
            Response::AccessDenied { reason } => Ok(PasskeyOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Registers a new passkey; blocks while the approval is pending.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn passkey_create(
        &self,
        p: PasskeyCreateParams,
    ) -> Result<PasskeyOutcome<PasskeyRegistration>> {
        let r = self
            .call(Request::PasskeyCreate {
                rp_id: p.rp_id,
                rp_name: p.rp_name,
                origin: p.origin,
                challenge: p.challenge,
                user_id: p.user_id,
                user_name: p.user_name,
                user_display_name: p.user_display_name,
                exclude_credentials: p.exclude_credentials,
                item: p.item,
                name: p.name,
                placement: p.placement,
                reason: p.reason,
            })
            .await?;
        match r {
            Response::PasskeyRegistration(a) => Ok(PasskeyOutcome::Done(a)),
            Response::AccessDenied { reason } => Ok(PasskeyOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }
}
