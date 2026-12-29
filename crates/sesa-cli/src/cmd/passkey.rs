//! `sesa passkey get|create`: WebAuthn responses from passkeys in the vault (ADR 0046). The
//! output is bound to one challenge and origin; the private key stays in the daemon.

use sesa_client::{PasskeyCreateParams, PasskeyGetParams, PasskeyOutcome};

use super::print_json;
use crate::cli::PasskeyCmd;
use crate::ctx::{CliError, Ctx, EXIT_DENIED, Res};

/// Prints the response as JSON, or fails with the reason of a refusal.
fn answer<T: serde::Serialize>(out: PasskeyOutcome<T>) -> Res<u8> {
    match out {
        PasskeyOutcome::Done(v) => print_json(&v),
        PasskeyOutcome::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("denied: {reason}")))
        }
    }
}

/// `sesa passkey`.
pub async fn run(ctx: &Ctx, cmd: PasskeyCmd) -> Res<u8> {
    match cmd {
        PasskeyCmd::Get(a) => {
            let c = ctx.agent(&a.token).await?;
            let p = PasskeyGetParams {
                rp_id: a.rp_id,
                origin: a.origin,
                challenge: a.challenge,
                allow_credentials: a.allow,
                item: a.item,
                reason: a.reason,
            };
            answer(c.passkey_get(p).await?)
        }
        PasskeyCmd::Create(a) => {
            let c = ctx.agent(&a.token).await?;
            let p = PasskeyCreateParams {
                rp_id: a.rp_id,
                rp_name: a.rp_name,
                origin: a.origin,
                challenge: a.challenge,
                user_id: a.user_id,
                user_name: a.user_name,
                user_display_name: a.user_display_name,
                exclude_credentials: a.exclude,
                item: a.item,
                name: a.name,
                placement: sesa_core::secret::PlacementHints {
                    org: a.org,
                    collections: a.collection,
                    folder: a.folder,
                    ..Default::default()
                },
                reason: a.reason,
            };
            answer(c.passkey_create(p).await?)
        }
    }
}
