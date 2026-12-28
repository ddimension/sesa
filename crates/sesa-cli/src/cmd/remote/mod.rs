//! `sesa remote add|list|status|remove|upgrade` (R1b): comfortable setup of remote hosts that run
//! `sesad --relay` behind an `ssh -R` socket forward (ADR 0016, ADR 0018, docs/integration/remote-ssh.md).
//!
//! This is a human/approver tool on the desktop. It uses the user's normal `ssh` client, never
//! sudo, writes only the managed ssh config file (`config.d/sesa`) and one `Include` line, and
//! copies the static binaries with a sha256 check. Every step is idempotent; `--dry-run` shows
//! the plan including the diff of every local file.

mod diff;
mod flow;
pub(super) mod probe;
mod rconfig;
use sesa_client::sshconf;
pub mod store;
mod transport;
mod ver;

use crate::cli::RemoteCmd;
use crate::ctx::{Ctx, Res};

/// `sesa remote`.
pub async fn run(ctx: &Ctx, cmd: RemoteCmd) -> Res<u8> {
    match cmd {
        RemoteCmd::Add(a) => flow::add(ctx, a).await,
        RemoteCmd::List => flow::list(ctx).await,
        RemoteCmd::Status { name } => flow::status(ctx, name).await,
        RemoteCmd::Remove(a) => flow::remove(ctx, a).await,
        RemoteCmd::Upgrade(a) => flow::upgrade(ctx, a).await,
    }
}
