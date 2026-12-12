//! Attached hubs (ADR 0028): target list, status, approvals and the attach flow.
//!
//! The GUI is an approver of the hub through the local daemon, which holds the approver key and
//! the ssh forward. Requests to a hub use a connection with a hub target
//! ([`Core::hub_client`](crate::core::Core::hub_client)); the attach flow drives `sesa hub attach`
//! as a child process (one implementation, as for the remote hosts).

use std::collections::BTreeMap;
use std::sync::Arc;

use sesa_client::DecideParams;
use sesa_client::proto::{HubTargetInfo, PendingApproval, PendingKind, StatusReport};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::RequestId;
use tauri::State;

use crate::core::Core;

type Res<T> = Result<T, String>;
type Ctx<'a> = State<'a, Arc<Core>>;

/// Hub names come from a text field and reach the command line: letters, digits, `-`, `_`.
pub fn valid_hub_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// `[user@]host` without anything an option could start with.
pub fn valid_destination(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.len() <= 200
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '[' | ']')
        })
}

#[derive(serde::Serialize)]
pub struct Targets {
    pub public_key: Option<String>,
    pub targets: Vec<HubTargetInfo>,
}

#[tauri::command]
pub async fn hub_targets(core: Ctx<'_>) -> Res<Targets> {
    let (public_key, targets) = core
        .client()?
        .hub_targets()
        .await
        .map_err(|e| e.to_string())?;
    Ok(Targets {
        public_key,
        targets,
    })
}

/// Approvals waiting on the attached hubs, by hub name.
#[tauri::command]
pub fn hub_pending(core: Ctx) -> BTreeMap<String, Vec<PendingApproval>> {
    core.hub_pending_all()
}

#[tauri::command]
pub async fn hub_status(core: Ctx<'_>, hub: String) -> Res<StatusReport> {
    core.hub_client(&hub)
        .await?
        .status_report(None)
        .await
        .map_err(|e| e.to_string())
}

/// Quick decision on a hub approval: deny, or approve once for a plain access request. Anything
/// with grant parameters to choose (pairing scope, mappings of item-less requests, reveal, ssh,
/// send) stays with `sesa --hub NAME approve`.
#[tauri::command]
pub async fn hub_decide(
    core: Ctx<'_>,
    hub: String,
    request_id: RequestId,
    approve: bool,
) -> Res<()> {
    let mut params = DecideParams::deny(request_id);
    if approve {
        let list = core.hub_pending_all();
        let p = list
            .get(&hub)
            .and_then(|l| l.iter().find(|p| p.id == request_id))
            .ok_or("the request is no longer pending")?;
        match &p.kind {
            PendingKind::Access {
                mode, ssh: None, ..
            } if *mode != sesa_core::model::AccessMode::Reveal => {}
            _ => {
                return Err(
                    "this request needs grant options: use `sesa --hub NAME approve`".to_owned(),
                );
            }
        }
        params.approve = true;
        params.duration = GrantDuration::Once;
    }
    core.hub_client(&hub)
        .await?
        .decide(params)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn hub_lock(
    core: Ctx<'_>,
    hub: String,
    account: Option<sesa_core::ids::AccountId>,
) -> Res<()> {
    core.hub_client(&hub)
        .await?
        .lock(account)
        .await
        .map_err(|e| e.to_string())
}

async fn sesa_hub(core: &Core, args: Vec<String>) -> Res<serde_json::Value> {
    let sesa = crate::commands::sesa_binary()?;
    let socket = core.paths.socket.clone();
    let config = core.paths.config_file.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::remotes::run_in("hub", &sesa, &socket, &config, &a)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn attach_args(name: &str, ssh: &str, extra: &[&str]) -> Res<Vec<String>> {
    if !valid_hub_name(name) {
        return Err("invalid hub name (letters, digits, `-`, `_`)".to_owned());
    }
    if !valid_destination(ssh) {
        return Err("invalid ssh destination".to_owned());
    }
    let mut v = vec![
        "attach".to_owned(),
        name.to_owned(),
        "--ssh".to_owned(),
        ssh.to_owned(),
    ];
    v.extend(extra.iter().map(|s| (*s).to_owned()));
    Ok(v)
}

/// Dry run of `sesa hub attach`: the managed ssh block and the public key (nothing is written).
#[tauri::command]
pub async fn hub_attach_plan(core: Ctx<'_>, name: String, ssh: String) -> Res<serde_json::Value> {
    sesa_hub(&core, attach_args(&name, &ssh, &["--dry-run"])?).await
}

/// `sesa hub attach --yes`: writes the managed ssh block and the attach record.
#[tauri::command]
pub async fn hub_attach(core: Ctx<'_>, name: String, ssh: String) -> Res<serde_json::Value> {
    sesa_hub(&core, attach_args(&name, &ssh, &["--yes"])?).await
}

#[tauri::command]
pub async fn hub_detach(core: Ctx<'_>, name: String) -> Res<()> {
    if !valid_hub_name(&name) {
        return Err("invalid hub name".to_owned());
    }
    sesa_hub(&core, vec!["detach".to_owned(), name])
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_destinations_are_validated() {
        assert!(valid_hub_name("hub-1_a") && !valid_hub_name("") && !valid_hub_name("a b"));
        assert!(!valid_hub_name("-x\n"));
        assert!(valid_destination("admin@hub.example.org") && valid_destination("hub:22"));
        assert!(!valid_destination("-oProxyCommand=x") && !valid_destination("a b"));
        assert!(attach_args("h", "-oX", &[]).is_err());
        assert_eq!(
            attach_args("h", "a@b", &["--yes"]).unwrap(),
            ["attach", "h", "--ssh", "a@b", "--yes"]
        );
    }
}
