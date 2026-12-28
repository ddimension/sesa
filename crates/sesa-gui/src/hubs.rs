//! Attached hubs (ADR 0028): target list, status, approvals and the attach flow.
//!
//! The GUI is an approver of the hub through the local daemon, which holds the approver key and
//! the ssh forward. Requests to a hub use a connection with a hub target
//! ([`Core::client_for`](crate::core::Core::client_for), package A1b: every targetable command takes
//! a `source`); the attach flow drives `sesa hub attach`
//! as a child process (one implementation, as for the remote hosts).

use std::collections::BTreeMap;
use std::sync::Arc;

use sesa_client::proto::{HubTargetInfo, PendingApproval};
use tauri::State;

use crate::core::Core;

/// Command result; the error is the message shown in the UI.
type Res<T> = Result<T, String>;
/// The managed connection core.
type Ctx<'a> = State<'a, Arc<Core>>;

/// Hub names come from a text field and reach the command line: letters, digits, `-`, `_`.
#[must_use]
pub fn valid_hub_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// `[user@]host` without anything an option could start with.
#[must_use]
pub fn valid_destination(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.len() <= 200
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '[' | ']')
        })
}

/// Answer of [`hub_targets`].
#[derive(Debug, serde::Serialize)]
pub struct Targets {
    /// Approver public key of this computer.
    pub public_key: Option<String>,
    /// The hubs and their link state.
    pub targets: Vec<HubTargetInfo>,
}

/// Hubs attached to the local daemon.
///
/// # Errors
/// The local daemon is unreachable or refuses.
#[tauri::command]
pub async fn hub_targets(core: Ctx<'_>) -> Res<Targets> {
    let (public_key, targets) = core.client()?.hub_targets().await.map_err(|e| e.to_string())?;
    Ok(Targets { public_key, targets })
}

/// Approvals waiting on the attached hubs, by hub name.
#[must_use]
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn hub_pending(core: Ctx) -> BTreeMap<String, Vec<PendingApproval>> {
    core.hub_pending_all()
}

/// Runs `sesa hub <args>` off the async runtime and returns its JSON.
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

/// Validates the text fields and builds the `sesa hub attach` arguments.
fn attach_args(name: &str, ssh: &str, approver: Option<&str>, extra: &[&str]) -> Res<Vec<String>> {
    if !valid_hub_name(name) || name == crate::source::LOCAL {
        return Err("invalid hub name (letters, digits, `-`, `_`; `local` is reserved)".to_owned());
    }
    if !valid_destination(ssh) {
        return Err("invalid ssh destination".to_owned());
    }
    let mut v = vec!["attach".to_owned(), name.to_owned(), "--ssh".to_owned(), ssh.to_owned()];
    if let Some(a) = approver.filter(|a| !a.is_empty()) {
        if !valid_hub_name(a) {
            return Err("invalid approver name (letters, digits, `-`, `_`)".to_owned());
        }
        v.push("--approver-name".to_owned());
        v.push(a.to_owned());
    }
    v.extend(extra.iter().map(|s| (*s).to_owned()));
    Ok(v)
}

/// The approver name the enrollment command names: the given one, else the host name (what the
/// daemon claims).
fn claimed_name(approver: Option<&str>) -> String {
    approver
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .or_else(|| Some(sesa_client::settings_transfer::local_host_name()))
        .unwrap_or_default()
}

/// Dry run of `sesa hub attach`: the managed ssh block and the public key (nothing is written).
///
/// # Errors
/// Invalid name, destination or approver, or the CLI fails.
#[tauri::command]
pub async fn hub_attach_plan(
    core: Ctx<'_>,
    name: String,
    ssh: String,
    approver: Option<String>,
) -> Res<serde_json::Value> {
    let mut plan =
        sesa_hub(&core, attach_args(&name, &ssh, approver.as_deref(), &["--dry-run"])?).await?;
    // The child may not ask the daemon for the public key (no presence session).
    if plan["public_key"].is_null()
        && let Ok(c) = core.client()
        && let Ok((Some(key), _)) = c.hub_targets().await
    {
        plan["enroll_command"] =
            sesa_client::hub_attach::enroll_command(&claimed_name(approver.as_deref()), &key, true)
                .ok()
                .into();
        plan["public_key"] = key.into();
    }
    Ok(plan)
}

/// Attaches the hub: the attach record in the daemon, the managed ssh block through
/// `sesa hub attach --ssh-config-only`.
///
/// # Errors
/// Invalid name, destination or approver, the daemon refuses or the CLI fails.
#[tauri::command]
pub async fn hub_attach(
    core: Ctx<'_>,
    name: String,
    ssh: String,
    approver: Option<String>,
) -> Res<serde_json::Value> {
    let approver = approver.as_deref();
    // The child probes the hub, the GUI tells the daemon, the child writes the ssh block.
    let plan = sesa_hub(&core, attach_args(&name, &ssh, approver, &["--dry-run"])?).await?;
    let remote =
        plan["remote_socket"].as_str().ok_or("unexpected output of sesa hub attach")?.to_owned();
    let c = core.client()?;
    let existed =
        c.hub_targets().await.map_err(|e| e.to_string())?.1.iter().any(|t| t.name == name);
    let (target, public_key) = c
        .hub_attach(&name, Some(&ssh), approver, Some(&remote))
        .await
        .map_err(|e| e.to_string())?;
    let written = sesa_hub(&core, write_args(&name, &ssh, approver, &remote)?).await;
    let mut out = match written {
        Ok(v) => v,
        Err(e) => {
            // no half set-up hub; the error of the run is what the user needs
            if !existed {
                let _ = c.hub_detach(&name).await;
            }
            return Err(e);
        }
    };
    out["public_key"] = public_key.into();
    out["target"] = serde_json::to_value(target).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Arguments of the run that writes the managed ssh block.
fn write_args(name: &str, ssh: &str, approver: Option<&str>, remote: &str) -> Res<Vec<String>> {
    let mut v = attach_args(name, ssh, approver, &["--yes", "--ssh-config-only"])?;
    // one argument: a value from the hub is never read as an option
    v.push(format!("--socket-path={remote}"));
    Ok(v)
}

/// `sesa hub detach` for an attached hub.
///
/// # Errors
/// Invalid name, or the CLI fails.
#[tauri::command]
pub async fn hub_detach(core: Ctx<'_>, name: String) -> Res<()> {
    if !valid_hub_name(&name) {
        return Err("invalid hub name".to_owned());
    }
    core.client()?.hub_detach(&name).await.map_err(|e| e.to_string())?;
    let args = vec!["detach".to_owned(), name, "--ssh-config-only".to_owned()];
    sesa_hub(&core, args).await.map(|_| ())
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
        assert!(attach_args("h", "-oX", None, &[]).is_err());
        assert!(
            attach_args("local", "a@b", None, &[]).is_err(),
            "`local` is the name of this computer"
        );
        assert_eq!(
            attach_args("h", "a@b", None, &["--yes"]).unwrap(),
            ["attach", "h", "--ssh", "a@b", "--yes"]
        );
        assert_eq!(
            attach_args("h", "a@b", Some("laptop"), &[]).unwrap(),
            ["attach", "h", "--ssh", "a@b", "--approver-name", "laptop"]
        );
        assert!(attach_args("h", "a@b", Some("a b"), &[]).is_err());
        assert_eq!(
            write_args("h", "a@b", None, "/run/x.sock").unwrap(),
            [
                "attach",
                "h",
                "--ssh",
                "a@b",
                "--yes",
                "--ssh-config-only",
                "--socket-path=/run/x.sock"
            ]
        );
        assert_eq!(claimed_name(Some("laptop")), "laptop");
    }
}
