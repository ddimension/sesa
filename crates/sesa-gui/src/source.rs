//! Sources (package A1b): the GUI operates its local daemon and every attached hub in parallel.
//! A source is `local` or the name of an attached hub; a hub is reached through the local daemon
//! ([`Core::hub_client`](crate::core::Core::hub_client)).
//!
//! Every Tauri command is classified once, in [`COMMANDS`]: that list is the reviewable summary
//! and the tests below keep it in step with the code (every registered command is listed, and
//! exactly the targetable ones take a `source` argument).

use sesa_client::proto::HubTargetInfo;

/// The daemon a request goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// This computer's daemon.
    Local,
    /// An attached hub, by name.
    Hub(String),
}

/// Name of the local source in the UI and in command arguments.
pub const LOCAL: &str = "local";

impl Source {
    /// `None`, empty and `local` are this computer; anything else must be a valid hub name.
    ///
    /// # Errors
    /// Not `local` and not a valid hub name.
    pub fn parse(s: Option<&str>) -> Result<Self, String> {
        match s {
            None | Some("" | LOCAL) => Ok(Self::Local),
            Some(h) if crate::hubs::valid_hub_name(h) => Ok(Self::Hub(h.to_owned())),
            Some(_) => Err("invalid source name (this computer or an attached hub)".to_owned()),
        }
    }
}

/// Checks that `name` is an attached hub that can be reached right now.
///
/// # Errors
/// The hub is unknown or not attached.
pub fn check_attached(targets: &[HubTargetInfo], name: &str) -> Result<(), String> {
    match targets.iter().find(|t| t.name == name) {
        None => Err(format!("unknown source `{name}`: no such hub is attached")),
        Some(t) if t.state != "attached" => {
            Err(format!("hub `{name}` is not reachable right now ({})", t.state.replace('_', " ")))
        }
        Some(_) => Ok(()),
    }
}

/// How a command relates to sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Takes `source: Option<String>`: answered by the local daemon or by an attached hub.
    Targetable,
    /// Reads or changes this computer only (files, config, local daemon, windows). Has no
    /// `source` argument; the frontend refuses to send it for another source.
    LocalOnly,
    /// Needs no daemon at all (pure helpers, state of the GUI itself).
    Pure,
}

use Class::{LocalOnly, Pure, Targetable};

/// Classification of every Tauri command.
pub const COMMANDS: &[(&str, Class)] = &[
    // --- status, unlock, approvals
    ("status", Targetable),
    ("status_report", Targetable),
    ("lock", Targetable),
    ("reconnect", Targetable),
    ("login_start", Targetable),
    ("login_cancel", Targetable),
    ("login_input", Pure),
    ("list_pending", Targetable),
    ("approval_context", Targetable),
    ("decide", Targetable),
    ("review_deep", Targetable),
    ("decide_repick", Targetable),
    ("decide_send", Targetable),
    ("config_pending", Targetable),
    ("config_decide", Targetable),
    ("grants_rekey", Targetable),
    ("grants_adopt", Targetable),
    ("grants_purge_invalid", Targetable),
    // --- grants, agents, activity, items, inbox
    ("list_grants", Targetable),
    ("revoke", Targetable),
    ("update_grant", Targetable),
    ("create_grant", Targetable),
    ("list_agents", Targetable),
    ("agent_set_renew", Targetable),
    ("agent_set_relay_trust", Targetable),
    ("agent_set_remote_trust", Targetable),
    ("agent_remove", Targetable),
    ("agent_set_scope", Targetable),
    ("audit_tail", Targetable),
    ("list_items", Targetable),
    ("scope_catalog", Targetable),
    ("scope_preview", Targetable),
    ("pick_output", Targetable),
    ("inbox_list", Targetable),
    ("placement_options", Targetable),
    ("inbox_place", Targetable),
    ("inbox_discard", Targetable),
    // --- ssh host inventory (ADR 0038); the probe runs ssh on this computer
    ("hosts_list", Targetable),
    ("host_forget", Targetable),
    ("host_rekey_preview", Targetable),
    ("host_rekey", Targetable),
    ("host_probe", LocalOnly),
    // --- settings: read-only for a hub (`SettingsGet`), everything else is this computer's file
    ("settings_get", Targetable),
    ("settings_schema", Pure),
    ("settings_info", LocalOnly),
    ("settings_apply", LocalOnly),
    ("settings_export", LocalOnly),
    ("settings_import_preview", LocalOnly),
    ("settings_import_apply", LocalOnly),
    // --- local only: servers and accounts, hubs, remote hosts, ssh-agent, sends, quick unlock,
    //     item policy, daemon control, profiles, windows
    ("servers_list", LocalOnly),
    ("server_probe", LocalOnly),
    ("server_add", LocalOnly),
    ("server_edit", LocalOnly),
    ("server_remove", LocalOnly),
    ("account_add", LocalOnly),
    ("account_edit", LocalOnly),
    ("account_remove", LocalOnly),
    ("hub_targets", LocalOnly),
    ("hub_pending", LocalOnly),
    ("hub_attach_plan", LocalOnly),
    ("hub_attach", LocalOnly),
    ("hub_detach", LocalOnly),
    ("remotes_list", LocalOnly),
    ("remote_add_plan", LocalOnly),
    ("remote_add", LocalOnly),
    ("remote_upgrade", LocalOnly),
    ("remote_check", LocalOnly),
    ("remote_remove", LocalOnly),
    ("ssh_agent_info", LocalOnly),
    ("ssh_agent_set_enabled", LocalOnly),
    ("list_sends", LocalOnly),
    ("revoke_send", LocalOnly),
    ("quick_unlock", LocalOnly),
    ("set_quick_unlock", LocalOnly),
    ("set_item_policy", LocalOnly),
    ("start_sesad", LocalOnly),
    ("restart_daemon", LocalOnly),
    ("daemon_version_status", LocalOnly),
    ("connection", LocalOnly),
    ("autostart_get", LocalOnly),
    ("autostart_set", LocalOnly),
    ("profile_list", LocalOnly),
    ("profile_load", LocalOnly),
    ("profile_save", LocalOnly),
    ("profile_delete", LocalOnly),
    ("open_dashboard", LocalOnly),
    ("open_approval", LocalOnly),
    ("approval_focus", Pure),
    ("close_approval", LocalOnly),
    ("release_approval", LocalOnly),
    // --- pure helpers
    ("mapping_parse", Pure),
    ("mapping_build", Pure),
    ("mapping_suggest", Pure),
    ("open_url", Pure),
    ("app_info", Pure),
    // --- updates of this computer's GUI
    ("update_info", LocalOnly),
    ("update_install", LocalOnly),
    // --- usability hints, doctor and the attach wizard's terminal (this computer only)
    ("app_self_status", LocalOnly),
    ("dismiss_hint", LocalOnly),
    ("app_restart", LocalOnly),
    ("doctor_run", LocalOnly),
    ("hub_enroll_terminal", LocalOnly),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str, state: &str) -> HubTargetInfo {
        serde_json::from_value(serde_json::json!({
            "name": name, "state": state, "approver_name": "laptop",
            "socket": "/x", "remote_socket": "/y",
        }))
        .unwrap()
    }

    #[test]
    fn parses_sources() {
        assert_eq!(Source::parse(None), Ok(Source::Local));
        assert_eq!(Source::parse(Some("local")), Ok(Source::Local));
        assert_eq!(Source::parse(Some("")), Ok(Source::Local));
        assert_eq!(Source::parse(Some("office")), Ok(Source::Hub("office".into())));
        assert!(Source::parse(Some("a b")).is_err());
        assert!(Source::parse(Some("../x")).is_err());
    }

    #[test]
    fn only_attached_hubs_resolve() {
        let t = [target("office", "attached"), target("lab", "ssh_down")];
        assert!(check_attached(&t, "office").is_ok());
        let e = check_attached(&t, "lab").unwrap_err();
        assert!(e.contains("ssh down"), "{e}");
        let e = check_attached(&t, "nope").unwrap_err();
        assert!(e.contains("no such hub"), "{e}");
    }

    /// Names and signatures of the `#[tauri::command]` functions of a source file.
    fn commands_in(src: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut rest = src;
        while let Some(i) = rest.find("#[tauri::command]") {
            rest = &rest[i + "#[tauri::command]".len()..];
            let f = rest.find("fn ").expect("fn after the attribute");
            let after = &rest[f + 3..];
            let name_end = after.find('(').unwrap();
            let name = after[..name_end].trim().to_owned();
            let mut depth = 0usize;
            let mut sig_end = name_end;
            for (k, c) in after[name_end..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            sig_end = name_end + k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            out.push((name, after[name_end..sig_end].to_owned()));
        }
        out
    }

    fn all_commands() -> Vec<(String, String)> {
        [
            include_str!("commands.rs"),
            include_str!("pages.rs"),
            include_str!("hubs.rs"),
            include_str!("hints.rs"),
            include_str!("update.rs"),
        ]
        .into_iter()
        .flat_map(commands_in)
        .collect()
    }

    #[test]
    fn every_command_is_classified_and_only_targetable_ones_take_a_source() {
        let found = all_commands();
        assert!(found.len() > 60, "{}", found.len());
        for (name, sig) in &found {
            let class = COMMANDS
                .iter()
                .find(|(n, _)| n == name)
                .unwrap_or_else(|| panic!("command `{name}` is not classified in COMMANDS"))
                .1;
            let has_source = sig
                .split(',')
                .any(|p| p.trim().trim_start_matches('(').trim() == "source: Option<String>");
            assert_eq!(
                has_source,
                class == Targetable,
                "`{name}` is {class:?} but its signature {}",
                if has_source { "has a source" } else { "has no source" }
            );
        }
        for (name, _) in COMMANDS {
            assert!(
                found.iter().any(|(n, _)| n == name),
                "`{name}` is classified but no such command exists"
            );
        }
    }

    #[test]
    fn registered_handlers_match_the_classification() {
        let app = include_str!("app.rs");
        let start = app.find("generate_handler![").unwrap();
        let list = &app[start..app[start..].find(']').unwrap() + start];
        let registered: Vec<&str> =
            list.lines().filter_map(|l| l.trim().strip_suffix(',')?.rsplit("::").next()).collect();
        for r in &registered {
            assert!(COMMANDS.iter().any(|(n, _)| n == r), "`{r}` is registered but not classified");
        }
        for (n, _) in COMMANDS {
            assert!(registered.contains(n), "`{n}` is classified but not registered");
        }
    }
}
