//! Tauri application: tray, notifications, windows, event forwarding.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sesa_client::proto::{Event, PendingApproval};
use sesa_core::ids::SecretId;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Emitter, Manager, RunEvent, Wry};
use tauri_plugin_notification::NotificationExt;

use crate::commands;
use crate::core::{ConnState, Core, UiSink};
use crate::logic::{
    became_locked, config_pending_text, hub_locked_text, notification_text, pending_label, tooltip,
    unlock_needed_text,
};
use crate::pages::{self, Logins};
use crate::windows;

/// PNG of the tray icon when nothing waits.
#[cfg(not(target_os = "macos"))]
const ICON_IDLE: &[u8] = include_bytes!("../icons/tray.png");
/// PNG of the tray icon while something waits for the user.
#[cfg(not(target_os = "macos"))]
const ICON_PENDING: &[u8] = include_bytes!("../icons/tray-pending.png");
/// macOS menu bar: a template image (only its alpha counts, the system picks the colour).
#[cfg(target_os = "macos")]
const ICON_IDLE: &[u8] = include_bytes!("../icons/tray-template.png");
/// Template image with a dot, while something waits for the user.
#[cfg(target_os = "macos")]
const ICON_PENDING: &[u8] = include_bytes!("../icons/tray-pending-template.png");

/// Handles of the tray that are updated after creation.
struct TrayParts {
    /// The tray icon itself.
    tray: TrayIcon<Wry>,
    /// Menu entry showing the pending count.
    pending_item: MenuItem<Wry>,
    /// Menu entry that raises the approval window, enabled only while something is pending.
    reopen_item: MenuItem<Wry>,
}

/// Bridges the connection core to the Tauri app.
struct TauriSink {
    /// Handle used to emit events and reach managed state.
    app: AppHandle,
    /// `None` until the tray is built, and for good if it cannot be.
    tray: Mutex<Option<TrayParts>>,
    /// Whether the local daemon connection is up.
    connected: AtomicBool,
    /// Approvals waiting on this computer.
    pending: AtomicUsize,
    /// Approvals waiting on attached hubs (counted in the tray badge, ADR 0028).
    hub_pending: AtomicUsize,
    /// (pending, connected, inbox entries, config change held) last applied to the tray;
    /// updates only on changes.
    shown: Mutex<Option<(usize, bool, usize, bool)>>,
    /// A configuration change waits for a confirmation (ADR 0024).
    config_pending: AtomicBool,
    /// Open inbox entries (mentioned in the tray tooltip).
    inbox_total: AtomicUsize,
    /// Secret ids of the inbox entries already seen (`None` until the first fetch).
    inbox_known: Mutex<Option<HashSet<SecretId>>>,
    /// Last known lock state of every attached hub (a notification when one becomes locked).
    hub_locked: Mutex<std::collections::HashMap<String, Option<bool>>>,
}

/// Writes a diagnostic line to stderr.
fn log(msg: &str) {
    eprintln!("sesa-gui: {msg}");
}

impl TauriSink {
    /// Applies count, connection, inbox and config state to tray icon, title, tooltip and menu.
    fn refresh_tray(&self) {
        let guard = self.tray.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(t) = guard.as_ref() else { return };
        let n = self.pending.load(Ordering::SeqCst) + self.hub_pending.load(Ordering::SeqCst);
        let connected = self.connected.load(Ordering::SeqCst);
        let inbox = self.inbox_total.load(Ordering::SeqCst);
        let config = self.config_pending.load(Ordering::SeqCst);
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if *shown == Some((n, connected, inbox, config)) {
            return;
        }
        *shown = Some((n, connected, inbox, config));
        drop(shown);
        let mut tip = tooltip(n, connected);
        if inbox > 0 {
            tip = format!("{tip} - {inbox} in inbox");
        }
        if config {
            tip = format!("{tip} - configuration change waiting for confirmation");
        }
        let _ = t.tray.set_tooltip(Some(tip));
        let _ = t.pending_item.set_text(pending_label(n));
        let _ = t.reopen_item.set_enabled(n > 0);
        // Linux AppIndicator shows no tooltip; the title is the visible count.
        let _ = t.tray.set_title(match (n, config) {
            (0, false) => None,
            (0, true) => Some("!".to_owned()),
            (n, _) => Some(n.to_string()),
        });
        let icon = if n > 0 || config { ICON_PENDING } else { ICON_IDLE };
        if let Ok(img) = Image::from_bytes(icon) {
            // macOS: plain `set_icon` would drop the template flag.
            #[cfg(target_os = "macos")]
            let _ = t.tray.set_icon_templated(Some(img));
            #[cfg(not(target_os = "macos"))]
            let _ = t.tray.set_icon(Some(img));
        }
    }

    /// Fetches the inbox; with `notify`, shows a notification for every entry not seen before
    /// (agent name only, never a value). Without `notify` it only records the baseline.
    fn check_inbox(&self, notify: bool) {
        let app = self.app.clone();
        tauri::async_runtime::spawn(async move {
            let Some(core) = app.try_state::<Arc<Core>>() else {
                return;
            };
            let Ok(client) = core.client() else { return };
            let Ok(entries) = client.inbox_list().await else {
                return;
            };
            let Some(sink) = app.try_state::<Arc<Self>>() else {
                return;
            };
            let now: HashSet<SecretId> = entries.iter().map(|e| e.secret.secret_id).collect();
            let known =
                sink.inbox_known.lock().unwrap_or_else(PoisonError::into_inner).replace(now);
            sink.inbox_total.store(entries.len(), Ordering::SeqCst);
            if notify && let Some(known) = known {
                for e in entries.iter().filter(|e| !known.contains(&e.secret.secret_id)) {
                    let agent: String = e.agent_name.chars().filter(|c| !c.is_control()).collect();
                    let _ = app
                        .notification()
                        .builder()
                        .title("sesa: new secret in inbox")
                        .body(format!("sesa: new secret in inbox ({agent})"))
                        .show();
                }
            }
            sink.refresh_tray();
        });
    }

    /// Reads whether the daemon holds a configuration change (after connecting).
    fn check_config(&self) {
        let app = self.app.clone();
        tauri::async_runtime::spawn(async move {
            let Some(core) = app.try_state::<Arc<Core>>() else {
                return;
            };
            let Ok(client) = core.client() else { return };
            let Ok(p) = client.config_pending().await else {
                return;
            };
            let Some(sink) = app.try_state::<Arc<Self>>() else {
                return;
            };
            sink.config_pending.store(p.is_some(), Ordering::SeqCst);
            sink.refresh_tray();
        });
    }

    /// Runs `f` on the main thread, where windows have to be handled.
    fn on_main<F: FnOnce(&AppHandle) + Send + 'static>(&self, f: F) {
        let app = self.app.clone();
        let _ = self.app.run_on_main_thread(move || f(&app));
    }
}

impl UiSink for TauriSink {
    fn connection(&self, state: &ConnState) {
        match state {
            ConnState::Connected => {
                log("connected to sesad");
                self.check_inbox(false);
                self.check_config();
            }
            ConnState::Disconnected { error, .. } => log(&format!("sesad unavailable: {error}")),
            ConnState::Connecting => {}
        }
        self.connected.store(*state == ConnState::Connected, Ordering::SeqCst);
        let _ = self.app.emit("sesa://connection", state);
        self.refresh_tray();
    }

    fn queue(&self, pending: &[PendingApproval]) {
        self.pending.store(pending.len(), Ordering::SeqCst);
        let _ = self.app.emit("sesa://pending", pending);
        self.refresh_tray();
        if pending.is_empty() && self.hub_pending.load(Ordering::SeqCst) == 0 {
            self.on_main(windows::close_approval);
        }
    }

    fn hub_queue(&self, pending: &std::collections::BTreeMap<String, Vec<PendingApproval>>) {
        self.hub_pending.store(pending.values().map(Vec::len).sum(), Ordering::SeqCst);
        let _ = self.app.emit("sesa://hub_pending", pending);
        self.refresh_tray();
        if pending.is_empty() && self.pending.load(Ordering::SeqCst) == 0 {
            self.on_main(windows::close_approval);
        }
    }

    fn hub_request(&self, hub: &str, p: &PendingApproval) {
        log(&format!("new approval request on hub {hub} ({})", p.id));
        let (title, body) = notification_text(p);
        let hub: String = hub.chars().filter(|c| !c.is_control()).collect();
        let _ = self
            .app
            .notification()
            .builder()
            .title(format!("{title} (hub: {hub})"))
            .body(body)
            .show();
        // The approval window handles hub requests with the full dialog (package A1b).
        self.on_main(|app| {
            if let Err(e) = windows::open_approval(app, false) {
                log(&format!("cannot open the approval window: {e}"));
            }
        });
    }

    fn new_request(&self, p: &PendingApproval) {
        log(&format!("new approval request ({})", p.id));
        let (title, body) = notification_text(p);
        // Notifications are best effort (no notification daemon, permission denied, ...).
        let _ = self.app.notification().builder().title(title).body(body).show();
        self.on_main(|app| {
            if let Err(e) = windows::open_approval(app, false) {
                log(&format!("cannot open the approval window: {e}"));
            }
        });
    }

    fn event(&self, ev: &Event) {
        let _ = self.app.emit("sesa://event", ev);
        if let Event::HubState { target } = ev {
            let before = self
                .hub_locked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(target.name.clone(), target.locked)
                .flatten();
            if became_locked(before, target.locked) {
                let (title, body) = hub_locked_text(&target.name);
                // Best effort, like the other notifications.
                let _ = self.app.notification().builder().title(title).body(body).show();
            }
        }
        if matches!(ev, Event::InboxChanged) {
            self.check_inbox(true);
        }
        if let Event::ConfigPendingChanged { pending } = ev {
            self.config_pending.store(pending.is_some(), Ordering::SeqCst);
            self.refresh_tray();
            if let Some(p) = pending {
                let (title, body) = config_pending_text(p.weakenings.len());
                let _ = self.app.notification().builder().title(title).body(body).show();
            }
        }
        if let Event::SecurityNotice { title, message } = ev {
            // Best effort, like the other notifications (e.g. a changed ssh host key).
            let _ = self
                .app
                .notification()
                .builder()
                .title(crate::logic::clean(title))
                .body(crate::logic::clean(message))
                .show();
        }
        if let Event::UnlockNeeded { account, .. } = ev {
            // Best effort, like the other notifications.
            let (title, body) = unlock_needed_text(account.as_str());
            let _ = self.app.notification().builder().title(title).body(body).show();
        }
    }
}

/// Creates the tray icon with its menu and stores the handles in `sink`.
fn build_tray(app: &AppHandle, sink: &TauriSink) -> tauri::Result<()> {
    let pending = MenuItem::with_id(app, "pending", pending_label(0), true, None::<&str>)?;
    let reopen = MenuItem::with_id(app, "reopen", "Reopen approval window", false, None::<&str>)?;
    let dash = MenuItem::with_id(app, "dashboard", "Open dashboard", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock all", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&pending, &reopen, &dash, &lock, &sep, &quit])?;
    let builder = TrayIconBuilder::with_id("sesa");
    #[cfg(target_os = "macos")]
    let builder = builder.icon_templated(Image::from_bytes(ICON_IDLE)?);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.icon(Image::from_bytes(ICON_IDLE)?);
    let tray = builder
        .tooltip(tooltip(0, false))
        .menu(&menu)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "pending" | "reopen" => {
                let _ = windows::open_approval(app, true);
            }
            "dashboard" => {
                let _ = windows::open_dashboard(app);
            }
            "lock" => {
                if let Some(core) = app.try_state::<Arc<Core>>()
                    && let Ok(c) = core.client()
                {
                    tauri::async_runtime::spawn(async move {
                        let _ = c.lock(None).await;
                    });
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    *sink.tray.lock().unwrap_or_else(PoisonError::into_inner) =
        Some(TrayParts { tray, pending_item: pending, reopen_item: reopen });
    Ok(())
}

/// Runs the application until the user quits.
#[expect(clippy::too_many_lines, reason = "mostly the command registration list and setup")]
pub fn run(background: bool) {
    crate::hints::init_start();
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            let _ = windows::open_dashboard(app);
        }))
        .plugin(tauri_plugin_notification::init());
    // The updater only installs, and only the MSI: the notification is our own fetch (ADR 0041).
    #[cfg(windows)]
    let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    // The standard menu (About, Hide, Quit, Edit with Cut/Copy/Paste, Window) also works for an
    // accessory app: without its Edit menu a WKWebView has no clipboard shortcuts. A start by
    // the daemon must not take the keyboard from the program the user is typing in.
    #[cfg(target_os = "macos")]
    let builder = builder.enable_macos_default_menu(true).activate_ignoring_other_apps(false);
    let result = builder
        .invoke_handler(tauri::generate_handler![
            commands::connection,
            commands::status,
            commands::list_pending,
            commands::approval_context,
            commands::decide,
            commands::ssh_agent_info,
            commands::status_report,
            commands::config_pending,
            commands::config_decide,
            commands::grants_rekey,
            commands::grants_adopt,
            commands::grants_purge_invalid,
            commands::remotes_list,
            commands::remote_add_plan,
            commands::remote_add,
            commands::remote_upgrade,
            commands::remote_check,
            commands::remote_remove,
            commands::decide_send,
            commands::list_sends,
            commands::revoke_send,
            commands::list_grants,
            commands::review_deep,
            commands::decide_repick,
            commands::revoke,
            commands::update_grant,
            commands::create_grant,
            commands::list_agents,
            commands::audit_tail,
            commands::list_items,
            commands::scope_catalog,
            commands::scope_preview,
            commands::agent_set_scope,
            commands::lock,
            commands::reconnect,
            commands::inbox_list,
            commands::hosts_list,
            commands::host_forget,
            commands::host_rekey_preview,
            commands::host_rekey,
            commands::host_probe,
            commands::placement_options,
            commands::inbox_place,
            commands::set_item_policy,
            commands::inbox_discard,
            commands::mapping_parse,
            commands::mapping_build,
            commands::mapping_suggest,
            commands::start_sesad,
            commands::daemon_version_status,
            commands::restart_daemon,
            commands::open_dashboard,
            commands::open_approval,
            commands::approval_focus,
            commands::close_approval,
            commands::release_approval,
            commands::app_info,
            crate::update::update_info,
            crate::update::update_install,
            pages::pick_output,
            pages::profile_list,
            pages::profile_load,
            pages::profile_save,
            pages::profile_delete,
            pages::agent_set_renew,
            pages::agent_set_relay_trust,
            pages::agent_set_remote_trust,
            pages::agent_remove,
            pages::servers_list,
            pages::server_probe,
            pages::server_add,
            pages::server_edit,
            pages::server_remove,
            pages::account_add,
            pages::account_edit,
            pages::account_remove,
            crate::hubs::hub_targets,
            crate::hubs::hub_pending,
            crate::hubs::hub_attach_plan,
            crate::hubs::hub_attach,
            crate::hubs::hub_detach,
            crate::hints::app_self_status,
            crate::hints::dismiss_hint,
            crate::hints::app_restart,
            crate::hints::doctor_run,
            crate::hints::hub_enroll_terminal,
            pages::login_start,
            pages::login_input,
            pages::login_cancel,
            pages::quick_unlock,
            pages::set_quick_unlock,
            pages::open_url,
            pages::autostart_get,
            pages::autostart_set,
            pages::settings_info,
            pages::settings_schema,
            pages::settings_get,
            pages::settings_apply,
            pages::settings_export,
            pages::settings_import_preview,
            pages::settings_import_apply,
            pages::ssh_agent_set_enabled,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let sink = Arc::new(TauriSink {
                app: handle.clone(),
                tray: Mutex::new(None),
                connected: AtomicBool::new(false),
                pending: AtomicUsize::new(0),
                hub_pending: AtomicUsize::new(0),
                shown: Mutex::new(None),
                config_pending: AtomicBool::new(false),
                inbox_total: AtomicUsize::new(0),
                inbox_known: Mutex::new(None),
                hub_locked: Mutex::new(std::collections::HashMap::new()),
            });
            app.manage(sink.clone());
            // The tray is optional (GNOME without the AppIndicator extension, no D-Bus):
            // notification and windows work without it.
            match build_tray(&handle, &sink) {
                Ok(()) => crate::hints::set_tray_created(true),
                Err(e) => log(&format!("tray unavailable: {e}")),
            }
            let paths = sesa_client::resolve(None, None, |k| std::env::var(k).ok())
                .map_err(|e| e.to_string())?;
            let core = Core::new(paths, sink);
            app.manage(core.clone());
            app.manage(Arc::new(Logins::default()));
            tauri::async_runtime::spawn(crate::update::run(handle.clone(), core.clone()));
            let starter = core.clone();
            tauri::async_runtime::spawn(async move {
                // Start sesad if it is not running (config `autostart_daemon`, once at startup).
                if let Err(e) = sesa_client::daemon::ensure_running(&starter.paths).await {
                    log(&format!("cannot start sesad automatically: {e}"));
                }
                // Windows: a user other than the installing one has no logon task yet. Not
                // awaited: the task scheduler must not delay the connection.
                #[cfg(windows)]
                {
                    let autostart = starter.paths.autostart;
                    tauri::async_runtime::spawn_blocking(move || {
                        match sesa_client::logon_task::set_up_once(autostart) {
                            Ok(true) => log("sesad now starts at logon (scheduled task set up)"),
                            Ok(false) => {}
                            Err(e) => log(&format!("cannot set up the logon task of sesad: {e}")),
                        }
                    });
                }
                core.run().await;
            });
            if !background {
                windows::open_dashboard(&handle)?;
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .map(|app| {
            #[cfg(target_os = "macos")]
            let app = {
                let mut app = app;
                crate::macos::prepare(&mut app);
                app
            };
            app.run(|handle, event| {
                // macOS: the running app was opened again (Finder, Dock, `open -a sesa`).
                #[cfg(target_os = "macos")]
                if let RunEvent::Reopen { has_visible_windows: false, .. } = event {
                    crate::macos::reopened(handle);
                }
                #[cfg(not(target_os = "macos"))]
                let _ = handle;
                // Closing the last window keeps the app (tray, notifications) running; only
                // the explicit Quit exits.
                if let RunEvent::ExitRequested { api, code, .. } = event
                    && code.is_none()
                {
                    api.prevent_exit();
                }
            });
        });
    if let Err(e) = result {
        eprintln!("sesa-gui: {e}");
        std::process::exit(1);
    }
}
