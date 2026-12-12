//! Tauri application: tray, notifications, windows, event forwarding.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sesa_client::proto::{Event, PendingApproval};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Emitter, Manager, RunEvent, Wry};
use tauri_plugin_notification::NotificationExt;

use crate::commands;
use crate::core::{ConnState, Core, UiSink};
use crate::logic::{notification_text, pending_label, tooltip};
use crate::pages::{self, Logins};
use crate::windows;

const ICON_IDLE: &[u8] = include_bytes!("../icons/tray.png");
const ICON_PENDING: &[u8] = include_bytes!("../icons/tray-pending.png");

struct TrayParts {
    tray: TrayIcon<Wry>,
    pending_item: MenuItem<Wry>,
    reopen_item: MenuItem<Wry>,
}

/// Bridges the connection core to the Tauri app.
struct TauriSink {
    app: AppHandle,
    tray: Mutex<Option<TrayParts>>,
    connected: AtomicBool,
    pending: AtomicUsize,
    /// (pending, connected) last applied to the tray; updates only on real changes.
    shown: Mutex<Option<(usize, bool)>>,
}

fn log(msg: &str) {
    eprintln!("sesa-gui: {msg}");
}

impl TauriSink {
    fn refresh_tray(&self) {
        let guard = self.tray.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(t) = guard.as_ref() else { return };
        let n = self.pending.load(Ordering::SeqCst);
        let connected = self.connected.load(Ordering::SeqCst);
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if *shown == Some((n, connected)) {
            return;
        }
        *shown = Some((n, connected));
        drop(shown);
        let _ = t.tray.set_tooltip(Some(tooltip(n, connected)));
        let _ = t.pending_item.set_text(pending_label(n));
        let _ = t.reopen_item.set_enabled(n > 0);
        // Linux AppIndicator shows no tooltip; the title is the visible count.
        let _ = t
            .tray
            .set_title(if n > 0 { Some(n.to_string()) } else { None });
        let icon = if n > 0 { ICON_PENDING } else { ICON_IDLE };
        if let Ok(img) = Image::from_bytes(icon) {
            let _ = t.tray.set_icon(Some(img));
        }
    }

    fn on_main<F: FnOnce(&AppHandle) + Send + 'static>(&self, f: F) {
        let app = self.app.clone();
        let _ = self.app.run_on_main_thread(move || f(&app));
    }
}

impl UiSink for TauriSink {
    fn connection(&self, state: &ConnState) {
        match state {
            ConnState::Connected => log("connected to sesad"),
            ConnState::Disconnected { error, .. } => log(&format!("sesad unavailable: {error}")),
            ConnState::Connecting => {}
        }
        self.connected
            .store(*state == ConnState::Connected, Ordering::SeqCst);
        let _ = self.app.emit("sesa://connection", state);
        self.refresh_tray();
    }

    fn queue(&self, pending: &[PendingApproval]) {
        self.pending.store(pending.len(), Ordering::SeqCst);
        let _ = self.app.emit("sesa://pending", pending);
        self.refresh_tray();
        if pending.is_empty() {
            self.on_main(windows::close_approval);
        }
    }

    fn new_request(&self, p: &PendingApproval) {
        log(&format!("new approval request ({})", p.id));
        let (title, body) = notification_text(p);
        // Notifications are best effort (no notification daemon, permission denied, ...).
        let _ = self
            .app
            .notification()
            .builder()
            .title(title)
            .body(body)
            .show();
        self.on_main(|app| {
            if let Err(e) = windows::open_approval(app) {
                log(&format!("cannot open the approval window: {e}"));
            }
        });
    }

    fn event(&self, ev: &Event) {
        let _ = self.app.emit("sesa://event", ev);
    }
}

fn build_tray(app: &AppHandle, sink: &TauriSink) -> tauri::Result<()> {
    let pending = MenuItem::with_id(app, "pending", pending_label(0), true, None::<&str>)?;
    let reopen = MenuItem::with_id(app, "reopen", "Reopen approval window", false, None::<&str>)?;
    let dash = MenuItem::with_id(app, "dashboard", "Open dashboard", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock all", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&pending, &reopen, &dash, &lock, &sep, &quit])?;
    let tray = TrayIconBuilder::with_id("sesa")
        .icon(Image::from_bytes(ICON_IDLE)?)
        .tooltip(tooltip(0, false))
        .menu(&menu)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "pending" | "reopen" => {
                let _ = windows::open_approval(app);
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
    *sink.tray.lock().unwrap_or_else(PoisonError::into_inner) = Some(TrayParts {
        tray,
        pending_item: pending,
        reopen_item: reopen,
    });
    Ok(())
}

/// Runs the application until the user quits.
pub fn run(background: bool) {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            let _ = windows::open_dashboard(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            commands::connection,
            commands::status,
            commands::list_pending,
            commands::approval_context,
            commands::decide,
            commands::list_grants,
            commands::revoke,
            commands::update_grant,
            commands::create_grant,
            commands::list_agents,
            commands::audit_tail,
            commands::list_items,
            commands::lock,
            commands::mapping_parse,
            commands::mapping_build,
            commands::mapping_suggest,
            commands::start_sesad,
            commands::open_dashboard,
            commands::open_approval,
            commands::close_approval,
            commands::app_info,
            pages::pick_output,
            pages::profile_list,
            pages::profile_load,
            pages::profile_save,
            pages::profile_delete,
            pages::agent_set_renew,
            pages::agent_remove,
            pages::servers_list,
            pages::server_probe,
            pages::server_add,
            pages::server_edit,
            pages::server_remove,
            pages::account_add,
            pages::account_edit,
            pages::account_remove,
            pages::login_start,
            pages::login_input,
            pages::login_cancel,
            pages::open_url,
            pages::autostart_get,
            pages::autostart_set,
            pages::settings_info,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let sink = Arc::new(TauriSink {
                app: handle.clone(),
                tray: Mutex::new(None),
                connected: AtomicBool::new(false),
                pending: AtomicUsize::new(0),
                shown: Mutex::new(None),
            });
            // The tray is optional (GNOME without the AppIndicator extension, no D-Bus):
            // notification and windows work without it.
            if let Err(e) = build_tray(&handle, &sink) {
                log(&format!("tray unavailable: {e}"));
            }
            let paths = sesa_client::resolve(None, None, |k| std::env::var(k).ok())
                .map_err(|e| e.to_string())?;
            let core = Core::new(paths, sink);
            app.manage(core.clone());
            app.manage(Arc::new(Logins::default()));
            tauri::async_runtime::spawn(core.run());
            if !background {
                windows::open_dashboard(&handle)?;
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .map(|app| {
            app.run(|_app, event| {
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
