//! Window management: dashboard and approval window (one frontend bundle, view selected by
//! an initialization script).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

pub const DASHBOARD: &str = "dashboard";
pub const APPROVAL: &str = "approval";

/// While true the approval window stays open although the queue is empty: it shows the result
/// dialog of an approved Send (URL and password, shown once). Reset by `release_approval`.
static HOLD_APPROVAL: AtomicBool = AtomicBool::new(false);

pub fn hold_approval(hold: bool) {
    HOLD_APPROVAL.store(hold, Ordering::SeqCst);
}

/// The request the approval window should show first (clicked on the Approvals page).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FocusRequest {
    pub source: String,
    pub request_id: String,
}

static FOCUS: Mutex<Option<FocusRequest>> = Mutex::new(None);

/// Remembers the request to show (read by a window that is just created or reloaded) and tells
/// a window that is already showing.
pub fn focus_request(app: &AppHandle, f: FocusRequest) {
    *FOCUS.lock().unwrap_or_else(PoisonError::into_inner) = Some(f.clone());
    let _ = app.emit_to(APPROVAL, "sesa://approval_focus", f);
}

/// Takes the pending focus request (once).
pub fn take_focus() -> Option<FocusRequest> {
    FOCUS.lock().unwrap_or_else(PoisonError::into_inner).take()
}

fn view_script(view: &str) -> String {
    format!("window.__SESA_VIEW__ = '{view}';")
}

pub fn open_dashboard(app: &AppHandle) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window(DASHBOARD) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(app, DASHBOARD, WebviewUrl::App("index.html".into()))
        .title("sesa")
        .inner_size(1040.0, 720.0)
        .min_inner_size(720.0, 480.0)
        .initialization_script(view_script("dashboard"))
        .build()?;
    Ok(())
}

/// Opens (or raises) the approval window: always on top, centered. A window that opens by
/// itself because a request arrived (`take_focus` = false) never takes the keyboard focus, so
/// keystrokes meant for another window do not land in it; the user is asked for attention
/// instead (`request_user_attention`). `take_focus` = true is for deliberate actions of the
/// user (tray menu, Approvals page). The page ignores keys for a moment after it gains focus.
pub fn open_approval(app: &AppHandle, take_focus: bool) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window(APPROVAL) {
        if !w.is_visible().unwrap_or(true) {
            // Reused window: its page was already reset when it was hidden (`hide_approval`).
            hold_approval(false);
        }
        let _ = w.unminimize();
        let _ = w.show();
        // The page arms its input guard (keys and clicks ignored for a moment) on this event:
        // the page was loaded while hidden, so its own start-up guard is long over.
        let _ = app.emit_to(APPROVAL, "sesa://approval_shown", ());
        if take_focus {
            let _ = w.set_focus();
        } else {
            let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
        }
        return Ok(());
    }
    let w = WebviewWindowBuilder::new(app, APPROVAL, WebviewUrl::App("index.html".into()))
        .title("sesa - approval request")
        .inner_size(680.0, 820.0)
        .min_inner_size(520.0, 360.0)
        .always_on_top(true)
        .center()
        .focused(take_focus)
        .initialization_script(view_script("approval"))
        .build()?;
    // Never destroy the window (that triggers `Gtk-CRITICAL gtk_widget_get_scale_factor`
    // assertions from the webview on GTK); closing hides it and the next request reuses it.
    let hidden = w.clone();
    w.on_window_event(move |e| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = e {
            api.prevent_close();
            hide_approval(&hidden);
        }
    });
    let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
    Ok(())
}

/// Hides the approval window (not while it shows a Send result, see `hold_approval`).
pub fn close_approval(app: &AppHandle) {
    if HOLD_APPROVAL.load(Ordering::SeqCst) {
        return;
    }
    if let Some(w) = app.get_webview_window(APPROVAL) {
        hide_approval(&w);
    }
}

/// Hides the approval window and reloads its page right away, so that no state of the previous
/// request is left and the next request finds a ready page (the reload used to happen when the
/// window was shown again, which made it appear blank while the store of all sources loaded).
fn hide_approval(w: &tauri::WebviewWindow) {
    let _ = w.hide();
    let _ = w.eval("window.location.reload()");
}

#[cfg(test)]
mod tests {
    #[test]
    fn view_script_sets_view() {
        assert_eq!(
            super::view_script("approval"),
            "window.__SESA_VIEW__ = 'approval';"
        );
    }
}
