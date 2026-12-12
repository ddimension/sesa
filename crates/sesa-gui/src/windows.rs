//! Window management: dashboard and approval window (one frontend bundle, view selected by
//! an initialization script).

use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

pub const DASHBOARD: &str = "dashboard";
pub const APPROVAL: &str = "approval";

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

/// Opens (or raises) the approval window: always on top, centered. If the platform refuses
/// to give it focus the window is still visible and the user is asked for attention.
pub fn open_approval(app: &AppHandle) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window(APPROVAL) {
        if !w.is_visible().unwrap_or(true) {
            // Reused window: reload the page so that no state of the previous request is left.
            let _ = w.eval("window.location.reload()");
        }
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return Ok(());
    }
    let w = WebviewWindowBuilder::new(app, APPROVAL, WebviewUrl::App("index.html".into()))
        .title("sesa - approval request")
        .inner_size(680.0, 820.0)
        .min_inner_size(520.0, 360.0)
        .always_on_top(true)
        .center()
        .focused(true)
        .initialization_script(view_script("approval"))
        .build()?;
    // Never destroy the window (that triggers `Gtk-CRITICAL gtk_widget_get_scale_factor`
    // assertions from the webview on GTK); closing hides it and the next request reuses it.
    let hidden = w.clone();
    w.on_window_event(move |e| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = e {
            api.prevent_close();
            let _ = hidden.hide();
        }
    });
    let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
    Ok(())
}

pub fn close_approval(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(APPROVAL) {
        let _ = w.hide();
    }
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
