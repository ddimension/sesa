//! macOS behaviour of the GUI (ADR 0048): the app lives in the menu bar as an accessory app and
//! shows a Dock icon only while the dashboard is open; the approval window appears in front on
//! all Spaces without taking the keyboard from the program the user is typing in.
//!
//! Everything here runs on the main thread (see [`on_main`]).

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSWindow, NSWindowCollectionBehavior};
use tauri::{ActivationPolicy, AppHandle, Manager, WebviewWindow};

use crate::core::{ConnState, Core};
use crate::windows::{self, APPROVAL, DASHBOARD};

/// When the app started.
static STARTED: OnceLock<Instant> = OnceLock::new();

/// How long after the start a Reopen takes no focus.
const SETTLE: Duration = Duration::from_secs(5);

/// Before the event loop starts: no Dock icon while only the menu bar item is there.
pub fn prepare(app: &mut tauri::App) {
    STARTED.get_or_init(Instant::now);
    app.set_activation_policy(ActivationPolicy::Accessory);
}

/// Runs `open` on the main thread, where `AppKit` has to be used (inline if already there).
///
/// # Errors
/// The main thread cannot be reached.
pub fn on_main(
    app: &AppHandle,
    open: impl FnOnce(&AppHandle) -> tauri::Result<()> + Send + 'static,
) -> tauri::Result<()> {
    let handle = app.clone();
    app.run_on_main_thread(move || {
        if let Err(e) = open(&handle) {
            eprintln!("sesa-gui: cannot open a window: {e}");
        }
    })
}

/// The running app was opened again and shows no window: the approval window if something
/// waits (the daemon opens the app with `open -g` then, which must not take the keyboard), else
/// the dashboard. Just after the start and without a daemon connection the queue is unknown, so
/// the dashboard takes no focus then: a Finder or Spotlight double click activates the app by
/// itself and still brings it to the front.
pub fn reopened(app: &AppHandle) {
    let core = app.try_state::<Arc<Core>>();
    let waiting = core.as_ref().is_some_and(|c| !c.pending().is_empty());
    let settled = core.is_some_and(|c| c.conn_state() == ConnState::Connected)
        && STARTED.get().is_some_and(|t| t.elapsed() >= SETTLE);
    let opened = if waiting {
        windows::open_approval(app, false)
    } else if settled {
        windows::open_dashboard(app)
    } else {
        windows::open_dashboard_quietly(app)
    };
    if let Err(e) = opened {
        eprintln!("sesa-gui: cannot open a window: {e}");
    }
}

/// The application object; `None` off the main thread.
fn application() -> Option<objc2::rc::Retained<NSApplication>> {
    MainThreadMarker::new().map(NSApplication::sharedApplication)
}

/// Before the dashboard is shown: Dock icon and Cmd-Tab entry, and no longer hidden. Without
/// `take_focus` unhiding does not activate the application.
pub fn dashboard_opening(app: &AppHandle, take_focus: bool) {
    let _ = app.set_activation_policy(ActivationPolicy::Regular);
    let Some(ns) = application() else { return };
    if take_focus {
        ns.unhide(None);
    } else if ns.isHidden() {
        ns.unhideWithoutActivation();
    }
}

/// Goes back to the menu bar only once the dashboard is closed.
pub fn watch_dashboard(w: &WebviewWindow) {
    let app = w.app_handle().clone();
    w.on_window_event(move |e| {
        if let tauri::WindowEvent::Destroyed = e {
            let _ = app.set_activation_policy(ActivationPolicy::Accessory);
            let approval_visible =
                app.get_webview_window(APPROVAL).is_some_and(|a| a.is_visible().unwrap_or(false));
            if !approval_visible {
                // Give the keyboard back to the program the user was in before.
                let _ = app.hide();
            }
        }
    });
}

/// Shows the approval window: on every Space, also over full screen applications, above other
/// windows (the level comes from `always_on_top`). Without `take_focus` it is only ordered
/// front: the application is not activated and the window does not become key, so keystrokes
/// stay where they were. A click into it focuses it as usual.
///
/// # Errors
/// The native window is not available.
pub fn show_approval(w: &WebviewWindow, take_focus: bool) -> tauri::Result<()> {
    let ptr = w.ns_window()?;
    let (Some(app), false) = (application(), ptr.is_null()) else {
        return w.show();
    };
    // SAFETY: `ns_window` returns the live `NSWindow` of `w`, which the runtime keeps while `w`
    // exists; we are on the main thread (`application` returned a value) and keep the reference
    // only for the duration of this function.
    #[expect(unsafe_code, reason = "AppKit calls Tauri does not offer")]
    let window: &NSWindow = unsafe { &*ptr.cast::<NSWindow>() };
    window.setCollectionBehavior(
        window.collectionBehavior()
            | NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::FullScreenAuxiliary,
    );
    // A hidden application shows no windows; unhiding this way does not activate it.
    if app.isHidden() {
        app.unhideWithoutActivation();
    }
    if take_focus {
        w.show()?;
        w.set_focus()
    } else {
        window.orderFrontRegardless();
        Ok(())
    }
}

/// After the approval window was hidden: if the user had clicked into it and no dashboard is
/// open, hand the keyboard back to the previous program (an accessory app without windows would
/// otherwise stay the active one).
pub fn approval_hidden(app: &AppHandle) {
    if app.get_webview_window(DASHBOARD).is_none() && application().is_some_and(|ns| ns.isActive())
    {
        let _ = app.hide();
    }
}
