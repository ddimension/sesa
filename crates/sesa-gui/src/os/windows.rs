//! Windows side of [`super`].

#![expect(unsafe_code, reason = "std has no console, registry, shell or process mitigation API")]

use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::Duration;

use sesa_platform::windows::{restrict_current_process, system_directory, wide};
use sesa_platform::windows_harden::{protect_threads, restrict_token_object};
use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WerAddExcludedApplication, WerSetFlags,
};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    SetProcessMitigationPolicy,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, SW_SHOWNORMAL};

// ---- hardening ----

/// Hardens the GUI process like the daemon (ADR 0040 point 4), as far as `WebView2` allows: code
/// injected into the GUI would speak as the approver. Call before any window exists.
///
/// Threads are restricted when they attach (and the token cannot be changed by others). Unlike
/// `sesad`, the GUI keeps the token default DACL: the `WebView2` processes are its children and
/// would inherit a restricted one.
///
/// Not applied on purpose: no ban of child processes or dynamic code (`WebView2` needs both), and
/// no "Microsoft signed images only" (third-party input methods, accessibility tools and the
/// graphics drivers load into a GUI). The `WebView2` processes are children with their own,
/// unrestricted DACL, and whoever starts the GUI owns it: only `[approver] hello_confirm`
/// protects approvals against code of the same user (see the threat model).
pub fn harden() {
    if let Err(e) = restrict_current_process()
        .and_then(|()| restrict_token_object())
        .and_then(|()| protect_threads())
        .map(|failed| {
            for f in failed {
                eprintln!("sesa-gui: could not restrict a thread: {f}");
            }
        })
    {
        eprintln!("sesa-gui: could not restrict the access to the GUI process: {e}");
    }
    // SAFETY: plain calls with constant arguments.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    }
    if let Some(exe) = std::env::current_exe().ok().and_then(|p| p.file_name().map(wide)) {
        // SAFETY: NUL-terminated name; per user, no elevation needed.
        unsafe { WerAddExcludedApplication(exe.as_ptr(), 0) };
    }
    // Each policy structure is one DWORD of flags: no extension point DLLs (global hooks,
    // AppInit); no remote and no low-integrity images, System32 first.
    for (policy, flags) in
        [(ProcessExtensionPointDisablePolicy, 0b1u32), (ProcessImageLoadPolicy, 0b111)]
    {
        // SAFETY: the buffer is a DWORD of the given size.
        unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>()) };
    }
}

/// Environment variables with which whoever starts the GUI (or sets the user environment) could
/// reconfigure `WebView2`: a remote debugging port, another browser binary, another profile. A
/// debugger of the page could approve requests, so none of them is inherited.
const WEBVIEW2_ENV: &[&str] = &[
    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
    "WEBVIEW2_USER_DATA_FOLDER",
    "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
    "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
    "WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
];

/// Removes [`WEBVIEW2_ENV`]. Call at the very start of `main`, before any thread exists.
pub fn clear_webview_environment() {
    for name in WEBVIEW2_ENV {
        // SAFETY: the process has a single thread at this point.
        unsafe { std::env::remove_var(name) };
    }
}

/// A windows-subsystem program has no console of its own: print `--help` / `--version` and
/// errors to the one it was started from.
pub fn attach_parent_console() {
    // SAFETY: plain call; fails without a parent console.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
}

// ---- processes ----

/// Lets `pid` (the daemon) bring its Windows Hello dialog to the front. Only works while this
/// process is in the foreground, which it is when the user just pressed the button.
pub fn allow_foreground(pid: u32) {
    // SAFETY: plain call.
    unsafe { AllowSetForegroundWindow(pid) };
}

/// Waits (at most 30 s) until the process `pid` has exited (restart of the GUI).
pub fn wait_for_exit(pid: u32) {
    for _ in 0..150 {
        if !sesa_client::sys::process_alive(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---- browser ----

/// Opens `url` with the default browser. The caller checks the scheme.
#[must_use]
pub fn shell_open(url: &str) -> bool {
    let verb = wide("open");
    let url = wide(url);
    // SAFETY: NUL-terminated strings; no parameters, no directory.
    let r = unsafe {
        ShellExecuteW(null_mut(), verb.as_ptr(), url.as_ptr(), null(), null(), SW_SHOWNORMAL)
    };
    r as usize > 32
}

// ---- autostart ----

/// Per-user autostart key, relative to `HKCU`.
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Name of the GUI's value in [`RUN_KEY`].
const RUN_VALUE: &str = "sesa-gui";

/// Command line of the Run entry.
#[must_use]
pub fn autostart_command(exe: &str) -> String {
    format!("\"{exe}\" --background")
}

/// Whether the GUI starts at logon (`HKCU\...\Run`).
pub fn autostart_enabled() -> bool {
    let (key, value) = (wide(RUN_KEY), wide(RUN_VALUE));
    // SAFETY: NUL-terminated names; only the existence is asked.
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    r == 0
}

/// Writes or removes the Run entry of this executable.
///
/// # Errors
/// The executable path cannot be determined or is not Unicode, or the registry call fails.
#[expect(clippy::cast_possible_truncation, reason = "a command line is far below 4 GiB")]
#[expect(clippy::cast_possible_wrap, reason = "keeps the bits of the Win32 error code")]
pub fn set_autostart(enabled: bool) -> io::Result<()> {
    let (key, value) = (wide(RUN_KEY), wide(RUN_VALUE));
    let r = if enabled {
        let exe = std::env::current_exe()?;
        let exe =
            exe.to_str().ok_or_else(|| io::Error::other("executable path is not valid Unicode"))?;
        let data = wide(autostart_command(exe));
        // SAFETY: NUL-terminated names and data; the size in bytes includes the NUL.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        }
    } else {
        // SAFETY: NUL-terminated names.
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()) }
    };
    match r {
        0 => Ok(()),
        // ERROR_FILE_NOT_FOUND: nothing to remove
        2 if !enabled => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

// ---- enrollment terminal ----

/// A PowerShell literal string.
fn ps_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The PowerShell command that runs `ssh -t DEST COMMAND`.
fn enroll_script(ssh: &Path, dest: &str, command: &str) -> String {
    format!(
        "& {} -t -- {} {}",
        ps_literal(&ssh.display().to_string()),
        ps_literal(dest),
        ps_literal(command)
    )
}

/// Opens a console window with the enrollment (`ssh -t DEST COMMAND` through the OpenSSH of
/// Windows); PowerShell keeps it open at the end. Returns the name of the terminal.
///
/// # Errors
/// The arguments contain `"`, `OpenSSH` is missing or `PowerShell` cannot be started.
pub fn enroll_terminal(dest: &str, command: &str) -> Result<String, String> {
    // A `"` would not survive the argument passing of Windows PowerShell.
    if dest.contains('"') || command.contains('"') {
        return Err("copy the command and run it in a terminal".into());
    }
    let system: PathBuf = system_directory().map_err(|e| e.to_string())?;
    let ssh = system.join(r"OpenSSH\ssh.exe");
    if !ssh.is_file() {
        return Err(
            "OpenSSH client not found: install the Windows feature \"OpenSSH Client\"".into()
        );
    }
    Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NoExit", "-Command"])
        .arg(enroll_script(&ssh, dest, command))
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .map(|_| "PowerShell".to_owned())
        .map_err(|e| format!("cannot open a console window: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(
            enroll_script(Path::new(r"C:\ssh.exe"), "me@hub", "sesa add 'x'"),
            r"& 'C:\ssh.exe' -t -- 'me@hub' 'sesa add ''x'''"
        );
        assert_eq!(autostart_command(r"C:\a b\g.exe"), r#""C:\a b\g.exe" --background"#);
    }
}
