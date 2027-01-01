//! `sesa-gui`: desktop GUI of sesa (Tauri v2). Approver client of `sesad` with tray,
//! notifications, approval window and dashboard. See `docs/gui.md`.

pub mod app;
pub mod commands;
pub mod core;
pub mod hints;
pub mod hubs;
pub mod logic;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod os;
pub mod pages;
pub mod remotes;
pub mod source;
pub mod update;
pub mod windows;

/// Command line: `--version`, `--help`, `--background`. Returns the exit code if the process
/// should exit without starting the GUI (so these work without a display).
///
/// # Errors
/// The message to print and the exit code (0 for `--version` and `--help`, 2 for unknown options).
pub fn parse_args(args: &[String]) -> Result<bool, (String, u8)> {
    let mut background = false;
    for a in args {
        match a.as_str() {
            "-V" | "--version" => {
                return Err((format!("sesa-gui {}", sesa_core::version::build_version()), 0));
            }
            "-h" | "--help" => {
                return Err((
                    "sesa-gui: desktop GUI of sesa (tray, approval window, dashboard)\n\n\
                     Usage: sesa-gui [--background]\n\n\
                     --background  start in the tray only (no dashboard window), e.g. on login\n\
                     Environment: SESA_SOCKET, SESA_STATE_DIR, SESA_CONFIG (same as `sesa`)"
                        .into(),
                    0,
                ));
            }
            "--background" => background = true,
            // Restart of the GUI on Windows (`hints::restart_command`): handled in `main`.
            #[cfg(windows)]
            w if w.starts_with("--wait-pid=") => {}
            other => return Err((format!("sesa-gui: unknown option `{other}`"), 2)),
        }
    }
    Ok(background)
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn args() {
        assert_eq!(parse_args(&a(&[])), Ok(false));
        assert_eq!(parse_args(&a(&["--background"])), Ok(true));
        assert_eq!(parse_args(&a(&["--version"])).unwrap_err().1, 0);
        assert_eq!(parse_args(&a(&["--nope"])).unwrap_err().1, 2);
    }
}
