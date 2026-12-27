//! `sesa-gui` binary.

// Windows: no console window next to the GUI.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        sesa_gui::os::clear_webview_environment();
        sesa_gui::os::attach_parent_console();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match sesa_gui::parse_args(&args) {
        Ok(background) => {
            #[cfg(windows)]
            {
                if let Some(pid) = args
                    .iter()
                    .find_map(|a| a.strip_prefix("--wait-pid=")?.parse().ok())
                {
                    sesa_gui::os::wait_for_exit(pid);
                }
                sesa_gui::os::harden();
            }
            sesa_gui::app::run(background)
        }
        Err((msg, code)) => {
            if code == 0 {
                println!("{msg}");
            } else {
                eprintln!("{msg}");
            }
            std::process::exit(i32::from(code));
        }
    }
}
