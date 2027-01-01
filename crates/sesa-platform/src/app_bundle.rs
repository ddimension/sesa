//! Where the macOS app `sesa.app` is installed, and from where nothing may be registered to start
//! at login. Shared by the daemon, the GUI and `sesa doctor`. Pure path rules, compiled
//! everywhere, so that every test run covers them.

use std::path::PathBuf;

/// Why a launchd agent must not point at `exe`: the program would be gone after a restart.
#[must_use]
pub fn temporary_location(exe: &str) -> Option<&'static str> {
    // Gatekeeper runs a downloaded app that was not moved from a random read-only mount.
    if exe.contains("/AppTranslocation/") {
        Some("sesa.app runs from a temporary copy; move it to Applications and start it again")
    } else if exe.starts_with("/Volumes/") && exe.contains(".app/") {
        Some("sesa.app runs from a disk image or external volume; copy it to Applications first")
    } else {
        None
    }
}

/// `sesa-gui` inside the app in `/Applications` and in `~/Applications` of `home`.
#[must_use]
pub fn installed_guis_in(home: Option<PathBuf>) -> Vec<PathBuf> {
    // `has_root`, not `is_absolute`: these are macOS paths, which lack the drive letter that
    // Windows (where the tests run too) asks of an absolute path.
    let user = home.filter(|h| h.has_root()).map(|h| h.join("Applications"));
    std::iter::once(PathBuf::from("/Applications"))
        .chain(user)
        .map(|d| d.join("sesa.app/Contents/MacOS/sesa-gui"))
        .collect()
}

/// [`installed_guis_in`] the home directory of this process.
#[must_use]
pub fn installed_guis() -> Vec<PathBuf> {
    installed_guis_in(std::env::var_os("HOME").map(PathBuf::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_agent_for_an_app_that_is_not_installed() {
        let installed = "/Applications/sesa.app/Contents/MacOS/sesad";
        assert_eq!(temporary_location(installed), None);
        assert_eq!(temporary_location("/Volumes/disk/sesa/sesad"), None);
        for gone in [
            "/private/var/folders/a/T/AppTranslocation/1/d/sesa.app/Contents/MacOS/sesad",
            "/Volumes/sesa 0.5.0/sesa.app/Contents/MacOS/sesa-gui",
        ] {
            assert!(temporary_location(gone).is_some(), "{gone}");
        }
    }

    #[test]
    fn installed_apps_are_looked_up_for_all_users_and_the_own_one() {
        let guis = installed_guis_in(Some(PathBuf::from("/Users/u")));
        assert_eq!(
            guis,
            [
                PathBuf::from("/Applications/sesa.app/Contents/MacOS/sesa-gui"),
                PathBuf::from("/Users/u/Applications/sesa.app/Contents/MacOS/sesa-gui"),
            ]
        );
        assert_eq!(installed_guis_in(None).len(), 1);
        assert_eq!(installed_guis_in(Some(PathBuf::from("relative"))).len(), 1);
    }
}
