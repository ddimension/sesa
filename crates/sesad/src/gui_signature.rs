//! macOS: the code signature that makes a running process the sesa GUI (ADR 0048).
//!
//! The daemon asks the kernel for the code object of the peer's **audit token** (pid and pid
//! version, so a swapped file, an `exec` or a reused pid cannot slip in) and checks it against a
//! designated requirement: the bundle identifier of the GUI and the SHA-1 of the sesa
//! code-signing certificate. The process must also run with the hardened runtime, which keeps
//! other programs of the user out of its memory. Every failure is a refusal.
//!
//! The requirement and its parts are plain text and tested on every platform; the check itself
//! needs the Security framework.

/// Bundle identifier of the GUI (`crates/sesa-gui/tauri.conf.json`).
pub const GUI_IDENTIFIER: &str = "org.sesa.gui";

/// SHA-1 of the DER form of the sesa code-signing certificate
/// (`contrib/macos/sesa-codesign.pem`), as the requirement language names a leaf certificate.
pub const SIGNING_CERT_SHA1: &str = "cf4e5d26a794b0bb6a38b61679a9e2fb871c1aaf";

/// The requirement the GUI has to satisfy unless `[approver] macos_gui_requirement` is set.
#[must_use]
pub fn default_requirement() -> String {
    format!("identifier \"{GUI_IDENTIFIER}\" and certificate leaf = H\"{SIGNING_CERT_SHA1}\"")
}

#[cfg(target_os = "macos")]
pub(crate) use check::verify;

#[cfg(target_os = "macos")]
#[path = "gui_signature_macos.rs"]
mod check;

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use base64::Engine as _;
    use sha1::{Digest as _, Sha1};

    use super::*;

    /// SHA-1 of the DER form of a PEM certificate, in lower-case hex.
    fn sha1_of_pem(pem: &str) -> String {
        let b64: String = pem.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        Sha1::digest(&der).iter().fold(String::new(), |mut hex, b| {
            write!(hex, "{b:02x}").unwrap();
            hex
        })
    }

    #[test]
    fn pinned_hash_is_the_one_of_the_certificate_file() {
        let pem = include_str!("../../../contrib/macos/sesa-codesign.pem");
        assert_eq!(sha1_of_pem(pem), SIGNING_CERT_SHA1);
    }

    /// The packaging pins the test certificate of the CI builds, which sesad does not trust.
    #[test]
    fn packaging_pins_the_test_certificate_file() {
        let script = include_str!("../../../scripts/macos-sign.sh");
        let pem = include_str!("../../../contrib/macos/sesa-codesign-test.pem");
        let hash = sha1_of_pem(pem);
        assert_ne!(hash, SIGNING_CERT_SHA1);
        assert!(script.contains(&format!("SESA_SIGN_CERT_TEST={}", hash.to_uppercase())));
        assert!(script.contains(&format!("certificate leaf = H\"{hash}\"")));
    }

    #[test]
    fn default_requirement_names_identifier_and_leaf() {
        assert_eq!(
            default_requirement(),
            "identifier \"org.sesa.gui\" and certificate leaf = \
             H\"cf4e5d26a794b0bb6a38b61679a9e2fb871c1aaf\""
        );
    }

    /// The packaging verifies the signed app against the requirement the daemon demands.
    #[test]
    fn packaging_verifies_the_same_requirement() {
        let script = include_str!("../../../scripts/macos-sign.sh");
        assert!(script.contains(&default_requirement()));
    }

    #[test]
    fn gui_identifier_is_the_one_of_the_bundle() {
        let conf = include_str!("../../sesa-gui/tauri.conf.json");
        assert!(conf.contains(&format!("\"identifier\": \"{GUI_IDENTIFIER}\"")));
    }
}
