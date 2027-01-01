//! The check of [`super`] with the Security framework.

#![expect(unsafe_code, reason = "security-framework does not wrap the signing information")]

use std::ffi::c_void;

use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use security_framework::os::macos::code_signing::{
    Flags, GuestAttributes, SecCode, SecRequirement,
};

use crate::presence::NotGui;

/// `kSecCodeSignatureRuntime` of `<Security/CSCommon.h>`: signed for the hardened runtime.
const SIGNATURE_RUNTIME: u32 = 0x0001_0000;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    /// `<Security/SecCode.h>`; accepts a `SecCodeRef` for the static code.
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
    /// Key of the signature flags in that information.
    static kSecCodeInfoFlags: CFStringRef;
}

/// Checks that the process with the audit token `token` satisfies `requirement` and is signed
/// for the hardened runtime.
///
/// # Errors
/// [`NotGui::NoAuditToken`] without a token, [`NotGui::SignatureInvalid`] with the `OSStatus`
/// of the failing call, [`NotGui::NoHardenedRuntime`].
pub fn verify(token: Option<[u32; 8]>, requirement: &str) -> Result<(), NotGui> {
    let token = token.ok_or(NotGui::NoAuditToken)?;
    let code = running_code(token, requirement).map_err(|e| NotGui::SignatureInvalid(e.code()))?;
    match signature_flags(&code) {
        Ok(f) if f & SIGNATURE_RUNTIME != 0 => Ok(()),
        Ok(_) => Err(NotGui::NoHardenedRuntime),
        Err(status) => Err(NotGui::SignatureInvalid(status)),
    }
}

/// The code object of the running process, validated against the requirement.
fn running_code(token: [u32; 8], requirement: &str) -> security_framework::base::Result<SecCode> {
    let requirement: SecRequirement = requirement.parse()?;
    // `audit_token_t` as the system passes it around: eight words in host byte order.
    let bytes: Vec<u8> = token.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let data = CFData::from_buffer(&bytes);
    let mut attributes = GuestAttributes::new();
    attributes.set_audit_token(data.as_concrete_TypeRef());
    let code = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE)?;
    code.check_validity(Flags::NONE, &requirement)?;
    Ok(code)
}

/// The flags of the code signature; `Err` carries an `OSStatus`.
fn signature_flags(code: &SecCode) -> Result<u32, i32> {
    /// `errSecInternalComponent`: no flags in an answer that reported success.
    const MISSING: i32 = -2070;
    let mut info: CFDictionaryRef = std::ptr::null();
    // SAFETY: the code object is alive, the out pointer is valid.
    let status = unsafe {
        SecCodeCopySigningInformation(code.as_concrete_TypeRef().cast(), 0, &raw mut info)
    };
    if status != 0 || info.is_null() {
        return Err(if status != 0 { status } else { MISSING });
    }
    // SAFETY: a new dictionary that the caller owns ("Copy" rule).
    let info: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_create_rule(info) };
    // SAFETY: a constant string of the framework.
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoFlags) };
    info.find(&key)
        .and_then(|v| v.downcast::<CFNumber>())
        .and_then(|n| n.to_i64())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(MISSING)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use sesa_ipc::peer::PeerCred;

    use super::*;
    use crate::gui_signature::default_requirement;

    /// The audit token of this test process, as the daemon gets it from a socket.
    fn own_token() -> Option<[u32; 8]> {
        let (a, _b) = UnixStream::pair().unwrap();
        PeerCred::from_socket(&a).unwrap().audit_token
    }

    #[test]
    fn default_requirement_parses() {
        assert!(default_requirement().parse::<SecRequirement>().is_ok());
    }

    #[test]
    fn this_test_process_is_not_the_gui() {
        let token = own_token();
        assert!(token.is_some());
        let r = verify(token, &default_requirement());
        assert!(matches!(r, Err(NotGui::SignatureInvalid(_))), "{r:?}");
    }

    #[test]
    fn fails_closed_without_token_or_requirement() {
        assert_eq!(verify(None, &default_requirement()), Err(NotGui::NoAuditToken));
        let r = verify(own_token(), "not a requirement (");
        assert!(matches!(r, Err(NotGui::SignatureInvalid(_))), "{r:?}");
    }

    /// The whole path up to the flags: on Apple silicon the linker signs every binary ad hoc,
    /// without the hardened runtime. (Intel test binaries are not signed at all.)
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_valid_signature_without_hardened_runtime_is_refused() {
        assert_eq!(verify(own_token(), "!anchor apple"), Err(NotGui::NoHardenedRuntime));
    }
}
