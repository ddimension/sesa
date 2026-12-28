//! Windows security helpers: owner-only security descriptors, SIDs and private files. Also used
//! by the named-pipe transport of `sesa-ipc`.

#![expect(unsafe_code, reason = "std has no security descriptor, SID or token API")]

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    GetAce, GetTokenInformation, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SetFileSecurityW, TOKEN_QUERY, TOKEN_USER,
    TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// SID of the local SYSTEM account.
pub const SID_SYSTEM: &str = "S-1-5-18";
/// SID of the Administrators group.
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// SID of `NT SERVICE\TrustedInstaller`, the owner of the files that belong to Windows.
pub const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Rights that would let a principal change a file or directory: write/append data, write
/// (extended) attributes, delete (child), change the DACL or owner, generic write/all.
const WRITE_RIGHTS: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
/// ACE flag: the entry only applies to children, not to the object itself.
const INHERIT_ONLY_ACE_FLAG: u8 = 0x8;

/// ACE type that grants rights.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// ACE type that denies rights.
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// NUL-terminated UTF-16.
pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// `p` as NUL-terminated UTF-16; a path with an embedded NUL is refused.
fn path_w(p: &Path) -> io::Result<Vec<u16>> {
    let w = wide(p);
    if w[..w.len() - 1].contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"));
    }
    Ok(w)
}

/// Turns the status code of a Win32 call into a result.
fn win32(code: u32) -> io::Result<()> {
    #[expect(
        clippy::cast_possible_wrap,
        reason = "Win32 error codes keep their bit pattern as an OS error"
    )]
    if code == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

/// Turns the `BOOL` of a Win32 call into a result, with the last OS error.
fn check(ok: i32) -> io::Result<()> {
    if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Textual form (`S-1-...`) of a SID.
///
/// # Safety
/// `sid` must point to a valid SID.
///
/// # Errors
/// If the SID cannot be converted.
pub unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut p: *mut u16 = null_mut();
    // SAFETY: valid SID per the contract; `p` receives a LocalAlloc'ed string.
    check(unsafe { ConvertSidToStringSidW(sid, &raw mut p) })?;
    // SAFETY: `p` is NUL-terminated.
    let s = unsafe {
        #[expect(clippy::maybe_infinite_iter, reason = "ends at the terminating NUL of the string")]
        let len = (0..).take_while(|i| *p.add(*i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    };
    // SAFETY: allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(p.cast()) };
    Ok(s)
}

/// SID of the token user of an open process (needs `PROCESS_QUERY_LIMITED_INFORMATION`).
///
/// # Safety
/// `process` must be a valid process handle (or the current-process pseudo handle).
///
/// # Errors
/// If the token of the process or its user cannot be read.
pub unsafe fn process_user_sid(process: HANDLE) -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: valid process handle per the contract.
    check(unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) })?;
    // SAFETY: a fresh handle that we own.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut len = 0u32;
    // SAFETY: size query.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &raw mut len);
    }
    // u64 elements keep the TOKEN_USER (which holds a pointer) aligned.
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    // SAFETY: the buffer has at least `len` bytes.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    })?;
    // SAFETY: the call filled a TOKEN_USER; the SID points into `buf`.
    unsafe { sid_to_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// The profile directory of the user of this process, from the system.
pub(crate) fn profile_directory() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle of the current process.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    // SAFETY: a fresh handle that we own.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut buf = [0u16; 1024];
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the length of a fixed buffer of 1024 units"
    )]
    let mut len = buf.len() as u32;
    // SAFETY: valid token; the buffer has `len` elements.
    check(unsafe {
        windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW(
            token.as_raw_handle(),
            buf.as_mut_ptr(),
            &raw mut len,
        )
    })?;
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Ok(std::ffi::OsString::from_wide(&buf[..n]).into())
}

/// 16 bytes from the system's random number generator.
pub(crate) fn random_16() -> io::Result<[u8; 16]> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut out = [0u8; 16];
    // SAFETY: the buffer has the given length; no algorithm handle with this flag.
    #[expect(clippy::cast_possible_truncation, reason = "the length of a 16 byte buffer")]
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            out.as_mut_ptr(),
            out.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(out)
    } else {
        Err(io::Error::other(format!("BCryptGenRandom: {status:#x}")))
    }
}

/// SID of the user of this process.
///
/// # Errors
/// If the current token or its user cannot be read.
pub fn current_user_sid() -> io::Result<String> {
    // SAFETY: the pseudo handle of the current process is always valid.
    unsafe { process_user_sid(GetCurrentProcess()) }
}

/// Owner SID of a kernel object (for example a connected named pipe); needs `READ_CONTROL`.
///
/// # Errors
/// If the owner of the object cannot be read.
pub fn kernel_object_owner(handle: &impl AsRawHandle) -> io::Result<String> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: valid handle; `owner` points into `sd`, which is freed below.
    win32(unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut sd,
        )
    })?;
    // SAFETY: owner SID inside the descriptor returned above.
    let r = unsafe { sid_to_string(owner) };
    // SAFETY: allocated by GetSecurityInfo.
    unsafe { LocalFree(sd) };
    r
}

/// Replaces the DACL of a kernel object (a process, a thread) by the protected one of `sddl`.
///
/// # Safety
/// `handle` must be a valid handle (or pseudo handle) with `WRITE_DAC`.
///
/// # Errors
/// If the SDDL is invalid or has no DACL, or the DACL cannot be set.
pub unsafe fn set_kernel_object_dacl(handle: HANDLE, sddl: &str) -> io::Result<()> {
    let sd = PrivateDescriptor::from_sddl(sddl)?;
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: a valid descriptor; `dacl` points into it.
    check(unsafe {
        windows_sys::Win32::Security::GetSecurityDescriptorDacl(
            sd.sd,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
    })?;
    if present == 0 || dacl.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no DACL in SDDL"));
    }
    // SAFETY: a valid handle per the caller; the ACL lives as long as `sd`.
    win32(unsafe {
        windows_sys::Win32::Security::Authorization::SetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            std::ptr::null(),
        )
    })
}

/// The DACL of a kernel object as SDDL (`D:...`).
///
/// # Safety
/// `handle` must be a valid handle (or pseudo handle) with `READ_CONTROL`.
///
/// # Errors
/// If the descriptor cannot be read or converted.
pub unsafe fn kernel_object_dacl(handle: HANDLE) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: a valid handle per the caller; `dacl` points into `sd`, freed below.
    win32(unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    })?;
    let mut text: *mut u16 = null_mut();
    // SAFETY: the descriptor returned above; `text` receives a LocalAlloc'ed string.
    let r = check(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            null_mut(),
        )
    })
    .map(|()| {
        // SAFETY: NUL-terminated.
        unsafe {
            #[expect(
                clippy::maybe_infinite_iter,
                reason = "ends at the terminating NUL of the string"
            )]
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
        }
    });
    // SAFETY: both allocated by the calls above (null is allowed).
    unsafe {
        LocalFree(text.cast());
        LocalFree(sd);
    }
    r
}

/// A security descriptor: owner = current user, protected DACL with full access for the current
/// user and SYSTEM only.
pub struct PrivateDescriptor {
    /// Allocated by the SDDL conversion and freed on drop.
    sd: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is an immutable heap block owned by this value.
unsafe impl Send for PrivateDescriptor {}
// SAFETY: as above.
unsafe impl Sync for PrivateDescriptor {}

impl PrivateDescriptor {
    /// `inherit`: the entries are inherited by files and directories created inside.
    ///
    /// # Errors
    /// If the current user cannot be read or the descriptor cannot be built.
    pub fn new(inherit: bool) -> io::Result<Self> {
        let me = current_user_sid()?;
        let f = if inherit { "OICI" } else { "" };
        Self::from_sddl(&format!("O:{me}D:P(A;{f};GA;;;{me})(A;{f};GA;;;{SID_SYSTEM})"))
    }

    /// The descriptor, valid as long as this value.
    pub(crate) const fn raw(&self) -> PSECURITY_DESCRIPTOR {
        self.sd
    }

    /// Builds a descriptor from its SDDL form.
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: NUL-terminated SDDL; `sd` receives a LocalAlloc'ed descriptor.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                null_mut(),
            )
        })?;
        Ok(Self { sd })
    }

    /// Attributes for a create call; they borrow this descriptor. Handles are not inherited.
    #[must_use]
    pub const fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            #[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd,
            bInheritHandle: 0,
        }
    }
}

impl std::fmt::Debug for PrivateDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateDescriptor").finish_non_exhaustive()
    }
}

impl Drop for PrivateDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the SDDL conversion.
        unsafe { LocalFree(self.sd) };
    }
}

/// Creates a directory with an owner-only DACL that its content inherits.
pub(crate) fn create_directory(dir: &Path) -> io::Result<()> {
    let w = path_w(dir)?;
    let sd = PrivateDescriptor::new(true)?;
    let sa = sd.attributes();
    // SAFETY: NUL-terminated path, valid attributes.
    check(unsafe { CreateDirectoryW(w.as_ptr(), &raw const sa) })
}

/// Creates a new owner-only file for writing; fails if it exists.
pub(crate) fn create_file(path: &Path, temporary: bool) -> io::Result<File> {
    let w = path_w(path)?;
    let sd = PrivateDescriptor::new(false)?;
    let sa = sd.attributes();
    let attrs = if temporary {
        FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    // SAFETY: NUL-terminated path, valid attributes.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &raw const sa,
            CREATE_NEW,
            attrs | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle that we own.
    Ok(unsafe { File::from_raw_handle(h) })
}

/// Replaces the DACL of `path` (protected: nothing is inherited from the parent). Children that
/// already exist keep their entries.
fn apply_dacl(path: &Path, sd: &PrivateDescriptor) -> io::Result<()> {
    let w = path_w(path)?;
    // SAFETY: NUL-terminated path and a valid descriptor.
    check(unsafe {
        SetFileSecurityW(
            w.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.sd,
        )
    })
}

/// Restricts `path` to the current user and SYSTEM.
pub(crate) fn set_private(path: &Path) -> io::Result<()> {
    let inherit = std::fs::metadata(path)?.is_dir();
    let sd = PrivateDescriptor::new(inherit)?;
    apply_dacl(path, &sd)?;
    // An elevated administrator creates files that belong to the Administrators group (the
    // default owner of the token): take them over. Other owners stay (and fail the check).
    if file_owner(path)? == SID_ADMINISTRATORS && is_administrator() {
        let w = path_w(path)?;
        // SAFETY: NUL-terminated path and a valid descriptor (whose owner is this user). The
        // DACL set above grants WRITE_OWNER.
        check(unsafe { SetFileSecurityW(w.as_ptr(), OWNER_SECURITY_INFORMATION, sd.sd) })?;
    }
    Ok(())
}

/// Owner SID of a file or directory.
fn file_owner(path: &Path) -> io::Result<String> {
    let w = path_w(path)?;
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path; `owner` points into `sd`, which is freed below.
    win32(unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut sd,
        )
    })?;
    // SAFETY: owner SID inside the descriptor returned above.
    let r = unsafe { sid_to_string(owner) };
    // SAFETY: allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(sd) };
    r
}

/// Whether the Administrators group is enabled in the token of this process (an elevated
/// administrator; a UAC-filtered one has it for denying only). Errors count as "no".
fn is_administrator() -> bool {
    // u64 elements keep the SID aligned; 68 bytes is SECURITY_MAX_SID_SIZE.
    let mut sid = [0u64; 9];
    #[expect(clippy::cast_possible_truncation, reason = "the size of a 72 byte buffer")]
    let mut len = size_of_val(&sid) as u32;
    // SAFETY: the buffer has `len` bytes.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    let mut member = 0;
    // SAFETY: a valid SID; a null token means the one of this thread.
    ok != 0
        && unsafe { CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &raw mut member) }
            != 0
        && member != 0
}

/// Whether `owner` counts as "this user owns it": the user, or the Administrators group if this
/// process is an elevated administrator. Windows makes that group the owner of what an elevated
/// administrator creates without naming an owner, and such a process can take over any file of
/// the user anyway, so the rule gives away nothing. No other owner is accepted, and the DACL is
/// checked separately.
fn is_own_owner(owner: &str, me: &str) -> bool {
    owner == me || (owner == SID_ADMINISTRATORS && is_administrator())
}

#[cfg(test)]
pub(crate) fn grant_everyone_for_test(path: &Path) -> io::Result<()> {
    let me = current_user_sid()?;
    let sd = PrivateDescriptor::from_sddl(&format!("D:P(A;;GA;;;{me})(A;;GR;;;WD)"))?;
    apply_dacl(path, &sd)
}

/// The Windows half of [`crate::fs::check_private`]: the owner and every DACL entry.
pub(crate) fn check_private(path: &Path) -> Result<(), crate::fs::PrivacyError> {
    use crate::fs::PrivacyError;
    let w = path_w(path)?;
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path; `owner` and `dacl` point into `sd`, freed below.
    win32(unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    })?;
    let me = current_user_sid();
    let r = (|| {
        let me = me?;
        // SAFETY: owner SID inside `sd`.
        let owner = unsafe { sid_to_string(owner) }?;
        if !is_own_owner(&owner, &me) {
            return Err(PrivacyError::Owner(owner));
        }
        if dacl.is_null() {
            return Err(PrivacyError::Access("no DACL: everyone".into()));
        }
        // SAFETY: `dacl` is a valid ACL inside `sd`.
        let count = unsafe { (*dacl).AceCount };
        for i in 0..u32::from(count) {
            let mut ace: *mut core::ffi::c_void = null_mut();
            // SAFETY: index below AceCount.
            check(unsafe { GetAce(dacl, i, &raw mut ace) })?;
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: every ACE starts with a header.
            let kind = unsafe { (*ace).Header.AceType };
            match kind {
                ACCESS_DENIED_ACE_TYPE => continue,
                ACCESS_ALLOWED_ACE_TYPE => {}
                other => return Err(PrivacyError::Access(format!("ACE type {other}"))),
            }
            // SAFETY: in an access-allowed ACE the SID starts at SidStart.
            let sid = unsafe { sid_to_string((&raw mut (*ace).SidStart).cast()) }?;
            if sid != me && sid != SID_SYSTEM && sid != SID_ADMINISTRATORS {
                return Err(PrivacyError::Access(format!("DACL entry for {sid}")));
            }
        }
        Ok(())
    })();
    // SAFETY: allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(sd) };
    r
}

/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`: all that other
/// processes of the user may do with a hardened sesa process (sesad, sesa-gui).
pub const LIMITED_PROCESS_RIGHTS: u32 = 0x0010_0000 | 0x1000 | 0x0001;
/// `SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION | READ_CONTROL`, the same for its threads.
/// `READ_CONTROL` only reads the descriptor; a thread born with this DACL can then still check
/// its own.
pub const LIMITED_THREAD_RIGHTS: u32 = 0x0010_0000 | 0x0800 | 0x2_0000;

/// The DACL (SDDL) that leaves the user, and the owner as such (`OWNER RIGHTS`, which takes the
/// implicit `WRITE_DAC` away), only `rights`. SYSTEM keeps full access.
///
/// # Errors
/// If the current user cannot be read.
pub fn limited_dacl(rights: u32) -> io::Result<String> {
    let me = current_user_sid()?;
    Ok(format!("D:P(A;;{rights:#x};;;{me})(A;;{rights:#x};;;OW)(A;;GA;;;SY)"))
}

/// Restricts the access of other processes of the user to this process: no reading or writing
/// of its memory, no new threads, no handle duplication (ADR 0040 point 4).
///
/// # Errors
/// If the DACL of the process cannot be set.
pub fn restrict_current_process() -> io::Result<()> {
    // SAFETY: the pseudo handle of the current process.
    let process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    let dacl = limited_dacl(LIMITED_PROCESS_RIGHTS)?;
    // SAFETY: the pseudo handle has all access.
    unsafe { set_kernel_object_dacl(process, &dacl) }
}

/// Restricts the access to the calling thread (a `SET_CONTEXT` handle would be another way in).
/// Succeeds for a thread that is restricted already (also one born that way, whose own pseudo
/// handle may not be allowed to write the DACL).
///
/// # Errors
/// If the DACL cannot be set and the thread is not restricted already.
pub fn restrict_current_thread() -> io::Result<()> {
    // SAFETY: the pseudo handle of the current thread.
    let thread = unsafe { windows_sys::Win32::System::Threading::GetCurrentThread() };
    let dacl = limited_dacl(LIMITED_THREAD_RIGHTS)?;
    // SAFETY: the pseudo handle of this thread.
    match unsafe { set_kernel_object_dacl(thread, &dacl) } {
        // only sesa writes an OWNER RIGHTS entry on a thread
        // SAFETY: as above.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => unsafe {
            match kernel_object_dacl(thread) {
                Ok(s) if s.contains(";;;OW)") || s.contains(";;;S-1-3-4)") => Ok(()),
                _ => Err(e),
            }
        },
        r => r,
    }
}

/// The `System32` directory, from the system itself (not from `%SystemRoot%`, which any process
/// can set for its children).
///
/// # Errors
/// If the system does not report the directory.
pub fn system_directory() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = [0u16; 260];
    // SAFETY: the buffer is valid for its length.
    let n = unsafe {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the length of a fixed buffer of 260 units"
        )]
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(std::ffi::OsString::from_wide(&buf[..n]).into())
}

/// Verifies that `path` belongs to Windows: not a link, owned by SYSTEM or `TrustedInstaller` and
/// writable by nobody but those and the Administrators (the counterpart of the root-owned,
/// not group/world writable check on Unix).
///
/// # Errors
/// If `path` cannot be inspected, is a link or does not meet the rule above.
pub fn check_system_owned(path: &Path) -> Result<(), crate::fs::PrivacyError> {
    check_owned_by(path, &[SID_SYSTEM, SID_TRUSTED_INSTALLER], None)
}

/// Like [`check_system_owned`], but the Administrators may be the owner too: files that an
/// elevated installer put below `Program Files` (Git for Windows, PowerShell 7). Nobody else may
/// write them.
///
/// # Errors
/// If `path` cannot be inspected, is a link or does not meet the rule above.
pub fn check_admin_owned(path: &Path) -> Result<(), crate::fs::PrivacyError> {
    check_owned_by(path, &[SID_SYSTEM, SID_TRUSTED_INSTALLER, SID_ADMINISTRATORS], None)
}

/// `owners` may own `path`; SYSTEM, `TrustedInstaller`, the Administrators and `writer` may
/// change it.
fn check_owned_by(
    path: &Path,
    owners: &[&str],
    writer: Option<&str>,
) -> Result<(), crate::fs::PrivacyError> {
    use crate::fs::PrivacyError;
    let meta = std::fs::symlink_metadata(path)?;
    if crate::fs::is_link(&meta) {
        return Err(PrivacyError::Link);
    }
    let w = path_w(path)?;
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path; `owner` and `dacl` point into `sd`, freed below.
    win32(unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    })?;
    let r = (|| {
        // SAFETY: owner SID inside `sd`.
        let owner = unsafe { sid_to_string(owner) }?;
        if !owners.contains(&owner.as_str()) {
            return Err(PrivacyError::Owner(owner));
        }
        if dacl.is_null() {
            return Err(PrivacyError::Access("no DACL: everyone".into()));
        }
        // SAFETY: `dacl` is a valid ACL inside `sd`.
        let count = unsafe { (*dacl).AceCount };
        for i in 0..u32::from(count) {
            let mut ace: *mut core::ffi::c_void = null_mut();
            // SAFETY: index below AceCount.
            check(unsafe { GetAce(dacl, i, &raw mut ace) })?;
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: every ACE starts with a header; the mask follows it.
            let (kind, flags, mask) =
                unsafe { ((*ace).Header.AceType, (*ace).Header.AceFlags, (*ace).Mask) };
            if kind == ACCESS_DENIED_ACE_TYPE || flags & INHERIT_ONLY_ACE_FLAG != 0 {
                continue;
            }
            if kind != ACCESS_ALLOWED_ACE_TYPE {
                return Err(PrivacyError::Access(format!("ACE type {kind}")));
            }
            if mask & WRITE_RIGHTS == 0 {
                continue;
            }
            // SAFETY: in an access-allowed ACE the SID starts at SidStart.
            let sid = unsafe { sid_to_string((&raw mut (*ace).SidStart).cast()) }?;
            if sid != SID_SYSTEM
                && sid != SID_TRUSTED_INSTALLER
                && sid != SID_ADMINISTRATORS
                && Some(sid.as_str()) != writer
            {
                return Err(PrivacyError::Access(format!("writable by {sid}")));
            }
        }
        Ok(())
    })();
    // SAFETY: allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(sd) };
    r
}

/// Verifies that only the current user, SYSTEM, `TrustedInstaller` or the Administrators can
/// change `path`, and that one of them owns it (reading may be open to everyone): the rule for a
/// program that is trusted because of where it is installed. Not a link.
///
/// # Errors
/// If `path` cannot be inspected, is a link, or another principal owns it or may change it.
pub fn check_not_writable_by_others(path: &Path) -> Result<(), crate::fs::PrivacyError> {
    let me = current_user_sid()?;
    check_owned_by(path, &[SID_SYSTEM, SID_TRUSTED_INSTALLER, SID_ADMINISTRATORS, &me], Some(&me))
}

/// Identity of a file: (volume serial number, file index), the counterpart of (device, inode).
///
/// # Errors
/// If the file cannot be opened or queried.
pub fn file_identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, GetFileInformationByHandle,
    };
    let f = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    // SAFETY: zero is valid for this plain struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle and out pointer.
    check(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &raw mut info) })?;
    Ok((
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

/// The file version of the VERSIONINFO resource of a program or DLL, as the two words
/// `dwFileVersionMS` and `dwFileVersionLS` of `VS_FIXEDFILEINFO`. The file is only read, never
/// run. `None`: the file has no such resource (or cannot be read).
#[must_use]
pub fn file_version(path: &Path) -> Option<(u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };
    let name = wide(path);
    // SAFETY: NUL-terminated path, the handle argument may be null.
    let len = unsafe { GetFileVersionInfoSizeW(name.as_ptr(), std::ptr::null_mut()) };
    if len == 0 {
        return None;
    }
    // u32 elements: the block holds DWORD structures
    let mut block = vec![0u32; (len as usize).div_ceil(4)];
    // SAFETY: the buffer has at least `len` bytes.
    if unsafe { GetFileVersionInfoW(name.as_ptr(), 0, len, block.as_mut_ptr().cast()) } == 0 {
        return None;
    }
    let root = wide("\\");
    let mut ptr = std::ptr::null_mut();
    let mut n = 0u32;
    // SAFETY: a block filled above, NUL-terminated name, valid out pointers.
    let ok =
        unsafe { VerQueryValueW(block.as_ptr().cast(), root.as_ptr(), &raw mut ptr, &raw mut n) }
            != 0;
    if !ok || ptr.is_null() || (n as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }
    // SAFETY: the pointer is into `block` and covers a VS_FIXEDFILEINFO.
    let info = unsafe { std::ptr::read_unaligned(ptr.cast::<VS_FIXEDFILEINFO>()) };
    (info.dwSignature == 0xfeef_04bd).then_some((info.dwFileVersionMS, info.dwFileVersionLS))
}

/// `MachineGuid` of the Windows installation.
pub(crate) fn machine_guid() -> Option<String> {
    machine_registry_string(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
}

/// A `REG_SZ` value below `HKEY_LOCAL_MACHINE` (writable by administrators only).
pub fn machine_registry_string(key: &str, value: &str) -> Option<String> {
    let key = wide(key);
    let value = wide(value);
    let mut buf = [0u16; 1024];
    #[expect(clippy::cast_possible_truncation, reason = "the size of a 2048 byte buffer")]
    let mut len = size_of_val(&buf) as u32;
    // SAFETY: NUL-terminated names; `len` is the buffer size in bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// The `Program Files` directories as the shell reports them (`SHGetKnownFolderPath`): the
/// native, the x64 and the x86 one, without duplicates. Unlike the `ProgramFiles` environment
/// variables, the caller cannot set these.
#[must_use]
pub fn program_files_directories() -> Vec<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86,
        SHGetKnownFolderPath,
    };
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    for id in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX64, &FOLDERID_ProgramFilesX86] {
        let mut path: *mut u16 = null_mut();
        // SAFETY: a known folder id, no token, a valid out pointer.
        let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &raw mut path) };
        if hr >= 0 && !path.is_null() {
            // SAFETY: a NUL-terminated string from the shell.
            #[expect(
                clippy::maybe_infinite_iter,
                reason = "ends at the terminating NUL of the string"
            )]
            let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
            // SAFETY: `len` units before the NUL.
            let units = unsafe { std::slice::from_raw_parts(path, len) };
            let dir = std::path::PathBuf::from(std::ffi::OsString::from_wide(units));
            if !out.contains(&dir) {
                out.push(dir);
            }
        }
        // SAFETY: allocated by the shell (null is allowed), freed once.
        unsafe { CoTaskMemFree(path.cast()) };
    }
    out
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn the_version_resource_is_read_without_running_the_file() {
        let dll = system_directory().unwrap().join("kernel32.dll");
        let (ms, _) = file_version(&dll).expect("kernel32.dll has a version resource");
        assert!(ms >> 16 > 0);
        let d = tempfile::tempdir().unwrap();
        let text = d.path().join("plain.exe");
        std::fs::write(&text, b"no resource").unwrap();
        assert_eq!(file_version(&text), None);
        assert_eq!(file_version(&d.path().join("missing")), None);
    }
}
