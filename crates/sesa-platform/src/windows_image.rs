//! Which program a process runs, compared in the NT namespace (ADR 0040 point 3).
//!
//! A DOS path (`C:\...`) is resolved per logon session: any process of the user can redirect a
//! drive letter with `DefineDosDevice`, and a path based comparison would follow it. The image
//! of a process is therefore read as its native path (`\Device\HarddiskVolume3\...`), and the
//! trusted path is translated with the **global** drive letters (`QueryDosDevice("Global\C:")`).

#![expect(unsafe_code, reason = "std has no native image path or DOS device API")]

use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, Prefix};

use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle, QueryDosDeviceW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use crate::windows::wide;

/// The native image path of the running process `pid`.
///
/// # Errors
/// If the process cannot be opened or queried.
pub fn process_image_nt(pid: u32) -> io::Result<String> {
    // SAFETY: plain call; a null handle is an error.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle that we own.
    let h = unsafe { OwnedHandle::from_raw_handle(h) };
    let mut buf = vec![0u16; 32768];
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the length of a fixed buffer of 32768 units"
    )]
    let mut len = buf.len() as u32;
    // SAFETY: the buffer has `len` elements.
    if unsafe {
        QueryFullProcessImageNameW(
            h.as_raw_handle(),
            PROCESS_NAME_NATIVE,
            buf.as_mut_ptr(),
            &raw mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

/// The programs of sesa that serve a pipe other sesa programs connect to.
pub const SERVER_PROGRAMS: [&str; 3] = ["sesad.exe", "sesa.exe", "sesa-gui.exe"];

/// Whether the process `pid`, the server of a pipe this process connected to, is a sesa
/// program: this process itself, or one of [`SERVER_PROGRAMS`] in the directory this program
/// runs from. Another process of the user can add its own instance to the pipe of a running
/// daemon, so the owner of a pipe proves nothing within one user.
///
/// Debug builds also take any program in the own directory, below it or next to it (test
/// binaries live in `target\debug\deps`).
///
/// # Errors
/// If an image path cannot be read.
pub fn is_sesa_server(pid: u32) -> io::Result<bool> {
    // SAFETY: plain call.
    let me = unsafe { GetCurrentProcessId() };
    if pid == me {
        return Ok(true);
    }
    let server = process_image_nt(pid)?.to_lowercase();
    let own = process_image_nt(me)?.to_lowercase();
    Ok(trusted_server(&server, &own, cfg!(debug_assertions)))
}

/// [`is_sesa_server`] on lower-case native paths.
fn trusted_server(server: &str, own: &str, debug: bool) -> bool {
    let (dir, own_dir) = (nt_parent(server), nt_parent(own));
    if debug {
        let below = |d: &str, base: &str| {
            !base.is_empty() && (d == base || d.starts_with(&format!("{base}\\")))
        };
        let base = own_dir.strip_suffix("\\deps").unwrap_or(own_dir);
        if below(dir, base) {
            return true;
        }
    }
    !own_dir.is_empty() && dir == own_dir && SERVER_PROGRAMS.contains(&nt_file_name(server))
}

/// The native path that the DOS path `path` (`C:\...`, also with `\\?\`) names in the global
/// namespace. No link is followed; network paths are refused.
///
/// # Errors
/// If `path` is not an absolute path on a local drive, or the drive cannot be queried.
pub fn global_nt_path(path: &Path) -> io::Result<String> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not an absolute path on a local drive: {}", path.display()),
        )
    };
    let mut parts = path.components();
    let drive = match parts.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d.to_ascii_uppercase() as char,
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    let name = wide(format!(r"Global\{drive}:"));
    let mut buf = [0u16; 1024];
    // SAFETY: NUL-terminated name; the buffer has `len` elements.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the length of a fixed buffer of 1024 units"
    )]
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return Err(io::Error::last_os_error());
    }
    // the first string is the current mapping
    let end = buf.iter().position(|c| *c == 0).unwrap_or(0);
    let mut out = String::from_utf16_lossy(&buf[..end]);
    for c in parts {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(n) => {
                out.push('\\');
                out.push_str(n.to_str().ok_or_else(invalid)?);
            }
            Component::ParentDir | Component::Prefix(_) => return Err(invalid()),
        }
    }
    Ok(out)
}

/// Whether two native paths name the same file (Windows ignores case).
#[must_use]
pub fn same_nt_path(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// The directory of a native path.
#[must_use]
pub fn nt_parent(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(dir, _)| dir)
}

/// The file name of a native path.
#[must_use]
pub fn nt_file_name(path: &str) -> &str {
    path.rsplit_once('\\').map_or(path, |(_, name)| name)
}

/// Refuses a trusted program path that goes through a junction, symbolic link or other reparse
/// point, or (unless `allow_hard_links`; cargo hard-links its build results) whose file has a
/// second name.
///
/// # Errors
/// If a component cannot be inspected, is a reparse point or (unless allowed) a hard link.
pub fn check_plain_path(path: &Path, allow_hard_links: bool) -> io::Result<()> {
    let refuse = |what: &str, p: &Path| {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{what}: {}", p.display())))
    };
    for p in path.ancestors().filter(|p| p.file_name().is_some()) {
        let f = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)?;
        // SAFETY: zero is valid for this plain struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: valid handle and out pointer.
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &raw mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return refuse("a link (reparse point) on the path", p);
        }
        if p == path && !allow_hard_links && info.nNumberOfLinks > 1 {
            return refuse("the file has more than one name (hard link)", p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_own_image_is_the_own_path_in_the_global_namespace() {
        let exe = std::env::current_exe().unwrap();
        let image = process_image_nt(std::process::id()).unwrap();
        let global = global_nt_path(&exe).unwrap();
        assert!(same_nt_path(&image, &global), "{image} != {global}");
        assert!(image.starts_with('\\'), "{image}");
        assert_eq!(nt_file_name(&image), exe.file_name().unwrap().to_str().unwrap());
        assert_eq!(format!("{}\\{}", nt_parent(&image), nt_file_name(&image)), image);
    }

    #[test]
    fn only_the_installed_programs_count_as_server() {
        let own = r"\device\harddiskvolume3\program files\sesa\sesa.exe";
        let dir = r"\device\harddiskvolume3\program files\sesa";
        for ok in ["sesad.exe", "sesa.exe", "sesa-gui.exe"] {
            assert!(trusted_server(&format!("{dir}\\{ok}"), own, false));
        }
        for bad in [
            format!(r"{dir}\evil.exe"),
            format!(r"{dir}\sub\sesad.exe"),
            r"\device\harddiskvolume3\users\me\sesad.exe".to_owned(),
            r"\device\harddiskvolume3\program files\sesa-x\sesad.exe".to_owned(),
        ] {
            assert!(!trusted_server(&bad, own, false), "{bad}");
        }
        assert!(is_sesa_server(std::process::id()).unwrap());
    }

    #[test]
    fn links_and_network_paths_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.exe");
        std::fs::write(&f, b"x").unwrap();
        check_plain_path(&f, false).unwrap();
        std::fs::hard_link(&f, d.path().join("b.exe")).unwrap();
        assert_eq!(
            check_plain_path(&f, false).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        check_plain_path(&f, true).unwrap();
        assert!(global_nt_path(Path::new(r"\\server\share\a.exe")).is_err());
        assert!(global_nt_path(Path::new(r"a.exe")).is_err());
    }
}
