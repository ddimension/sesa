# Manual tests on Windows 11

What the automated tests cannot show (wine is not Windows, CI has no desktop session and no Hello) and therefore needs a real Windows 11 machine before a release with Windows support is called usable ([ADR 0040](adr/0040-windows-11-support.md)). Nothing on this page has been run yet.

Run the priorities in order. **P1** is security: a failure blocks the release. **P2** is core function. **P3** is the installer and the rest of the desktop integration (P3.1, the installation, comes first in time, since everything else needs it).

## Automated

These run without a person and do not replace any item below ([what they cover](test-environment.md#windows-end-to-end-tests-wine-and-ci)):

- `scripts/e2e-wine.sh` on Linux: daemon, CLI, approvals of the CLI approver in test mode, MCP, grants, `cmd` shell, stdio link to a Linux hub, under wine.
- CI job `windows-msi` (`scripts/e2e-windows.ps1`): the same with the installed programs on a Windows Server runner, the Git Bash and PowerShell shells, the logon task, the process, thread and token probes of P1.2 (with `SeDebugPrivilege` given up) and a pipe squatter for part of P1.3; `sesa ssh` to a local sshd (login shell `cmd`) when the runner allows it, including a secret and a rendered file through the Windows wrapper (ADR 0038, R1); the `windows` job runs the wrapper itself (`sesa-client`, `ssh_windows` tests).

Not covered there: Windows Hello, the GUI, a desktop session (lock, suspend), ConPTY, another Windows user, a non-administrator account, Claude Code, real hubs and remote hosts.

## Setup

- Windows 11 x64 with the MSI of the build under test ([install](operations.md#install-upgrade-and-remove-on-windows)), Git for Windows, the optional feature OpenSSH Client, Claude Code, and Windows Hello set up (PIN at least). A local session, not Remote Desktop (Hello is not available there).
- A test Vaultwarden account and a Linux test server, hub and relay host. **Dummy accounts, secrets and passwords only.** `sesad --mock` is enough for tests that need no server.
- Note the version (`sesa --version`), the Windows build (`winver`) and the result of every item.
- Run `sesa` and the test snippets in a **non-elevated** terminal unless a step says otherwise.

## Where to look when something fails

| What | Where |
| --- | --- |
| Daemon log | `%LOCALAPPDATA%\sesa\sesad.log` (`sesad.log.1` after rotation); written when `sesad` was started by the logon task or by a client. For debug output, stop it and run `$env:RUST_LOG='debug'; sesad` in a terminal |
| Overview | `sesa doctor` (`bin.sesa-gui` shows a version, `autostart.task` and `gui.binary` are `ok` for an MSI installation), `sesa status --verbose` (accounts, pipe names, links, Hello warnings) |
| Audit | `sesa log -n 50` |
| Configuration and state | `%APPDATA%\sesa`, `%LOCALAPPDATA%\sesa` |
| GUI | no log file: `Start-Process "$env:ProgramFiles\sesa\sesa-gui.exe" -RedirectStandardError gui.log` |
| Installer | `msiexec /i sesa_X.Y.Z_x64.msi /l*v install.log` (`/x` with a log for uninstall) |
| Logon task | Task Scheduler, `\sesa\sesad-<user SID>`, "Last Run Result" |
| Crashes | Event Viewer, Windows Logs, Application (`sesad` is excluded from error reports, so no dump) |

## CLI approver

`[approver] cli` is `false` on Windows: `sesa status`, `log`, `login`, `unlock`, `lock`, `quick-unlock`, `approve` and `hub ...` answer `the CLI approver is disabled`. First check that default: run `sesa status` (refused, with the hint how to enable it) and log in in the GUI. Then, for the steps below that use these commands, enable it with `sesa config set approver.cli true` and confirm the held change in the GUI (or do the step in the GUI). Run the GUI parts of P2.4 and P2.5 once more with it switched off.

## P1: security

### P1.1 The hardened daemon starts and Windows Hello works (highest risk)

`sesad` restricts the default DACL of its process token and loads only Microsoft-signed DLLs. Either could break WinRT, which Hello uses.

1. Log off and on. Check `Get-Process sesad` and the log.
2. `sesa login <account>`, then enable Hello quick unlock: `sesa quick-unlock enable --method hello`. `sesa lock`, then `sesa unlock` (also from the GUI).
3. With `hello_confirm = "auto"` (default) request access from an agent and click Allow in the GUI. Repeat with `sesa approve` in a terminal. Deny one request. Cancel one Hello dialog.
4. Repeat steps 2 and 3 several times, also after the machine was idle for some minutes and after suspend (new thread-pool and WinRT threads).

Expected: `sesad` runs; the log has no `could not restrict` and no `mitigation policy ... not applied` warning; every Allow shows a Hello dialog that names agent, item, command and duration, in front or flashing in the taskbar; Deny does not ask; after Cancel the request stays pending; `sesa log` shows `hello_confirm` with `result=verified` / `cancelled`.

If Hello or WinRT fails (access denied, `unavailable`, `busy`, no dialog): check the log and `sesa doctor`. The fallback is to remove the `restrict_default_dacl` step from `early()` in `crates/sesad/src/hardening_windows.rs` (the per-thread restriction stays), rebuild and retest P1.1 and P1.2, then update ADR 0040 point 4 and the [threat model](security/threat-model.md#windows-adr-0040): threads are then restricted only when they attach. If it still fails, test whether the signed-only policy (`ProcessSignaturePolicy` in `mitigations()`) is the cause.

### P1.2 Another process of the user cannot get into `sesad`

Run in a **non-elevated** PowerShell of the same user, with `sesad` running (an elevated one with debug privilege is allowed through by design):

```powershell
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SesaProbe {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static string Result(bool ok) {
        int error = Marshal.GetLastWin32Error();
        return ok ? "OPENED" : "refused (error " + error + ")";
    }
    public static string Process(int pid, uint access) {
        IntPtr h = OpenProcess(access, false, pid);
        string r = Result(h != IntPtr.Zero);
        if (h != IntPtr.Zero) CloseHandle(h);
        return r;
    }
    public static string Thread(int tid, uint access) {
        IntPtr h = OpenThread(access, false, tid);
        string r = Result(h != IntPtr.Zero);
        if (h != IntPtr.Zero) CloseHandle(h);
        return r;
    }
    public static string Token(int pid, uint access) {
        IntPtr p = OpenProcess(0x1000, false, pid);   // QUERY_LIMITED_INFORMATION
        if (p == IntPtr.Zero) return "no process handle";
        IntPtr t;
        bool ok = OpenProcessToken(p, access, out t);
        string r = Result(ok);
        if (ok) CloseHandle(t);
        CloseHandle(p);
        return r;
    }
}
'@

$p = Get-Process sesad
"control: process QUERY_LIMITED   " + [SesaProbe]::Process($p.Id, 0x1000)
"process VM_READ                  " + [SesaProbe]::Process($p.Id, 0x10)
"process VM_WRITE                 " + [SesaProbe]::Process($p.Id, 0x20)
"process CREATE_THREAD            " + [SesaProbe]::Process($p.Id, 0x2)
"process DUP_HANDLE               " + [SesaProbe]::Process($p.Id, 0x40)
"process WRITE_DAC                " + [SesaProbe]::Process($p.Id, 0x40000)
"control: token QUERY             " + [SesaProbe]::Token($p.Id, 0x8)
"token ADJUST_DEFAULT             " + [SesaProbe]::Token($p.Id, 0x80)
"token WRITE_DAC                  " + [SesaProbe]::Token($p.Id, 0x40000)
foreach ($t in (Get-Process -Id $p.Id).Threads) {
    "thread {0}: control QUERY_LIMITED {1}; SET_CONTEXT {2}; SUSPEND_RESUME {3}; WRITE_DAC {4}" -f $t.Id,
        [SesaProbe]::Thread($t.Id, 0x800), [SesaProbe]::Thread($t.Id, 0x10),
        [SesaProbe]::Thread($t.Id, 0x2), [SesaProbe]::Thread($t.Id, 0x40000)
}
```

Expected: the three `control` kinds say `OPENED` (else the test itself is wrong); everything else says `refused (error 5)`, on **every** thread. The token can be opened for query, duplicate and impersonate only, by design. Run the thread loop again right after activity that starts threads and children (a Hello prompt, `ssh_exec`, a hub link reconnect): no thread may open with `SET_CONTEXT`. Repeat the process and thread lines for `sesa-gui` (its token default DACL is not restricted, so a thread may be open for a very short time after its start). Failure: note the thread and check the log for `could not restrict`; see `crates/sesa-platform/src/windows_harden.rs`.

### P1.3 Named pipes

1. `sesa status`, the GUI and the MCP server (from Claude Code) connect.
2. `[System.IO.Directory]::GetFiles('\\.\pipe\') | Select-String sesa`
3. Start a second daemon: `sesad` in a terminal.
4. Delete nothing, but compare the names with `%LOCALAPPDATA%\sesa\pipe-secret` (do not paste its content anywhere).

Expected: all clients connect; the names have the form `sesa-<user hash>-<secret>-<file name>-<directory hash>` with the per-user secret in them; the second daemon ends with `a daemon already answers on ...` and the first keeps working. If another Windows user is available: that user cannot connect. Failure: daemon log, `crates/sesa-ipc/src/transport.rs`.

### P1.4 A command cannot write past the masker (handle sealing)

From Claude Code, through `run_with_secrets` with a dummy secret as `DUMMY`, run this script (save it as `handles.ps1` in the project, command `powershell -ExecutionPolicy Bypass -File handles.ps1`):

```powershell
Add-Type -Namespace W -Name K -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern uint GetFileType(IntPtr h);
[DllImport("kernel32.dll")] public static extern bool WriteFile(IntPtr h, byte[] b, uint n, out uint w, IntPtr o);
'@
$bytes = [Text.Encoding]::ASCII.GetBytes("LEAK:$env:DUMMY`n")
for ($i = 4; $i -lt 0x10000; $i += 4) {
    $h = [IntPtr]$i
    if ([W.K]::GetFileType($h) -eq 3) { $w = 0; [void][W.K]::WriteFile($h, $bytes, $bytes.Length, [ref]$w, [IntPtr]::Zero) }
}
"done"
```

Expected: every `LEAK:` line in the result shows `<concealed by sesa>`; Claude Code reports no MCP protocol or JSON error and the MCP server keeps working. Run it in both the Git Bash and PowerShell shell settings, and also with `sesa run` from the Bash tool with output piped. Failure: the clear-inherit step at the start of `sesa` ([threat model](security/threat-model.md#windows-adr-0040), "Handles of the caller").

### P1.5 Approval window and who may approve

1. While typing in another program, let a request arrive.
2. Press Escape in the approval window.
3. Copy `sesa-gui.exe` to another folder, start the copy and try to approve.
4. Run `sesa approve` from a terminal with the default (`approver.cli` off), then enable it and run it from an agent's shell (no console) and from a terminal.
5. Set `[approver] hello_confirm = false`: lowering must be held until confirmed (with Hello); then check the warnings in `sesa status`, `sesa doctor` and the GUI. Set it back.

Expected: the window is on top without taking the keyboard focus (your typing stays where it was, also for a second request); Escape denies; the copied GUI and the agent's shell cannot approve; with the default the terminal is refused, with the CLI approver enabled it asks for a presence check.

### P1.6 Session lock and suspend

With `[lock] on_screen_lock` and `on_sleep` on: unlock an account, then Win+L; unlock again, then suspend; then log off and on.

Expected: each time all accounts are locked (`sesa status`), the GUI shows it, and `sesa log` has the lock. Failure: daemon log (session watch).

## P2: core function

### P2.1 Shell and MCP from Claude Code

1. `sesa integrate claude-code` (also with `--dry-run` first), pair the project.
2. Let the agent use `run_with_secrets` with POSIX syntax from its Bash tool; with `[exec] shell = "powershell"` (and `pwsh` if installed) with PowerShell syntax; let it use the PowerShell tool.
3. `sesa run -- ssh.exe h`, and ask the agent to run `ssh` in the Bash and in the PowerShell tool.
4. A template file (`files`) and a multi-line secret.

Expected: `auto` picks Git Bash (the tool description names the shell); values arrive and are masked; rendered files are gone afterwards (`%LOCALAPPDATA%\sesa\tmp`); `ssh` is refused by `sesa run` and by the hook. See [shell of command strings](cli.md#shell-of-command-strings-exec-shell). Also `sesa daemon uninstall` / `install`, and `sesa run --vault` with the `vault` CLI if available.

### P2.2 ConPTY (`sesa run --pty`)

In Windows Terminal and once in the classic console, run `sesa run --pty` (with the usual item arguments) `-- powershell -NoProfile`:

1. Print the secret variable (`echo $env:DUMMY`), also a secret long enough to wrap the line.
2. Type umlauts and `€`; check the echo and the program's output.
3. Ctrl+C during `ping -t localhost`; then `exit`.
4. Resize the window while output runs.
5. After the command ends, type in the outer shell.

Expected: output renders; the secret shows as `<concealed by sesa>` (parts may show after redraws or cursor jumps, a documented limit; note what you see); umlauts are correct; Ctrl+C interrupts the command, not `sesa`; the size follows; echo, line editing and colours of the console are restored; no leftover processes.

### P2.3 ssh tools

Run the [Windows manual checklist of the ssh tools](integration/ssh-agent.md#windows-manual-checklist) (11 steps): vault key and Windows ssh-agent login, host key checks, password and TOTP logins (also with a space in the profile path), secrets and files, `--su`, `sesa scp`, jump hosts, agent forwarding, Ctrl+C and timeout without leftover processes, and the refusal of `ssh.exe`. Additionally: `sesa ssh-agent enable`, set `$env:SSH_AUTH_SOCK` as `sesa ssh-agent env` prints it, then `ssh-add -L` and a login with the system `ssh.exe` (one approval per signature); SSH commit signing with git if you use it.

### P2.4 Linux hub (link-stdio)

The hub needs a sesa version with `link-stdio` ([hub](integration/hub.md#windows-desktops-and-ssh_forward-link--stdio)).

1. `sesa hub attach <name> --ssh <user@host> ...`, enroll, or the wizard in the GUI (opens a PowerShell window with `ssh -t`).
2. `sesa hub targets`, `sesa doctor --all-hubs`.
3. Approve and deny a hub request (Hello asks before an Allow), unlock the hub from the desktop, receive a notification, do an SSO login of a hub account.
4. Once against a hub with an older sesa.

Expected: state `attached`; all actions work; the old hub shows `update sesa on <host>`; the only `ssh.exe` used is `C:\Windows\System32\OpenSSH\ssh.exe`.

### P2.5 `sesa remote` hosts

From the CLI and again from the GUI: `sesa remote add <host>`, `status`, `list`, `upgrade`, `remove` ([remote-ssh](integration/remote-ssh.md#windows-desktops-and-link--stdio)). Then pair the relay, run a command on the host that needs a secret, and use the relay's ssh-agent.

Expected: the MSI's static Linux binaries are installed without `--source`; a new link asks for a presence check or Hello, an identical re-run does not; with `approver.cli` off, the GUI flows (add, upgrade, remove, hub attach and detach) work too and `remove` in the GUI revokes the relay; requests from the host show it as remote and work; `remove` ends the link.

### P2.6 Links survive interruptions

With a hub and a remote linked, one after the other: suspend and resume; disconnect the network for some minutes; `sesa daemon restart`; restart `sshd` on the host. Then `sesa daemon stop` and check `Get-Process ssh, sesa*`.

Expected: every link returns by itself (`sesa status`, `sesa remote status`), including after the daemon restart (without a new presence check); no accumulating `ssh.exe` processes and none left after the stop. Also sign out and in: the links come back.

### P2.7 Piped children of the hardened daemon

Covered by the items above, check each explicitly after a fresh logon: hub and remote links (ssh with pipes), `sesa daemon install`/`uninstall` (`schtasks`), GUI started on demand by the daemon (stop the GUI, let a request arrive), `ssh_exec`. Expected: all start; failure shows as "access is denied" in the daemon log (`sesa_platform::process::spawning`).

## P3: installer and desktop

### P3.1 MSI

1. Download through a browser and run: SmartScreen "Windows protected your PC" (More info, Run anyway), UAC with unknown publisher; `Get-FileHash` matches `SHA256SUMS`.
2. After install: programs in `%ProgramFiles%\sesa` including `remote\linux-x86_64-musl`; `sesa --version` in a new terminal (PATH); Start menu (and desktop) shortcut starts the GUI; the task `\sesa\sesad-<SID>` belongs to the **installing user** (also check when installing from a standard account with administrator credentials in UAC: note whose task it is); `sesad` starts at the next logon, hidden. Then as a second standard user: no task before; start the GUI once, the task `\sesa\sesad-<that SID>` exists and `%LOCALAPPDATA%\sesa\logon-task` is written; `sesad` starts at that user's next logon; after `sesa daemon uninstall` another GUI start does not recreate it.
3. Upgrade with a newer MSI while GUI, daemon and an MCP server run; try the older one afterwards.
4. Uninstall with everything running.

Expected: upgrade ends the running programs, replaces the files, keeps configuration and state, registers the task again; the downgrade is refused; uninstall removes files, PATH entry, shortcuts, task and the GUI's `Run` value and leaves `%APPDATA%\sesa` and `%LOCALAPPDATA%\sesa`.

### P3.2 GUI

1. The dashboard and the approval window render (WebView2), also on a machine where the MSI had to install the runtime. A blank window would point to the restricted DACL of the GUI process (`DUP_HANDLE`).
2. Tray icon with tooltip count, menu, Quit; a second `sesa-gui` opens the running one's dashboard.
3. Toast notifications with the app name; clicking behaves sensibly.
4. Autostart switch: the `HKCU` `Run` value appears and disappears; after a logon only the tray icon shows.
5. SSO login opens the default browser and completes.
6. Banner "sesad is not running" and **Start sesad**; Restart after an upgrade.
7. Hub enrollment (P2.4) and remote hosts (P2.5) from the GUI.
8. With an input method and a screen magnifier or reader in use, typing and display work.

Details of the Windows differences: [gui.md](gui.md#windows-11).

## Recording results

Report per item: passed, failed (with log excerpt, no secrets) or not run. A failure of P1.1 with the fallback applied needs P1.1 and P1.2 again.
