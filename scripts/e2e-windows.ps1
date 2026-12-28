# End-to-end test of the installed Windows programs on real Windows, mock backend, dummy data only:
# the scenarios of scripts/e2e_windows.py (the same ones scripts/e2e-wine.sh runs under wine), the logon
# task, probes of the process hardening and of the pipe client check (what wine cannot show) and, if an
# OpenSSH server can be set up, `sesa ssh` against localhost.
# Changes the machine (installs the MSI, the OpenSSH server and an ssh key): for throw-away CI runners only.
# Usage (elevated): pwsh scripts/e2e-windows.ps1 [-Msi dist/sesa_X.Y.Z_x64.msi] [-LogDir e2e-logs] [-SkipSsh]
# Without -Msi the programs in -BinDir (default: %ProgramFiles%\sesa) are used.
[CmdletBinding()]
param(
    [string]$Msi = '',
    [string]$BinDir = (Join-Path $env:ProgramFiles 'sesa'),
    [string]$LogDir = 'e2e-logs',
    [switch]$SkipSsh
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force $LogDir | Out-Null
$LogDir = (Resolve-Path $LogDir).Path
$script:failed = 0

function Check([bool]$Condition, [string]$What, $Detail = '') {
    if ($Condition) { Write-Host "PASS  $What"; return }
    Write-Host "FAIL  $What"
    if ($Detail) { Write-Host "      $(($Detail | Out-String).Trim())" }
    $script:failed++
}
function Invoke-Msiexec([string]$Action, [string]$Log) {
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "$Action `"$Msi`" /qn /norestart /l*v `"$Log`""
    if ($p.ExitCode -ne 0) { throw "msiexec $Action failed with exit code $($p.ExitCode)" }
}
function Get-LogonTask {
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Get-ScheduledTask -TaskPath '\sesa\' -TaskName "sesad-$sid" -ErrorAction SilentlyContinue
}

# An OpenSSH server on localhost and a key in the user's ssh-agent; $false (with a note) if that
# cannot be set up on this machine.
function Initialize-Sshd {
    try {
        if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
            $job = Start-Job { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' }
            if (-not (Wait-Job $job -Timeout 300)) { Stop-Job $job; throw 'installing the OpenSSH server took more than 5 minutes' }
            Receive-Job $job | Out-Null
        }
        # the scenarios expect the stock login shell, `cmd`
        Remove-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -ErrorAction SilentlyContinue
        Start-Service sshd | Out-Null
        Set-Service ssh-agent -StartupType Manual
        Start-Service ssh-agent
        $openssh = Join-Path $env:SystemRoot 'System32\OpenSSH'
        $sshDir = Join-Path $env:USERPROFILE '.ssh'
        New-Item -ItemType Directory -Force $sshDir | Out-Null
        $key = Join-Path $sshDir 'sesa-e2e'
        if (Test-Path $key) { Remove-Item "$key*" }
        & (Join-Path $openssh 'ssh-keygen.exe') -q -t ed25519 -N '' -f $key | Out-Host
        & (Join-Path $openssh 'ssh-add.exe') $key | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'ssh-add failed' }
        # members of Administrators log in with the keys of this file
        $authorized = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
        Get-Content "$key.pub" | Add-Content $authorized
        icacls $authorized /inheritance:r /grant '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
        $probe = & (Join-Path $openssh 'ssh.exe') -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL localhost echo plain-ssh-ok 2>&1
        if (-not ("$probe" -match 'plain-ssh-ok')) { throw "a plain ssh login to localhost does not work: $probe" }
        return $true
    } catch {
        Write-Host "::warning::sesa ssh is not tested: $_"
        return $false
    }
}

$installed = $false
$saved = @{ APPDATA = $env:APPDATA; LOCALAPPDATA = $env:LOCALAPPDATA }
# A private profile for the run, below the user profile (long path: %TEMP% of the runner is a short one).
$work = Join-Path $env:USERPROFILE "AppData\Local\Temp\sesa-e2e-$PID"
$appData = Join-Path $work 'Roaming'
$localAppData = Join-Path $work 'Local'
New-Item -ItemType Directory -Force $appData, $localAppData | Out-Null
$daemon = $null
try {
    if ($Msi) {
        $Msi = (Resolve-Path $Msi).Path
        Invoke-Msiexec '/i' (Join-Path $LogDir 'e2e-install.log')
        $installed = $true
    }
    $sesa = Join-Path $BinDir 'sesa.exe'
    $sesad = Join-Path $BinDir 'sesad.exe'

    # ---- logon task ----
    # tells the GUI not to set the task up (again)
    $marker = Join-Path $env:LOCALAPPDATA 'sesa\logon-task'
    if ($Msi) { Check ($null -ne (Get-LogonTask)) 'logon task exists after the MSI install' }
    if (Test-Path $marker) { Remove-Item $marker }
    & $sesad --remove-autostart
    Check ($LASTEXITCODE -eq 0 -and $null -eq (Get-LogonTask)) 'sesad --remove-autostart removes the logon task'
    Check (Test-Path $marker) 'sesad --remove-autostart records the removal'
    Remove-Item $marker -ErrorAction SilentlyContinue
    & $sesad --install-autostart
    $task = Get-LogonTask
    Check ($LASTEXITCODE -eq 0 -and $null -ne $task) 'sesad --install-autostart registers the logon task'
    Check (Test-Path $marker) 'sesad --install-autostart records the logon task'
    if ($task) {
        $action = $task.Actions[0]
        Check ($action.Execute.Trim('"') -ieq $sesad -and "$($action.Arguments)" -match '--no-console') 'the task starts the installed sesad.exe --no-console' $action
    }

    # ---- the shared scenarios ----
    $driver = @((Join-Path $root 'scripts\e2e_windows.py'), '--bin', $BinDir, '--work', $work,
        '--appdata', $appData, '--localappdata', $localAppData)
    if (-not $SkipSsh -and (Initialize-Sshd)) { $driver += '--ssh-host', 'localhost' }
    python -I @driver
    Check ($LASTEXITCODE -eq 0) 'the scenarios of e2e_windows.py'

    # ---- process hardening, as another process of the same user (docs/windows-testing.md P1.2) ----
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SesaProbe {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool LookupPrivilegeValue(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref Privilege state, int length, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential, Pack = 4)] struct Privilege { public int Count; public long Luid; public int Attributes; }

    // The runner is elevated: debug privilege passes every DACL, by design. Give it up (for good).
    public static bool DropDebugPrivilege() {
        IntPtr t; long luid;
        if (!OpenProcessToken(GetCurrentProcess(), 0x20, out t) || !LookupPrivilegeValue(null, "SeDebugPrivilege", out luid)) return false;
        var p = new Privilege { Count = 1, Luid = luid, Attributes = 4 };   // SE_PRIVILEGE_REMOVED
        bool ok = AdjustTokenPrivileges(t, false, ref p, 0, IntPtr.Zero, IntPtr.Zero);
        CloseHandle(t);
        return ok;
    }
    static string Result(bool ok) {
        int error = Marshal.GetLastWin32Error();
        return ok ? "OPENED" : "refused " + error;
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
    $env:APPDATA = $appData
    $env:LOCALAPPDATA = $localAppData
    $env:SESA_NO_AUTOSTART = '1'
    $daemon = Start-Process $sesad -ArgumentList '--mock' -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $LogDir 'sesad-probe.log') -RedirectStandardError (Join-Path $LogDir 'sesad-probe.err.log')
    $up = $false
    foreach ($i in 1..60) {
        & $sesa daemon status *> $null
        if ($LASTEXITCODE -eq 0) { $up = $true; break }
        Start-Sleep -Milliseconds 500
    }
    Check $up 'sesad for the probes answers'
    Check ([SesaProbe]::DropDebugPrivilege()) 'the probing process gave up SeDebugPrivilege'
    $id = $daemon.Id

    Check ([SesaProbe]::Process($id, 0x1000) -eq 'OPENED') 'control: the daemon process opens for QUERY_LIMITED'
    foreach ($right in @{ VM_READ = 0x10; VM_WRITE = 0x20; VM_OPERATION = 0x8; CREATE_THREAD = 0x2; DUP_HANDLE = 0x40; WRITE_DAC = 0x40000 }.GetEnumerator()) {
        $r = [SesaProbe]::Process($id, $right.Value)
        Check ($r -eq 'refused 5') "OpenProcess($($right.Key)) on sesad is refused" $r
    }
    Check ([SesaProbe]::Token($id, 0x8) -eq 'OPENED') 'control: the daemon token opens for QUERY'
    foreach ($right in @{ ADJUST_DEFAULT = 0x80; WRITE_DAC = 0x40000 }.GetEnumerator()) {
        $r = [SesaProbe]::Token($id, $right.Value)
        Check ($r -eq 'refused 5') "OpenProcessToken($($right.Key)) on sesad is refused" $r
    }
    $threads = @((Get-Process -Id $id).Threads)
    $open = @()
    $seen = 0
    foreach ($t in $threads) {
        # a thread may end between the list and the probe (error 87)
        if ([SesaProbe]::Thread($t.Id, 0x800) -ne 'OPENED') { continue }
        $seen++
        foreach ($right in @{ SET_CONTEXT = 0x10; SUSPEND_RESUME = 0x2; WRITE_DAC = 0x40000 }.GetEnumerator()) {
            $r = [SesaProbe]::Thread($t.Id, $right.Value)
            if ($r -eq 'OPENED') { $open += "thread $($t.Id): $($right.Key)" }
        }
    }
    Check ($seen -gt 0) "control: $seen of $($threads.Count) threads of sesad open for QUERY_LIMITED"
    Check ($open.Count -eq 0) 'no thread of sesad opens for SET_CONTEXT, SUSPEND_RESUME or WRITE_DAC' ($open -join "`n")

    # ---- pipe client check: a squatter takes the name of the daemon's pipe ----
    $status = & $sesa status --json | Out-String
    $pipe = ($status.Substring($status.IndexOf('{')) | ConvertFrom-Json).daemon.socket
    Check ($pipe -like '\\.\pipe\sesa-*') "the daemon listens on $pipe"
    & $sesa daemon stop
    Check ($daemon.WaitForExit(30000)) 'the daemon for the probes stopped'
    $name = $pipe.Substring('\\.\pipe\'.Length)
    # owned by the user, as a squatter of the same (not elevated) user would be
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $security = [System.IO.Pipes.PipeSecurity]::new()
    $security.AddAccessRule([System.IO.Pipes.PipeAccessRule]::new($me, 'FullControl', 'Allow'))
    $security.SetOwner($me)
    $squatters = foreach ($i in 1..2) {
        [System.IO.Pipes.NamedPipeServerStreamAcl]::Create($name, 'InOut', 2, 'Byte', 'Asynchronous', 0, 0, $security)
    }
    try {
        $connected = $squatters[0].WaitForConnectionAsync()
        $client = Start-Process $sesa -ArgumentList 'status' -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $LogDir 'squat.log') -RedirectStandardError (Join-Path $LogDir 'squat.err.log')
        $null = $client.Handle # else ExitCode can stay empty
        $reached = $connected.Wait(30000)
        Check $reached 'control: the client reaches the squatting pipe'
        if ($reached) {
            $buffer = [byte[]]::new(256)
            $read = $squatters[0].ReadAsync($buffer, 0, $buffer.Length)
            $done = $read.Wait(30000)
            Check ($done -and $read.Result -eq 0) 'the client sends nothing to a pipe that sesa does not serve' $(if ($done) { "$($read.Result) bytes received" } else { 'the connection stays open' })
        }
        if (-not $client.WaitForExit(60000)) { $client.Kill() }
        Check ($client.HasExited -and $client.ExitCode -ne 0) 'sesa status fails against the squatter' (Get-Content (Join-Path $LogDir 'squat.err.log') -Raw)
        $second = Start-Process $sesad -ArgumentList '--mock' -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $LogDir 'squat-sesad.log') -RedirectStandardError (Join-Path $LogDir 'squat-sesad.err.log')
        $null = $second.Handle
        $ended = $second.WaitForExit(30000)
        Check ($ended -and $second.ExitCode -ne 0) 'sesad does not start on a squatted pipe name'
        if (-not $ended) { $second.Kill() }
    } finally {
        foreach ($s in $squatters) { $s.Dispose() }
    }
} catch {
    Write-Host "FAIL  $_"
    Write-Host $_.ScriptStackTrace
    $script:failed++
} finally {
    if ($daemon -and -not $daemon.HasExited) { $daemon.Kill() }
    Get-ChildItem $work -Recurse -Filter '*.log' -ErrorAction SilentlyContinue | Copy-Item -Destination $LogDir -ErrorAction SilentlyContinue
    $env:APPDATA = $saved.APPDATA
    $env:LOCALAPPDATA = $saved.LOCALAPPDATA
    if ($installed) {
        Get-Process sesa-gui, sesad -ErrorAction SilentlyContinue | Stop-Process -Force
        Invoke-Msiexec '/x' (Join-Path $LogDir 'e2e-uninstall.log')
    }
}
Write-Host "== $script:failed failed checks in e2e-windows.ps1"
exit ([int]($script:failed -gt 0))
