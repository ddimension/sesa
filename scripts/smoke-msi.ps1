# Installs the MSI silently, checks what it installed, uninstalls it and checks that it is gone.
# Changes the machine (Program Files, PATH, scheduled task): meant for throw-away CI runners.
# Usage (elevated, not as SYSTEM): pwsh scripts/smoke-msi.ps1 -Msi dist/sesa_X.Y.Z_<x64|arm64>.msi [-LogDir logs] [-ExpectRemote]
# -ExpectRemote: the MSI was built with -MuslDir and must hold the static Linux binaries for `sesa remote`.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Msi,
    [string]$LogDir = 'msi-logs',
    [switch]$ExpectRemote
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest

$Msi = (Resolve-Path $Msi).Path
New-Item -ItemType Directory -Force $LogDir | Out-Null
$LogDir = (Resolve-Path $LogDir).Path

$dir = Join-Path $env:ProgramFiles 'sesa'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\sesa\sesa.lnk'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$programs = 'sesa-gui.exe', 'sesad.exe', 'sesa.exe', 'sesa-askpass.exe', 'git-credential-sesa.exe', 'docker-credential-sesa.exe'

function Assert([bool]$Condition, [string]$What) {
    if (-not $Condition) { throw "check failed: $What" }
    Write-Host "ok: $What"
}
function Invoke-Msiexec([string]$Action, [string]$Log) {
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "$Action `"$Msi`" /qn /norestart /l*v `"$Log`""
    # 3010 would mean that files were in use and a reboot is needed
    Assert ($p.ExitCode -eq 0) "msiexec $Action exit code $($p.ExitCode)"
}
function Test-MachinePath {
    $entries = [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';'
    return [bool]($entries | Where-Object { $_.TrimEnd('\') -ieq $dir })
}
function Get-LogonTask {
    Get-ScheduledTask -TaskPath '\sesa\' -TaskName "sesad-$sid" -ErrorAction SilentlyContinue
}

Invoke-Msiexec '/i' (Join-Path $LogDir 'install.log')
foreach ($f in $programs + 'LICENSE.txt') { Assert (Test-Path (Join-Path $dir $f)) "$f installed" }
if ($ExpectRemote) {
    $remote = Join-Path $dir 'remote\linux-x86_64-musl'
    foreach ($f in 'sesa', 'sesad') {
        $hash = (Get-FileHash -Algorithm SHA256 (Join-Path $remote $f)).Hash
        Assert ([bool](Select-String -Path (Join-Path $remote 'SHA256SUMS') -Pattern "^$hash  $f$" -Quiet)) "static Linux $f installed and listed in SHA256SUMS"
    }
}
foreach ($f in 'sesa.exe', 'sesad.exe') {
    $out = & (Join-Path $dir $f) --version
    Assert ($LASTEXITCODE -eq 0) "$f --version: $out"
}
# sesa.exe takes the helper role from its file name
foreach ($f in 'git-credential-sesa', 'docker-credential-sesa') {
    $out = & (Join-Path $dir "$f.exe") --version
    Assert ($LASTEXITCODE -eq 0 -and "$out" -match 'sesa') "$f --version: $out"
}
Assert (Test-MachinePath) 'the install directory is on the system PATH'
Assert (Test-Path $shortcut) 'Start menu shortcut'
Assert ($null -ne (Get-LogonTask)) 'logon task of sesad for the installing user'

# Uninstall with a running daemon and a GUI autostart entry: both must be gone afterwards.
New-ItemProperty -Path $runKey -Name 'sesa-gui' -Value "`"$dir\sesa-gui.exe`" --background" -Force | Out-Null
$daemon = Start-Process (Join-Path $dir 'sesad.exe') -ArgumentList '--mock' -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
if ($daemon.HasExited) { Write-Host "::warning::sesad --mock did not stay running (exit code $($daemon.ExitCode))" }

Invoke-Msiexec '/x' (Join-Path $LogDir 'uninstall.log')
Assert ($null -eq (Get-Process sesad -ErrorAction SilentlyContinue)) 'sesad stopped'
Assert (-not (Test-Path $dir)) 'install directory removed'
Assert (-not (Test-MachinePath)) 'PATH entry removed'
Assert (-not (Test-Path $shortcut)) 'Start menu shortcut removed'
Assert ($null -eq (Get-LogonTask)) 'logon task removed'
Assert ($null -eq (Get-ItemProperty -Path $runKey -Name 'sesa-gui' -ErrorAction SilentlyContinue)) 'GUI Run key value removed'
