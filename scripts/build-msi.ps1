# Builds the Windows 11 programs (x86_64 or aarch64 pc-windows-msvc, static CRT) and the MSI (ADR 0040 point 10).
# Runs on Windows only (CI: ci.yml and release.yml); locally, scripts/check-windows.sh cross-checks from Linux.
# Usage: pwsh scripts/build-msi.ps1 [-Arch x64|arm64] [-OutDir dist] [-BuildRoot <dir outside the project>] [-MuslDir <dir>]
# -Arch: the Windows architecture (default x64). arm64 needs clang on PATH (for the `ring` crate).
# -MuslDir: the static x86_64 Linux sesa and sesad (also for arm64: remote hosts; scripts/build-static.sh, or the release tarball) that
# `sesa remote add|upgrade` copies to remote hosts; installed to remote\linux-x86_64-musl. Without it the MSI
# has no such folder and `sesa remote` needs --source on that machine.
# Needs: rustup (rust-toolchain.toml), MSVC build tools, Node.js, the Tauri CLI (`tauri`, npm package
# @tauri-apps/cli). The bundler downloads WiX 3 and the WebView2 bootstrapper itself.
# Result in OutDir: sesa_<version>_<arch>.msi (unsigned) and sesa-<version>-<target>.zip.
[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string]$Arch = 'x64',
    [string]$OutDir = 'dist',
    [string]$MuslDir = '',
    [string]$BuildRoot = $(if ($env:SESA_RELEASE_ROOT) { $env:SESA_RELEASE_ROOT } else { Join-Path $env:TEMP 'sesa' })
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)
    Write-Host "> $Command $($Arguments -join ' ')"
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command failed with exit code $LASTEXITCODE" }
}

$root = Split-Path -Parent $PSScriptRoot
$target = if ($Arch -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)

$manifest = Get-Content -Raw (Join-Path $root 'Cargo.toml')
if ($manifest -notmatch '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"') {
    throw 'workspace version not found in Cargo.toml'
}
$version = $Matches[1]
# MSI versions are numeric (major, minor <= 255, patch <= 65535): a pre-release suffix is dropped.
$msiVersion = ($version -split '[-+]')[0]
if ($msiVersion -notmatch '^\d+\.\d+\.\d+$') { throw "version '$version' has no x.y.z form for the MSI" }

# No redistributable needed. With --target, build scripts and proc macros are not affected.
if (-not $env:RUSTFLAGS) { $env:RUSTFLAGS = '-C target-feature=+crt-static' }
if (-not $env:SESA_BUILD_ID) {
    $env:SESA_BUILD_ID = (& git -C $root rev-parse --short HEAD)
}

$wsTarget = Join-Path $BuildRoot 'cache\target'
$guiTarget = Join-Path $BuildRoot 'cache\target-gui'
$stage = Join-Path $BuildRoot 'msi-stage'
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage, $OutDir | Out-Null

Push-Location $root
try {
    $env:CARGO_TARGET_DIR = $wsTarget
    Invoke-Checked cargo @('build', '--release', '--locked', '--target', $target, '-p', 'sesa-cli', '-p', 'sesad')
} finally { Pop-Location }
$bin = Join-Path $wsTarget "$target\release"
Copy-Item (Join-Path $bin 'sesa.exe'), (Join-Path $bin 'sesad.exe') $stage
Copy-Item (Join-Path $root 'LICENSE') (Join-Path $stage 'LICENSE.txt')

# read by wix/sesa.wxs
$env:TAURI_SESA_REMOTE = '0'
if ($MuslDir) {
    $remote = Join-Path $stage 'remote'
    New-Item -ItemType Directory -Force $remote | Out-Null
    $given = Join-Path $MuslDir 'SHA256SUMS'
    $sums = foreach ($name in 'sesa', 'sesad') {
        $src = Join-Path $MuslDir $name
        if (-not (Test-Path -PathType Leaf $src)) { throw "static Linux binary missing: $src" }
        $hash = (Get-FileHash -Algorithm SHA256 $src).Hash.ToLowerInvariant()
        if ((Test-Path $given) -and -not (Select-String -Path $given -Pattern "^$hash [ *]$name$" -Quiet)) {
            throw "$name does not match $given"
        }
        Copy-Item $src $remote
        "$hash  $name"
    }
    # LF line ends, as sha256sum writes them
    [System.IO.File]::WriteAllText((Join-Path $remote 'SHA256SUMS'), (($sums -join "`n") + "`n"))
    $env:TAURI_SESA_REMOTE = '1'
}

Push-Location (Join-Path $root 'crates\sesa-gui\ui')
try {
    Invoke-Checked npm.cmd @('ci', '--no-audit', '--no-fund')
    Invoke-Checked npm.cmd @('run', 'build')
} finally { Pop-Location }

$env:CARGO_TARGET_DIR = $guiTarget
$env:TAURI_SESA_BIN = $stage
# tauri.cmd and npm.cmd above and below: npm's PowerShell shims would swallow the `--` before the cargo arguments
$bundle = Join-Path $guiTarget "$target\release\bundle\msi"
# a cached target directory may hold the MSI of an older version
if (Test-Path $bundle) { Remove-Item -Recurse -Force $bundle }
$tauriArgs = @('build', '--ci', '--config', 'tauri.msi.conf.json', '--bundles', 'msi', '--target', $target)
if ($msiVersion -ne $version) {
    $override = Join-Path $stage 'msi-version.json'
    @{ bundle = @{ windows = @{ wix = @{ version = $msiVersion } } } } | ConvertTo-Json -Depth 5 |
        Set-Content -Encoding utf8 $override
    $tauriArgs += @('--config', $override)
}
$tauriArgs += @('--', '--locked')
Push-Location (Join-Path $root 'crates\sesa-gui')
try { Invoke-Checked tauri.cmd $tauriArgs } finally { Pop-Location }

$built = @(Get-ChildItem -Path $bundle -Filter '*.msi')
if ($built.Count -ne 1) { throw "expected exactly one MSI in $bundle, found $($built.Count)" }
$msi = Join-Path $OutDir "sesa_${version}_$Arch.msi"
Copy-Item $built[0].FullName $msi

Copy-Item (Join-Path $guiTarget "$target\release\sesa-gui.exe") $stage
# The static CRT must not be lost: a redistributable is not part of the MSI.
foreach ($exe in Get-ChildItem -Path $stage -Filter '*.exe') {
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($exe.FullName))
    if ($text -match '(?i)vcruntime140(_1)?\.dll') { throw "$($exe.Name) depends on the Visual C++ runtime" }
}

$name = "sesa-$version-$target"
$zipDir = Join-Path $stage $name
New-Item -ItemType Directory -Force $zipDir | Out-Null
Copy-Item (Join-Path $stage '*.exe'), (Join-Path $stage 'LICENSE.txt'), (Join-Path $root 'README.md') $zipDir
Compress-Archive -Path $zipDir -DestinationPath (Join-Path $OutDir "$name.zip") -Force

Get-ChildItem $OutDir | Format-Table Name, Length
