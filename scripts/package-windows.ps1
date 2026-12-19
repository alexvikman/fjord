<#
.SYNOPSIS
    Package Fjord for Windows and optionally register the per-user fjord:// URL scheme.

.EXAMPLE
    .\scripts\package-windows.ps1
    .\scripts\package-windows.ps1 -RegisterUrlScheme
#>
param(
    [switch]$DebugBuild,
    [switch]$RegisterUrlScheme
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Profile = if ($DebugBuild) { "debug" } else { "release" }

Write-Host "==> Building fjord-app ($Profile)..."
if ($DebugBuild) {
    cargo build -p fjord-app --manifest-path "$RootDir\Cargo.toml"
    $BinPath = Join-Path $RootDir "target\debug\fjord-app.exe"
} else {
    cargo build --release -p fjord-app --manifest-path "$RootDir\Cargo.toml"
    $BinPath = Join-Path $RootDir "target\release\fjord-app.exe"
}

$OutDir = Join-Path $RootDir "dist\Fjord-Windows"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$ExeDest = Join-Path $OutDir "fjord.exe"
Copy-Item -Force $BinPath $ExeDest
Copy-Item -Force (Join-Path $RootDir "README.md") (Join-Path $OutDir "README.md")

Write-Host "==> Packaged Windows bundle: $OutDir"

if ($RegisterUrlScheme) {
    Write-Host "==> Registering per-user fjord:// URL scheme (HKCU)..."
    $BaseKey = "HKCU:\Software\Classes\fjord"
    New-Item -Path $BaseKey -Force | Out-Null
    Set-ItemProperty -Path $BaseKey -Name "(Default)" -Value "URL:Fjord Terminal Protocol"
    Set-ItemProperty -Path $BaseKey -Name "URL Protocol" -Value ""

    $CmdKey = Join-Path $BaseKey "shell\open\command"
    New-Item -Path $CmdKey -Force | Out-Null
    Set-ItemProperty -Path $CmdKey -Name "(Default)" -Value "`"$ExeDest`" `"%1`""
    Write-Host "==> Registered fjord:// -> $ExeDest"
}
