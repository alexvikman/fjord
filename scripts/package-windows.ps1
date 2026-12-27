<#
.SYNOPSIS
    Package Fjord for Windows (portable folder, optional MSI installer, optional fjord:// URL scheme).

.EXAMPLE
    .\scripts\package-windows.ps1
    .\scripts\package-windows.ps1 -BuildMsi -MsiVersion 0.1.0 -MsiOut dist\Fjord-0.1.0-windows-x86_64.msi
    .\scripts\package-windows.ps1 -RegisterUrlScheme -RegisterContextMenu
#>
param(
    [switch]$DebugBuild,
    [switch]$RegisterUrlScheme,
    [switch]$RegisterContextMenu,
    [switch]$UnregisterContextMenu,
    [switch]$BuildMsi,
    [string]$MsiVersion = "",
    [string]$MsiOut = ""
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Profile = if ($DebugBuild) { "debug" } else { "release" }

Write-Host "==> Building fjord-app ($Profile)..."
if ($DebugBuild) {
    cargo build --locked -p fjord-app --manifest-path "$RootDir\Cargo.toml"
    $BinPath = Join-Path $RootDir "target\debug\fjord-app.exe"
    $PdbPath = Join-Path $RootDir "target\debug\fjord_app.pdb"
} else {
    cargo build --locked --release -p fjord-app --manifest-path "$RootDir\Cargo.toml"
    $BinPath = Join-Path $RootDir "target\release\fjord-app.exe"
    $PdbPath = Join-Path $RootDir "target\release\fjord_app.pdb"
}
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}

$OutDir = Join-Path $RootDir "dist\Fjord-Windows"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$ExeDest = Join-Path $OutDir "fjord.exe"
Copy-Item -Force $BinPath $ExeDest
$PdbDest = Join-Path $OutDir "fjord_app.pdb"
if (Test-Path $PdbPath) {
    Copy-Item -Force $PdbPath $PdbDest
} elseif (-not $DebugBuild) {
    throw "Missing release PDB symbols for crash backtraces: $PdbPath"
}
Copy-Item -Force (Join-Path $RootDir "README.md") (Join-Path $OutDir "README.md")
Copy-Item -Force (Join-Path $RootDir "LICENSE") (Join-Path $OutDir "LICENSE")

Write-Host "==> Packaged Windows bundle: $OutDir"

if ($BuildMsi) {
    if ([string]::IsNullOrWhiteSpace($MsiVersion)) {
        $CargoToml = Get-Content (Join-Path $RootDir "Cargo.toml") -Raw
        if ($CargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
            $MsiVersion = $Matches[1]
        } else {
            $MsiVersion = "0.1.0"
        }
    }
    if ([string]::IsNullOrWhiteSpace($MsiOut)) {
        $MsiOut = Join-Path $RootDir "dist\Fjord-$MsiVersion-windows-x86_64.msi"
    }
    $MsiParent = Split-Path -Parent $MsiOut
    if (-not [string]::IsNullOrWhiteSpace($MsiParent)) {
        New-Item -ItemType Directory -Force -Path $MsiParent | Out-Null
    }

    $IconPath = Join-Path $RootDir "assets\icon.ico"
    if (-not (Test-Path $IconPath)) {
        throw "Missing Windows icon asset: $IconPath"
    }

    Write-Host "==> Building Windows MSI installer ($MsiVersion): $MsiOut..."
    wix build (Join-Path $RootDir "wix\fjord.wxs") `
        -arch x64 `
        -ext WixToolset.UI.wixext `
        -ext WixToolset.Util.wixext `
        -d "Version=$MsiVersion" `
        -d "ExePath=$ExeDest" `
        -d "PdbPath=$PdbDest" `
        -d "IconPath=$IconPath" `
        -d "LicensePath=$(Join-Path $RootDir 'LICENSE')" `
        -d "ReadmePath=$(Join-Path $RootDir 'README.md')" `
        -o $MsiOut
    if ($LASTEXITCODE -ne 0) {
        throw "wix build failed with exit code $LASTEXITCODE"
    }
    Write-Host "==> Built Windows MSI installer: $MsiOut"
}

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

$ContextMenuKeys = @(
    "HKCU:\Software\Classes\Directory\Background\shell\Fjord",
    "HKCU:\Software\Classes\Directory\shell\Fjord",
    "HKCU:\Software\Classes\Drive\shell\Fjord"
)

if ($RegisterContextMenu) {
    Write-Host "==> Registering per-user 'Open in Fjord' File Explorer context menu (HKCU)..."
    foreach ($MenuKey in $ContextMenuKeys) {
        New-Item -Path $MenuKey -Force | Out-Null
        Remove-ItemProperty -Path $MenuKey -Name "LegacyDisable" -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $MenuKey -Name "(Default)" -Value "Open in Fjord"
        Set-ItemProperty -Path $MenuKey -Name "Icon" -Value "`"$ExeDest`",0"
        $CmdKey = Join-Path $MenuKey "command"
        New-Item -Path $CmdKey -Force | Out-Null
        Set-ItemProperty -Path $CmdKey -Name "(Default)" -Value "`"$ExeDest`" tab --cwd `"%V\.`""
    }
    Write-Host "==> Registered File Explorer context menu -> $ExeDest"
}

if ($UnregisterContextMenu) {
    Write-Host "==> Removing per-user 'Open in Fjord' File Explorer context menu (HKCU)..."
    foreach ($MenuKey in $ContextMenuKeys) {
        Remove-Item -Path $MenuKey -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host "==> Removed per-user File Explorer context menu"
}
