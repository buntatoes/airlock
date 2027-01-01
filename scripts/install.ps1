# SPDX-License-Identifier: LicenseRef-MITNC-1.1
#
# Build and install airlock on Windows (requires OCaml 5.x native compiler ocamlopt).
#
# Remote usage (PowerShell):
#   irm https://raw.githubusercontent.com/buntatoes/airlock/main/scripts/install.ps1 | iex
#
# Local checkout usage:
#   .\scripts\install.ps1 -Local [-Prefix DIR] [-SkipTest]

param(
    [string]$Prefix = $(if ($env:AIRLOCK_PREFIX) { $env:AIRLOCK_PREFIX } else { Join-Path $env:LOCALAPPDATA "Programs\airlock" }),
    [string]$Ref = $(if ($env:AIRLOCK_REF) { $env:AIRLOCK_REF } else { "main" }),
    [string]$ArchiveUrl = $(if ($env:AIRLOCK_ARCHIVE) { $env:AIRLOCK_ARCHIVE } else { "" }),
    [string]$OcamlOpt = "ocamlopt",
    [switch]$Local,
    [switch]$SkipTest,
    [switch]$NoPathUpdate
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not (Get-Command $OcamlOpt -ErrorAction SilentlyContinue)) {
    throw "OCaml native compiler '$OcamlOpt' not found in PATH. Install OCaml 5.x (for example via opam or Diskuv OCaml) and re-run."
}

if ([string]::IsNullOrWhiteSpace($ArchiveUrl)) {
    $ArchiveUrl = "https://github.com/buntatoes/airlock/archive/refs/heads/$Ref.zip"
}

$TempDir = $null
try {
    if ($Local -and $PSScriptRoot) {
        $SrcDir = Split-Path -Parent $PSScriptRoot
    } else {
        $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("airlock-install-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
        $ZipPath = Join-Path $TempDir "airlock.zip"

        Write-Host "Downloading airlock source archive ($Ref)..."
        Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ZipPath -UseBasicParsing
        Expand-Archive -Path $ZipPath -DestinationPath $TempDir -Force

        $SrcDir = Get-ChildItem -Path $TempDir -Directory |
            Where-Object { (Test-Path (Join-Path $_.FullName "scripts\build.ps1")) -and (Test-Path (Join-Path $_.FullName "src\main.ml")) } |
            Select-Object -First 1 -ExpandProperty FullName

        if (-not $SrcDir) {
            throw "Failed to locate extracted airlock source directory."
        }
    }

    $BuildScript = Join-Path $SrcDir "scripts\build.ps1"
    $BuildArgs = @{ OcamlOpt = $OcamlOpt }
    if ($SkipTest) {
        $BuildArgs["SkipTest"] = $true
    }
    & $BuildScript @BuildArgs

    $BinDir = Join-Path $Prefix "bin"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $DestExe = Join-Path $BinDir "airlock.exe"
    Copy-Item -Force (Join-Path $SrcDir "bin\airlock.exe") $DestExe
    Write-Host "Installed airlock to $DestExe"

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Entries = @()
    if ($UserPath) {
        $Entries = $UserPath -split ";" | Where-Object { $_ -ne "" }
    }
    $NormalizedBin = $BinDir.TrimEnd("\")
    $AlreadyPresent = $false
    foreach ($Entry in $Entries) {
        if ($Entry.TrimEnd("\") -ieq $NormalizedBin) {
            $AlreadyPresent = $true
            break
        }
    }

    if (-not $AlreadyPresent) {
        if (-not $NoPathUpdate) {
            $NewPath = if ([string]::IsNullOrEmpty($UserPath)) { $BinDir } else { "$UserPath;$BinDir" }
            [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
            Write-Host "Added $BinDir to your user PATH. Open a new terminal to use 'airlock'."
        } else {
            Write-Host "Note: $BinDir is not in your PATH."
        }
    }
} finally {
    if ($TempDir -and (Test-Path $TempDir)) {
        Remove-Item -Recurse -Force $TempDir
    }
}
