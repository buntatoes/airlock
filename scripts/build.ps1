param(
    [string]$OcamlOpt = "ocamlopt",
    [switch]$SkipTest,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    if (-not (Get-Command $OcamlOpt -ErrorAction SilentlyContinue)) {
        throw "OCaml native compiler '$OcamlOpt' not found in PATH."
    }

    $BuildDir = "build"
    $BinDir = "bin"
    $Target = Join-Path $BuildDir "airlock.exe"
    $Bin = Join-Path $BinDir "airlock.exe"

    if ($Clean) {
        if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
        if (Test-Path $Bin) { Remove-Item -Force $Bin }
    }

    New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

    $Flags = @(
        "-O2",
        "-I", "+unix",
        "-I", "+str",
        "-I", $BuildDir,
        "-w", "+a-4-40-42-70",
        "-warn-error", "+a"
    )

    $Modules = @(
        "types",
        "platform",
        "config",
        "policy",
        "rules",
        "license",
        "artifact",
        "git",
        "scanner",
        "render",
        "tests",
        "main"
    )

    $CmxFiles = @()
    foreach ($Mod in $Modules) {
        $Src = Join-Path "src" ($Mod + ".ml")
        $Out = Join-Path $BuildDir ($Mod + ".cmx")
        Write-Host "Compiling $Src..."
        & $OcamlOpt @Flags -c -o $Out $Src
        if ($LASTEXITCODE -ne 0) {
            throw "Failed compiling $Src (exit code $LASTEXITCODE)."
        }
        $CmxFiles += $Out
    }

    Write-Host "Linking $Target..."
    & $OcamlOpt @Flags unix.cmxa str.cmxa @CmxFiles -o $Target
    if ($LASTEXITCODE -ne 0) {
        throw "Failed linking $Target (exit code $LASTEXITCODE)."
    }

    Copy-Item -Force $Target $Bin
    Write-Host "Built $Bin"

    if (-not $SkipTest) {
        Write-Host "Running self-test..."
        & (Join-Path $RepoRoot $Bin) self-test
        if ($LASTEXITCODE -ne 0) {
            throw "airlock self-test failed (exit code $LASTEXITCODE)."
        }
    }
} finally {
    Pop-Location
}
