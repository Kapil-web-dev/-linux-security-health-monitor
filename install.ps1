# User-local PowerShell installer for Linux Security Health Monitor on Windows.
# Supports:
#   1) Local clone:  .\install.ps1
#   2) Remote HTTPS: irm https://raw.githubusercontent.com/Kapil-web-dev/-linux-security-health-monitor/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$DefaultRepo = "Kapil-web-dev/-linux-security-health-monitor"
$Repo = if ($env:LSHM_REPO) { $env:LSHM_REPO } else { $DefaultRepo }
$Ref = if ($env:LSHM_REF) { $env:LSHM_REF } else { "main" }
$ZipUrl = if ($env:LSHM_ZIP_URL) { $env:LSHM_ZIP_URL } else { "https://github.com/$Repo/archive/refs/heads/$Ref.zip" }

function Resolve-PythonCommand {
    foreach ($candidate in @("python", "python3", "py")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $pyArgs = if ($candidate -eq "py") { @("-3", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)") } else { @("-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)") }
        & $cmd.Source @pyArgs 2>$null
        if ($LASTEXITCODE -eq 0) {
            return @{ Exe = $cmd.Source; PrefixArgs = $(if ($candidate -eq "py") { "-3 " } else { "" }) }
        }
    }
    throw "Python 3.10 or newer is required on PATH (https://www.python.org/downloads/)."
}

$Py = Resolve-PythonCommand
$InstallRoot = if ($env:LSHM_INSTALL_DIR) { $env:LSHM_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "linux-security-monitor" }
$ShareDir = Join-Path $InstallRoot "share"
$BinDir = Join-Path $InstallRoot "bin"
$TempDir = $null

try {
    $LocalPkg = if ($PSScriptRoot) { Join-Path $PSScriptRoot "linux_security_monitor" } else { $null }
    if ($LocalPkg -and (Test-Path $LocalPkg -PathType Container)) {
        $SourcePkg = $LocalPkg
    } else {
        if ($Repo -like "*YOUR_GITHUB_USERNAME*" -and -not $env:LSHM_ZIP_URL) {
            throw "Set `$env:LSHM_REPO = '<github-user>/<repo>' or update `$DefaultRepo in install.ps1 before remote install."
        }
        $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lshm-install-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $TempDir | Out-Null
        $ZipPath = Join-Path $TempDir "lshm.zip"
        $ExtractDir = Join-Path $TempDir "src"
        Write-Host "Downloading Linux Security Health Monitor from $ZipUrl..."
        Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing
        Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
        $Found = Get-ChildItem -Path $ExtractDir -Directory -Recurse -Filter "linux_security_monitor" | Select-Object -First 1
        if (-not $Found) {
            throw "Downloaded archive did not contain linux_security_monitor."
        }
        $SourcePkg = $Found.FullName
    }

    New-Item -ItemType Directory -Path $ShareDir -Force | Out-Null
    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

    $TargetPkg = Join-Path $ShareDir "linux_security_monitor"
    if (Test-Path $TargetPkg) {
        Remove-Item -Path $TargetPkg -Recurse -Force
    }
    Copy-Item -Path $SourcePkg -Destination $TargetPkg -Recurse -Force

    $RunnerScript = Join-Path $ShareDir "run_lshm.py"
@"
import sys
sys.path.insert(0, r"$ShareDir")
from linux_security_monitor.cli import main
raise SystemExit(main())
"@ | Set-Content -Path $RunnerScript -Encoding UTF8

    foreach ($name in @("lshm.cmd", "linux-security-monitor.cmd")) {
        $CmdFile = Join-Path $BinDir $name
@"
@echo off
"$($Py.Exe)" $($Py.PrefixArgs)"$RunnerScript" %*
"@ | Set-Content -Path $CmdFile -Encoding ASCII
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $Parts = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($Parts -notcontains $BinDir) {
        $NewPath = if ($UserPath.TrimEnd(";") -eq "") { $BinDir } else { "$($UserPath.TrimEnd(';'));$BinDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$BinDir"
        Write-Host "Added $BinDir to your User PATH. Restart your terminal if needed."
    }

    Write-Host "Installed Linux Security Health Monitor to $InstallRoot"
    Write-Host "Run 'lshm' for interactive mode or 'lshm integrity --help' for file integrity."
} finally {
    if ($TempDir -and (Test-Path $TempDir)) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
