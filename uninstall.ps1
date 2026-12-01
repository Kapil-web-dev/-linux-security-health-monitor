# Remove the user-local Windows installation of Linux Security Health Monitor.

$ErrorActionPreference = "Stop"

$InstallRoot = if ($env:LSHM_INSTALL_DIR) { $env:LSHM_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "linux-security-monitor" }
if (Test-Path $InstallRoot) {
    Remove-Item -Path $InstallRoot -Recurse -Force
    Write-Host "Removed $InstallRoot."
} else {
    Write-Host "Nothing to remove at $InstallRoot."
}
