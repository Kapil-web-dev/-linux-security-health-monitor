#!/usr/bin/env sh
# Cross-mode user-local installer for Linux Security Health Monitor.
#
# Works both:
#   1) Locally inside a cloned repo:  ./install.sh
#   2) Remotely over HTTPS:           curl -fsSL https://raw.githubusercontent.com/Kapil-web-dev/-linux-security-health-monitor/main/install.sh | sh
#
# Never uses sudo. Installs to ~/.local/share/linux-security-monitor and ~/.local/bin.

set -eu

DEFAULT_REPO="Kapil-web-dev/-linux-security-health-monitor"
LSHM_REPO="${LSHM_REPO:-${DEFAULT_REPO}}"
LSHM_REF="${LSHM_REF:-main}"
LSHM_TARBALL_URL="${LSHM_TARBALL_URL:-https://github.com/${LSHM_REPO}/archive/refs/heads/${LSHM_REF}.tar.gz}"

PREFIX="${LSHM_INSTALL_DIR:-${HOME}/.local}"
BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/linux-security-monitor"
TMP_DIR=""

cleanup() {
    if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup EXIT INT TERM

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 was not found on PATH. Python 3.10 or newer is required." >&2
    exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "Error: Python 3.10 or newer is required." >&2
    python3 --version >&2
    exit 1
fi

SCRIPT_DIR=""
if [ -n "${0:-}" ] && [ -f "$0" ]; then
    SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
fi

SOURCE_PKG=""
if [ -n "${SCRIPT_DIR}" ] && [ -d "${SCRIPT_DIR}/linux_security_monitor" ]; then
    SOURCE_PKG="${SCRIPT_DIR}/linux_security_monitor"
else
    case "${LSHM_REPO}" in
        *YOUR_GITHUB_USERNAME*)
            echo "Error: set LSHM_REPO=<github-user>/<repo> or update DEFAULT_REPO in install.sh before remote install." >&2
            exit 1
            ;;
    esac

    TMP_DIR="$(mktemp -d)"
    ARCHIVE="${TMP_DIR}/lshm.tar.gz"
    echo "Downloading Linux Security Health Monitor from ${LSHM_TARBALL_URL}..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "${LSHM_TARBALL_URL}" -o "${ARCHIVE}"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "${ARCHIVE}" "${LSHM_TARBALL_URL}"
    else
        echo "Error: either curl or wget is required for remote installation." >&2
        exit 1
    fi

    tar -xzf "${ARCHIVE}" -C "${TMP_DIR}"
    SOURCE_PKG="$(find "${TMP_DIR}" -maxdepth 3 -type d -name "linux_security_monitor" | head -n 1 || true)"
    if [ -z "${SOURCE_PKG}" ] || [ ! -d "${SOURCE_PKG}" ]; then
        echo "Error: downloaded archive did not contain linux_security_monitor." >&2
        exit 1
    fi
fi

mkdir -p "${BIN_DIR}" "${SHARE_DIR}"

# Replace only our own managed package copy inside SHARE_DIR.
rm -rf "${SHARE_DIR}/linux_security_monitor"
cp -R "${SOURCE_PKG}" "${SHARE_DIR}/linux_security_monitor"
find "${SHARE_DIR}/linux_security_monitor" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

PYTHON_BIN="$(command -v python3)"

write_launcher() {
    target="$1"
    cat > "${target}" <<EOF
#!${PYTHON_BIN}
"""Launcher for Linux Security Health Monitor."""

import sys

sys.path.insert(0, "${SHARE_DIR}")

from linux_security_monitor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF
    chmod 0755 "${target}"
}

write_launcher "${BIN_DIR}/linux-security-monitor"
write_launcher "${BIN_DIR}/lshm"

echo "Installed Linux Security Health Monitor to:"
echo "  - ${BIN_DIR}/lshm"
echo "  - ${BIN_DIR}/linux-security-monitor"
echo "  - ${SHARE_DIR}/linux_security_monitor"

case ":${PATH}:" in
    *":${BIN_DIR}:"*)
        echo ""
        echo "Ready! Run 'lshm' for interactive mode or 'lshm audit' for a full audit."
        ;;
    *)
        echo ""
        echo "Note: ${BIN_DIR} is not currently on your PATH."
        echo "Add this line to your ~/.bashrc or ~/.zshrc and reload your shell:"
        echo "  export PATH=\"${BIN_DIR}:\$PATH\""
        echo ""
        echo "Or run directly with:"
        echo "  ${BIN_DIR}/lshm"
        ;;
esac
