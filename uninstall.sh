#!/usr/bin/env sh
# Remove the user-local Linux Security Health Monitor installation.

set -eu

PREFIX="${LSHM_INSTALL_DIR:-${HOME}/.local}"
BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/linux-security-monitor"

rm -f "${BIN_DIR}/lshm" "${BIN_DIR}/linux-security-monitor"
rm -rf "${SHARE_DIR}"

echo "Removed Linux Security Health Monitor from ${PREFIX}."
