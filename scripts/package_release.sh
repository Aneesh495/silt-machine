#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SILT="${SILT_BIN:-target/release/silt}"
if [ ! -f "$SILT" ] || [ ! -x "$SILT" ]; then
    if [ -n "${SILT_BIN:-}" ]; then
        printf 'SILT_BIN is not an executable file: %s\n' "$SILT" >&2
        exit 1
    fi
    cargo build --locked --release -p silt-cli
fi

OS_NAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_NAME="$(uname -m)"
REL_DIR="release"
PKG_NAME="silt-machine-v0.1.0-${OS_NAME}-${ARCH_NAME}"
STAGE_DIR="$(mktemp -d)/${PKG_NAME}"

mkdir -p "$REL_DIR" "$STAGE_DIR/bin" "$STAGE_DIR/c_abi"

cp "$SILT" "$STAGE_DIR/bin/silt"
cp -R LICENSE README.md Cargo.toml Cargo.lock Makefile crates stdlib examples selfhost docs scripts "$STAGE_DIR/"
cp c_abi/*.c c_abi/*.h "$STAGE_DIR/c_abi/"
if [ -f target/bootstrap/stage3.sltx ]; then
    mkdir -p "$STAGE_DIR/prebuilt"
    cp target/bootstrap/stage3.sltx "$STAGE_DIR/prebuilt/stage3.sltx"
fi

TAR_PATH="${ROOT}/${REL_DIR}/${PKG_NAME}.tar.gz"
(cd "$(dirname "$STAGE_DIR")" && tar -czf "$TAR_PATH" "$PKG_NAME")
rm -rf "$(dirname "$STAGE_DIR")"

if command -v shasum >/dev/null 2>&1; then
    (cd "$REL_DIR" && shasum -a 256 "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")
else
    (cd "$REL_DIR" && sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")
fi

ls -lh "$TAR_PATH" "${TAR_PATH}.sha256"
cat "${TAR_PATH}.sha256"
