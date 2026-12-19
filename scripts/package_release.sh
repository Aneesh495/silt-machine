#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# An explicit binary belongs to the invoking shell, not to the source tree.
# Cargo interprets a relative CARGO_TARGET_DIR from its working directory, ROOT.
CARGO_OUTPUT="${CARGO_TARGET_DIR:-target}"
case "$CARGO_OUTPUT" in
    /*) ;;
    *) CARGO_OUTPUT="$ROOT/$CARGO_OUTPUT" ;;
esac
SILT="${SILT_BIN:-$CARGO_OUTPUT/release/silt}"
case "$SILT" in
    /*) ;;
    *) SILT="$PWD/$SILT" ;;
esac
cd "$ROOT"

if [ ! -f "$SILT" ] || [ ! -x "$SILT" ]; then
    if [ -n "${SILT_BIN:-}" ]; then
        printf 'SILT_BIN is not an executable file: %s\n' "$SILT_BIN" >&2
        exit 1
    fi
    cargo build --locked --release -p silt-cli
fi

OS_NAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_NAME="$(uname -m)"
REL_DIR="release"
PKG_NAME="silt-machine-v0.1.0-${OS_NAME}-${ARCH_NAME}"
mkdir -p "$REL_DIR"
WORK_DIR="$(mktemp -d "$ROOT/$REL_DIR/.package.XXXXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT
STAGE_DIR="$WORK_DIR/contents/$PKG_NAME"
mkdir -p "$STAGE_DIR/bin"

cp "$SILT" "$STAGE_DIR/bin/silt"
# Stage the committed source bytes, not files left by the build or test suite.
git archive --format=tar HEAD -- LICENSE README.md Cargo.toml Cargo.lock Makefile \
    crates stdlib examples selfhost docs scripts c_abi | tar -xf - -C "$STAGE_DIR"
if [ -f target/bootstrap/stage3.sltx ]; then
    mkdir -p "$STAGE_DIR/prebuilt"
    cp target/bootstrap/stage3.sltx "$STAGE_DIR/prebuilt/stage3.sltx"
fi

TAR_NAME="${PKG_NAME}.tar.gz"
TAR_PATH="$WORK_DIR/$TAR_NAME"
(cd "$(dirname "$STAGE_DIR")" && tar -czf "$TAR_PATH" "$PKG_NAME")

if command -v shasum >/dev/null 2>&1; then
    (cd "$WORK_DIR" && shasum -a 256 "$TAR_NAME" > "$TAR_NAME.sha256")
else
    (cd "$WORK_DIR" && sha256sum "$TAR_NAME" > "$TAR_NAME.sha256")
fi

mv "$TAR_PATH" "$REL_DIR/$TAR_NAME"
mv "$TAR_PATH.sha256" "$REL_DIR/$TAR_NAME.sha256"
ls -lh "$REL_DIR/$TAR_NAME" "$REL_DIR/$TAR_NAME.sha256"
cat "$REL_DIR/$TAR_NAME.sha256"
