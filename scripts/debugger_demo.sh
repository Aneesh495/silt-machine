#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SILT="${SILT_BIN:-target/release/silt}"
if [ ! -x "$SILT" ]; then
    cargo build --release -p silt-cli
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

SCRIPT_FILE="$TMP_DIR/dbg_commands.txt"
cat > "$SCRIPT_FILE" << 'EOF'
b mutate_bits
c
w 4 11 11
s
s
regs
bits 4 0 24
bt
dis
c
c
bits 4 0 24
bitdump
trace
replay 4
q
EOF

echo "=== Silt Interactive Bit-Level Debugger Demo ==="
echo "Target: examples/04_debugger_target.silt"
"$SILT" debug examples/04_debugger_target.silt --script "$SCRIPT_FILE"
echo "=== Debugger Demo Complete ==="
