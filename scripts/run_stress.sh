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

echo "=== Silt Deterministic Stress & Differential Workload ==="

echo "[1/4] Heap allocator & multi-frame stress (examples/12_allocator_stress.silt)..."
"$SILT" assemble examples/12_allocator_stress.silt -o "$TMP_DIR/stress.sltx"
"$SILT" run --engine ref "$TMP_DIR/stress.sltx"
"$SILT" run --engine opt "$TMP_DIR/stress.sltx"

echo "[2/4] Deterministic fuel-exhaustion boundary check..."
set +e
fuel_out="$("$SILT" run --fuel 20 --engine ref "$TMP_DIR/stress.sltx" 2>&1)"
fuel_rc=$?
set -e
if [ "$fuel_rc" -eq 0 ]; then
    echo "ERROR: expected fuel exhaustion trap on low fuel limit" >&2
    exit 1
fi
echo "  Verified low-fuel trap: $fuel_out"

echo "[3/4] Large differential suite: 100,000 instruction comparisons + 10,000 generated programs..."
"$SILT" diff --instructions 100000 --programs 10000 --native 128

echo "[4/4] Self-hosted bootstrap & multi-stage fixed-point stress check..."
bash scripts/bootstrap_self.sh

echo "=== Stress Suite Passed ==="
