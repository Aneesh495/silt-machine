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

echo "=== Silt End-to-End Platform Demo ==="

echo ""
echo "[1/5] Assembling, verifying, and disassembling cross-byte parser (examples/01_cross_byte_parser.silt)..."
"$SILT" assemble examples/01_cross_byte_parser.silt -o "$TMP_DIR/ex01.sltx"
"$SILT" verify "$TMP_DIR/ex01.sltx"
"$SILT" disasm "$TMP_DIR/ex01.sltx" | head -n 22

echo ""
echo "[2/5] Running ReferenceVm vs OptimizedVm parity on all 12 examples..."
for ex in examples/01_cross_byte_parser.silt \
          examples/02_bitpack_image_codec.silt \
          examples/03_numeric_kernel.silt \
          examples/04_debugger_target.silt \
          examples/06_universal_bf_vm.silt \
          examples/07_minsky_reduction.silt \
          examples/09_c_abi_interop.silt \
          examples/10_huffman_bitstream.silt \
          examples/11_varint_leb128_codec.silt \
          examples/12_allocator_stress.silt \
          examples/13_sha256_nist_verify.silt \
          examples/14_bitfield_btree_index.silt \
          examples/15_elf64_inspector.silt \
          examples/16_lz77_bit_compressor.silt; do
    "$SILT" assemble "$ex" -o "$TMP_DIR/cur.sltx" >/dev/null
    set +e
    out_ref="$("$SILT" run --engine ref "$TMP_DIR/cur.sltx")"
    rc_ref=$?
    out_opt="$("$SILT" run --engine opt "$TMP_DIR/cur.sltx")"
    rc_opt=$?
    set -e
    if [ "$out_ref" != "$out_opt" ] || [ "$rc_ref" != "$rc_opt" ]; then
        echo "MISMATCH on $ex: ref=(rc=$rc_ref '$out_ref') opt=(rc=$rc_opt '$out_opt')" >&2
        exit 1
    fi
    printf "  PASS %-38s (rc=%d) -> %s\n" "$(basename "$ex")" "$rc_ref" "$(printf '%s' "$out_ref" | tr '\n' ' ')"
done

echo ""
echo "[3/5] Running CLI arg demo (examples/05_cli_tool.silt) & multi-module link (examples/08)..."
"$SILT" assemble examples/05_cli_tool.silt -o "$TMP_DIR/ex05.sltx" >/dev/null
"$SILT" run --engine ref "$TMP_DIR/ex05.sltx" -- 10 0x20 12
"$SILT" assemble examples/08_multi_module_lib.silt --obj -o "$TMP_DIR/lib08.slto" >/dev/null
"$SILT" assemble examples/08_multi_module_main.silt --obj -o "$TMP_DIR/main08.slto" >/dev/null
"$SILT" link "$TMP_DIR/lib08.slto" "$TMP_DIR/main08.slto" -o "$TMP_DIR/ex08.sltx" >/dev/null
"$SILT" run --engine opt "$TMP_DIR/ex08.sltx"

echo ""
echo "[4/5] Compiling native ELF64 binary (AArch64) & verifying structure..."
"$SILT" native examples/06_universal_bf_vm.silt -o "$TMP_DIR/bf_vm.elf"
"$SILT" verify "$TMP_DIR/bf_vm.elf"

echo ""
echo "[5/5] Running stdlib suite (20 assertions across 8 modules)..."
"$SILT" assemble stdlib/*.silt -o "$TMP_DIR/stdlib_test.sltx" >/dev/null
"$SILT" run --engine ref "$TMP_DIR/stdlib_test.sltx"
echo "=== Demo Complete ==="
