#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SILT_BIN="${SILT_BIN:-target/release/silt}"
if [[ ! -x "$SILT_BIN" ]]; then
  cargo build --release -p silt-cli
fi

OUT_DIR="${BOOTSTRAP_OUT_DIR:-target/bootstrap}"
mkdir -p "$OUT_DIR"

SEED_BIN="$OUT_DIR/bootstrap_seed"
cc -std=c17 -Wall -Wextra -Werror -O2 c_abi/bootstrap_seed.c -o "$SEED_BIN"

SELFHOST_SRCS=(
  selfhost/mem_io.silt
  selfhost/crypto.silt
  selfhost/str_util.silt
  selfhost/symtab.silt
  selfhost/macro.silt
  selfhost/isa_enc.silt
  selfhost/parser_dir.silt
  selfhost/parser_instr.silt
  selfhost/relax.silt
  selfhost/linker.silt
  selfhost/main.silt
)

STAGE1="$OUT_DIR/stage1.sltx"
STAGE2="$OUT_DIR/stage2.sltx"
STAGE3="$OUT_DIR/stage3.sltx"

echo "[1/5] Assembling stage1 via Rust toolchain..."
"$SILT_BIN" assemble -o "$STAGE1" "${SELFHOST_SRCS[@]}"
"$SILT_BIN" verify "$STAGE1"
"$SEED_BIN" "$STAGE1"

echo "[2/5] Running stage1 (Silt on VM) -> stage2..."
"$SILT_BIN" run --engine opt --allow-fs . --fuel 500000000 "$STAGE1" -- \
  -o "$STAGE2" "${SELFHOST_SRCS[@]}"
"$SILT_BIN" verify "$STAGE2"
"$SEED_BIN" "$STAGE2"

echo "[3/5] Running stage2 (self-hosted Silt) -> stage3..."
"$SILT_BIN" run --engine opt --allow-fs . --fuel 500000000 "$STAGE2" -- \
  -o "$STAGE3" "${SELFHOST_SRCS[@]}"
"$SILT_BIN" verify "$STAGE3"
"$SEED_BIN" "$STAGE3"

echo "[4/5] Verifying stage2 == stage3 fixed-point bit equality..."
if command -v shasum >/dev/null 2>&1; then
  H2="$(shasum -a 256 "$STAGE2" | awk '{print $1}')"
  H3="$(shasum -a 256 "$STAGE3" | awk '{print $1}')"
else
  H2="$(sha256sum "$STAGE2" | awk '{print $1}')"
  H3="$(sha256sum "$STAGE3" | awk '{print $1}')"
fi

echo "  stage2 sha256: $H2"
echo "  stage3 sha256: $H3"
if [[ "$H2" != "$H3" ]]; then
  echo "ERROR: self-hosting fixed-point mismatch between stage2 and stage3!" >&2
  exit 1
fi
cmp -s "$STAGE2" "$STAGE3" || {
  echo "ERROR: cmp -s detected byte difference between stage2 and stage3!" >&2
  exit 1
}

echo "[5/5] Verifying stage3 builds a multi-module Silt program..."
MOD_A="$OUT_DIR/user_a.silt"
MOD_B="$OUT_DIR/user_b.silt"
USER_EXE="$OUT_DIR/user.sltx"
cat > "$MOD_A" <<'EOF'
.global _start
.extern sh_user_helper
.rodata
msg_tag: .asciz "selfhost-ok\n"
.text
.macro STEP reg, val
  addi.w64 \reg, \reg, \val
.endm
_start:
  .rept 2
    nop
  .endr
  movi r0, #19
  movi r1, #23
  call sh_user_helper
  STEP r0, #0
  mov.s r16, r0
  adr r1, msg_tag
  movi r2, #12
  movi r0, #1
  hostcall #1
  mov.s r0, r16
  halt
EOF
cat > "$MOD_B" <<'EOF'
.global sh_user_helper
.text
sh_user_helper:
  add.w64.wrap r0, r0, r1
  ret
EOF

"$SILT_BIN" run --engine opt --allow-fs . --fuel 50000000 "$STAGE3" -- \
  -o "$USER_EXE" "${MOD_A#"$ROOT/"}" "${MOD_B#"$ROOT/"}"
"$SILT_BIN" verify "$USER_EXE"
"$SEED_BIN" "$USER_EXE"

set +e
OUT_REF="$("$SILT_BIN" run --engine ref "$USER_EXE")"
RC_REF=$?
OUT_OPT="$("$SILT_BIN" run --engine opt "$USER_EXE")"
RC_OPT=$?
set -e

if [[ "$RC_REF" -ne 42 || "$RC_OPT" -ne 42 || "$OUT_REF" != "selfhost-ok" || "$OUT_OPT" != "selfhost-ok" ]]; then
  echo "ERROR: stage3 multi-module user binary failed (ref=$RC_REF opt=$RC_OPT)" >&2
  exit 1
fi

echo "BOOTSTRAP FIXED POINT PASSED: stage2 == stage3 ($H3)"
