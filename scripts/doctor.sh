#!/usr/bin/env bash
set -euo pipefail

echo "=== Silt Host Environment Doctor ==="
echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "OS: $(uname -s) $(uname -r) $(uname -m)"

check_cmd() {
  local name="$1"
  local path
  if path="$(command -v "$name" 2>/dev/null)"; then
    echo "[ok] $name -> $path"
    return 0
  else
    echo "[missing] $name"
    return 1
  fi
}

check_cmd rustc
rustc --version
check_cmd cargo
cargo --version
check_cmd clang || check_cmd gcc || check_cmd cc
check_cmd make
check_cmd git
check_cmd python3
python3 --version
check_cmd dot || true

LLVM_BIN="/opt/homebrew/opt/llvm/bin"
if [ -d "$LLVM_BIN" ]; then
  echo "[ok] llvm tools dir -> $LLVM_BIN"
  for tool in llvm-readelf llvm-objdump llvm-mc; do
    if [ -x "$LLVM_BIN/$tool" ]; then
      echo "[ok] $tool -> $LLVM_BIN/$tool"
    fi
  done
else
  check_cmd llvm-readelf || check_cmd readelf || true
  check_cmd llvm-objdump || check_cmd objdump || true
  check_cmd llvm-mc || true
fi

if command -v qemu-aarch64 >/dev/null 2>&1; then
  echo "[ok] qemu-aarch64 -> $(command -v qemu-aarch64)"
  qemu-aarch64 --version | head -n 1
elif command -v qemu-aarch64-static >/dev/null 2>&1; then
  echo "[ok] qemu-aarch64-static -> $(command -v qemu-aarch64-static)"
else
  echo "[unavailable] qemu-aarch64 (Linux user-mode emulation not available on this host)"
fi

if [ -d "/opt/homebrew/opt/capstone" ]; then
  echo "[ok] capstone -> /opt/homebrew/opt/capstone"
fi

echo "=== Disk Budget ==="
df -k . | awk 'NR==2 {printf "Filesystem available: %.2f GiB\n", $4/1048576}'
du -sk . | awk '{printf "Project size: %.2f MiB\n", $1/1024}'

echo "=== Doctor Complete ==="
