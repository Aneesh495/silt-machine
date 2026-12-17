#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

cat > "$scratch/cargo" <<'SH'
#!/usr/bin/env bash
: > "$CARGO_CALLED"
exit 97
SH
chmod +x "$scratch/cargo"
for bad in "$scratch/missing-silt" "$scratch"; do
    status=0
    CARGO_CALLED="$scratch/cargo-called" PATH="$scratch:$PATH" SILT_BIN="$bad" \
        bash "$ROOT/scripts/package_release.sh" > "$scratch/log" 2>&1 || status=$?
    if [ -e "$scratch/cargo-called" ]; then
        echo "Packaging invoked Cargo for an explicit invalid SILT_BIN: $bad" >&2
        exit 1
    fi
    test "$status" -eq 1
    grep -Fx "SILT_BIN is not an executable file: $bad" "$scratch/log"
done

fixture="$scratch/fixture"
mkdir -p "$fixture"/{scripts,crates,stdlib,examples,selfhost,docs,c_abi,release}
cp "$ROOT/scripts/package_release.sh" "$fixture/scripts/"
touch "$fixture"/{LICENSE,README.md,Cargo.toml,Cargo.lock,Makefile,c_abi/test.c,c_abi/test.h}
printf '#!/bin/sh\nexit 0\n' > "$scratch/silt"
chmod +x "$scratch/silt"
name="silt-machine-v0.1.0-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m).tar.gz"
printf 'previous archive\n' > "$fixture/release/$name"
printf 'previous checksum\n' > "$fixture/release/$name.sha256"
mkdir "$scratch/broken-tools"
cat > "$scratch/broken-tools/tar" <<'TAR'
#!/usr/bin/env bash
test "$1" = -czf
printf 'partial archive\n' > "$2"
exit 17
TAR
chmod +x "$scratch/broken-tools/tar"
status=0
PATH="$scratch/broken-tools:$PATH" SILT_BIN="$scratch/silt" \
    bash "$fixture/scripts/package_release.sh" > "$scratch/tar-log" 2>&1 || status=$?
test "$status" -eq 17
if ! grep -Fxq 'previous archive' "$fixture/release/$name"; then
    echo "Failed tar replaced the previous release archive" >&2
    exit 1
fi
grep -Fxq 'previous checksum' "$fixture/release/$name.sha256"
test "$(find "$fixture/release" -mindepth 1 -maxdepth 1 | wc -l)" -eq 2
SILT_BIN="$scratch/silt" bash "$fixture/scripts/package_release.sh" > "$scratch/success-log"
(cd "$fixture/release"; if command -v shasum >/dev/null; then shasum -a 256 -c "$name.sha256"; else sha256sum -c "$name.sha256"; fi)
test "$(find "$fixture/release" -mindepth 1 -maxdepth 1 | wc -l)" -eq 2
