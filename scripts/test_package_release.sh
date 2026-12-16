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
