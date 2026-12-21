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
for directory in crates stdlib examples selfhost docs; do
    touch "$fixture/$directory/fixture.txt"
done
printf 'ignored.scratch\n' > "$fixture/.gitignore"
printf 'committed source\n' > "$fixture/examples/committed.txt"
git -C "$fixture" init -q
git -C "$fixture" add .gitignore LICENSE README.md Cargo.toml Cargo.lock Makefile crates stdlib examples selfhost docs c_abi scripts
git -C "$fixture" -c user.name='Package test fixture' -c user.email='fixture@example.invalid' \
    -c commit.gpgsign=false commit -qm 'Package input snapshot'
printf 'working copy edit\n' > "$fixture/examples/committed.txt"
printf 'generated fixture\n' > "$fixture/examples/ignored.scratch"
printf 'untracked fixture\n' > "$fixture/examples/untracked.txt"
printf 'staged fixture\n' > "$fixture/examples/staged.txt"
git -C "$fixture" add examples/staged.txt
printf '#!/bin/sh\nexit 0\n' > "$scratch/silt"
chmod +x "$scratch/silt"
name="silt-machine-v0.1.0-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m).tar.gz"
printf 'previous archive\n' > "$fixture/release/$name"
printf 'previous checksum\n' > "$fixture/release/$name.sha256"
mkdir "$scratch/broken-tools"
cat > "$scratch/broken-tools/tar" <<'TAR'
#!/usr/bin/env bash
if [ "$1" != -czf ]; then
    exec "$REAL_TAR" "$@"
fi
printf 'partial archive\n' > "$2"
exit 17
TAR
chmod +x "$scratch/broken-tools/tar"
status=0
REAL_TAR="$(command -v tar)" PATH="$scratch/broken-tools:$PATH" SILT_BIN="$scratch/silt" \
    bash "$fixture/scripts/package_release.sh" > "$scratch/tar-log" 2>&1 || status=$?
test "$status" -eq 17
if ! grep -Fxq 'previous archive' "$fixture/release/$name"; then
    echo "Failed tar replaced the previous release archive" >&2
    exit 1
fi
grep -Fxq 'previous checksum' "$fixture/release/$name.sha256"
test "$(find "$fixture/release" -mindepth 1 -maxdepth 1 | wc -l)" -eq 2
mkdir -p "$fixture/target/bootstrap"
printf 'stale local compiler image\n' > "$fixture/target/bootstrap/stage3.sltx"
SILT_BIN="$scratch/silt" bash "$fixture/scripts/package_release.sh" > "$scratch/success-log"
(cd "$fixture/release"; if command -v shasum >/dev/null; then shasum -a 256 -c "$name.sha256"; else sha256sum -c "$name.sha256"; fi)
test "$(find "$fixture/release" -mindepth 1 -maxdepth 1 | wc -l)" -eq 2

pkg="${name%.tar.gz}"
tar -tzf "$fixture/release/$name" > "$scratch/members"
if grep -E '/(ignored\.scratch|untracked\.txt|staged\.txt|stage3\.sltx)$' "$scratch/members"; then
    echo "Release archive included files outside the committed source snapshot" >&2
    exit 1
fi
tar -xOzf "$fixture/release/$name" "$pkg/examples/committed.txt" | grep -Fx 'committed source'
test "$(tar -xOzf "$fixture/release/$name" "$pkg/bin/silt")" = "$(cat "$scratch/silt")"

# Explicit binary paths are relative to the shell invoking the packager.
mkdir -p "$scratch/caller dir/program files"
printf '#!/bin/sh\nprintf "caller-selected Silt\\n"\n' > "$scratch/caller dir/program files/silt"
chmod +x "$scratch/caller dir/program files/silt"
(cd "$scratch/caller dir"; SILT_BIN="program files/silt" bash "$fixture/scripts/package_release.sh")
tar -xOzf "$fixture/release/$name" "$pkg/bin/silt" | cmp - "$scratch/caller dir/program files/silt"

# When Cargo builds outside target/, the packager must use the same output path.
mkdir "$scratch/custom-tools"
cat > "$scratch/custom-tools/cargo" <<'CARGO'
#!/usr/bin/env bash
set -euo pipefail
test "$*" = "build --locked --release -p silt-cli"
mkdir -p "$CARGO_TARGET_DIR/release"
printf '#!/bin/sh\nprintf "custom Cargo output\\n"\n' > "$CARGO_TARGET_DIR/release/silt"
chmod +x "$CARGO_TARGET_DIR/release/silt"
CARGO
chmod +x "$scratch/custom-tools/cargo"
(
    cd "$scratch/caller dir"
    unset SILT_BIN
    PATH="$scratch/custom-tools:$PATH" CARGO_TARGET_DIR="alternate target" \
        bash "$fixture/scripts/package_release.sh"
)
tar -xOzf "$fixture/release/$name" "$pkg/bin/silt" | cmp - "$fixture/alternate target/release/silt"
