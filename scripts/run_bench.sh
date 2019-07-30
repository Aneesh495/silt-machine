#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SILT="${SILT_BIN:-target/release/silt}"
if [ ! -x "$SILT" ]; then
    cargo build --release -p silt-cli
fi

OUT_DIR="${1:-target/bench}"
mkdir -p "$OUT_DIR"

python3 - "$SILT" "$OUT_DIR" << 'PY'
import csv
import json
import os
import subprocess
import sys
import tempfile
import time

silt_bin = sys.argv[1]
out_dir = sys.argv[2]

workloads = [
    ("ex01_cross_byte", ["examples/01_cross_byte_parser.silt"]),
    ("ex02_image_codec", ["examples/02_bitpack_image_codec.silt"]),
    ("ex03_numeric_kernel", ["examples/03_numeric_kernel.silt"]),
    ("ex06_universal_bf_vm", ["examples/06_universal_bf_vm.silt"]),
    ("ex07_minsky_reduction", ["examples/07_minsky_reduction.silt"]),
    ("ex10_huffman_bitstream", ["examples/10_huffman_bitstream.silt"]),
    ("ex11_varint_leb128", ["examples/11_varint_leb128_codec.silt"]),
    ("ex12_allocator_stress", ["examples/12_allocator_stress.silt"]),
    ("ex13_sha256_nist", ["examples/13_sha256_nist_verify.silt"]),
    ("ex14_bitfield_btree", ["examples/14_bitfield_btree_index.silt"]),
    ("ex15_elf64_inspector", ["examples/15_elf64_inspector.silt"]),
    ("ex16_lz77_compressor", ["examples/16_lz77_bit_compressor.silt"]),
    ("ex17_crc32_base64", ["examples/17_crc32_and_base64_bitstream.silt"]),
    ("stdlib_full", [
        "stdlib/alloc.silt", "stdlib/bitbuf.silt", "stdlib/bytebuf.silt",
        "stdlib/crypto_bit.silt", "stdlib/intops.silt", "stdlib/io.silt",
        "stdlib/map.silt", "stdlib/parse.silt", "stdlib/test_stdlib.silt", "stdlib/utf8.silt",
    ]),
]

with tempfile.TemporaryDirectory() as td:
    native_bench = os.path.join(td, "bench_nat")
    has_native_bench = False
    if os.uname().machine in ("arm64", "aarch64") and os.path.exists("c_abi/bench_native.c"):
        rc = subprocess.run(
            ["cc", "-std=c17", "-O2", "-I", "c_abi", "c_abi/bench_native.c", "c_abi/silt_runtime.c", "-o", native_bench],
            capture_output=True,
        ).returncode
        has_native_bench = (rc == 0)

    rows = []
    for name, srcs in workloads:
        sltx = os.path.join(td, f"{name}.sltx")
        elf = os.path.join(td, f"{name}.elf")
        blob = os.path.join(td, f"{name}.blob")

        t0 = time.perf_counter()
        subprocess.check_call([silt_bin, "assemble", *srcs, "-o", sltx], stdout=subprocess.DEVNULL)
        asm_ms = (time.perf_counter() - t0) * 1000.0
        ver_out = subprocess.check_output([silt_bin, "verify", sltx], text=True).strip()

        import re
        m = re.search(r"insns=(\d+),\s*code=(\d+)B", ver_out)
        insns = int(m.group(1)) if m else 0
        code_bytes = int(m.group(2)) if m else 0

        fixed_32b_bytes = insns * 4
        code_savings_pct = (1.0 - (code_bytes / fixed_32b_bytes)) * 100.0 if fixed_32b_bytes > 0 else 0.0

        t0 = time.perf_counter()
        subprocess.check_output([silt_bin, "native", sltx, "-o", elf], text=True)
        nat_ms = (time.perf_counter() - t0) * 1000.0
        elf_bytes = os.path.getsize(elf)

        native_us = None
        if has_native_bench:
            subprocess.check_call([silt_bin, "native", sltx, "--darwin-blob", "-o", blob], stdout=subprocess.DEVNULL)
            out_n = subprocess.run([native_bench, blob, "50"], capture_output=True, text=True)
            if out_n.returncode == 0:
                try:
                    native_us = round(json.loads(out_n.stdout.strip())["per_run_us"], 2)
                except Exception:
                    native_us = None

        def bench_vm(engine):
            times = []
            for _ in range(3):
                s = time.perf_counter()
                p = subprocess.run([silt_bin, "run", "--engine", engine, sltx], capture_output=True, text=True)
                times.append((time.perf_counter() - s) * 1000.0)
                if p.returncode != 0:
                    raise RuntimeError(f"{engine} failed on {name}: {p.stderr}")
            times.sort()
            return times[1]

        ref_ms = bench_vm("ref")
        opt_ms = bench_vm("opt")

        rows.append({
            "workload": name,
            "insns": insns,
            "silt_code_bytes": code_bytes,
            "fixed32_code_bytes": fixed_32b_bytes,
            "code_density_savings_pct": round(code_savings_pct, 2),
            "elf64_file_bytes": elf_bytes,
            "assemble_ms": round(asm_ms, 2),
            "native_lower_ms": round(nat_ms, 2),
            "ref_vm_median_ms": round(ref_ms, 2),
            "opt_vm_median_ms": round(opt_ms, 2),
            "native_a64_us": native_us if native_us is not None else -1.0,
        })

csv_path = os.path.join(out_dir, "BENCHMARKS.csv")
with open(csv_path, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

json_path = os.path.join(out_dir, "BENCHMARKS.json")
with open(json_path, "w") as f:
    json.dump({"rows": rows}, f, indent=2)

print(f"Wrote {csv_path} and {json_path}")
print(f"{'workload':24s} {'insns':>6s} {'siltB':>7s} {'fix32B':>7s} {'save%':>7s} {'ref_ms':>7s} {'opt_ms':>7s} {'a64_us':>8s}")
for r in rows:
    print(f"{r['workload']:24s} {r['insns']:6d} {r['silt_code_bytes']:7d} {r['fixed32_code_bytes']:7d} {r['code_density_savings_pct']:6.2f}% {r['ref_vm_median_ms']:7.2f} {r['opt_vm_median_ms']:7.2f} {r['native_a64_us']:8.2f}")
PY
