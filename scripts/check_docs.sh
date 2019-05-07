#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

python3 - << 'PY'
import pathlib
import re
import sys

root = pathlib.Path(".")
errors = []

# 1. Zero U+2014 em dashes across all authored files
skip_dirs = {".git", "target", "evidence", "release", "fuzz_artifacts", ".agent-local"}
text_exts = {".md", ".rs", ".c", ".h", ".silt", ".sh", ".dot", ".yml", ".yaml", ".toml", ".py"}
for p in sorted(root.rglob("*")):
    if not p.is_file():
        continue
    if any(part in skip_dirs for part in p.parts):
        continue
    if p.name == "Cargo.lock":
        continue
    if p.suffix not in text_exts and p.name != "Makefile":
        continue
    content = p.read_text(encoding="utf-8", errors="ignore")
    if "\u2014" in content:
        errors.append(f"U+2014 em dash found in {p}")

# 2. Structural deliverable counts: >=12 ADRs, >=4 walkthroughs, >=12 dot+svg diagrams
adr_files = sorted((root / "docs" / "adr").glob("ADR-*.md"))
if len(adr_files) < 12:
    errors.append(f"Expected >= 12 ADR documents in docs/adr/, found {len(adr_files)}")

walk_files = sorted((root / "docs" / "walkthroughs").glob("*.md"))
if len(walk_files) < 4:
    errors.append(f"Expected >= 4 walkthroughs in docs/walkthroughs/, found {len(walk_files)}")

dot_files = sorted((root / "docs" / "diagrams").glob("*.dot"))
if len(dot_files) < 12:
    errors.append(f"Expected >= 12 .dot diagrams in docs/diagrams/, found {len(dot_files)}")

for dot in dot_files:
    svg = dot.with_suffix(".svg")
    if not svg.is_file():
        errors.append(f"Missing rendered SVG for {dot}: expected {svg}")
    else:
        svg_txt = svg.read_text(encoding="utf-8", errors="ignore")
        if "<svg" not in svg_txt or len(svg_txt) < 100:
            errors.append(f"Invalid or empty SVG {svg}")

# 3. Validate markdown relative links across README.md and docs/
md_files = []
if (root / "README.md").is_file():
    md_files.append(root / "README.md")
md_files.extend(sorted((root / "docs").rglob("*.md")))

link_re = re.compile(r"\[[^\]]+\]\(([^)#?\s]+)(?:#[^)]*)?\)")
for md in md_files:
    txt = md.read_text(encoding="utf-8", errors="ignore")
    for m in link_re.finditer(txt):
        target = m.group(1)
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        if target.startswith("file://"):
            errors.append(f"Absolute file:// link not allowed in tracked repo doc {md}: {target}")
            continue
        resolved = (md.parent / target).resolve()
        if not resolved.exists():
            errors.append(f"Broken relative link in {md}: `{target}` -> {resolved}")

if errors:
    for e in errors:
        print(f"DOC CHECK FAIL: {e}", file=sys.stderr)
    sys.exit(1)

print(
    f"DOCS CHECK OK: em_dashes=0, md_files={len(md_files)}, "
    f"adrs={len(adr_files)}, walkthroughs={len(walk_files)}, diagrams={len(dot_files)} (dot+svg)"
)
PY
