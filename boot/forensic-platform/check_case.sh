#!/bin/bash
set -u

ROOT="${1:-forensic_output}"

if [ ! -d "$ROOT" ]; then
  echo "[!] Directory not found: $ROOT"
  echo "[*] Usage: ./check_case.sh forensic_output"
  exit 1
fi

LATEST_CASE="$(find "$ROOT" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"

if [ -z "$LATEST_CASE" ]; then
  echo "[!] No case directories found inside: $ROOT"
  exit 1
fi

echo "[*] Latest case directory:"
echo "    $LATEST_CASE"
echo

echo "[*] Top-level contents:"
ls -la "$LATEST_CASE"
echo

STATE_FILE="$LATEST_CASE/state.json"
RPT_DIR="$LATEST_CASE/rpt"
AUDIT_FILE="$RPT_DIR/audit.jsonl"
REPORT_FILE="$RPT_DIR/report.md"
MANIFEST_FILE="$RPT_DIR/manifest.json"

if [ -f "$STATE_FILE" ]; then
  echo "[*] state.json found"
else
  echo "[!] state.json missing"
fi

if [ -d "$RPT_DIR" ]; then
  echo "[*] rpt directory found"
else
  echo "[!] rpt directory missing"
fi

echo

echo "[*] File counts by output area:"
for d in carve cfg ctx ext meta rpt; do
  if [ -d "$LATEST_CASE/$d" ]; then
    COUNT="$(find "$LATEST_CASE/$d" -type f | wc -l)"
    echo "    $d: $COUNT file(s)"
  else
    echo "    $d: MISSING"
  fi
done
echo

if [ -f "$STATE_FILE" ]; then
  echo "[*] Key state fields:"
  python3 - <<'PY' "$STATE_FILE"
import json, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    data = json.load(f)

print("    case_name:", data.get("case_name"))
print("    image_path:", data.get("image_path"))
print("    completed_phases:", ", ".join(data.get("completed_phases", [])) or "NONE")

findings = data.get("findings", {})
for key in ["raw_hits", "carved", "recovered", "ntfs_records", "rankings"]:
    value = findings.get(key, [])
    try:
        count = len(value)
    except Exception:
        count = "UNKNOWN"
    print(f"    findings.{key}: {count}")

hashes = data.get("hashes")
if hashes:
    print("    hashes.md5:", hashes.get("md5", ""))
    print("    hashes.sha256:", hashes.get("sha256", ""))
else:
    print("    hashes: NONE")
PY
  echo
fi

if [ -f "$AUDIT_FILE" ]; then
  echo "[*] Last 20 audit entries:"
  tail -n 20 "$AUDIT_FILE"
  echo
else
  echo "[!] audit.jsonl missing"
  echo
fi

if [ -f "$REPORT_FILE" ]; then
  echo "[*] report.md:"
  cat "$REPORT_FILE"
  echo
else
  echo "[!] report.md missing"
  echo
fi

if [ -f "$MANIFEST_FILE" ]; then
  echo "[*] manifest.json exists"
else
  echo "[!] manifest.json missing"
fi
echo

echo "[*] Quick health checks:"
if [ -f "$STATE_FILE" ]; then
  python3 - <<'PY' "$STATE_FILE" "$LATEST_CASE"
import json, sys, os
state_file = sys.argv[1]
case_dir = sys.argv[2]

with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

problems = []

image_path = data.get("image_path", "")
if not image_path:
    problems.append("image_path is blank")
elif not os.path.exists(image_path):
    problems.append(f"image_path does not exist: {image_path}")

completed = set(data.get("completed_phases", []))
expected = {"hash", "raw_scan", "fs_scrape", "carve", "ntfs_review", "rank"}
missing = sorted(expected - completed)
if missing:
    problems.append("missing completed phases: " + ", ".join(missing))

findings = data.get("findings", {})
for key in ["raw_hits", "carved", "ntfs_records", "rankings"]:
    if not findings.get(key):
        problems.append(f"no findings in {key}")

audit = os.path.join(case_dir, "rpt", "audit.jsonl")
if not os.path.exists(audit):
    problems.append("audit.jsonl missing")

if problems:
    print("    Issues found:")
    for p in problems:
        print("    -", p)
else:
    print("    No obvious issues found")
PY
fi

echo
echo "[*] Done."
