#!/bin/bash
set -e

CASE_DIR="${1:-forensic_output/standard_investigation_20260326T043236Z}"
EXT_DIR="$CASE_DIR/ext"

if [ ! -d "$EXT_DIR" ]; then
  echo "[!] Missing ext directory: $EXT_DIR"
  exit 1
fi

echo "[*] Recovered files:"
find "$EXT_DIR" -type f | sort
echo

echo "[*] File types:"
find "$EXT_DIR" -type f -exec file {} \;
echo

echo "[*] File sizes:"
find "$EXT_DIR" -type f -printf '%10s  %p\n' | sort -n
echo

echo "[*] jpg and jpeg files:"
find "$EXT_DIR" -type f \( -iname '*.jpg' -o -iname '*.jpeg' \) | sort
echo

echo "[*] pdf files:"
find "$EXT_DIR" -type f -iname '*.pdf' | sort
echo

echo "[*] zip files:"
find "$EXT_DIR" -type f -iname '*.zip' | sort
echo
