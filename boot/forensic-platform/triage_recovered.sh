#!/bin/bash
set -euo pipefail

CASE_DIR="${1:-forensic_output/standard_investigation_20260326T043236Z}"
EXT_DIR="$CASE_DIR/ext"
OUT_DIR="$CASE_DIR/rpt/triage"

mkdir -p "$OUT_DIR"

if [ ! -d "$EXT_DIR" ]; then
  echo "[!] Missing recovered directory: $EXT_DIR"
  exit 1
fi

echo "[*] Case dir: $CASE_DIR"
echo "[*] Recovered dir: $EXT_DIR"
echo "[*] Output dir: $OUT_DIR"
echo

echo "[*] Writing file inventory..."
find "$EXT_DIR" -type f | sort > "$OUT_DIR/all_files.txt"

echo "[*] Writing file type inventory..."
find "$EXT_DIR" -type f -exec file {} \; | sort > "$OUT_DIR/file_types.txt"

echo "[*] Writing file size inventory..."
find "$EXT_DIR" -type f -printf '%12s  %p\n' | sort -n > "$OUT_DIR/file_sizes.txt"

echo "[*] Writing hashes..."
: > "$OUT_DIR/hashes_sha256.txt"
while IFS= read -r f; do
  sha256sum "$f" >> "$OUT_DIR/hashes_sha256.txt"
done < "$OUT_DIR/all_files.txt"

echo "[*] Extracting jpg list..."
find "$EXT_DIR" -type f \( -iname '*.jpg' -o -iname '*.jpeg' \) | sort > "$OUT_DIR/jpg_files.txt"

echo "[*] Extracting spreadsheet list..."
find "$EXT_DIR" -type f \( -iname '*.csv' -o -iname '*.ods' -o -iname '*.xlsx' -o -iname '*.dbf' \) | sort > "$OUT_DIR/spreadsheet_like_files.txt"

echo "[*] Collecting EXIF from JPGs..."
: > "$OUT_DIR/jpg_exif.txt"
while IFS= read -r f; do
  echo "===== $f =====" >> "$OUT_DIR/jpg_exif.txt"
  exiftool "$f" >> "$OUT_DIR/jpg_exif.txt" 2>/dev/null || echo "exiftool not installed" >> "$OUT_DIR/jpg_exif.txt"
  echo >> "$OUT_DIR/jpg_exif.txt"
done < "$OUT_DIR/jpg_files.txt"

echo "[*] Previewing CSV content..."
: > "$OUT_DIR/csv_preview.txt"
find "$EXT_DIR" -type f -iname '*.csv' | sort | while IFS= read -r f; do
  echo "===== $f =====" >> "$OUT_DIR/csv_preview.txt"
  head -n 20 "$f" >> "$OUT_DIR/csv_preview.txt" || true
  echo >> "$OUT_DIR/csv_preview.txt"
done

echo "[*] Looking for obvious keywords..."
KEYWORDS_FILE="$OUT_DIR/keyword_hits.txt"
: > "$KEYWORDS_FILE"
for kw in bookie crypto superior timesheet horse football canon gps jpg xlsx ods csv; do
  echo "===== keyword: $kw =====" >> "$KEYWORDS_FILE"
  grep -Rin --binary-files=text "$kw" "$EXT_DIR" >> "$KEYWORDS_FILE" 2>/dev/null || true
  echo >> "$KEYWORDS_FILE"
done

echo "[*] Building quick summary..."
SUMMARY="$OUT_DIR/summary.txt"
{
  echo "Case: $CASE_DIR"
  echo
  echo "Recovered file count:"
  find "$EXT_DIR" -type f | wc -l
  echo
  echo "JPG count:"
  find "$EXT_DIR" -type f \( -iname '*.jpg' -o -iname '*.jpeg' \) | wc -l
  echo
  echo "Spreadsheet-like count:"
  find "$EXT_DIR" -type f \( -iname '*.csv' -o -iname '*.ods' -o -iname '*.xlsx' -o -iname '*.dbf' \) | wc -l
  echo
  echo "Largest files:"
  find "$EXT_DIR" -type f -printf '%12s  %p\n' | sort -n | tail -n 10
} > "$SUMMARY"

echo
echo "[+] Triage complete."
echo "[+] Review these files:"
echo "    $OUT_DIR/summary.txt"
echo "    $OUT_DIR/all_files.txt"
echo "    $OUT_DIR/file_types.txt"
echo "    $OUT_DIR/file_sizes.txt"
echo "    $OUT_DIR/hashes_sha256.txt"
echo "    $OUT_DIR/jpg_exif.txt"
echo "    $OUT_DIR/csv_preview.txt"
echo "    $OUT_DIR/keyword_hits.txt"
