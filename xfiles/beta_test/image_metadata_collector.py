#!/usr/bin/env python3
"""
image_metadata_collector.py

Purpose
-------
Recursively scan a disk or directory, identify image files, extract:
- filesystem metadata
- cryptographic hashes
- image format details
- EXIF metadata
- camera make / model / serial-like fields when present
- timestamps
- GPS / geolocation data from EXIF when present
- a compact JSON blob of all discovered metadata

Outputs
-------
1. CSV report with flattened common fields
2. JSON report with full per-file metadata
3. Optional stderr logging for unreadable/corrupt files

Requirements
------------
- Python 3.9+
- Pillow

Install:
    pip install pillow

Usage
-----
    python3 image_metadata_collector.py /path/to/disk_or_mount

Optional:
    python3 image_metadata_collector.py /path/to/disk_or_mount \
        --output-dir ./report_output \
        --follow-symlinks \
        --max-errors 1000

Notes
-----
- This script only reads files.
- GPS geolocation is extracted only when embedded EXIF GPS tags exist.
- "Camera metadata" depends entirely on what the image file contains.
- Some formats store metadata outside EXIF. This script captures EXIF and selected
  container metadata exposed by Pillow, then preserves all discovered fields in JSON.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import logging
import os
import stat
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from PIL import ExifTags, Image, UnidentifiedImageError


# =========================
# Configuration
# =========================

SUPPORTED_EXTENSIONS = {
    ".jpg", ".jpeg", ".jpe",
    ".tif", ".tiff",
    ".png",
    ".webp",
    ".heic", ".heif",  # may not fully decode without extra Pillow plugins, but scanning is harmless
    ".bmp",
    ".gif",
}

CSV_COLUMNS = [
    "path",
    "name",
    "extension",
    "size_bytes",
    "created_time_utc",
    "modified_time_utc",
    "accessed_time_utc",
    "mode_octal",
    "inode",
    "device",
    "sha256",
    "md5",
    "image_format",
    "mime_type",
    "width",
    "height",
    "color_mode",
    "has_exif",
    "camera_make",
    "camera_model",
    "camera_software",
    "camera_lens_model",
    "body_serial_number",
    "lens_serial_number",
    "datetime_original",
    "datetime_digitized",
    "datetime_image",
    "timezone_offset",
    "gps_latitude",
    "gps_longitude",
    "gps_altitude_m",
    "gps_timestamp_utc",
    "gps_datestamp",
    "gps_google_maps_url",
    "artist",
    "copyright",
    "document_name",
    "image_description",
    "orientation",
    "x_resolution",
    "y_resolution",
    "focal_length",
    "f_number",
    "exposure_time",
    "iso_speed",
    "flash",
    "white_balance",
    "metering_mode",
    "scene_capture_type",
    "source_file_error",
]


# =========================
# EXIF Tag Maps
# =========================

EXIF_TAGS = ExifTags.TAGS
GPS_TAGS = ExifTags.GPSTAGS


# =========================
# Utility Functions
# =========================

def utc_iso(ts: Optional[float]) -> str:
    """Convert a UNIX timestamp to UTC ISO-8601 string."""
    if ts is None:
        return ""
    try:
        return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
    except Exception:
        return ""


def safe_str(value: Any) -> str:
    """Convert arbitrary metadata values to a safe string."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", errors="replace")
        except Exception:
            return repr(value)
    return str(value)


def json_safe(value: Any) -> Any:
    """Convert values into JSON-serializable structures."""
    if value is None:
        return None
    if isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, dict):
        return {safe_str(k): json_safe(v) for k, v in value.items()}
    return safe_str(value)


def hash_file(path: Path, chunk_size: int = 1024 * 1024) -> Dict[str, str]:
    """Compute MD5 and SHA-256 for a file."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def rational_to_float(value: Any) -> Optional[float]:
    """Convert EXIF rational-like values into float."""
    if value is None:
        return None
    try:
        if isinstance(value, (int, float)):
            return float(value)
        if hasattr(value, "numerator") and hasattr(value, "denominator"):
            if value.denominator == 0:
                return None
            return float(value.numerator) / float(value.denominator)
        if isinstance(value, tuple) and len(value) == 2:
            num, den = value
            if den == 0:
                return None
            return float(num) / float(den)
        return float(value)
    except Exception:
        return None


def dms_to_decimal(dms: Any, ref: str) -> Optional[float]:
    """
    Convert EXIF GPS DMS tuple to signed decimal degrees.
    Expected shape: ((deg_num, deg_den), (min_num, min_den), (sec_num, sec_den))
    """
    try:
        if not dms or len(dms) != 3:
            return None
        deg = rational_to_float(dms[0])
        minute = rational_to_float(dms[1])
        sec = rational_to_float(dms[2])
        if deg is None or minute is None or sec is None:
            return None

        decimal = deg + (minute / 60.0) + (sec / 3600.0)
        ref_upper = (ref or "").upper()
        if ref_upper in {"S", "W"}:
            decimal *= -1.0
        return decimal
    except Exception:
        return None


def gps_altitude_to_meters(altitude: Any, altitude_ref: Any) -> Optional[float]:
    """Convert EXIF GPS altitude to meters above/below sea level."""
    alt = rational_to_float(altitude)
    if alt is None:
        return None
    try:
        # GPSAltitudeRef: 0 = above sea level, 1 = below sea level
        if altitude_ref in (1, b"\x01"):
            return -alt
        return alt
    except Exception:
        return alt


def make_google_maps_url(lat: Optional[float], lon: Optional[float]) -> str:
    """Build a Google Maps URL when coordinates are present."""
    if lat is None or lon is None:
        return ""
    return f"https://maps.google.com/?q={lat},{lon}"


def flatten_pillow_info(info: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize Pillow image info dictionary."""
    return {safe_str(k): json_safe(v) for k, v in info.items()}


def normalize_exif_dict(raw_exif: Dict[int, Any]) -> Dict[str, Any]:
    """Map raw EXIF tag ids to readable tag names."""
    readable: Dict[str, Any] = {}
    for tag_id, value in raw_exif.items():
        tag_name = EXIF_TAGS.get(tag_id, f"Tag_{tag_id}")
        readable[tag_name] = value
    return readable


def normalize_gps_dict(raw_gps: Dict[int, Any]) -> Dict[str, Any]:
    """Map raw GPS tag ids to readable GPS tag names."""
    readable: Dict[str, Any] = {}
    for tag_id, value in raw_gps.items():
        tag_name = GPS_TAGS.get(tag_id, f"GPS_{tag_id}")
        readable[tag_name] = value
    return readable


def extract_common_exif_fields(exif_named: Dict[str, Any]) -> Dict[str, Any]:
    """Pull common camera and timestamp fields from EXIF."""
    return {
        "camera_make": safe_str(exif_named.get("Make")),
        "camera_model": safe_str(exif_named.get("Model")),
        "camera_software": safe_str(exif_named.get("Software")),
        "camera_lens_model": safe_str(exif_named.get("LensModel")),
        "body_serial_number": safe_str(exif_named.get("BodySerialNumber")),
        "lens_serial_number": safe_str(exif_named.get("LensSerialNumber")),
        "datetime_original": safe_str(exif_named.get("DateTimeOriginal")),
        "datetime_digitized": safe_str(exif_named.get("DateTimeDigitized")),
        "datetime_image": safe_str(exif_named.get("DateTime")),
        "timezone_offset": safe_str(
            exif_named.get("OffsetTimeOriginal")
            or exif_named.get("OffsetTimeDigitized")
            or exif_named.get("OffsetTime")
        ),
        "artist": safe_str(exif_named.get("Artist")),
        "copyright": safe_str(exif_named.get("Copyright")),
        "document_name": safe_str(exif_named.get("DocumentName")),
        "image_description": safe_str(exif_named.get("ImageDescription")),
        "orientation": safe_str(exif_named.get("Orientation")),
        "x_resolution": safe_str(exif_named.get("XResolution")),
        "y_resolution": safe_str(exif_named.get("YResolution")),
        "focal_length": safe_str(exif_named.get("FocalLength")),
        "f_number": safe_str(exif_named.get("FNumber")),
        "exposure_time": safe_str(exif_named.get("ExposureTime")),
        "iso_speed": safe_str(
            exif_named.get("ISOSpeedRatings")
            or exif_named.get("PhotographicSensitivity")
        ),
        "flash": safe_str(exif_named.get("Flash")),
        "white_balance": safe_str(exif_named.get("WhiteBalance")),
        "metering_mode": safe_str(exif_named.get("MeteringMode")),
        "scene_capture_type": safe_str(exif_named.get("SceneCaptureType")),
    }


def extract_gps_fields(gps_named: Dict[str, Any]) -> Dict[str, Any]:
    """Extract decimal GPS data and related GPS fields."""
    lat = dms_to_decimal(
        gps_named.get("GPSLatitude"),
        safe_str(gps_named.get("GPSLatitudeRef")),
    )
    lon = dms_to_decimal(
        gps_named.get("GPSLongitude"),
        safe_str(gps_named.get("GPSLongitudeRef")),
    )
    altitude = gps_altitude_to_meters(
        gps_named.get("GPSAltitude"),
        gps_named.get("GPSAltitudeRef"),
    )

    gps_time = gps_named.get("GPSTimeStamp")
    gps_time_str = ""
    if gps_time and isinstance(gps_time, (tuple, list)) and len(gps_time) == 3:
        h = rational_to_float(gps_time[0])
        m = rational_to_float(gps_time[1])
        s = rational_to_float(gps_time[2])
        if h is not None and m is not None and s is not None:
            gps_time_str = f"{int(h):02d}:{int(m):02d}:{s:06.3f}Z"

    gps_datestamp = safe_str(gps_named.get("GPSDateStamp"))

    combined_timestamp = ""
    if gps_datestamp and gps_time_str:
        combined_timestamp = f"{gps_datestamp}T{gps_time_str}"

    return {
        "gps_latitude": lat,
        "gps_longitude": lon,
        "gps_altitude_m": altitude,
        "gps_timestamp_utc": combined_timestamp,
        "gps_datestamp": gps_datestamp,
        "gps_google_maps_url": make_google_maps_url(lat, lon),
    }


def get_file_stat(path: Path) -> Dict[str, Any]:
    """Collect filesystem metadata for a file."""
    st = path.stat()
    return {
        "size_bytes": st.st_size,
        "created_time_utc": utc_iso(getattr(st, "st_ctime", None)),
        "modified_time_utc": utc_iso(getattr(st, "st_mtime", None)),
        "accessed_time_utc": utc_iso(getattr(st, "st_atime", None)),
        "mode_octal": oct(stat.S_IMODE(st.st_mode)),
        "inode": getattr(st, "st_ino", None),
        "device": getattr(st, "st_dev", None),
    }


def iter_image_files(root: Path, follow_symlinks: bool = False) -> Iterable[Path]:
    """Yield candidate image files under a root directory."""
    for base, dirs, files in os.walk(root, followlinks=follow_symlinks):
        base_path = Path(base)
        for filename in files:
            path = base_path / filename
            if path.suffix.lower() in SUPPORTED_EXTENSIONS:
                yield path


# =========================
# Core Extraction Logic
# =========================

def extract_image_metadata(path: Path) -> Dict[str, Any]:
    """
    Extract all available metadata from an image.
    Returns a structured record suitable for both CSV flattening and JSON output.
    """
    record: Dict[str, Any] = {
        "path": str(path),
        "name": path.name,
        "extension": path.suffix.lower(),
        "source_file_error": "",
    }

    # Filesystem metadata
    record.update(get_file_stat(path))

    # Cryptographic hashes
    record.update(hash_file(path))

    # Image/container metadata
    record.update({
        "image_format": "",
        "mime_type": "",
        "width": None,
        "height": None,
        "color_mode": "",
        "has_exif": False,
    })

    full_metadata: Dict[str, Any] = {
        "filesystem": {},
        "hashes": {},
        "image": {},
        "exif": {},
        "gps": {},
        "raw_exif": {},
        "raw_gps": {},
        "pillow_info": {},
    }

    full_metadata["filesystem"] = {
        key: record.get(key)
        for key in (
            "path",
            "name",
            "extension",
            "size_bytes",
            "created_time_utc",
            "modified_time_utc",
            "accessed_time_utc",
            "mode_octal",
            "inode",
            "device",
        )
    }
    full_metadata["hashes"] = {
        "md5": record["md5"],
        "sha256": record["sha256"],
    }

    try:
        with Image.open(path) as img:
            record["image_format"] = safe_str(img.format)
            record["mime_type"] = safe_str(Image.MIME.get(img.format, ""))
            record["width"] = getattr(img, "width", None)
            record["height"] = getattr(img, "height", None)
            record["color_mode"] = safe_str(getattr(img, "mode", ""))

            full_metadata["image"] = {
                "format": record["image_format"],
                "mime_type": record["mime_type"],
                "width": record["width"],
                "height": record["height"],
                "color_mode": record["color_mode"],
            }
            full_metadata["pillow_info"] = flatten_pillow_info(getattr(img, "info", {}) or {})

            raw_exif = {}
            try:
                exif_obj = img.getexif()
                if exif_obj:
                    raw_exif = dict(exif_obj)
            except Exception:
                raw_exif = {}

            if raw_exif:
                record["has_exif"] = True
                exif_named = normalize_exif_dict(raw_exif)
                full_metadata["raw_exif"] = json_safe(raw_exif)
                full_metadata["exif"] = json_safe(exif_named)

                common_exif = extract_common_exif_fields(exif_named)
                record.update(common_exif)

                gps_raw = exif_named.get("GPSInfo", {})
                gps_named = {}
                if isinstance(gps_raw, dict):
                    gps_named = normalize_gps_dict(gps_raw)
                    full_metadata["raw_gps"] = json_safe(gps_raw)
                    full_metadata["gps"] = json_safe(gps_named)

                    gps_fields = extract_gps_fields(gps_named)
                    record.update(gps_fields)
                else:
                    record.update({
                        "gps_latitude": None,
                        "gps_longitude": None,
                        "gps_altitude_m": None,
                        "gps_timestamp_utc": "",
                        "gps_datestamp": "",
                        "gps_google_maps_url": "",
                    })
            else:
                # Ensure flat fields always exist
                record.update({
                    "camera_make": "",
                    "camera_model": "",
                    "camera_software": "",
                    "camera_lens_model": "",
                    "body_serial_number": "",
                    "lens_serial_number": "",
                    "datetime_original": "",
                    "datetime_digitized": "",
                    "datetime_image": "",
                    "timezone_offset": "",
                    "artist": "",
                    "copyright": "",
                    "document_name": "",
                    "image_description": "",
                    "orientation": "",
                    "x_resolution": "",
                    "y_resolution": "",
                    "focal_length": "",
                    "f_number": "",
                    "exposure_time": "",
                    "iso_speed": "",
                    "flash": "",
                    "white_balance": "",
                    "metering_mode": "",
                    "scene_capture_type": "",
                    "gps_latitude": None,
                    "gps_longitude": None,
                    "gps_altitude_m": None,
                    "gps_timestamp_utc": "",
                    "gps_datestamp": "",
                    "gps_google_maps_url": "",
                })

    except (UnidentifiedImageError, OSError, ValueError) as exc:
        record["source_file_error"] = f"{type(exc).__name__}: {exc}"
        # Ensure common fields exist even on failure
        for field in CSV_COLUMNS:
            record.setdefault(field, "" if field not in {"width", "height", "gps_latitude", "gps_longitude", "gps_altitude_m"} else None)

    record["full_metadata"] = full_metadata
    return record


# =========================
# Reporting
# =========================

def write_csv_report(path: Path, rows: List[Dict[str, Any]]) -> None:
    """Write flattened CSV output."""
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            flat_row = {col: row.get(col, "") for col in CSV_COLUMNS}
            writer.writerow(flat_row)


def write_json_report(path: Path, rows: List[Dict[str, Any]]) -> None:
    """Write full JSON output with all metadata."""
    output_rows = []
    for row in rows:
        cloned = dict(row)
        cloned["full_metadata"] = json_safe(cloned.get("full_metadata", {}))
        output_rows.append(json_safe(cloned))
    with path.open("w", encoding="utf-8") as f:
        json.dump(output_rows, f, indent=2, ensure_ascii=False)


def write_summary(path: Path, rows: List[Dict[str, Any]], started: dt.datetime, ended: dt.datetime, root: Path) -> None:
    """Write a compact summary JSON."""
    total = len(rows)
    exif_count = sum(1 for r in rows if r.get("has_exif"))
    gps_count = sum(1 for r in rows if r.get("gps_latitude") is not None and r.get("gps_longitude") is not None)
    camera_count = sum(1 for r in rows if r.get("camera_make") or r.get("camera_model"))
    errored = sum(1 for r in rows if r.get("source_file_error"))

    summary = {
        "scan_root": str(root),
        "started_utc": started.isoformat(),
        "ended_utc": ended.isoformat(),
        "duration_seconds": (ended - started).total_seconds(),
        "totals": {
            "files_processed": total,
            "with_exif": exif_count,
            "with_gps": gps_count,
            "with_camera_fields": camera_count,
            "with_errors": errored,
        },
    }

    with path.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)


# =========================
# Main
# =========================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Recursively collect image metadata, camera info, and geolocation from a disk path."
    )
    parser.add_argument(
        "root",
        help="Root directory or mounted disk path to scan.",
    )
    parser.add_argument(
        "--output-dir",
        default="image_metadata_report",
        help="Directory where reports will be written.",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links during recursive traversal.",
    )
    parser.add_argument(
        "--max-errors",
        type=int,
        default=10000,
        help="Maximum number of per-file errors to tolerate before aborting.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging to stderr.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    root = Path(args.root).expanduser().resolve()
    if not root.exists():
        logging.error("Scan root does not exist: %s", root)
        return 1
    if not root.is_dir():
        logging.error("Scan root is not a directory: %s", root)
        return 1

    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    csv_path = output_dir / f"image_metadata_{timestamp}.csv"
    json_path = output_dir / f"image_metadata_{timestamp}.json"
    summary_path = output_dir / f"image_metadata_summary_{timestamp}.json"

    logging.info("Starting scan: %s", root)
    started = dt.datetime.now(dt.timezone.utc)

    rows: List[Dict[str, Any]] = []
    error_count = 0
    processed = 0

    for file_path in iter_image_files(root, follow_symlinks=args.follow_symlinks):
        processed += 1
        try:
            record = extract_image_metadata(file_path)
            rows.append(record)

            if record.get("source_file_error"):
                error_count += 1
                logging.warning("Read issue for %s: %s", file_path, record["source_file_error"])

            if processed % 100 == 0:
                logging.info("Processed %d image files", processed)

            if error_count >= args.max_errors:
                logging.error("Reached max error threshold (%d). Aborting.", args.max_errors)
                break

        except Exception as exc:
            error_count += 1
            logging.exception("Unexpected failure while processing %s: %s", file_path, exc)
            if error_count >= args.max_errors:
                logging.error("Reached max error threshold (%d). Aborting.", args.max_errors)
                break

    ended = dt.datetime.now(dt.timezone.utc)

    write_csv_report(csv_path, rows)
    write_json_report(json_path, rows)
    write_summary(summary_path, rows, started, ended, root)

    logging.info("Scan completed.")
    logging.info("Files processed: %d", len(rows))
    logging.info("CSV report: %s", csv_path)
    logging.info("JSON report: %s", json_path)
    logging.info("Summary report: %s", summary_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())
