#!/usr/bin/env python3
"""
forensic_platform.py

Unified Digital Forensics Investigation Platform - V3
- Raw target scan
- Partition discovery
- Partition-scoped recovery
- Artifact carving
- NTFS candidate review
- Integrated image metadata collection
- Profiling and similarity ranking
- Structured reporting and evidence graph export
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    from PIL import ExifTags, Image, UnidentifiedImageError
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False
    ExifTags = None
    Image = None
    UnidentifiedImageError = Exception


# ============================================================
# LOGGING
# ============================================================

def configure_logging(verbose: bool = False) -> None:
    """Configure application logging and suppress noisy third-party debug output."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    logging.getLogger("PIL").setLevel(logging.INFO)
    logging.getLogger("PIL.TiffImagePlugin").setLevel(logging.INFO)


# ============================================================
# CONFIGURATION
# ============================================================

class ForensicConfig:
    """Typed configuration wrapper for the investigation workflow."""

    def __init__(self, config_dict: Dict[str, Any]):
        self.case_name = config_dict.get("case_name", "forensic_case")
        self.output_root = config_dict.get("output_root", "output")
        self.image_path = config_dict.get("image_path", "")
        self.resume_manifest = config_dict.get("resume_manifest", "")
        self.targets = config_dict.get("targets", [])
        self.fallback_sector_offsets = config_dict.get("fallback_sector_offsets", [0, 2048])
        self.sector_size = config_dict.get("sector_size", 512)
        self.chunk_size = config_dict.get("chunk_size", 8 * 1024 * 1024)
        self.carve_max_size = config_dict.get("carve_max_size", 25 * 1024 * 1024)
        self.ntfs_record_size = config_dict.get("ntfs_record_size", 1024)

        default_sigs = [{
            "extension": "jpg",
            "starts": ["ffd8ffe0", "ffd8ffe1", "ffd8ffe8"],
            "end": "ffd9",
        }]
        self.carve_signatures = config_dict.get("carve_signatures", default_sigs)

        # New integration settings
        self.enable_metadata_collection = bool(config_dict.get("enable_metadata_collection", True))
        self.metadata_extensions = set(
            ext.lower()
            for ext in config_dict.get(
                "metadata_extensions",
                [".jpg", ".jpeg", ".jpe", ".png", ".tif", ".tiff", ".webp", ".bmp", ".gif"],
            )
        )
        self.hash_evidence_image = bool(config_dict.get("hash_evidence_image", True))
        self.rank_image_extensions = set(
            ext.lower()
            for ext in config_dict.get("rank_image_extensions", [".jpg", ".jpeg"])
        )

        self._validate()

    def _validate(self) -> None:
        """Basic configuration validation."""
        if not isinstance(self.case_name, str) or not self.case_name.strip():
            raise ValueError("config.case_name must be a non-empty string")
        if not isinstance(self.output_root, str) or not self.output_root.strip():
            raise ValueError("config.output_root must be a non-empty string")
        if not isinstance(self.image_path, str) or not self.image_path.strip():
            raise ValueError("config.image_path must be a non-empty string")
        if not isinstance(self.targets, list):
            raise TypeError("config.targets must be a list")
        if not isinstance(self.fallback_sector_offsets, list):
            raise TypeError("config.fallback_sector_offsets must be a list")
        if self.sector_size <= 0 or self.chunk_size <= 0 or self.carve_max_size <= 0 or self.ntfs_record_size <= 0:
            raise ValueError("sector_size, chunk_size, carve_max_size, and ntfs_record_size must be positive integers")
        if not isinstance(self.carve_signatures, list) or not self.carve_signatures:
            raise ValueError("config.carve_signatures must be a non-empty list")

        for sig in self.carve_signatures:
            if not isinstance(sig, dict):
                raise TypeError("Each carve signature must be a dictionary")
            if not sig.get("extension"):
                raise ValueError("Each carve signature requires an extension")
            starts = sig.get("starts", [])
            end = sig.get("end", "")
            if not isinstance(starts, list) or not starts:
                raise ValueError("Each carve signature requires one or more start signatures")
            if not isinstance(end, str) or not end:
                raise ValueError("Each carve signature requires an end signature")
            for hex_str in starts + [end]:
                if not re.fullmatch(r"[0-9a-fA-F]+", hex_str) or len(hex_str) % 2 != 0:
                    raise ValueError(f"Invalid hex signature: {hex_str}")

    @classmethod
    def from_file(cls, path: str) -> "ForensicConfig":
        """Load configuration from JSON."""
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))


# ============================================================
# UTILS & IO
# ============================================================

class Utils:
    """General filesystem and serialization helpers."""

    @staticmethod
    def ensure_dir(path: Path | str) -> str:
        Path(path).mkdir(parents=True, exist_ok=True)
        return str(path)

    @staticmethod
    def sanitize_name(name: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name))

    @staticmethod
    def write_json(path: Path | str, obj: Any) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)

    @staticmethod
    def write_csv(path: Path | str, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            if rows:
                writer.writerows(rows)

    @staticmethod
    def print_progress(done: int, total: int, label: str = "", width: int = 40) -> None:
        if total <= 0:
            print(f"\r{label}: {done} bytes", end="", flush=True)
            return
        frac = max(0.0, min(1.0, done / total))
        filled = int(width * frac)
        bar = "#" * filled + "-" * (width - filled)
        print(f"\r{label}: [{bar}] {frac * 100:6.2f}% ({done}/{total})", end="", flush=True)

    @staticmethod
    def utc_now_iso() -> str:
        return dt.datetime.now(dt.timezone.utc).isoformat()

    @staticmethod
    def utc_iso_from_ts(ts: Optional[float]) -> str:
        if ts is None:
            return ""
        try:
            return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
        except Exception:
            return ""

    @staticmethod
    def json_safe(value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, (str, int, float, bool)):
            return value
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, dict):
            return {str(k): Utils.json_safe(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [Utils.json_safe(v) for v in value]
        return str(value)


# ============================================================
# HASHING
# ============================================================

class Hasher:
    """File hashing helpers."""

    @staticmethod
    def hash_file(path: str, chunk_size: int = 1024 * 1024) -> Dict[str, str]:
        if not os.path.exists(path):
            return {"md5": "", "sha1": "", "sha256": ""}
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
        return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


# ============================================================
# TOOL RUNNER
# ============================================================

class ToolRunner:
    """Thin wrapper around subprocess execution for external forensic tools."""

    REQUIRED_TOOLS = ["mmls", "fls", "istat", "ffind", "icat", "tsk_recover", "fsstat"]

    @classmethod
    def validate_tools(cls) -> List[str]:
        return [tool for tool in cls.REQUIRED_TOOLS if shutil.which(tool) is None]

    @staticmethod
    def run(cmd: List[str], out_file: Optional[str] = None) -> Tuple[int, str, str]:
        try:
            if out_file:
                with open(out_file, "wb") as f:
                    proc = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=False)
                return proc.returncode, "", proc.stderr.decode(errors="replace")
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                check=False,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except FileNotFoundError:
            return 127, "", f"Missing command: {cmd[0]}"


# ============================================================
# EVIDENCE GRAPH
# ============================================================

class EvidenceGraph:
    """Simple graph model for connecting evidence artifacts and relationships."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []

    def add_node(self, node_id: str, node_type: str, label: str, attributes: Optional[Dict[str, Any]] = None) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                "attributes": attributes or {},
            }

    def add_edge(self, source: str, target: str, relationship: str) -> None:
        self.edges.append({
            "source": source,
            "target": target,
            "relationship": relationship,
        })

    def export_json(self, path: str) -> None:
        Utils.write_json(path, {"nodes": list(self.nodes.values()), "edges": self.edges})


# ============================================================
# RAW SCANNER
# ============================================================

class RawScanner:
    """Scans the raw evidence stream for configured target strings."""

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ctx_dir: str):
        self.config = config
        self.graph = graph
        self.ctx_dir = ctx_dir

    def scan(self) -> List[Dict[str, Any]]:
        if not self.config.targets:
            return []

        patterns: List[Tuple[str, str, bytes]] = []
        for target in self.config.targets:
            ascii_pat = target.encode("ascii", errors="ignore")
            utf16_pat = target.encode("utf-16le")
            if ascii_pat:
                patterns.append((target, "ascii", ascii_pat))
            if utf16_pat:
                patterns.append((target, "utf16le", utf16_pat))
            self.graph.add_node(f"target_{target}", "Target", target)

        if not patterns:
            return []

        max_pat_len = max(len(pat) for _, _, pat in patterns)
        overlap = max_pat_len - 1
        size = os.path.getsize(self.config.image_path)
        processed = 0
        prev = b""
        hits: List[Dict[str, Any]] = []
        seen = set()

        self.graph.add_node(self.config.image_path, "Image", os.path.basename(self.config.image_path))

        with open(self.config.image_path, "rb") as f:
            while True:
                data = f.read(self.config.chunk_size)
                if not data:
                    break

                buf = prev + data
                base_offset = processed - len(prev)

                for target, enc, pat in patterns:
                    start = 0
                    while True:
                        idx = buf.find(pat, start)
                        if idx == -1:
                            break

                        abs_offset = base_offset + idx
                        key = (target, enc, abs_offset)
                        if key not in seen:
                            seen.add(key)
                            sector = abs_offset // self.config.sector_size

                            ctx_start = max(0, idx - 128)
                            ctx_end = min(len(buf), idx + len(pat) + 128)
                            ctx_file = Path(self.ctx_dir) / f"rawhit_{Utils.sanitize_name(target)}_{enc}_{abs_offset}.bin"
                            with open(ctx_file, "wb") as cf:
                                cf.write(buf[ctx_start:ctx_end])

                            hit_id = f"raw_{abs_offset}"
                            hit_record = {
                                "id": hit_id,
                                "source": "raw_scan",
                                "target": target,
                                "encoding": enc,
                                "byte_offset": abs_offset,
                                "sector": sector,
                                "context_file": str(ctx_file),
                            }
                            hits.append(hit_record)

                            self.graph.add_node(hit_id, "RawHit", f"Offset: {abs_offset}", hit_record)
                            self.graph.add_edge(self.config.image_path, hit_id, "CONTAINS")
                            self.graph.add_edge(hit_id, f"target_{target}", "MATCHES_TARGET")

                        start = idx + 1

                processed += len(data)
                prev = buf[-overlap:] if len(buf) >= overlap else buf
                Utils.print_progress(processed, size, "Raw scan")
        print()
        return hits


# ============================================================
# FILESYSTEM SCRAPER
# ============================================================

class FileSystemScraper:
    """Discovers partitions and extracts files using Sleuth Kit."""

    MMLS_RE = re.compile(
        r"^\s*(?P<slot>\d{3}:\s*\d{3})\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<length>\d+)\s+(?P<desc>.+)$"
    )

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ext_dir: str):
        self.config = config
        self.graph = graph
        self.ext_dir = ext_dir

    def discover_partitions(self) -> List[Dict[str, Any]]:
        logging.info("Attempting partition discovery via mmls")
        rc, out, err = ToolRunner.run(["mmls", self.config.image_path])
        partitions: List[Dict[str, Any]] = []

        if rc == 0:
            for line in out.splitlines():
                match = self.MMLS_RE.match(line)
                if not match:
                    continue
                desc = match.group("desc").strip()
                desc_lower = desc.lower()
                if "unallocated" in desc_lower or "table" in desc_lower or "meta" in desc_lower:
                    continue
                record = {
                    "slot": match.group("slot").strip(),
                    "start_sector": int(match.group("start")),
                    "end_sector": int(match.group("end")),
                    "length_sectors": int(match.group("length")),
                    "description": desc,
                }
                partitions.append(record)

        if not partitions:
            logging.warning("mmls found no usable partitions. Testing fallback offsets")
            for offset in self.config.fallback_sector_offsets:
                rc, out, err = ToolRunner.run(["fsstat", "-o", str(offset), self.config.image_path])
                if rc == 0:
                    logging.info("Valid filesystem found at fallback sector offset %s", offset)
                    partitions.append({
                        "slot": "virtual",
                        "start_sector": offset,
                        "end_sector": None,
                        "length_sectors": None,
                        "description": f"Virtual Partition at offset {offset}",
                    })

        for part in partitions:
            part_id = f"part_{part['start_sector']}"
            self.graph.add_node(part_id, "Partition", f"Partition {part['start_sector']}", part)
            self.graph.add_edge(self.config.image_path, part_id, "HAS_PARTITION")

        return partitions

    def scrape_all_files(self, partitions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Recover all files for each partition into a partition-specific directory.
        Returns recovery records instead of a single output path.
        """
        results: List[Dict[str, Any]] = []

        for part in partitions:
            start_sector = str(part["start_sector"])
            part_dir = Path(self.ext_dir) / f"part_{part['start_sector']}"
            part_dir.mkdir(parents=True, exist_ok=True)

            logging.info(
                "Recovering files from partition starting at sector %s into %s",
                start_sector,
                part_dir,
            )
            rc, out, err = ToolRunner.run(
                ["tsk_recover", "-e", "-o", start_sector, self.config.image_path, str(part_dir)]
            )

            record = {
                "partition_start_sector": part["start_sector"],
                "description": part["description"],
                "output_dir": str(part_dir),
                "return_code": rc,
                "stderr": err.strip(),
            }
            results.append(record)

            part_id = f"part_{part['start_sector']}"
            recovery_id = f"recovery_{part['start_sector']}"
            self.graph.add_node(recovery_id, "RecoverySet", f"Recovered Files {part['start_sector']}", record)
            self.graph.add_edge(part_id, recovery_id, "RECOVERED_TO")

            if rc != 0:
                logging.warning("tsk_recover reported return code %s for partition %s", rc, start_sector)

        return results


# ============================================================
# CARVER
# ============================================================

class ArtifactCarver:
    """Simple signature-based file carver."""

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, carve_dir: str):
        self.config = config
        self.graph = graph
        self.carve_dir = carve_dir

    def carve(self) -> List[Dict[str, Any]]:
        size = os.path.getsize(self.config.image_path)
        overlap = self.config.carve_max_size + 16
        prev = b""
        processed = 0
        carved: List[Dict[str, Any]] = []
        seen_offsets = set()

        signatures = []
        for sig_conf in self.config.carve_signatures:
            starts = [bytes.fromhex(s) for s in sig_conf["starts"]]
            end = bytes.fromhex(sig_conf["end"])
            signatures.append((sig_conf["extension"], starts, end))

        with open(self.config.image_path, "rb") as f:
            while True:
                data = f.read(self.config.chunk_size)
                if not data:
                    break

                buf = prev + data
                base_offset = processed - len(prev)
                scan_pos = 0

                while scan_pos < len(buf):
                    found_starts = []
                    for ext, starts, end in signatures:
                        for sig_start in starts:
                            idx = buf.find(sig_start, scan_pos)
                            if idx != -1:
                                found_starts.append((idx, sig_start, end, ext))

                    if not found_starts:
                        break

                    idx, start_sig, end_sig, ext = min(found_starts, key=lambda x: x[0])
                    abs_start = base_offset + idx

                    if abs_start in seen_offsets:
                        scan_pos = idx + 1
                        continue

                    end_limit = min(len(buf), idx + self.config.carve_max_size)
                    end_idx = buf.find(end_sig, idx + len(start_sig), end_limit)

                    if end_idx != -1:
                        blob = buf[idx:end_idx + len(end_sig)]
                        out_name = f"carved_{abs_start}.{ext}"
                        out_path = Path(self.carve_dir) / out_name
                        with open(out_path, "wb") as out_f:
                            out_f.write(blob)

                        carve_id = f"carved_{abs_start}"
                        record = {
                            "id": carve_id,
                            "source": "carver",
                            "start_offset": abs_start,
                            "end_offset": abs_start + len(blob) - 1,
                            "size_bytes": len(blob),
                            "path": str(out_path),
                            "hashes": Hasher.hash_file(str(out_path)),
                        }
                        carved.append(record)
                        seen_offsets.add(abs_start)
                        scan_pos = end_idx + len(end_sig)

                        self.graph.add_node(carve_id, "CarvedArtifact", out_name, record)
                        self.graph.add_edge(self.config.image_path, carve_id, "CARVED_FROM")
                    else:
                        scan_pos = idx + 1

                processed += len(data)
                prev = buf[-overlap:] if len(buf) >= overlap else buf
                Utils.print_progress(processed, size, "Carving")
        print()
        return carved


# ============================================================
# NTFS REVIEWER
# ============================================================

class NTFSReviewer:
    """Heuristic NTFS record proximity reviewer for raw hits."""

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ntfs_dir: str):
        self.config = config
        self.graph = graph
        self.ntfs_dir = ntfs_dir

    def review(self, raw_hits: List[Dict[str, Any]], partitions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not partitions:
            return []

        ntfs_start_byte = partitions[0]["start_sector"] * self.config.sector_size
        results: List[Dict[str, Any]] = []
        seen = set()

        with open(self.config.image_path, "rb") as f:
            for hit in raw_hits:
                abs_off = int(hit["byte_offset"])
                if abs_off < ntfs_start_byte:
                    continue

                rel = abs_off - ntfs_start_byte
                base = rel - (rel % self.config.ntfs_record_size)

                for delta in range(
                    -8 * self.config.ntfs_record_size,
                    9 * self.config.ntfs_record_size,
                    self.config.ntfs_record_size,
                ):
                    cand_rel = base + delta
                    if cand_rel < 0:
                        continue

                    cand_abs = ntfs_start_byte + cand_rel
                    if cand_abs in seen:
                        continue
                    seen.add(cand_abs)

                    f.seek(cand_abs)
                    chunk = f.read(self.config.ntfs_record_size)
                    if len(chunk) < 8:
                        continue

                    sig4 = chunk[:4]
                    sig5 = chunk[:5]

                    if sig4 in (b"FILE", b"INDX", b"RCRD") or sig5 == b"FILE0":
                        out_name = f"ntfs_cand_{cand_abs}_{Utils.sanitize_name(sig5.decode('latin1', errors='ignore'))}.bin"
                        out_path = Path(self.ntfs_dir) / out_name
                        with open(out_path, "wb") as out_f:
                            out_f.write(chunk)

                        rec_id = f"ntfs_{cand_abs}"
                        record = {
                            "id": rec_id,
                            "raw_hit_offset": abs_off,
                            "candidate_record_offset": cand_abs,
                            "signature": sig4.decode("latin1", errors="replace"),
                            "record_path": str(out_path),
                        }
                        results.append(record)
                        self.graph.add_node(rec_id, "NTFSRecord", out_name, record)
                        self.graph.add_edge(hit["id"], rec_id, "LOCATED_NEAR")
        return results


# ============================================================
# IMAGE METADATA COLLECTOR
# ============================================================

class ImageMetadataCollector:
    """
    Extracts organized image metadata from recovered and carved files.

    Output strategy:
    - One full JSON dataset
    - One flattened CSV dataset
    - Summary object in manifest
    """

    CSV_COLUMNS = [
        "record_id",
        "source_bucket",
        "partition_start_sector",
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
        "md5",
        "sha1",
        "sha256",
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

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, output_dir: str):
        self.config = config
        self.graph = graph
        self.output_dir = Path(output_dir)

    @staticmethod
    def _safe_str(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            try:
                return value.decode("utf-8", errors="replace")
            except Exception:
                return repr(value)
        return str(value)

    @staticmethod
    def _rational_to_float(value: Any) -> Optional[float]:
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

    @classmethod
    def _dms_to_decimal(cls, dms: Any, ref: str) -> Optional[float]:
        try:
            if not dms or len(dms) != 3:
                return None
            deg = cls._rational_to_float(dms[0])
            minute = cls._rational_to_float(dms[1])
            sec = cls._rational_to_float(dms[2])
            if deg is None or minute is None or sec is None:
                return None
            decimal = deg + (minute / 60.0) + (sec / 3600.0)
            if (ref or "").upper() in {"S", "W"}:
                decimal *= -1.0
            return decimal
        except Exception:
            return None

    @classmethod
    def _gps_altitude_to_meters(cls, altitude: Any, altitude_ref: Any) -> Optional[float]:
        alt = cls._rational_to_float(altitude)
        if alt is None:
            return None
        try:
            if altitude_ref in (1, b"\x01"):
                return -alt
            return alt
        except Exception:
            return alt

    @staticmethod
    def _maps_url(lat: Optional[float], lon: Optional[float]) -> str:
        if lat is None or lon is None:
            return ""
        return f"https://maps.google.com/?q={lat},{lon}"

    @staticmethod
    def _normalize_exif_dict(raw_exif: Dict[int, Any]) -> Dict[str, Any]:
        if not HAS_PILLOW or ExifTags is None:
            return {}
        return {ExifTags.TAGS.get(k, f"Tag_{k}"): v for k, v in raw_exif.items()}

    @staticmethod
    def _normalize_gps_dict(raw_gps: Dict[int, Any]) -> Dict[str, Any]:
        if not HAS_PILLOW or ExifTags is None:
            return {}
        return {ExifTags.GPSTAGS.get(k, f"GPS_{k}"): v for k, v in raw_gps.items()}

    @staticmethod
    def _file_stat(path: Path) -> Dict[str, Any]:
        st = path.stat()
        return {
            "size_bytes": st.st_size,
            "created_time_utc": Utils.utc_iso_from_ts(getattr(st, "st_ctime", None)),
            "modified_time_utc": Utils.utc_iso_from_ts(getattr(st, "st_mtime", None)),
            "accessed_time_utc": Utils.utc_iso_from_ts(getattr(st, "st_atime", None)),
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
            "inode": getattr(st, "st_ino", None),
            "device": getattr(st, "st_dev", None),
        }

    def _iter_candidate_images(self, roots: List[Tuple[str, Optional[int], Path]]) -> Iterable[Tuple[str, Optional[int], Path]]:
        for source_bucket, partition_start_sector, root in roots:
            if not root.exists():
                continue
            for entry in root.rglob("*"):
                if entry.is_file() and entry.suffix.lower() in self.config.metadata_extensions:
                    yield source_bucket, partition_start_sector, entry

    def _extract_record(self, source_bucket: str, partition_start_sector: Optional[int], path: Path) -> Dict[str, Any]:
        record_id = f"imgmeta_{hashlib.sha1(str(path).encode('utf-8')).hexdigest()[:16]}"
        record: Dict[str, Any] = {
            "record_id": record_id,
            "source_bucket": source_bucket,
            "partition_start_sector": partition_start_sector,
            "path": str(path),
            "name": path.name,
            "extension": path.suffix.lower(),
            "source_file_error": "",
        }

        record.update(self._file_stat(path))
        record.update(Hasher.hash_file(str(path)))

        defaults = {
            "image_format": "",
            "mime_type": "",
            "width": None,
            "height": None,
            "color_mode": "",
            "has_exif": False,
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
            "gps_latitude": None,
            "gps_longitude": None,
            "gps_altitude_m": None,
            "gps_timestamp_utc": "",
            "gps_datestamp": "",
            "gps_google_maps_url": "",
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
        }
        record.update(defaults)

        full_metadata = {
            "filesystem": {
                "path": record["path"],
                "name": record["name"],
                "extension": record["extension"],
                "size_bytes": record["size_bytes"],
                "created_time_utc": record["created_time_utc"],
                "modified_time_utc": record["modified_time_utc"],
                "accessed_time_utc": record["accessed_time_utc"],
                "mode_octal": record["mode_octal"],
                "inode": record["inode"],
                "device": record["device"],
            },
            "hashes": {
                "md5": record["md5"],
                "sha1": record["sha1"],
                "sha256": record["sha256"],
            },
            "image": {},
            "exif": {},
            "gps": {},
            "raw_exif": {},
            "raw_gps": {},
            "pillow_info": {},
        }

        if not HAS_PILLOW:
            record["full_metadata"] = full_metadata
            return record

        try:
            with Image.open(path) as img:
                record["image_format"] = self._safe_str(img.format)
                record["mime_type"] = self._safe_str(Image.MIME.get(img.format, ""))
                record["width"] = getattr(img, "width", None)
                record["height"] = getattr(img, "height", None)
                record["color_mode"] = self._safe_str(getattr(img, "mode", ""))

                full_metadata["image"] = {
                    "format": record["image_format"],
                    "mime_type": record["mime_type"],
                    "width": record["width"],
                    "height": record["height"],
                    "color_mode": record["color_mode"],
                }
                full_metadata["pillow_info"] = Utils.json_safe(getattr(img, "info", {}) or {})

                raw_exif = {}
                try:
                    exif_obj = img.getexif()
                    if exif_obj:
                        raw_exif = dict(exif_obj)
                except Exception:
                    raw_exif = {}

                if raw_exif:
                    record["has_exif"] = True
                    exif_named = self._normalize_exif_dict(raw_exif)
                    full_metadata["raw_exif"] = Utils.json_safe(raw_exif)
                    full_metadata["exif"] = Utils.json_safe(exif_named)

                    record["camera_make"] = self._safe_str(exif_named.get("Make"))
                    record["camera_model"] = self._safe_str(exif_named.get("Model"))
                    record["camera_software"] = self._safe_str(exif_named.get("Software"))
                    record["camera_lens_model"] = self._safe_str(exif_named.get("LensModel"))
                    record["body_serial_number"] = self._safe_str(exif_named.get("BodySerialNumber"))
                    record["lens_serial_number"] = self._safe_str(exif_named.get("LensSerialNumber"))
                    record["datetime_original"] = self._safe_str(exif_named.get("DateTimeOriginal"))
                    record["datetime_digitized"] = self._safe_str(exif_named.get("DateTimeDigitized"))
                    record["datetime_image"] = self._safe_str(exif_named.get("DateTime"))
                    record["timezone_offset"] = self._safe_str(
                        exif_named.get("OffsetTimeOriginal")
                        or exif_named.get("OffsetTimeDigitized")
                        or exif_named.get("OffsetTime")
                    )
                    record["artist"] = self._safe_str(exif_named.get("Artist"))
                    record["copyright"] = self._safe_str(exif_named.get("Copyright"))
                    record["document_name"] = self._safe_str(exif_named.get("DocumentName"))
                    record["image_description"] = self._safe_str(exif_named.get("ImageDescription"))
                    record["orientation"] = self._safe_str(exif_named.get("Orientation"))
                    record["x_resolution"] = self._safe_str(exif_named.get("XResolution"))
                    record["y_resolution"] = self._safe_str(exif_named.get("YResolution"))
                    record["focal_length"] = self._safe_str(exif_named.get("FocalLength"))
                    record["f_number"] = self._safe_str(exif_named.get("FNumber"))
                    record["exposure_time"] = self._safe_str(exif_named.get("ExposureTime"))
                    record["iso_speed"] = self._safe_str(
                        exif_named.get("ISOSpeedRatings") or exif_named.get("PhotographicSensitivity")
                    )
                    record["flash"] = self._safe_str(exif_named.get("Flash"))
                    record["white_balance"] = self._safe_str(exif_named.get("WhiteBalance"))
                    record["metering_mode"] = self._safe_str(exif_named.get("MeteringMode"))
                    record["scene_capture_type"] = self._safe_str(exif_named.get("SceneCaptureType"))

                    gps_raw = exif_named.get("GPSInfo", {})
                    if isinstance(gps_raw, dict):
                        gps_named = self._normalize_gps_dict(gps_raw)
                        full_metadata["raw_gps"] = Utils.json_safe(gps_raw)
                        full_metadata["gps"] = Utils.json_safe(gps_named)

                        lat = self._dms_to_decimal(gps_named.get("GPSLatitude"), self._safe_str(gps_named.get("GPSLatitudeRef")))
                        lon = self._dms_to_decimal(gps_named.get("GPSLongitude"), self._safe_str(gps_named.get("GPSLongitudeRef")))
                        alt = self._gps_altitude_to_meters(gps_named.get("GPSAltitude"), gps_named.get("GPSAltitudeRef"))

                        record["gps_latitude"] = lat
                        record["gps_longitude"] = lon
                        record["gps_altitude_m"] = alt
                        record["gps_datestamp"] = self._safe_str(gps_named.get("GPSDateStamp"))
                        record["gps_google_maps_url"] = self._maps_url(lat, lon)

                        gps_time = gps_named.get("GPSTimeStamp")
                        if gps_time and isinstance(gps_time, (tuple, list)) and len(gps_time) == 3:
                            hour = self._rational_to_float(gps_time[0])
                            minute = self._rational_to_float(gps_time[1])
                            second = self._rational_to_float(gps_time[2])
                            if hour is not None and minute is not None and second is not None:
                                record["gps_timestamp_utc"] = f"{record['gps_datestamp']}T{int(hour):02d}:{int(minute):02d}:{second:06.3f}Z"

        except (UnidentifiedImageError, OSError, ValueError) as exc:
            record["source_file_error"] = f"{type(exc).__name__}: {exc}"

        record["full_metadata"] = full_metadata
        return record

    def collect(
        self,
        recovered_dirs: List[Tuple[Optional[int], str]],
        carved_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Collect image metadata from partition-scoped recovery output and carved output.
        Returns a structured summary including all records.
        """
        roots: List[Tuple[str, Optional[int], Path]] = []
        for part_start, rec_dir in recovered_dirs:
            roots.append(("recovered_fs", part_start, Path(rec_dir)))
        if carved_dir:
            roots.append(("carved", None, Path(carved_dir)))

        records: List[Dict[str, Any]] = []
        for source_bucket, part_start, path in self._iter_candidate_images(roots):
            record = self._extract_record(source_bucket, part_start, path)
            records.append(record)

            node_id = record["record_id"]
            self.graph.add_node(node_id, "ImageMetadata", record["name"], {
                "source_bucket": record["source_bucket"],
                "path": record["path"],
                "camera_make": record["camera_make"],
                "camera_model": record["camera_model"],
                "datetime_original": record["datetime_original"],
                "gps_latitude": record["gps_latitude"],
                "gps_longitude": record["gps_longitude"],
                "sha256": record["sha256"],
            })

            if source_bucket == "carved":
                carved_name = Path(record["path"]).name
                carved_id_match = re.match(r"^carved_(\d+)\.", carved_name)
                if carved_id_match:
                    carved_id = f"carved_{carved_id_match.group(1)}"
                    self.graph.add_edge(carved_id, node_id, "DESCRIBED_BY_METADATA")
            elif part_start is not None:
                part_id = f"part_{part_start}"
                self.graph.add_edge(part_id, node_id, "CONTAINS_IMAGE_METADATA")

        csv_rows = [{col: rec.get(col, "") for col in self.CSV_COLUMNS} for rec in records]
        json_path = self.output_dir / "image_metadata.json"
        csv_path = self.output_dir / "image_metadata.csv"

        Utils.write_json(json_path, records)
        Utils.write_csv(csv_path, csv_rows, self.CSV_COLUMNS)

        summary = {
            "total_images": len(records),
            "recovered_images": sum(1 for r in records if r["source_bucket"] == "recovered_fs"),
            "carved_images": sum(1 for r in records if r["source_bucket"] == "carved"),
            "with_exif": sum(1 for r in records if r.get("has_exif")),
            "with_gps": sum(1 for r in records if r.get("gps_latitude") is not None and r.get("gps_longitude") is not None),
            "with_camera_make_model": sum(1 for r in records if r.get("camera_make") or r.get("camera_model")),
            "json_report": str(json_path),
            "csv_report": str(csv_path),
        }

        return {
            "summary": summary,
            "records": records,
            "json_report": str(json_path),
            "csv_report": str(csv_path),
        }


# ============================================================
# PROFILER & RANKER
# ============================================================

class ArtifactProfiler:
    """Basic image profiler for ranking carved artifacts against recovered files."""

    @staticmethod
    def profile(path: str, source_id: Optional[str] = None) -> Dict[str, Any]:
        rec = {
            "source_id": source_id or "",
            "path": path,
            "name": os.path.basename(path),
            "size_bytes": os.path.getsize(path),
            "width": None,
            "height": None,
            "exif_datetime": "",
            "make": "",
            "model": "",
            "ahash": "",
        }
        if not HAS_PILLOW:
            return rec

        try:
            with Image.open(path) as img:
                rec["width"] = img.width
                rec["height"] = img.height

                reduced = img.convert("L").resize((8, 8))
                pixels = list(reduced.getdata())
                avg = sum(pixels) / len(pixels)
                rec["ahash"] = "".join("1" if p >= avg else "0" for p in pixels)

                exif = img.getexif()
                if exif:
                    exif_dict = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
                    rec["make"] = str(exif_dict.get("Make", ""))
                    rec["model"] = str(exif_dict.get("Model", ""))
                    rec["exif_datetime"] = str(
                        exif_dict.get("DateTimeOriginal")
                        or exif_dict.get("DateTimeDigitized")
                        or exif_dict.get("DateTime", "")
                    )
        except Exception:
            pass
        return rec


class ArtifactRanker:
    """Similarity scorer for carved and recovered images."""

    @staticmethod
    def hamming_distance(a: str, b: str) -> Optional[int]:
        if not a or not b or len(a) != len(b):
            return None
        return sum(ch1 != ch2 for ch1, ch2 in zip(a, b))

    @classmethod
    def score(cls, carved: Dict[str, Any], ref: Dict[str, Any]) -> int:
        score = 0
        if carved["width"] and ref["width"] and carved["width"] == ref["width"] and carved["height"] == ref["height"]:
            score += 35
        if carved["size_bytes"] and ref["size_bytes"] and carved["size_bytes"] == ref["size_bytes"]:
            score += 15
        if carved["make"] and ref["make"] and carved["make"].lower() == ref["make"].lower():
            score += 8
        if carved["model"] and ref["model"] and carved["model"].lower() == ref["model"].lower():
            score += 10
        if carved["exif_datetime"] and ref["exif_datetime"] and carved["exif_datetime"] == ref["exif_datetime"]:
            score += 15

        hd = cls.hamming_distance(carved["ahash"], ref["ahash"])
        if hd is not None:
            if hd <= 4:
                score += 25
            elif hd <= 8:
                score += 18
            elif hd <= 12:
                score += 10
        return score

    @classmethod
    def rank_sets(cls, carved_profiles: List[Dict[str, Any]], ref_profiles: List[Dict[str, Any]], graph: EvidenceGraph) -> List[Dict[str, Any]]:
        comparisons: List[Dict[str, Any]] = []

        for carved in carved_profiles:
            best_score = -1
            best_ref: Optional[Dict[str, Any]] = None

            for ref in ref_profiles:
                current_score = cls.score(carved, ref)
                if current_score > best_score:
                    best_score = current_score
                    best_ref = ref

            if best_ref:
                result = {
                    "carved_file": os.path.basename(carved["path"]),
                    "matched_recovered_file": os.path.basename(best_ref["path"]),
                    "score": best_score,
                    "carved_path": carved["path"],
                    "reference_path": best_ref["path"],
                    "carved_source_id": carved.get("source_id", ""),
                    "reference_source_id": best_ref.get("source_id", ""),
                }
                comparisons.append(result)

                if best_score > 40:
                    ref_id = best_ref.get("source_id") or f"ref_{os.path.basename(best_ref['path'])}"
                    if ref_id not in graph.nodes:
                        graph.add_node(ref_id, "RecoveredArtifact", os.path.basename(best_ref["path"]), best_ref)

                    carved_id = carved.get("source_id") or f"carved_{os.path.basename(carved['path'])}"
                    graph.add_edge(carved_id, ref_id, f"MATCHES_SCORE_{best_score}")

        return sorted(comparisons, key=lambda x: x["score"], reverse=True)


# ============================================================
# WORKFLOW ENGINE
# ============================================================

class InvestigationWorkflow:
    """Coordinates the full forensic investigation pipeline."""

    def __init__(self, config_path: str, verbose: bool = False):
        self.config = ForensicConfig.from_file(config_path)
        self.graph = EvidenceGraph()
        self.verbose = verbose

        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.case_dir = Path(self.config.output_root) / f"{Utils.sanitize_name(self.config.case_name)}_{ts}"

        self.dirs = {
            "cfg": Utils.ensure_dir(self.case_dir / "cfg"),
            "rpt": Utils.ensure_dir(self.case_dir / "rpt"),
            "meta": Utils.ensure_dir(self.case_dir / "meta"),
            "recovered_fs": Utils.ensure_dir(self.case_dir / "recovered_fs"),
            "carve": Utils.ensure_dir(self.case_dir / "carve"),
            "ctx": Utils.ensure_dir(self.case_dir / "ctx"),
            "graph": Utils.ensure_dir(self.case_dir / "graph"),
            "imgmeta": Utils.ensure_dir(self.case_dir / "imgmeta"),
        }

        shutil.copy2(config_path, Path(self.dirs["cfg"]) / "config.json")

    def run(self) -> None:
        logging.info("Starting unified forensic investigation: %s", self.config.case_name)

        if not os.path.exists(self.config.image_path):
            logging.error("Target image not found at '%s'", self.config.image_path)
            sys.exit(1)

        missing_tools = ToolRunner.validate_tools()
        if missing_tools:
            logging.error("Missing required tools: %s. Install sleuthkit.", ", ".join(missing_tools))
            sys.exit(1)

        manifest: Dict[str, Any] = {
            "case_info": {
                "case_name": self.config.case_name,
                "image_path": self.config.image_path,
                "started_utc": Utils.utc_now_iso(),
            },
            "evidence_hashes": {},
            "raw_hits": [],
            "partitions": [],
            "recoveries": [],
            "carved": [],
            "ntfs_candidates": [],
            "image_metadata": {},
            "rankings": [],
        }

        if self.config.hash_evidence_image:
            logging.info("Hashing evidence image")
            manifest["evidence_hashes"] = Hasher.hash_file(self.config.image_path)

        logging.info("Phase 1: Raw target scan")
        scanner = RawScanner(self.config, self.graph, self.dirs["ctx"])
        manifest["raw_hits"] = scanner.scan()

        logging.info("Phase 2: Filesystem discovery and recovery")
        fs_scraper = FileSystemScraper(self.config, self.graph, self.dirs["recovered_fs"])
        manifest["partitions"] = fs_scraper.discover_partitions()
        manifest["recoveries"] = fs_scraper.scrape_all_files(manifest["partitions"])

        logging.info("Phase 3: Artifact carving")
        carver = ArtifactCarver(self.config, self.graph, self.dirs["carve"])
        manifest["carved"] = carver.carve()

        logging.info("Phase 4: NTFS candidate review")
        ntfs_reviewer = NTFSReviewer(self.config, self.graph, self.dirs["meta"])
        manifest["ntfs_candidates"] = ntfs_reviewer.review(manifest["raw_hits"], manifest["partitions"])

        logging.info("Phase 5: Integrated image metadata collection")
        if self.config.enable_metadata_collection:
            recovered_dirs: List[Tuple[Optional[int], str]] = []
            for recovery in manifest["recoveries"]:
                recovered_dirs.append((recovery["partition_start_sector"], recovery["output_dir"]))

            collector = ImageMetadataCollector(self.config, self.graph, self.dirs["imgmeta"])
            manifest["image_metadata"] = collector.collect(
                recovered_dirs=recovered_dirs,
                carved_dir=self.dirs["carve"],
            )
        else:
            manifest["image_metadata"] = {"summary": {"enabled": False}, "records": []}

        logging.info("Phase 6: Profiling and ranking")
        if not HAS_PILLOW:
            logging.warning("Pillow not installed. Skipping image profiling and ranking")
        else:
            carved_profiles = [
                ArtifactProfiler.profile(
                    c["path"],
                    source_id=c["id"],
                )
                for c in manifest["carved"]
                if Path(c["path"]).suffix.lower() in self.config.rank_image_extensions
            ]

            ref_profiles: List[Dict[str, Any]] = []
            for recovery in manifest["recoveries"]:
                part_start = recovery["partition_start_sector"]
                part_dir = Path(recovery["output_dir"])
                if not part_dir.exists():
                    continue
                for entry in part_dir.rglob("*"):
                    if entry.is_file() and entry.suffix.lower() in self.config.rank_image_extensions:
                        source_id = f"recovered_{part_start}_{hashlib.sha1(str(entry).encode('utf-8')).hexdigest()[:12]}"
                        if source_id not in self.graph.nodes:
                            self.graph.add_node(source_id, "RecoveredArtifact", entry.name, {"path": str(entry), "partition_start_sector": part_start})
                        ref_profiles.append(ArtifactProfiler.profile(str(entry), source_id=source_id))

            if carved_profiles and ref_profiles:
                manifest["rankings"] = ArtifactRanker.rank_sets(carved_profiles, ref_profiles, self.graph)

        logging.info("Phase 7: Reporting and graph generation")
        manifest["case_info"]["completed_utc"] = Utils.utc_now_iso()

        Utils.write_json(Path(self.dirs["rpt"]) / "manifest.json", manifest)

        Utils.write_csv(
            Path(self.dirs["rpt"]) / "raw_hits.csv",
            manifest["raw_hits"],
            list(manifest["raw_hits"][0].keys()) if manifest["raw_hits"] else ["id", "source", "target", "encoding", "byte_offset", "sector", "context_file"],
        )

        Utils.write_csv(
            Path(self.dirs["rpt"]) / "rankings.csv",
            manifest["rankings"],
            list(manifest["rankings"][0].keys()) if manifest["rankings"] else [
                "carved_file",
                "matched_recovered_file",
                "score",
                "carved_path",
                "reference_path",
                "carved_source_id",
                "reference_source_id",
            ],
        )

        Utils.write_csv(
            Path(self.dirs["rpt"]) / "recoveries.csv",
            manifest["recoveries"],
            list(manifest["recoveries"][0].keys()) if manifest["recoveries"] else [
                "partition_start_sector",
                "description",
                "output_dir",
                "return_code",
                "stderr",
            ],
        )

        self.graph.export_json(Path(self.dirs["graph"]) / "evidence_graph.json")

        logging.info("Archiving case data")
        archive_path = str(self.case_dir) + ".tar.gz"
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(self.case_dir, arcname=os.path.basename(self.case_dir))

        Utils.write_json(Path(self.dirs["rpt"]) / "archive_hashes.json", Hasher.hash_file(archive_path))

        logging.info("Investigation complete. Output saved to: %s", self.case_dir)
        if manifest["rankings"]:
            logging.info("Potential similarity matches found. Review rpt/rankings.csv for analyst validation.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Unified Digital Forensics Investigation Platform")
    parser.add_argument("-c", "--config", required=True, help="Path to JSON configuration file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    args = parser.parse_args()

    configure_logging(verbose=args.verbose)

    if not os.path.exists(args.config):
        logging.error("Config file not found: %s", args.config)
        sys.exit(1)

    workflow = InvestigationWorkflow(args.config, verbose=args.verbose)
    workflow.run()


if __name__ == "__main__":
    main()
