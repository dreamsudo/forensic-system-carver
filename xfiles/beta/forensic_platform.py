#!/usr/bin/env python3
"""
Unified Digital Forensics Investigation Platform - Cleaned Version

What this version changes:
- removes unused imports
- removes unused config fields
- removes unused tool requirements
- removes unused ToolRunner output-file path logic
- removes placeholder behavior that was never implemented
- normalizes evidence graph IDs for carved artifacts
- extracts EXIF DateTimeOriginal when Pillow is available
- checks key subprocess return codes where practical
"""

import argparse
import csv
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from PIL import ExifTags, Image
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False


class ForensicConfig:
    """Runtime configuration loaded from JSON."""

    def __init__(self, config_dict: Dict[str, Any]):
        self.case_name: str = config_dict.get("case_name", "forensic_case")
        self.output_root: str = config_dict.get("output_root", "output")
        self.image_path: str = config_dict.get("image_path", "")
        self.targets: List[str] = config_dict.get("targets", [])
        self.fallback_sector_offsets: List[int] = config_dict.get("fallback_sector_offsets", [0, 2048])
        self.sector_size: int = config_dict.get("sector_size", 512)
        self.chunk_size: int = config_dict.get("chunk_size", 8 * 1024 * 1024)
        self.carve_max_size: int = config_dict.get("carve_max_size", 25 * 1024 * 1024)
        self.ntfs_record_size: int = config_dict.get("ntfs_record_size", 1024)

        default_sigs = [
            {
                "extension": "jpg",
                "starts": ["ffd8ffe0", "ffd8ffe1", "ffd8ffe8"],
                "end": "ffd9",
            }
        ]
        self.carve_signatures: List[Dict[str, Any]] = config_dict.get("carve_signatures", default_sigs)

    @classmethod
    def from_file(cls, path: str) -> "ForensicConfig":
        with open(path, "r", encoding="utf-8") as handle:
            return cls(json.load(handle))


class Utils:
    """Common helper methods for filesystem and reporting operations."""

    @staticmethod
    def ensure_dir(path: Path) -> str:
        path.mkdir(parents=True, exist_ok=True)
        return str(path)

    @staticmethod
    def sanitize_name(name: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name))

    @staticmethod
    def write_json(path: Path, obj: Any) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(obj, handle, indent=2, ensure_ascii=True)

    @staticmethod
    def write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
        if not rows:
            return
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)

    @staticmethod
    def print_progress(done: int, total: int, label: str = "", width: int = 40) -> None:
        if total <= 0:
            print(f"\r{label}: {done} bytes", end="", flush=True)
            return
        fraction = max(0.0, min(1.0, done / total))
        filled = int(width * fraction)
        bar = "#" * filled + "-" * (width - filled)
        print(f"\r{label}: [{bar}] {fraction * 100:6.2f}% ({done}/{total})", end="", flush=True)


class Hasher:
    """File hashing helpers."""

    @staticmethod
    def hash_file(path: str, chunk_size: int = 1024 * 1024) -> Dict[str, str]:
        if not os.path.exists(path):
            return {"md5": "", "sha1": "", "sha256": ""}

        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()

        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(chunk_size), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)

        return {
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
        }


class ToolRunner:
    """Wrapper for required external forensic tools."""

    REQUIRED_TOOLS = ["mmls", "tsk_recover", "fsstat"]

    @classmethod
    def validate_tools(cls) -> List[str]:
        return [tool for tool in cls.REQUIRED_TOOLS if shutil.which(tool) is None]

    @staticmethod
    def run(cmd: List[str]) -> Tuple[int, str, str]:
        try:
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


class EvidenceGraph:
    """Simple node-edge evidence graph exporter."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, str]] = []

    def add_node(self, node_id: str, node_type: str, label: str, attributes: Optional[Dict[str, Any]] = None) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                "attributes": attributes or {},
            }

    def add_edge(self, source: str, target: str, relationship: str) -> None:
        self.edges.append({"source": source, "target": target, "relationship": relationship})

    def export_json(self, path: Path) -> None:
        Utils.write_json(path, {"nodes": list(self.nodes.values()), "edges": self.edges})


class RawScanner:
    """Scans raw image bytes for configured target strings."""

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ctx_dir: str):
        self.config = config
        self.graph = graph
        self.ctx_dir = ctx_dir

    def scan(self) -> List[Dict[str, Any]]:
        if not self.config.targets:
            return []

        patterns: List[Tuple[str, str, bytes]] = []
        for target in self.config.targets:
            patterns.append((target, "ascii", target.encode("ascii", errors="ignore")))
            patterns.append((target, "utf16le", target.encode("utf-16le")))
            self.graph.add_node(f"target_{target}", "Target", target)

        max_pattern_len = max(len(item[2]) for item in patterns)
        overlap = max_pattern_len - 1
        size = os.path.getsize(self.config.image_path)
        processed = 0
        previous = b""
        hits: List[Dict[str, Any]] = []
        seen = set()

        self.graph.add_node(self.config.image_path, "Image", os.path.basename(self.config.image_path))

        with open(self.config.image_path, "rb") as handle:
            while True:
                data = handle.read(self.config.chunk_size)
                if not data:
                    break

                buffer = previous + data
                base_offset = processed - len(previous)

                for target, encoding, pattern in patterns:
                    start = 0
                    while True:
                        index = buffer.find(pattern, start)
                        if index == -1:
                            break

                        absolute_offset = base_offset + index
                        dedupe_key = (target, encoding, absolute_offset)
                        if dedupe_key not in seen:
                            seen.add(dedupe_key)
                            sector = absolute_offset // self.config.sector_size

                            context_start = max(0, index - 128)
                            context_end = min(len(buffer), index + len(pattern) + 128)
                            context_file = Path(self.ctx_dir) / (
                                f"rawhit_{Utils.sanitize_name(target)}_{encoding}_{absolute_offset}.bin"
                            )
                            with open(context_file, "wb") as context_handle:
                                context_handle.write(buffer[context_start:context_end])

                            hit_id = f"raw_{absolute_offset}"
                            record = {
                                "id": hit_id,
                                "source": "raw_scan",
                                "target": target,
                                "encoding": encoding,
                                "byte_offset": absolute_offset,
                                "sector": sector,
                                "context_file": str(context_file),
                            }
                            hits.append(record)

                            self.graph.add_node(hit_id, "RawHit", f"Offset: {absolute_offset}", record)
                            self.graph.add_edge(self.config.image_path, hit_id, "CONTAINS")
                            self.graph.add_edge(hit_id, f"target_{target}", "MATCHES_TARGET")

                        start = index + 1

                processed += len(data)
                previous = buffer[-overlap:] if len(buffer) >= overlap else buffer
                Utils.print_progress(processed, size, "Raw scan")

        print()
        return hits


class FileSystemScraper:
    """Discovers partitions and performs full filesystem recovery."""

    MMLS_RE = re.compile(
        r"^\s*(?P<slot>\d{3}:\s*\d{3})\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<length>\d+)\s+(?P<desc>.+)$"
    )

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, recovery_dir: str):
        self.config = config
        self.graph = graph
        self.recovery_dir = recovery_dir

    def discover_partitions(self) -> List[Dict[str, Any]]:
        print("[+] Attempting partition discovery via mmls...")
        rc, output, error = ToolRunner.run(["mmls", self.config.image_path])
        partitions: List[Dict[str, Any]] = []

        if rc == 0:
            for line in output.splitlines():
                match = self.MMLS_RE.match(line)
                if not match:
                    continue
                description = match.group("desc").strip().lower()
                if "unallocated" in description or "table" in description or "meta" in description:
                    continue
                partitions.append(
                    {
                        "start_sector": int(match.group("start")),
                        "description": match.group("desc").strip(),
                    }
                )
        else:
            print(f"[-] mmls failed: {error.strip() or 'unknown error'}")

        if not partitions:
            print("[-] mmls found no usable partitions. Testing fallback sector offsets...")
            for offset in self.config.fallback_sector_offsets:
                rc, _, _ = ToolRunner.run(["fsstat", "-o", str(offset), self.config.image_path])
                if rc == 0:
                    print(f"[+] Valid filesystem found at sector offset: {offset}")
                    partitions.append(
                        {
                            "start_sector": offset,
                            "description": f"Virtual Partition at offset {offset}",
                        }
                    )

        for part in partitions:
            part_id = f"part_{part['start_sector']}"
            self.graph.add_node(part_id, "Partition", f"Part {part['start_sector']}", part)
            self.graph.add_edge(self.config.image_path, part_id, "HAS_PARTITION")

        return partitions

    def scrape_all_files(self, partitions: List[Dict[str, Any]]) -> str:
        for part in partitions:
            start_sector = str(part["start_sector"])
            print(f"[+] Recovering filesystem content at sector {start_sector}...")
            rc, _, error = ToolRunner.run(
                ["tsk_recover", "-e", "-o", start_sector, self.config.image_path, self.recovery_dir]
            )
            if rc != 0:
                print(f"[-] tsk_recover failed at offset {start_sector}: {error.strip() or 'unknown error'}")
        return self.recovery_dir


class ArtifactCarver:
    """Signature-based raw artifact carver."""

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, carve_dir: str):
        self.config = config
        self.graph = graph
        self.carve_dir = carve_dir

    def carve(self) -> List[Dict[str, Any]]:
        size = os.path.getsize(self.config.image_path)
        overlap = self.config.carve_max_size + 16
        previous = b""
        processed = 0
        carved: List[Dict[str, Any]] = []
        seen_offsets = set()

        signatures: List[Tuple[str, List[bytes], bytes]] = []
        for signature_config in self.config.carve_signatures:
            starts = [bytes.fromhex(item) for item in signature_config["starts"]]
            end = bytes.fromhex(signature_config["end"])
            signatures.append((signature_config["extension"], starts, end))

        with open(self.config.image_path, "rb") as handle:
            while True:
                data = handle.read(self.config.chunk_size)
                if not data:
                    break

                buffer = previous + data
                base_offset = processed - len(previous)
                scan_position = 0

                while scan_position < len(buffer):
                    found_starts: List[Tuple[int, bytes, bytes, str]] = []
                    for extension, starts, end in signatures:
                        for start_signature in starts:
                            index = buffer.find(start_signature, scan_position)
                            if index != -1:
                                found_starts.append((index, start_signature, end, extension))

                    if not found_starts:
                        break

                    index, start_signature, end_signature, extension = min(found_starts, key=lambda item: item[0])
                    absolute_start = base_offset + index

                    if absolute_start in seen_offsets:
                        scan_position = index + 1
                        continue

                    end_limit = min(len(buffer), index + self.config.carve_max_size)
                    end_index = buffer.find(end_signature, index + len(start_signature), end_limit)
                    if end_index == -1:
                        scan_position = index + 1
                        continue

                    blob = buffer[index:end_index + len(end_signature)]
                    output_name = f"carved_{absolute_start}.{extension}"
                    output_path = Path(self.carve_dir) / output_name
                    with open(output_path, "wb") as out_handle:
                        out_handle.write(blob)

                    carve_id = f"carved_{absolute_start}"
                    record = {
                        "id": carve_id,
                        "source": "carver",
                        "start_offset": absolute_start,
                        "end_offset": absolute_start + len(blob) - 1,
                        "size_bytes": len(blob),
                        "path": str(output_path),
                        "hashes": Hasher.hash_file(str(output_path)),
                    }
                    carved.append(record)
                    seen_offsets.add(absolute_start)
                    scan_position = end_index + len(end_signature)

                    self.graph.add_node(carve_id, "CarvedArtifact", output_name, record)
                    self.graph.add_edge(self.config.image_path, carve_id, "CARVED_FROM")

                processed += len(data)
                previous = buffer[-overlap:] if len(buffer) >= overlap else buffer
                Utils.print_progress(processed, size, "Carving")

        print()
        return carved


class NTFSReviewer:
    """Extracts candidate NTFS metadata records near raw hits."""

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ntfs_dir: str):
        self.config = config
        self.graph = graph
        self.ntfs_dir = ntfs_dir

    def review(self, raw_hits: List[Dict[str, Any]], partitions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not partitions:
            return []

        ntfs_start_byte = partitions[0]["start_sector"] * self.config.sector_size
        results: List[Dict[str, Any]] = []
        seen_offsets = set()

        with open(self.config.image_path, "rb") as handle:
            for hit in raw_hits:
                absolute_offset = int(hit["byte_offset"])
                if absolute_offset < ntfs_start_byte:
                    continue

                relative_offset = absolute_offset - ntfs_start_byte
                aligned_base = relative_offset - (relative_offset % self.config.ntfs_record_size)

                for delta in range(
                    -8 * self.config.ntfs_record_size,
                    9 * self.config.ntfs_record_size,
                    self.config.ntfs_record_size,
                ):
                    candidate_relative = aligned_base + delta
                    if candidate_relative < 0:
                        continue

                    candidate_absolute = ntfs_start_byte + candidate_relative
                    if candidate_absolute in seen_offsets:
                        continue
                    seen_offsets.add(candidate_absolute)

                    handle.seek(candidate_absolute)
                    chunk = handle.read(self.config.ntfs_record_size)
                    if len(chunk) < 8:
                        continue

                    sig4 = chunk[:4]
                    sig5 = chunk[:5]
                    if sig4 not in (b"FILE", b"INDX", b"RCRD") and sig5 != b"FILE0":
                        continue

                    signature_name = sig5.decode("latin1", errors="ignore") if sig5 == b"FILE0" else sig4.decode(
                        "latin1", errors="ignore"
                    )
                    output_name = (
                        f"ntfs_cand_{candidate_absolute}_{Utils.sanitize_name(signature_name)}.bin"
                    )
                    output_path = Path(self.ntfs_dir) / output_name
                    with open(output_path, "wb") as out_handle:
                        out_handle.write(chunk)

                    record_id = f"ntfs_{candidate_absolute}"
                    record = {
                        "id": record_id,
                        "raw_hit_offset": absolute_offset,
                        "candidate_record_offset": candidate_absolute,
                        "signature": signature_name,
                        "record_path": str(output_path),
                    }
                    results.append(record)
                    self.graph.add_node(record_id, "NTFSRecord", output_name, record)
                    self.graph.add_edge(record_id, hit["id"], "LOCATED_NEAR")

        return results


class ArtifactProfiler:
    """Extracts image metadata and simple perceptual features."""

    EXIF_TAG_MAP = {value: key for key, value in ExifTags.TAGS.items()} if HAS_PILLOW else {}

    @staticmethod
    def profile(path: str) -> Dict[str, Any]:
        record: Dict[str, Any] = {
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
            return record

        try:
            with Image.open(path) as image:
                record["width"] = image.width
                record["height"] = image.height

                reduced = image.convert("L").resize((8, 8))
                pixels = list(reduced.getdata())
                average = sum(pixels) / len(pixels)
                record["ahash"] = "".join("1" if pixel >= average else "0" for pixel in pixels)

                exif = image.getexif()
                if exif:
                    exif_dict = {ExifTags.TAGS.get(key, str(key)): value for key, value in exif.items()}
                    record["make"] = str(exif_dict.get("Make", ""))
                    record["model"] = str(exif_dict.get("Model", ""))
                    record["exif_datetime"] = str(
                        exif_dict.get("DateTimeOriginal") or exif_dict.get("DateTime") or ""
                    )
        except Exception:
            pass

        return record


class ArtifactRanker:
    """Ranks carved images against recovered filesystem images."""

    @staticmethod
    def hamming_distance(left: str, right: str) -> Optional[int]:
        if not left or not right or len(left) != len(right):
            return None
        return sum(ch_left != ch_right for ch_left, ch_right in zip(left, right))

    @classmethod
    def score(cls, carved: Dict[str, Any], reference: Dict[str, Any]) -> int:
        score = 0

        if (
            carved["width"]
            and reference["width"]
            and carved["width"] == reference["width"]
            and carved["height"] == reference["height"]
        ):
            score += 35

        if carved["size_bytes"] and reference["size_bytes"] and carved["size_bytes"] == reference["size_bytes"]:
            score += 15

        if carved["make"] and reference["make"] and carved["make"].lower() == reference["make"].lower():
            score += 8

        if carved["model"] and reference["model"] and carved["model"].lower() == reference["model"].lower():
            score += 10

        hamming = cls.hamming_distance(carved["ahash"], reference["ahash"])
        if hamming is not None:
            if hamming <= 4:
                score += 25
            elif hamming <= 8:
                score += 18
            elif hamming <= 12:
                score += 10

        return score

    @classmethod
    def rank_sets(
        cls,
        carved_profiles: List[Dict[str, Any]],
        reference_profiles: List[Dict[str, Any]],
        graph: EvidenceGraph,
    ) -> List[Dict[str, Any]]:
        comparisons: List[Dict[str, Any]] = []

        for carved in carved_profiles:
            best_score = -1
            best_reference: Optional[Dict[str, Any]] = None

            for reference in reference_profiles:
                current_score = cls.score(carved, reference)
                if current_score > best_score:
                    best_score = current_score
                    best_reference = reference

            if best_reference is None:
                continue

            comparisons.append(
                {
                    "carved_file": os.path.basename(carved["path"]),
                    "matched_recovered_file": os.path.basename(best_reference["path"]),
                    "score": best_score,
                    "carved_path": carved["path"],
                    "reference_path": best_reference["path"],
                }
            )

            if best_score > 40:
                carved_name = os.path.basename(carved["path"])
                match = re.search(r"carved_(\d+)", carved_name)
                if match:
                    carved_node_id = f"carved_{match.group(1)}"
                    reference_node_id = f"ref_{Utils.sanitize_name(os.path.basename(best_reference['path']))}"
                    graph.add_node(
                        reference_node_id,
                        "RecoveredArtifact",
                        os.path.basename(best_reference["path"]),
                        best_reference,
                    )
                    graph.add_edge(carved_node_id, reference_node_id, f"MATCHES_SCORE_{best_score}")

        return sorted(comparisons, key=lambda item: item["score"], reverse=True)


class InvestigationWorkflow:
    """End-to-end forensic workflow engine."""

    def __init__(self, config_path: str):
        self.config = ForensicConfig.from_file(config_path)
        self.graph = EvidenceGraph()

        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.case_dir = Path(self.config.output_root) / f"{Utils.sanitize_name(self.config.case_name)}_{timestamp}"

        self.dirs = {
            "cfg": Utils.ensure_dir(self.case_dir / "cfg"),
            "rpt": Utils.ensure_dir(self.case_dir / "rpt"),
            "meta": Utils.ensure_dir(self.case_dir / "meta"),
            "recovered_fs": Utils.ensure_dir(self.case_dir / "recovered_fs"),
            "carve": Utils.ensure_dir(self.case_dir / "carve"),
            "ctx": Utils.ensure_dir(self.case_dir / "ctx"),
            "graph": Utils.ensure_dir(self.case_dir / "graph"),
        }
        shutil.copy2(config_path, Path(self.dirs["cfg"]) / "config.json")

    def run(self) -> None:
        print(f"=== Starting Unified Forensic Investigation: {self.config.case_name} ===")

        if not os.path.exists(self.config.image_path):
            print(f"[!] CRITICAL: Target image not found at '{self.config.image_path}'.")
            sys.exit(1)

        missing_tools = ToolRunner.validate_tools()
        if missing_tools:
            print(f"[!] CRITICAL: Missing required tools: {', '.join(missing_tools)}. Install sleuthkit.")
            sys.exit(1)

        manifest: Dict[str, Any] = {
            "case_info": {
                "case_name": self.config.case_name,
                "image_path": self.config.image_path,
            },
            "raw_hits": [],
            "partitions": [],
            "carved": [],
            "ntfs_candidates": [],
            "rankings": [],
        }

        print("\n[+] Phase 1: Raw Target Scan")
        scanner = RawScanner(self.config, self.graph, self.dirs["ctx"])
        manifest["raw_hits"] = scanner.scan()

        print("\n[+] Phase 2: Filesystem Discovery & Total Recovery")
        scraper = FileSystemScraper(self.config, self.graph, self.dirs["recovered_fs"])
        manifest["partitions"] = scraper.discover_partitions()
        scraper.scrape_all_files(manifest["partitions"])

        print("\n[+] Phase 3: Artifact Carving")
        carver = ArtifactCarver(self.config, self.graph, self.dirs["carve"])
        manifest["carved"] = carver.carve()

        print("\n[+] Phase 4: NTFS Candidate Review")
        reviewer = NTFSReviewer(self.config, self.graph, self.dirs["meta"])
        manifest["ntfs_candidates"] = reviewer.review(manifest["raw_hits"], manifest["partitions"])

        print("\n[+] Phase 5: Profiling & Ranking")
        if not HAS_PILLOW:
            print("[-] Pillow not installed. Skipping image profiling and ranking.")
        else:
            print("[+] Profiling carved files...")
            carved_profiles = [ArtifactProfiler.profile(item["path"]) for item in manifest["carved"]]

            print("[+] Profiling recovered filesystem files...")
            reference_profiles: List[Dict[str, Any]] = []
            for entry in Path(self.dirs["recovered_fs"]).rglob("*"):
                if entry.is_file() and entry.suffix.lower() in {".jpg", ".jpeg"}:
                    reference_profiles.append(ArtifactProfiler.profile(str(entry)))

            if carved_profiles and reference_profiles:
                print("[+] Scoring carved files against recovered files...")
                manifest["rankings"] = ArtifactRanker.rank_sets(carved_profiles, reference_profiles, self.graph)

        print("\n[+] Phase 6: Reporting & Graph Generation")
        report_dir = Path(self.dirs["rpt"])
        graph_dir = Path(self.dirs["graph"])

        Utils.write_json(report_dir / "manifest.json", manifest)

        if manifest["raw_hits"]:
            Utils.write_csv(report_dir / "raw_hits.csv", manifest["raw_hits"], list(manifest["raw_hits"][0].keys()))

        if manifest["rankings"]:
            Utils.write_csv(report_dir / "rankings.csv", manifest["rankings"], list(manifest["rankings"][0].keys()))

        self.graph.export_json(graph_dir / "evidence_graph.json")

        print("[+] Archiving Case Data")
        archive_path = f"{self.case_dir}.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            archive.add(self.case_dir, arcname=os.path.basename(self.case_dir))

        Utils.write_json(report_dir / "archive_hashes.json", Hasher.hash_file(archive_path))

        print(f"\n[+] Investigation Complete. Output saved to: {self.case_dir}")
        if manifest["rankings"]:
            print("\n[!] Candidate matches found. Review rpt/rankings.csv.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Unified Digital Forensics Investigation Platform")
    parser.add_argument("-c", "--config", required=True, help="Path to JSON configuration file")
    args = parser.parse_args()

    if not os.path.exists(args.config):
        print(f"Error: Config file not found: {args.config}", file=sys.stderr)
        sys.exit(1)

    workflow = InvestigationWorkflow(args.config)
    workflow.run()


if __name__ == "__main__":
    main()

