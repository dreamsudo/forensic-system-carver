#!/usr/bin/env python3
"""
Unified Digital Forensics Investigation Platform - V2 (Full Automation)
Scrapes every bit of data from the image, automates tsk_recover, carves, profiles, and ranks in one pass.
"""

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

try:
    from PIL import Image, ExifTags
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False


# ==========================================
# MODULE: CONFIGURATION
# ==========================================
class ForensicConfig:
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
            "end": "ffd9"
        }]
        self.carve_signatures = config_dict.get("carve_signatures", default_sigs)

    @classmethod
    def from_file(cls, path: str) -> 'ForensicConfig':
        with open(path, 'r', encoding='utf-8') as f:
            return cls(json.load(f))


# ==========================================
# MODULE: UTILS & IO
# ==========================================
class Utils:
    @staticmethod
    def ensure_dir(path: str) -> str:
        Path(path).mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def sanitize_name(name: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name))

    @staticmethod
    def write_json(path: str, obj: Any):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=True)

    @staticmethod
    def write_csv(path: str, rows: List[Dict], fieldnames: List[str]):
        if not rows:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
            w.writeheader()
            w.writerows(rows)

    @staticmethod
    def print_progress(done: int, total: int, label: str = "", width: int = 40):
        if total <= 0:
            print(f"\r{label}: {done} bytes", end="", flush=True)
            return
        frac = max(0.0, min(1.0, done / total))
        filled = int(width * frac)
        bar = "#" * filled + "-" * (width - filled)
        print(f"\r{label}: [{bar}] {frac * 100:6.2f}% ({done}/{total})", end="", flush=True)


# ==========================================
# MODULE: HASHING
# ==========================================
class Hasher:
    @staticmethod
    def hash_file(path: str, chunk_size: int = 1024 * 1024) -> Dict[str, str]:
        if not os.path.exists(path):
            return {"md5": "", "sha1": "", "sha256": ""}
        md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
        return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


# ==========================================
# MODULE: TOOL RUNNER
# ==========================================
class ToolRunner:
    REQUIRED_TOOLS = ["mmls", "fls", "istat", "ffind", "icat", "tsk_recover", "fsstat"]

    @classmethod
    def validate_tools(cls) -> List[str]:
        return [tool for tool in cls.REQUIRED_TOOLS if shutil.which(tool) is None]

    @staticmethod
    def run(cmd: List[str], out_file: Optional[str] = None) -> Tuple[int, str, str]:
        try:
            if out_file:
                with open(out_file, "wb") as f:
                    p = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE)
                return p.returncode, "", p.stderr.decode(errors="replace")
            else:
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
                return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, "", f"Missing command: {cmd[0]}"


# ==========================================
# MODULE: EVIDENCE GRAPH
# ==========================================
class EvidenceGraph:
    def __init__(self):
        self.nodes: Dict[str, Dict] = {}
        self.edges: List[Dict] = []

    def add_node(self, node_id: str, node_type: str, label: str, attributes: Dict = None):
        if node_id not in self.nodes:
            self.nodes[node_id] = {"id": node_id, "type": node_type, "label": label, "attributes": attributes or {}}

    def add_edge(self, source: str, target: str, relationship: str):
        self.edges.append({"source": source, "target": target, "relationship": relationship})

    def export_json(self, path: str):
        Utils.write_json(path, {"nodes": list(self.nodes.values()), "edges": self.edges})


# ==========================================
# MODULE: RAW SCANNER
# ==========================================
class RawScanner:
    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ctx_dir: str):
        self.config = config
        self.graph = graph
        self.ctx_dir = ctx_dir

    def scan(self) -> List[Dict]:
        if not self.config.targets:
            return []

        patterns = []
        for t in self.config.targets:
            patterns.append((t, "ascii", t.encode("ascii", errors="ignore")))
            patterns.append((t, "utf16le", t.encode("utf-16le")))
            self.graph.add_node(f"target_{t}", "Target", t)

        max_pat_len = max(len(p[2]) for p in patterns)
        overlap = max_pat_len - 1
        size = os.path.getsize(self.config.image_path)
        processed = 0
        prev = b""
        hits = []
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
                                "id": hit_id, "source": "raw_scan", "target": target, "encoding": enc,
                                "byte_offset": abs_offset, "sector": sector, "context_file": str(ctx_file),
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


# ==========================================
# MODULE: FILESYSTEM SCRAPER
# ==========================================
class FileSystemScraper:
    MMLS_RE = re.compile(r"^\s*(?P<slot>\d{3}:\s*\d{3})\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<length>\d+)\s+(?P<desc>.+)$")

    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ext_dir: str):
        self.config = config
        self.graph = graph
        self.ext_dir = ext_dir

    def discover_partitions(self) -> List[Dict]:
        print("[+] Attempting partition discovery via mmls...")
        rc, out, err = ToolRunner.run(["mmls", self.config.image_path])
        parts = []
        
        if rc == 0:
            for line in out.splitlines():
                m = self.MMLS_RE.match(line)
                if m:
                    desc = m.group("desc").strip().lower()
                    if "unallocated" in desc or "table" in desc or "meta" in desc:
                        continue
                    parts.append({
                        "start_sector": int(m.group("start")),
                        "description": m.group("desc").strip(),
                    })

        # Fallback for Volume Images (No partition table)
        if not parts:
            print("[-] mmls found no partitions. Testing fallback sector offsets...")
            for offset in self.config.fallback_sector_offsets:
                rc, _, _ = ToolRunner.run(["fsstat", "-o", str(offset), self.config.image_path])
                if rc == 0:
                    print(f"[+] Valid filesystem found at sector offset: {offset}")
                    parts.append({
                        "start_sector": offset,
                        "description": f"Virtual Partition at offset {offset}"
                    })

        for p in parts:
            part_id = f"part_{p['start_sector']}"
            self.graph.add_node(part_id, "Partition", f"Part {p['start_sector']}", p)
            self.graph.add_edge(self.config.image_path, part_id, "HAS_PARTITION")

        return parts

    def scrape_all_files(self, partitions: List[Dict]) -> str:
        """Runs tsk_recover to dump EVERY allocated, deleted, and orphaned file."""
        for part in partitions:
            start = str(part["start_sector"])
            print(f"[+] Scraping entire filesystem at sector {start} (Allocated + Unallocated/Orphans)...")
            
            # -e extracts all files. -o sets the offset.
            ToolRunner.run(["tsk_recover", "-e", "-o", start, self.config.image_path, self.ext_dir])
            
        return self.ext_dir


# ==========================================
# MODULE: CARVER
# ==========================================
class ArtifactCarver:
    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, carve_dir: str):
        self.config = config
        self.graph = graph
        self.carve_dir = carve_dir

    def carve(self) -> List[Dict]:
        size = os.path.getsize(self.config.image_path)
        overlap = self.config.carve_max_size + 16
        prev = b""
        processed = 0
        carved = []
        seen_offsets = set()

        sigs = []
        for sig_conf in self.config.carve_signatures:
            starts = [bytes.fromhex(s) for s in sig_conf["starts"]]
            end = bytes.fromhex(sig_conf["end"])
            sigs.append((sig_conf["extension"], starts, end))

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
                    for ext, starts, end in sigs:
                        for s in starts:
                            idx = buf.find(s, scan_pos)
                            if idx != -1:
                                found_starts.append((idx, s, end, ext))
                    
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
                        with open(out_path, "wb") as outf:
                            outf.write(blob)

                        carve_id = f"carved_{abs_start}"
                        record = {
                            "id": carve_id, "source": "carver", "start_offset": abs_start,
                            "end_offset": abs_start + len(blob) - 1, "size_bytes": len(blob),
                            "path": str(out_path), "hashes": Hasher.hash_file(str(out_path))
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


# ==========================================
# MODULE: NTFS REVIEWER
# ==========================================
class NTFSReviewer:
    def __init__(self, config: ForensicConfig, graph: EvidenceGraph, ntfs_dir: str):
        self.config = config
        self.graph = graph
        self.ntfs_dir = ntfs_dir

    def review(self, raw_hits: List[Dict], partitions: List[Dict]) -> List[Dict]:
        if not partitions:
            return []

        ntfs_start_byte = partitions[0]["start_sector"] * self.config.sector_size
        results = []
        seen = set()

        with open(self.config.image_path, "rb") as f:
            for hit in raw_hits:
                abs_off = int(hit["byte_offset"])
                if abs_off < ntfs_start_byte:
                    continue

                rel = abs_off - ntfs_start_byte
                base = rel - (rel % self.config.ntfs_record_size)

                for delta in range(-8 * self.config.ntfs_record_size, 9 * self.config.ntfs_record_size, self.config.ntfs_record_size):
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
                        with open(out_path, "wb") as out:
                            out.write(chunk)

                        rec_id = f"ntfs_{cand_abs}"
                        record = {
                            "id": rec_id, "raw_hit_offset": abs_off, "candidate_record_offset": cand_abs,
                            "signature": sig4.decode("latin1", errors="replace"), "record_path": str(out_path)
                        }
                        results.append(record)
                        self.graph.add_node(rec_id, "NTFSRecord", out_name, record)
                        self.graph.add_edge(rec_id, hit["id"], "LOCATED_NEAR")
        return results


# ==========================================
# MODULE: PROFILER & RANKER
# ==========================================
class ArtifactProfiler:
    @staticmethod
    def profile(path: str) -> Dict:
        rec = {
            "path": path, "name": os.path.basename(path), "size_bytes": os.path.getsize(path),
            "width": None, "height": None, "exif_datetime": "", "make": "", "model": "", "ahash": ""
        }
        if not HAS_PILLOW:
            return rec

        try:
            with Image.open(path) as im:
                rec["width"] = im.width
                rec["height"] = im.height
                
                img = im.convert("L").resize((8, 8))
                pixels = list(img.getdata())
                avg = sum(pixels) / len(pixels)
                rec["ahash"] = "".join("1" if p >= avg else "0" for p in pixels)

                exif = im.getexif()
                if exif:
                    exif_dict = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
                    rec["make"] = str(exif_dict.get("Make", ""))
                    rec["model"] = str(exif_dict.get("Model", ""))
        except Exception:
            pass
        return rec

class ArtifactRanker:
    @staticmethod
    def hamming_distance(a: str, b: str) -> Optional[int]:
        if not a or not b or len(a) != len(b):
            return None
        return sum(ch1 != ch2 for ch1, ch2 in zip(a, b))

    @classmethod
    def score(cls, carved: Dict, ref: Dict) -> int:
        score = 0
        if carved["width"] and ref["width"] and carved["width"] == ref["width"] and carved["height"] == ref["height"]:
            score += 35
        if carved["size_bytes"] and ref["size_bytes"] and carved["size_bytes"] == ref["size_bytes"]:
            score += 15
        if carved["make"] and ref["make"] and carved["make"].lower() == ref["make"].lower():
            score += 8
        if carved["model"] and ref["model"] and carved["model"].lower() == ref["model"].lower():
            score += 10
        
        hd = cls.hamming_distance(carved["ahash"], ref["ahash"])
        if hd is not None:
            if hd <= 4: score += 25
            elif hd <= 8: score += 18
            elif hd <= 12: score += 10
        return score

    @classmethod
    def rank_sets(cls, carved_profiles: List[Dict], ref_profiles: List[Dict], graph: EvidenceGraph) -> List[Dict]:
        comparisons = []
        for c in carved_profiles:
            best_score = -1
            best_ref = None
            for r in ref_profiles:
                s = cls.score(c, r)
                if s > best_score:
                    best_score = s
                    best_ref = r
            
            if best_ref:
                comparisons.append({
                    "carved_file": os.path.basename(c["path"]),
                    "matched_recovered_file": os.path.basename(best_ref["path"]),
                    "score": best_score,
                    "carved_path": c["path"],
                    "reference_path": best_ref["path"]
                })
                if best_score > 40:
                    c_id = f"carved_{os.path.basename(c['path'])}"
                    r_id = f"ref_{os.path.basename(best_ref['path'])}"
                    graph.add_node(r_id, "RecoveredArtifact", os.path.basename(best_ref['path']), best_ref)
                    graph.add_edge(c_id, r_id, f"MATCHES_SCORE_{best_score}")
        
        return sorted(comparisons, key=lambda x: x["score"], reverse=True)


# ==========================================
# MODULE: WORKFLOW ENGINE
# ==========================================
class InvestigationWorkflow:
    def __init__(self, config_path: str):
        self.config = ForensicConfig.from_file(config_path)
        self.graph = EvidenceGraph()
        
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
        }
        shutil.copy2(config_path, self.dirs["cfg"] / "config.json")

    def run(self):
        print(f"=== Starting Unified Forensic Investigation: {self.config.case_name} ===")
        
        if not os.path.exists(self.config.image_path):
            print(f"[!] CRITICAL: Target image not found at '{self.config.image_path}'.")
            sys.exit(1)

        missing_tools = ToolRunner.validate_tools()
        if missing_tools:
            print(f"[!] CRITICAL: Missing required tools: {', '.join(missing_tools)}. Install sleuthkit.")
            sys.exit(1)

        manifest = {
            "case_info": {"case_name": self.config.case_name, "image_path": self.config.image_path},
            "raw_hits": [], "partitions": [], "carved": [], "ntfs_candidates": [], "rankings": []
        }

        print("\n[+] Phase 1: Raw Target Scan")
        scanner = RawScanner(self.config, self.graph, self.dirs["ctx"])
        manifest["raw_hits"] = scanner.scan()

        print("\n[+] Phase 2: Filesystem Discovery & Total Recovery")
        fs_scraper = FileSystemScraper(self.config, self.graph, self.dirs["recovered_fs"])
        manifest["partitions"] = fs_scraper.discover_partitions()
        fs_scraper.scrape_all_files(manifest["partitions"])

        print("\n[+] Phase 3: Artifact Carving")
        carver = ArtifactCarver(self.config, self.graph, self.dirs["carve"])
        manifest["carved"] = carver.carve()

        print("\n[+] Phase 4: NTFS Candidate Review")
        ntfs_reviewer = NTFSReviewer(self.config, self.graph, self.dirs["meta"])
        manifest["ntfs_candidates"] = ntfs_reviewer.review(manifest["raw_hits"], manifest["partitions"])

        print("\n[+] Phase 5: Profiling & Ranking")
        if not HAS_PILLOW:
            print("[-] Pillow not installed. Skipping image profiling and ranking.")
        else:
            print("[+] Profiling carved files...")
            carved_profiles = [ArtifactProfiler.profile(c["path"]) for c in manifest["carved"]]
            
            print("[+] Profiling recovered filesystem files...")
            ref_profiles = []
            for entry in Path(self.dirs["recovered_fs"]).rglob("*"):
                if entry.is_file() and entry.suffix.lower() in [".jpg", ".jpeg"]:
                    ref_profiles.append(ArtifactProfiler.profile(str(entry)))

            if carved_profiles and ref_profiles:
                print("[+] Scoring carved files against recovered files...")
                manifest["rankings"] = ArtifactRanker.rank_sets(carved_profiles, ref_profiles, self.graph)

        print("\n[+] Phase 6: Reporting & Graph Generation")
        Utils.write_json(self.dirs["rpt"] / "manifest.json", manifest)
        
        if manifest["raw_hits"]:
            Utils.write_csv(self.dirs["rpt"] / "raw_hits.csv", manifest["raw_hits"], list(manifest["raw_hits"][0].keys()))
        if manifest["rankings"]:
            Utils.write_csv(self.dirs["rpt"] / "rankings.csv", manifest["rankings"], list(manifest["rankings"][0].keys()))

        self.graph.export_json(self.dirs["graph"] / "evidence_graph.json")

        print("[+] Archiving Case Data")
        archive_path = str(self.case_dir) + ".tar.gz"
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(self.case_dir, arcname=os.path.basename(self.case_dir))
        
        Utils.write_json(self.dirs["rpt"] / "archive_hashes.json", Hasher.hash_file(archive_path))

        print(f"\n[+] Investigation Complete. Output saved to: {self.case_dir}")
        if manifest["rankings"]:
            print("\n[!] SMOKING GUN FOUND: Check rpt/rankings.csv to see which carved file matches the recovered files.")


def main():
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
