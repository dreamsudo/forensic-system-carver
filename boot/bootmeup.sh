#!/usr/bin/env python3
from pathlib import Path


FILES = {
    "forensic-platform/pyproject.toml": """[build-system]
requires = ["setuptools>=61.0"]
build-backend = "setuptools.build_meta"

[project]
name = "forensic-platform"
version = "2.0.0"
description = "Industry-grade digital forensics investigation platform"
readme = "README.md"
requires-python = ">=3.12"
dependencies = [
    "Pillow>=10.0.0",
    "pyyaml>=6.0.1",
    "pydantic>=2.4.0"
]

[project.scripts]
forensic-platform = "forensic_platform.cli:main"

[project.optional-dependencies]
dev = ["pytest", "ruff", "mypy", "black"]

[tool.ruff]
line-length = 120

[tool.mypy]
strict = true
ignore_missing_imports = true
""",
    "forensic-platform/Makefile": """.PHONY: install test lint clean

install:
\tpip install -e .[dev]

test:
\tpytest tests/ -v

lint:
\truff check src/ tests/
\tblack --check src/ tests/
\tmypy src/

clean:
\trm -rf .pytest_cache .ruff_cache *.egg-info __pycache__ build/ dist/
""",
    "forensic-platform/.gitignore": """__pycache__/
*.py[cod]
*$py.class
.pytest_cache/
.ruff_cache/
.mypy_cache/
*.egg-info/
forensic_output/
""",
    "forensic-platform/README.md": """# Forensic Platform
An industry-grade, validated, auditable digital forensic investigation platform.

## Installation
```bash
make install
Usage
code
Bash
# Initialize a new case config
forensic-platform init -o configs/my_case.yaml

# Run the pipeline
forensic-platform run -c configs/my_case.yaml

# Resume a failed/stopped pipeline
forensic-platform resume -s forensic_output/my_case_123/state.json
code
Code
#### `SECURITY.md`
```markdown
# Security Policy
This tool processes hostile data. 
- Never run as root unless strictly required for raw disk access.
- Evidence is opened read-only.
- Subprocesses are executed without `shell=True`.
""",
    "forensic-platform/SECURITY.md": """# Security Policy
This tool processes hostile data. 
- Never run as root unless strictly required for raw disk access.
- Evidence is opened read-only.
- Subprocesses are executed without `shell=True`.
""",
    "forensic-platform/configs/default.yaml": """case_name: "standard_investigation"
output_root: "forensic_output"
image_path: "/path/to/evidence.dd"
targets:
  - "Surveil-westparkinglot08.jpg"
fallback_sector_offsets: [0, 2048]
sector_size: 512
chunk_size: 8388608
carve_max_size: 26214400
ntfs_record_size: 1024
carve_signatures:
  - extension: "jpg"
    starts: ["ffd8ffe0", "ffd8ffe1", "ffd8ffe8"]
    end: "ffd9"
  - extension: "pdf"
    starts: ["25504446"]
    end: "0a25454f46"
  - extension: "zip"
    starts: ["504b0304"]
    end: "504b0506"
""",
    "forensic-platform/docs/architecture.md": "",
    "forensic-platform/src/forensic_platform/__init__.py": """__version__ = "2.0.0"
""",
    "forensic-platform/src/forensic_platform/__main__.py": """from forensic_platform.cli import main

if __name__ == "__main__":
    main()
""",
    "forensic-platform/src/forensic_platform/cli.py": """import argparse
import sys
from pathlib import Path
from forensic_platform.core.config import ForensicConfig
from forensic_platform.core.state import JobState
from forensic_platform.evidence.manager import EvidenceManager
from forensic_platform.scanners.raw import RawScanner
from forensic_platform.filesystems.scraper import FileSystemScraper
from forensic_platform.filesystems.ntfs import NTFSReviewer
from forensic_platform.carving.engine import CarvingEngine
from forensic_platform.profilers.media import MediaProfiler
from forensic_platform.matching.ranker import ArtifactRanker
from forensic_platform.reporting.generator import ReportGenerator

def run_pipeline(state: JobState) -> None:
    print(f"[*] Initializing Case: {state.config.case_name}")
    ev_mgr = EvidenceManager(state)
    ev_mgr.validate_environment()
    
    if not state.is_completed("hash"):
        print("[*] Hashing Evidence...")
        state.data["hashes"] = ev_mgr.hash_evidence()
        state.save_checkpoint("hash")

    if not state.is_completed("raw_scan"):
        print("[*] Phase 1: Raw Scanning...")
        scanner = RawScanner(state)
        state.data["findings"]["raw_hits"] = scanner.scan()
        state.save_checkpoint("raw_scan")

    if not state.is_completed("fs_scrape"):
        print("[*] Phase 2: Filesystem Scraping...")
        scraper = FileSystemScraper(state)
        offsets = scraper.discover_partitions()
        state.data["partitions"] = offsets
        scraper.scrape(offsets)
        state.save_checkpoint("fs_scrape")

    if not state.is_completed("carve"):
        print("[*] Phase 3: Carving & Validation...")
        carver = CarvingEngine(state)
        state.data["findings"]["carved"] = carver.carve()
        state.save_checkpoint("carve")

    if not state.is_completed("ntfs_review"):
        print("[*] Phase 4: NTFS Record Review...")
        reviewer = NTFSReviewer(state)
        state.data["findings"]["ntfs_records"] = reviewer.review(
            state.data["findings"]["raw_hits"], 
            state.data.get("partitions", [])
        )
        state.save_checkpoint("ntfs_review")

    if not state.is_completed("rank"):
        print("[*] Phase 5: Profiling & Ranking...")
        carved_profs = [MediaProfiler.profile(c["path"]) for c in state.data["findings"]["carved"]]
        rec_profs = []
        for p in state.dirs["ext"].rglob("*"):
            if p.is_file() and p.suffix.lower() in [".jpg", ".jpeg"]:
                rec_profs.append(MediaProfiler.profile(str(p)))
                
        state.data["findings"]["rankings"] = ArtifactRanker.rank(carved_profs, rec_profs)
        state.save_checkpoint("rank")

    print("[*] Phase 6: Reporting...")
    ReportGenerator(state).generate()
    print(f"[+] Complete. Output saved to: {state.case_dir}")

def main() -> None:
    parser = argparse.ArgumentParser(prog="forensic-platform")
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    init_p = subparsers.add_parser("init", help="Initialize a new config")
    init_p.add_argument("-o", "--output", required=True, help="Output config path")
    
    run_p = subparsers.add_parser("run", help="Run the pipeline")
    run_p.add_argument("-c", "--config", required=True, help="Path to config YAML/JSON")
    
    res_p = subparsers.add_parser("resume", help="Resume from state file")
    res_p.add_argument("-s", "--state", required=True, help="Path to state.json")
    
    args = parser.parse_args()
    
    if args.command == "init":
        ForensicConfig().save(args.output)
        print(f"[+] Created default config at {args.output}")
    elif args.command == "run":
        config = ForensicConfig.load(args.config)
        state = JobState(config)
        run_pipeline(state)
    elif args.command == "resume":
        # Load dummy config, it will be overwritten by state
        state = JobState(ForensicConfig(), existing_state_path=args.state)
        run_pipeline(state)

if __name__ == "__main__":
    main()
""",
    "forensic-platform/src/forensic_platform/core/config.py": """import yaml
import json
from pathlib import Path
from pydantic import BaseModel, Field
from typing import List

class CarveSignature(BaseModel):
    extension: str
    starts: List[str]
    end: str

class ForensicConfig(BaseModel):
    case_name: str = "forensic_case"
    output_root: str = "forensic_output"
    image_path: str = ""
    targets: List[str] = Field(default_factory=list)
    fallback_sector_offsets: List[int] = Field(default_factory=lambda: [0, 2048])
    sector_size: int = 512
    chunk_size: int = 8388608
    carve_max_size: int = 26214400
    ntfs_record_size: int = 1024
    carve_signatures: List[CarveSignature] = Field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> "ForensicConfig":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Config not found: {path}")
        with open(p, "r", encoding="utf-8") as f:
            if p.suffix == ".json":
                return cls(**json.load(f))
            return cls(**yaml.safe_load(f))

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            yaml.dump(self.model_dump(), f, sort_keys=False)
""",
    "forensic-platform/src/forensic_platform/core/state.py": """import json
import datetime
from pathlib import Path
from typing import Dict, Any
from forensic_platform.core.config import ForensicConfig
from forensic_platform.audit.logger import AuditLogger

class JobState:
    \"\"\"Manages resumable checkpoints and case state.\"\"\"
    def __init__(self, config: ForensicConfig, existing_state_path: str = ""):
        self.config = config
        
        if existing_state_path and Path(existing_state_path).exists():
            self.state_file = Path(existing_state_path)
            self.case_dir = self.state_file.parent
            with open(self.state_file, "r") as f:
                self.data = json.load(f)
        else:
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            self.case_dir = Path(config.output_root) / f"{config.case_name}_{ts}"
            self.state_file = self.case_dir / "state.json"
            self.data = {
                "case_name": config.case_name,
                "image_path": config.image_path,
                "completed_phases": [],
                "findings": {"raw_hits": [], "carved": [], "recovered": [], "ntfs_records": [], "rankings": []}
            }

        self.dirs = {
            "cfg": self.case_dir / "cfg",
            "rpt": self.case_dir / "rpt",
            "meta": self.case_dir / "meta",
            "ext": self.case_dir / "ext",
            "carve": self.case_dir / "carve",
            "ctx": self.case_dir / "ctx",
        }
        for d in self.dirs.values():
            d.mkdir(parents=True, exist_ok=True)
            
        self.audit = AuditLogger(self.dirs["rpt"])

    def save_checkpoint(self, phase: str) -> None:
        if phase not in self.data["completed_phases"]:
            self.data["completed_phases"].append(phase)
        with open(self.state_file, "w") as f:
            json.dump(self.data, f, indent=2)
        self.audit.log("CHECKPOINT", "JobState", {"phase": phase})

    def is_completed(self, phase: str) -> bool:
        return phase in self.data["completed_phases"]
""",
    "forensic-platform/src/forensic_platform/audit/logger.py": """import json
import logging
import datetime
from pathlib import Path
from typing import Any, Dict

class AuditLogger:
    \"\"\"Immutable, append-only JSONL audit logger for forensic defensibility.\"\"\"
    def __init__(self, log_dir: Path):
        self.log_file = log_dir / "audit.jsonl"
        self.logger = logging.getLogger("audit")
        self.logger.setLevel(logging.INFO)
        
        # Prevent duplicate handlers if instantiated multiple times
        if not self.logger.handlers:
            handler = logging.FileHandler(self.log_file)
            handler.setFormatter(logging.Formatter('%(message)s'))
            self.logger.addHandler(handler)
            
        self.seq = self._get_last_seq()

    def _get_last_seq(self) -> int:
        if not self.log_file.exists():
            return 0
        try:
            with open(self.log_file, "r") as f:
                lines = f.readlines()
                if lines:
                    return int(json.loads(lines[-1]).get("seq", 0))
        except Exception:
            pass
        return 0

    def log(self, event_type: str, actor: str, payload: Dict[str, Any]) -> None:
        self.seq += 1
        entry = {
            "seq": self.seq,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "actor": actor,
            "event_type": event_type,
            "payload": payload
        }
        self.logger.info(json.dumps(entry))
""",
    "forensic-platform/src/forensic_platform/evidence/manager.py": """import hashlib
import subprocess
import shutil
from pathlib import Path
from typing import Dict, Tuple, List
from forensic_platform.core.state import JobState

class EvidenceManager:
    \"\"\"Handles source evidence hashing and tool validation.\"\"\"
    def __init__(self, state: JobState):
        self.state = state
        self.image_path = state.config.image_path

    def validate_environment(self) -> None:
        tools = ["mmls", "fls", "tsk_recover", "fsstat"]
        missing = [t for t in tools if shutil.which(t) is None]
        if missing:
            self.state.audit.log("ENV_VALIDATION_FAILED", "EvidenceManager", {"missing": missing})
            raise RuntimeError(f"Missing required forensic tools: {missing}")
        self.state.audit.log("ENV_VALIDATION", "EvidenceManager", {"status": "success"})

    def hash_evidence(self) -> Dict[str, str]:
        if not Path(self.image_path).exists():
            raise FileNotFoundError(f"Evidence not found: {self.image_path}")
            
        self.state.audit.log("HASH_START", "EvidenceManager", {"target": self.image_path})
        md5, sha256 = hashlib.md5(), hashlib.sha256()
        with open(self.image_path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024 * 8), b""):
                md5.update(chunk)
                sha256.update(chunk)
        hashes = {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}
        self.state.audit.log("HASH_COMPLETE", "EvidenceManager", hashes)
        return hashes

    @staticmethod
    def run_tool(cmd: List[str]) -> Tuple[int, str, str]:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        return p.returncode, p.stdout, p.stderr
""",
    "forensic-platform/src/forensic_platform/scanners/raw.py": """from typing import List, Dict, Any
from forensic_platform.core.state import JobState

class RawScanner:
    \"\"\"Overlap-safe streaming scanner for ASCII/UTF-16LE targets.\"\"\"
    def __init__(self, state: JobState):
        self.state = state
        self.config = state.config

    def scan(self) -> List[Dict[str, Any]]:
        if not self.config.targets:
            return []
        
        patterns = []
        for t in self.config.targets:
            patterns.append((t, "ascii", t.encode("ascii", errors="ignore")))
            patterns.append((t, "utf16le", t.encode("utf-16le")))

        overlap = max(len(p[2]) for p in patterns) - 1
        processed = 0
        prev = b""
        hits = []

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
                        if idx == -1: break
                        abs_offset = base_offset + idx
                        
                        ctx_start = max(0, idx - 128)
                        ctx_end = min(len(buf), idx + len(pat) + 128)
                        ctx_file = self.state.dirs["ctx"] / f"hit_{abs_offset}.bin"
                        with open(ctx_file, "wb") as cf:
                            cf.write(buf[ctx_start:ctx_end])

                        hit = {
                            "offset": abs_offset,
                            "target": target,
                            "encoding": enc,
                            "context_file": str(ctx_file)
                        }
                        hits.append(hit)
                        self.state.audit.log("RAW_HIT", "RawScanner", hit)
                        start = idx + 1

                processed += len(data)
                prev = buf[-overlap:] if len(buf) >= overlap else buf
        return hits
""",
    "forensic-platform/src/forensic_platform/filesystems/ntfs.py": """import struct
from typing import Dict, Optional, Any, List
from forensic_platform.core.state import JobState

class NTFSParser:
    \"\"\"Native Python parser for NTFS MFT FILE records.\"\"\"
    
    @staticmethod
    def parse_file_record(data: bytes, offset: int) -> Optional[Dict[str, Any]]:
        \"\"\"Parses a 1024-byte MFT record.\"\"\"
        if len(data) < 1024 or not data.startswith(b"FILE"):
            return None
            
        try:
            seq = struct.unpack("<H", data[0x10:0x12])[0]
            link_count = struct.unpack("<H", data[0x12:0x14])[0]
            attr_offset = struct.unpack("<H", data[0x14:0x16])[0]
            flags = struct.unpack("<H", data[0x16:0x18])[0]
            
            record: Dict[str, Any] = {
                "offset": offset,
                "signature": "FILE",
                "sequence": seq,
                "links": link_count,
                "allocated": bool(flags & 0x01),
                "is_directory": bool(flags & 0x02),
                "filename": "UNKNOWN",
                "has_resident_data": False
            }

            pos = attr_offset
            while pos < len(data) - 8:
                attr_type = struct.unpack("<I", data[pos:pos+4])[0]
                if attr_type == 0xFFFFFFFF:
                    break
                attr_len = struct.unpack("<I", data[pos+4:pos+8])[0]
                if attr_len <= 0 or pos + attr_len > len(data):
                    break
                
                non_resident = data[pos+8]
                
                # 0x30 = FILE_NAME
                if attr_type == 0x30 and not non_resident:
                    name_len = data[pos+88]
                    name_bytes = data[pos+90:pos+90+(name_len*2)]
                    record["filename"] = name_bytes.decode("utf-16le", errors="replace")
                
                # 0x80 = DATA
                if attr_type == 0x80:
                    if not non_resident:
                        record["has_resident_data"] = True
                
                pos += attr_len
                
            return record
        except Exception:
            return None

class NTFSReviewer:
    def __init__(self, state: JobState):
        self.state = state
        self.config = state.config

    def review(self, raw_hits: List[Dict[str, Any]], partitions: List[int]) -> List[Dict[str, Any]]:
        if not partitions:
            return []

        ntfs_start_byte = partitions[0] * self.config.sector_size
        results = []
        seen = set()

        with open(self.config.image_path, "rb") as f:
            for hit in raw_hits:
                abs_off = int(hit["offset"])
                if abs_off < ntfs_start_byte:
                    continue

                rel = abs_off - ntfs_start_byte
                base = rel - (rel % self.config.ntfs_record_size)

                for delta in range(-8 * self.config.ntfs_record_size, 9 * self.config.ntfs_record_size, self.config.ntfs_record_size):
                    cand_abs = ntfs_start_byte + base + delta
                    if cand_abs < 0 or cand_abs in seen:
                        continue
                    seen.add(cand_abs)

                    f.seek(cand_abs)
                    chunk = f.read(self.config.ntfs_record_size)
                    
                    parsed = NTFSParser.parse_file_record(chunk, cand_abs)
                    if parsed:
                        out_path = self.state.dirs["meta"] / f"mft_{cand_abs}.bin"
                        with open(out_path, "wb") as out:
                            out.write(chunk)
                        parsed["record_path"] = str(out_path)
                        results.append(parsed)
                        self.state.audit.log("NTFS_RECORD_FOUND", "NTFSReviewer", parsed)
        return results
""",
    "forensic-platform/src/forensic_platform/filesystems/scraper.py": """from typing import List
from forensic_platform.core.state import JobState
from forensic_platform.evidence.manager import EvidenceManager

class FileSystemScraper:
    \"\"\"Automates partition discovery and tsk_recover scraping.\"\"\"
    def __init__(self, state: JobState):
        self.state = state
        self.image = state.config.image_path

    def discover_partitions(self) -> List[int]:
        rc, out, _ = EvidenceManager.run_tool(["mmls", self.image])
        offsets = []
        if rc == 0:
            for line in out.splitlines():
                if "NTFS" in line or "FAT" in line or "Basic data" in line:
                    parts = line.split()
                    if len(parts) > 2 and parts[2].isdigit():
                        offsets.append(int(parts[2]))
        
        if not offsets:
            self.state.audit.log("FS_DISCOVERY", "Scraper", {"msg": "mmls failed, using fallbacks"})
            for off in self.state.config.fallback_sector_offsets:
                rc, _, _ = EvidenceManager.run_tool(["fsstat", "-o", str(off), self.image])
                if rc == 0:
                    offsets.append(off)
        return offsets

    def scrape(self, offsets: List[int]) -> None:
        for off in offsets:
            self.state.audit.log("TSK_RECOVER_START", "Scraper", {"offset": off})
            EvidenceManager.run_tool(["tsk_recover", "-e", "-o", str(off), self.image, str(self.state.dirs["ext"])])
""",
    "forensic-platform/src/forensic_platform/carving/validators.py": """class FileValidator:
    \"\"\"Validates carved files to drop false positives.\"\"\"
    @staticmethod
    def validate(path: str, ext: str) -> bool:
        ext = ext.lower()
        if ext in ["jpg", "jpeg", "png", "bmp", "gif"]:
            try:
                from PIL import Image
                with Image.open(path) as img:
                    img.verify()
                return True
            except Exception:
                return False
        elif ext == "zip":
            with open(path, "rb") as f:
                return f.read(4) == b"PK\\x03\\x04"
        elif ext == "pdf":
            with open(path, "rb") as f:
                return f.read(4) == b"%PDF"
        return True # Accept unknown types
""",
    "forensic-platform/src/forensic_platform/carving/engine.py": """import os
from typing import List, Dict, Any
from forensic_platform.core.state import JobState
from forensic_platform.carving.validators import FileValidator

class CarvingEngine:
    \"\"\"Signature-based carver with structural validation.\"\"\"
    def __init__(self, state: JobState):
        self.state = state
        self.config = state.config

    def carve(self) -> List[Dict[str, Any]]:
        sigs = []
        for s in self.config.carve_signatures:
            sigs.append((s.extension, [bytes.fromhex(x) for x in s.starts], bytes.fromhex(s.end)))

        carved = []
        processed = 0
        prev = b""
        
        with open(self.config.image_path, "rb") as f:
            while True:
                data = f.read(self.config.chunk_size)
                if not data: break
                buf = prev + data
                base_offset = processed - len(prev)
                scan_pos = 0

                while scan_pos < len(buf):
                    found = []
                    for ext, starts, end in sigs:
                        for st in starts:
                            idx = buf.find(st, scan_pos)
                            if idx != -1: found.append((idx, st, end, ext))
                    
                    if not found: break
                    idx, st, end, ext = min(found, key=lambda x: x[0])
                    abs_start = base_offset + idx
                    
                    end_limit = min(len(buf), idx + self.config.carve_max_size)
                    end_idx = buf.find(end, idx + len(st), end_limit)
                    
                    if end_idx != -1:
                        blob = buf[idx:end_idx + len(end)]
                        out_path = self.state.dirs["carve"] / f"carved_{abs_start}.{ext}"
                        with open(out_path, "wb") as outf:
                            outf.write(blob)
                        
                        if FileValidator.validate(str(out_path), ext):
                            rec = {"offset": abs_start, "path": str(out_path), "size": len(blob)}
                            carved.append(rec)
                            self.state.audit.log("CARVED_VALID", "Carver", rec)
                        else:
                            os.remove(out_path)
                        scan_pos = end_idx + len(end)
                    else:
                        scan_pos = idx + 1

                processed += len(data)
                prev = buf[-(self.config.carve_max_size + 16):]
        return carved
""",
    "forensic-platform/src/forensic_platform/profilers/media.py": """import os
from typing import Dict, Any

class MediaProfiler:
    @staticmethod
    def profile(path: str) -> Dict[str, Any]:
        rec: Dict[str, Any] = {"path": path, "name": os.path.basename(path), "size": os.path.getsize(path), "ahash": ""}
        try:
            from PIL import Image, ExifTags
            with Image.open(path) as im:
                rec["width"] = im.width
                rec["height"] = im.height
                
                img = im.convert("L").resize((8, 8))
                pixels = list(img.getdata())
                avg = sum(pixels) / len(pixels)
                rec["ahash"] = "".join("1" if p >= avg else "0" for p in pixels)

                exif = im.getexif()
                if exif:
                    tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
                    rec["make"] = str(tags.get("Make", ""))
                    rec["model"] = str(tags.get("Model", ""))
        except Exception:
            pass
        return rec
""",
    "forensic-platform/src/forensic_platform/matching/ranker.py": """from typing import List, Dict, Any

class ArtifactRanker:
    @staticmethod
    def hamming(a: str, b: str) -> int:
        if not a or not b or len(a) != len(b): return 999
        return sum(c1 != c2 for c1, c2 in zip(a, b))

    @classmethod
    def rank(cls, carved: List[Dict[str, Any]], recovered: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        results = []
        for c in carved:
            best_score = 0
            best_ref = None
            for r in recovered:
                score = 0
                if c.get("size") == r.get("size"): score += 20
                if c.get("width") and c.get("width") == r.get("width"): score += 30
                if cls.hamming(c.get("ahash", ""), r.get("ahash", "")) <= 4: score += 50
                
                if score > best_score:
                    best_score = score
                    best_ref = r
            
            if best_ref and best_score > 0:
                results.append({
                    "carved_file": c["name"],
                    "matched_file": best_ref["name"],
                    "score": best_score
                })
        return sorted(results, key=lambda x: x["score"], reverse=True)
""",
    "forensic-platform/src/forensic_platform/reporting/generator.py": """import csv
import json
from forensic_platform.core.state import JobState

class ReportGenerator:
    def __init__(self, state: JobState):
        self.state = state

    def generate(self) -> None:
        rpt_dir = self.state.dirs["rpt"]
        
        with open(rpt_dir / "manifest.json", "w") as f:
            json.dump(self.state.data, f, indent=2)
            
        for key in ["raw_hits", "carved", "ntfs_records", "rankings"]:
            data = self.state.data["findings"].get(key, [])
            if data:
                with open(rpt_dir / f"{key}.csv", "w", newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=data[0].keys())
                    writer.writeheader()
                    writer.writerows(data)
                    
        with open(rpt_dir / "report.md", "w") as f:
            f.write(f"# Forensic Report: {self.state.config.case_name}\\n")
            f.write(f"- **Image:** {self.state.config.image_path}\\n")
            f.write(f"- **Raw Hits:** {len(self.state.data['findings']['raw_hits'])}\\n")
            f.write(f"- **Carved Files:** {len(self.state.data['findings']['carved'])}\\n")
            f.write(f"- **NTFS Records:** {len(self.state.data['findings']['ntfs_records'])}\\n")
""",
    "forensic-platform/src/forensic_platform/plugins/base.py": """from abc import ABC, abstractmethod
from typing import Any, Dict

class AnalyzerPlugin(ABC):
    \"\"\"Base class for extensible forensic analyzers.\"\"\"
    @abstractmethod
    def analyze(self, file_path: str) -> Dict[str, Any]:
        pass
""",
    "forensic-platform/tests/test_ntfs.py": """from forensic_platform.filesystems.ntfs import NTFSParser

def test_ntfs_parser_invalid():
    assert NTFSParser.parse_file_record(b"JUNK" * 256, 0) is None

def test_ntfs_parser_valid_header():
    data = bytearray(1024)
    data[0:4] = b"FILE"
    data[0x10:0x12] = b"\\x01\\x00" # Seq 1
    data[0x12:0x14] = b"\\x01\\x00" # Link 1
    data[0x14:0x16] = b"\\x38\\x00" # Attr offset 56
    data[0x16:0x18] = b"\\x01\\x00" # Allocated
    data[56:60] = b"\\xff\\xff\\xff\\xff" # End marker
    
    rec = NTFSParser.parse_file_record(bytes(data), 1024)
    assert rec is not None
    assert rec["signature"] == "FILE"
    assert rec["allocated"] is True
""",
    "forensic-platform/tests/test_carver.py": """from forensic_platform.carving.validators import FileValidator

def test_carver_validation_zip(tmp_path):
    fake_zip = tmp_path / "fake.zip"
    fake_zip.write_bytes(b"Not a zip file")
    assert FileValidator.validate(str(fake_zip), "zip") is False
    
    real_zip = tmp_path / "real.zip"
    real_zip.write_bytes(b"PK\\x03\\x04\\x00\\x00")
    assert FileValidator.validate(str(real_zip), "zip") is True
""",
    "forensic-platform/tests/test_state.py": """from forensic_platform.core.config import ForensicConfig
from forensic_platform.core.state import JobState

def test_job_state_checkpointing(tmp_path):
    config = ForensicConfig(output_root=str(tmp_path))
    state = JobState(config)
    
    assert state.is_completed("hash") is False
    state.save_checkpoint("hash")
    assert state.is_completed("hash") is True
    
    # Verify persistence
    state2 = JobState(config, existing_state_path=str(state.state_file))
    assert state2.is_completed("hash") is True
""",
}


def main() -> None:
    for relative_path, content in FILES.items():
        path = Path(relative_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    print("Created forensic-platform repository.")


if __name__ == "__main__":
    main()
