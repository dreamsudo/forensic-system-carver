import hashlib
import subprocess
import shutil
from pathlib import Path
from typing import Dict, Tuple, List
from forensic_platform.core.state import JobState

class EvidenceManager:
    """Handles source evidence hashing and tool validation."""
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
