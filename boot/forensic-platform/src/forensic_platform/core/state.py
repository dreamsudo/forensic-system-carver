import json
import datetime
from pathlib import Path
from typing import Dict, Any
from forensic_platform.core.config import ForensicConfig
from forensic_platform.audit.logger import AuditLogger

class JobState:
    """Manages resumable checkpoints and case state."""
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
