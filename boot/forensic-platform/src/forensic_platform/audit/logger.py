import json
import logging
import datetime
from pathlib import Path
from typing import Any, Dict

class AuditLogger:
    """Immutable, append-only JSONL audit logger for forensic defensibility."""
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
