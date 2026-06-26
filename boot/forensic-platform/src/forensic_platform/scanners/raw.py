from typing import List, Dict, Any
from forensic_platform.core.state import JobState

class RawScanner:
    """Overlap-safe streaming scanner for ASCII/UTF-16LE targets."""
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
