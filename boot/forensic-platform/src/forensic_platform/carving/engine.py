import os
from typing import List, Dict, Any
from forensic_platform.core.state import JobState
from forensic_platform.carving.validators import FileValidator

class CarvingEngine:
    """Signature-based carver with structural validation."""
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
