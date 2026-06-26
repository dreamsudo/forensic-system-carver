import struct
from typing import Dict, Optional, Any, List
from forensic_platform.core.state import JobState

class NTFSParser:
    """Native Python parser for NTFS MFT FILE records."""
    
    @staticmethod
    def parse_file_record(data: bytes, offset: int) -> Optional[Dict[str, Any]]:
        """Parses a 1024-byte MFT record."""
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
