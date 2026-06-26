from typing import List
from forensic_platform.core.state import JobState
from forensic_platform.evidence.manager import EvidenceManager

class FileSystemScraper:
    """Automates partition discovery and tsk_recover scraping."""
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
