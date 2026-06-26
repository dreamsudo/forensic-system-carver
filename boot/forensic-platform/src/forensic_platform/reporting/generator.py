import csv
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
            f.write(f"# Forensic Report: {self.state.config.case_name}\n")
            f.write(f"- **Image:** {self.state.config.image_path}\n")
            f.write(f"- **Raw Hits:** {len(self.state.data['findings']['raw_hits'])}\n")
            f.write(f"- **Carved Files:** {len(self.state.data['findings']['carved'])}\n")
            f.write(f"- **NTFS Records:** {len(self.state.data['findings']['ntfs_records'])}\n")
