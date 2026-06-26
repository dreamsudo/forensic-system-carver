import yaml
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
