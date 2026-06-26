from abc import ABC, abstractmethod
from typing import Any, Dict

class AnalyzerPlugin(ABC):
    """Base class for extensible forensic analyzers."""
    @abstractmethod
    def analyze(self, file_path: str) -> Dict[str, Any]:
        pass
