"""
Common interface every scanner parser plugin must implement.
"""
from abc import ABC, abstractmethod

class BaseParser(ABC):
    tool_name = "unknown"

    @abstractmethod
    def can_parse(self, file_path, file_head=""):
        """Return True if this plugin can handle the given file."""
        raise NotImplementedError

    @abstractmethod
    def parse(self, file_path):
        """Return a list of raw finding dicts (pre-normalization)."""
        raise NotImplementedError