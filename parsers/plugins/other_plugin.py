from parsers.base_parser import BaseParser
from parsers.other_parser import parse_tool_output

class OtherPlugin(BaseParser):
    tool_name = "other"

    def can_parse(self, file_path, file_head=""):
        return True  # fallback plugin, always last in registry

    def parse(self, file_path):
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
        return parse_tool_output(self.tool_name, raw)