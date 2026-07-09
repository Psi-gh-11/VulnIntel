from parsers.base_parser import BaseParser
from parsers.zap_parser import parse_zap

class ZapPlugin(BaseParser):
    tool_name = "zap"

    def can_parse(self, file_path, file_head=""):
        return "owaspzapreport" in file_head.lower() or '"alerts"' in file_head

    def parse(self, file_path):
        return parse_zap(file_path)