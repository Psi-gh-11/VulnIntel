from parsers.base_parser import BaseParser
from parsers.burp_parser import parse_burp

class BurpPlugin(BaseParser):
    tool_name = "burp"

    def can_parse(self, file_path, file_head=""):
        return "<issues" in file_head.lower() or '"issues"' in file_head

    def parse(self, file_path):
        return parse_burp(file_path)