from parsers.base_parser import BaseParser
from parsers.nmap_parser import parse_nmap

class NmapPlugin(BaseParser):
    tool_name = "nmap"

    def can_parse(self, file_path, file_head=""):
        return "<nmaprun" in file_head.lower() or file_path.lower().endswith(".xml") and "nmap" in file_head.lower()

    def parse(self, file_path):
        return parse_nmap(file_path)