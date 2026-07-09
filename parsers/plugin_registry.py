"""
Plugin registry — the ONLY place that needs editing when adding a new scanner.
To add Nessus/Qualys/Nikto later: write a plugin implementing BaseParser,
import it here, and append an instance to PARSER_PLUGINS.
"""
from parsers.plugins.nmap_plugin import NmapPlugin
from parsers.plugins.zap_plugin import ZapPlugin
from parsers.plugins.burp_plugin import BurpPlugin
from parsers.plugins.other_plugin import OtherPlugin

PARSER_PLUGINS = [
    NmapPlugin(),
    ZapPlugin(),
    BurpPlugin(),
    OtherPlugin(),  # must stay last — it's the catch-all fallback
]

TOOL_TO_PLUGIN = {p.tool_name: p for p in PARSER_PLUGINS}


def get_plugin_by_tool(tool_name):
    return TOOL_TO_PLUGIN.get(tool_name, TOOL_TO_PLUGIN["other"])


def detect_plugin(file_path):
    """Auto-detects which plugin should handle a file, in registry order."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(4096)
    except Exception:
        head = ""
    for plugin in PARSER_PLUGINS:
        if plugin.tool_name != "other" and plugin.can_parse(file_path, head):
            return plugin
    return TOOL_TO_PLUGIN["other"]