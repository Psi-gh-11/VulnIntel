"""
Smart Normalization Engine — standardizes vendor/product/service/OS names
and protocol terms into canonical forms BEFORE storage, so downstream
correlation/asset/root-cause features can group things correctly.
"""
import re

CANONICAL_PRODUCTS = {
    "apache": ["apache", "apache httpd", "apache http server", "apache2", "httpd"],
    "nginx": ["nginx"],
    "openssh": ["openssh", "ssh"],
    "iis": ["iis", "microsoft-iis", "internet information services"],
    "mysql": ["mysql", "mysql community server"],
    "mariadb": ["mariadb"],
    "postgresql": ["postgresql", "postgres"],
    "redis": ["redis"],
    "samba": ["samba", "smbd", "samba smbd"],
    "tomcat": ["tomcat", "apache tomcat"],
    "wordpress": ["wordpress", "wp"],
    "openssl": ["openssl"],
}

CANONICAL_OS = {
    "linux": ["linux", "ubuntu", "debian", "centos", "rhel", "red hat", "fedora"],
    "windows": ["windows", "win32", "win64", "microsoft windows"],
    "bsd": ["freebsd", "openbsd", "netbsd", "bsd"],
}

CANONICAL_PROTOCOLS = {
    "http": ["http"], "https": ["https", "ssl", "tls"],
    "ssh": ["ssh"], "smb": ["smb", "cifs", "microsoft-ds"],
    "sql": ["mysql", "postgresql", "mssql", "database"],
}


def _match_canonical(value, mapping):
    if not value:
        return None
    v = value.strip().lower()
    for canonical, aliases in mapping.items():
        if any(alias in v for alias in aliases):
            return canonical
    return None


def normalize_product_name(raw_name):
    canonical = _match_canonical(raw_name, CANONICAL_PRODUCTS)
    return canonical or (raw_name.strip().lower() if raw_name else "unknown")


def normalize_os_name(raw_os):
    canonical = _match_canonical(raw_os, CANONICAL_OS)
    return canonical or (raw_os.strip().lower() if raw_os else "unknown")


def normalize_protocol(raw_protocol):
    canonical = _match_canonical(raw_protocol, CANONICAL_PROTOCOLS)
    return canonical or (raw_protocol.strip().lower() if raw_protocol else "unknown")


def normalize_version(raw_version):
    """Strips noise from version strings: 'Apache/2.4.49 (Ubuntu)' → '2.4.49'"""
    if not raw_version:
        return ""
    match = re.search(r"(\d+\.\d+(\.\d+)?(\.\d+)?)", str(raw_version))
    return match.group(1) if match else str(raw_version).strip()


def build_canonical_service(service_string):
    """Takes a messy 'http Apache httpd 2.4.49' string and splits into structured fields."""
    if not service_string:
        return {"product": "unknown", "version": "", "raw": ""}
    version = normalize_version(service_string)
    product = normalize_product_name(service_string)
    return {"product": product, "version": version, "raw": service_string.strip()}


def normalize_finding(finding):
    """Applied to every finding dict right after parsing, before DB insert."""
    finding = dict(finding)
    canonical = build_canonical_service(finding.get("service", ""))
    finding["canonical_product"] = canonical["product"]
    finding["canonical_version"] = canonical["version"]
    finding["canonical_protocol"] = normalize_protocol(finding.get("protocol", ""))
    return finding