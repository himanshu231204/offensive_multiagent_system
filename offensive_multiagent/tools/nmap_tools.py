"""Nmap-focused tool wrappers re-exported for convenient agent imports."""

from offensive_multiagent.tools.recon_tools import (
    detect_services,
    os_fingerprint,
    parse_nmap_ports,
    scan_ports,
)

__all__ = ["detect_services", "os_fingerprint", "parse_nmap_ports", "scan_ports"]
