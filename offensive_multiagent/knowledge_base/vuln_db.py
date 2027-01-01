"""Small static vulnerability knowledge base used for offline triage hints.

The entries are well-known, publicly documented vulnerabilities included as
*indicators only*. They are not a substitute for authoritative scanning or
version verification; live exploitation requires authorization and scope.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

_CVE_DATABASE: list[dict[str, Any]] = [
    {
        "cve_id": "CVE-2021-41773",
        "service": "apache",
        "aliases": ["httpd", "apache httpd", "apache http server", "apache2"],
        "affected_versions": ["2.4.49"],
        "cvss": 9.8,
        "severity": "critical",
        "description": "Apache HTTP Server path traversal and potential remote code execution.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2021-42013",
        "service": "apache",
        "aliases": ["httpd", "apache httpd", "apache http server", "apache2"],
        "affected_versions": ["2.4.50"],
        "cvss": 9.8,
        "severity": "critical",
        "description": "Incomplete fix for CVE-2021-41773 allows path traversal/RCE.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2021-44228",
        "service": "log4j",
        "aliases": ["log4j2", "log4shell", "log4j-core"],
        "affected_versions": ["2.0", "2.14.1", "2.14.0", "2.15.0"],
        "cvss": 10.0,
        "severity": "critical",
        "description": "Log4Shell JNDI lookup remote code execution.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2011-2523",
        "service": "vsftpd",
        "aliases": ["ftp"],
        "affected_versions": ["2.3.4"],
        "cvss": 10.0,
        "severity": "critical",
        "description": "vsftpd 2.3.4 backdoor command execution.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2017-7269",
        "service": "iis",
        "aliases": ["microsoft iis", "microsoft-iis", "internet information services"],
        "affected_versions": ["6.0"],
        "cvss": 9.3,
        "severity": "critical",
        "description": "Microsoft IIS WebDAV buffer overflow remote code execution.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2014-6271",
        "service": "bash",
        "aliases": ["shellshock", "gnu bash"],
        "affected_versions": ["4.3", "4.2", "4.1"],
        "cvss": 9.8,
        "severity": "critical",
        "description": "Shellshock: environment variable function parsing command injection.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2017-0144",
        "service": "smb",
        "aliases": ["samba", "windows smb", "ms17-010"],
        "affected_versions": ["*"],
        "cvss": 8.1,
        "severity": "high",
        "description": "EternalBlue SMBv1 remote code execution (patched systems unaffected).",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2020-1472",
        "service": "netlogon",
        "aliases": ["zerologon", "windows_ad", "active_directory"],
        "affected_versions": ["*"],
        "cvss": 10.0,
        "severity": "critical",
        "description": "Zerologon Netlogon elevation of privilege to domain admin.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2018-15473",
        "service": "openssh",
        "aliases": ["ssh"],
        "affected_versions": ["7.2", "7.3", "7.4", "7.5", "7.6", "7.7"],
        "cvss": 5.3,
        "severity": "medium",
        "description": "OpenSSH user enumeration via malformed authentication requests.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2022-22965",
        "service": "spring",
        "aliases": ["spring-framework", "spring4shell", "spring mvc"],
        "affected_versions": ["5.3.17", "5.2.19"],
        "cvss": 9.8,
        "severity": "critical",
        "description": "Spring4Shell data binding remote code execution.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2017-5638",
        "service": "struts",
        "aliases": ["apache struts", "struts2"],
        "affected_versions": ["2.3.31", "2.5.10"],
        "cvss": 10.0,
        "severity": "critical",
        "description": "Apache Struts Jakarta Multipart parser RCE.",
        "exploit_available": True,
    },
    {
        "cve_id": "CVE-2019-0708",
        "service": "rdp",
        "aliases": ["remote desktop", "bluekeep"],
        "affected_versions": ["*"],
        "cvss": 9.8,
        "severity": "critical",
        "description": "BlueKeep pre-authentication use-after-free in Remote Desktop Services.",
        "exploit_available": True,
    },
]

_PUBLIC_KEYS = (
    "cve_id",
    "service",
    "affected_versions",
    "cvss",
    "severity",
    "description",
    "exploit_available",
)


def _normalize_service(service: Any) -> str:
    return str(service or "").strip().lower()


def _normalize_version(version: Any) -> str:
    text = str(version or "").strip().lower()
    if text.startswith("v") and text[1:2].isdigit():
        text = text[1:]
    return text


def _version_matches(version: str, affected: str) -> bool:
    affected_norm = _normalize_version(affected)
    if not version:
        return True
    if affected_norm in ("*", "any", ""):
        return True
    if version == affected_norm:
        return True
    # Prefix with a boundary, e.g. "2.4.49-r1" matches "2.4.49" but "2.4.4"
    # must not match "2.4.49".
    return version.startswith(affected_norm) and (
        len(version) == len(affected_norm) or version[len(affected_norm)] in "-_.+ "
    )


def _entry_service_keys(entry: dict[str, Any]) -> set[str]:
    keys = {_normalize_service(entry.get("service"))}
    keys.update(_normalize_service(alias) for alias in entry.get("aliases", []))
    keys.discard("")
    return keys


def _public(entry: dict[str, Any]) -> dict[str, Any]:
    return {key: deepcopy(entry[key]) for key in _PUBLIC_KEYS if key in entry}


def lookup_cves(service: Any, version: Any = None) -> list[dict[str, Any]]:
    """Look up static CVE hints matching a service name/alias and optional version.

    Args:
        service: Service or product name (e.g. "apache", "nginx", "openssh").
        version: Optional version string (e.g. "2.4.49").

    Returns:
        List of matching CVE dicts (copies); empty when nothing matches.
    """
    service_key = _normalize_service(service)
    if not service_key:
        return []
    version_key = _normalize_version(version)
    matches: list[dict[str, Any]] = []
    for entry in _CVE_DATABASE:
        if service_key not in _entry_service_keys(entry):
            continue
        if version_key and not any(
            _version_matches(version_key, affected)
            for affected in entry.get("affected_versions", [])
        ):
            continue
        matches.append(_public(entry))
    return matches


def list_cves() -> list[dict[str, Any]]:
    """Return copies of every entry in the static CVE knowledge base."""
    return [_public(entry) for entry in _CVE_DATABASE]
