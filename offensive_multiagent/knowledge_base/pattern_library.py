"""Attack-pattern library and matching against target profiles."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from offensive_multiagent.knowledge_base.target_profiler import profile_targets

WEB_SERVICES = {
    "http",
    "https",
    "http-alt",
    "https-alt",
    "web",
    "nginx",
    "apache",
    "iis",
    "tomcat",
}
DATABASE_SERVICES = {
    "postgres",
    "postgresql",
    "mysql",
    "mssql",
    "oracle",
    "database",
    "mongodb",
    "redis",
    "elasticsearch",
    "sql",
}
AD_SERVICES = {
    "smb",
    "ldap",
    "kerberos",
    "winrm",
    "netlogon",
    "msrpc",
    "active_directory",
    "domain_controller",
}
REMOTE_ACCESS_SERVICES = {"ssh", "rdp", "telnet", "vnc", "ftp", "winrm"}

PATTERNS: list[dict[str, Any]] = [
    {
        "name": "web_to_database",
        "description": "A web-facing service can potentially pivot into a backend database.",
        "service_groups": [WEB_SERVICES, DATABASE_SERVICES],
        "tools": [
            "test_sql_injection",
            "check_vulnerabilities",
            "find_shortest_path_to_crown_jewel",
            "map_lateral_movement",
        ],
        "base_confidence": 0.65,
    },
    {
        "name": "ad_credential_reuse",
        "description": "Active Directory services may allow credential reuse and privilege escalation.",
        "service_groups": [AD_SERVICES, AD_SERVICES],
        "tools": [
            "enum_users",
            "enum_shares",
            "enum_group_policies",
            "test_password_reuse",
            "check_privilege_escalation",
            "map_lateral_movement",
        ],
        "base_confidence": 0.60,
        "min_group_hits": 2,
    },
    {
        "name": "exposed_remote_access",
        "description": "Remote-access services are exposed and could be targeted with credential testing.",
        "service_groups": [REMOTE_ACCESS_SERVICES],
        "tools": ["brute_force_login", "check_privilege_escalation"],
        "base_confidence": 0.55,
    },
    {
        "name": "outdated_web_stack",
        "description": "A web stack is present; check discovered versions for known CVEs.",
        "service_groups": [WEB_SERVICES],
        "tools": [
            "fingerprint_cms",
            "check_vulnerabilities",
            "crawl_website",
            "discover_endpoints",
        ],
        "base_confidence": 0.50,
    },
]


def match_patterns(profile_or_assets: Any) -> list[dict[str, Any]]:
    """Match attack patterns against a profile dict or raw asset collection.

    Args:
        profile_or_assets: Output of ``profile_targets`` (must contain
            ``services``) or any asset collection accepted by ``profile_targets``.

    Returns:
        Matched patterns with confidence and matched services, sorted by
        descending confidence.
    """
    if isinstance(profile_or_assets, Mapping) and "services" in profile_or_assets:
        services = {
            str(s).strip().lower()
            for s in (profile_or_assets.get("services") or [])
            if str(s).strip()
        }
        crown_jewels = profile_or_assets.get("crown_jewels") or []
    else:
        profile = profile_targets(profile_or_assets)
        services = set(profile["services"])
        crown_jewels = profile["crown_jewels"]

    if not services:
        return []

    matches: list[dict[str, Any]] = []
    for pattern in PATTERNS:
        groups = pattern["service_groups"]
        min_hits = int(pattern.get("min_group_hits", len(groups)))
        matched_services: set[str] = set()
        group_hits = 0
        for group in groups:
            overlap = services & group
            if overlap:
                group_hits += 1
                matched_services.update(overlap)
        if group_hits < min_hits:
            continue
        confidence = float(pattern["base_confidence"]) + 0.05 * min(
            len(crown_jewels), 2
        )
        matches.append(
            {
                "name": pattern["name"],
                "description": pattern["description"],
                "tools": list(pattern["tools"]),
                "confidence": round(min(0.95, confidence), 4),
                "matched_services": sorted(matched_services),
            }
        )
    matches.sort(key=lambda m: (-m["confidence"], m["name"]))
    return matches
