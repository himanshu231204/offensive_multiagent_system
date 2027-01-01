"""Target profiling helpers derived from the shared engagement asset map."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    88: "kerberos",
    110: "pop3",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    636: "ldaps",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5985: "winrm",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}


def infer_service(port: Any) -> str:
    """Map a TCP port to a service name, or ``"unknown"`` if not recognized."""
    try:
        number = int(port)
    except (TypeError, ValueError):
        return "unknown"
    return PORT_SERVICES.get(number, "unknown")


def _clamp(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return max(0.0, min(1.0, number))


def _normalize_assets(assets: Any) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if isinstance(assets, Mapping):
        for key, value in assets.items():
            asset_id = str(key).strip()
            if asset_id:
                result[asset_id] = dict(value) if isinstance(value, Mapping) else {}
    elif isinstance(assets, (list, tuple, set)):
        for item in assets:
            if isinstance(item, Mapping):
                asset_id = str(item.get("id") or item.get("name") or "").strip()
                if asset_id:
                    result[asset_id] = dict(item)
    return result


def _asset_services(asset: Mapping[str, Any]) -> set[str]:
    services: set[str] = set()
    raw_service = asset.get("service")
    if isinstance(raw_service, str) and raw_service.strip():
        services.add(raw_service.strip().lower())
    elif isinstance(raw_service, (list, tuple, set)):
        services.update(str(s).strip().lower() for s in raw_service if str(s).strip())

    raw_services = asset.get("services")
    if isinstance(raw_services, (list, tuple, set)):
        services.update(str(s).strip().lower() for s in raw_services if str(s).strip())

    raw_ports = asset.get("ports")
    if raw_ports is None and asset.get("port") is not None:
        raw_ports = [asset.get("port")]
    if isinstance(raw_ports, (list, tuple, set)):
        for port in raw_ports:
            service = infer_service(port)
            if service != "unknown":
                services.add(service)
    return services


def profile_targets(assets: Any) -> dict[str, Any]:
    """Summarize discovered assets into a target profile."""
    asset_map = _normalize_assets(assets)
    services: set[str] = set()
    technologies: set[str] = set()
    crown_jewels: list[str] = []
    os_guesses: set[str] = set()
    ports: set[int] = set()

    for asset_id, asset in asset_map.items():
        services.update(_asset_services(asset))
        for tech in asset.get("technologies") or []:
            text = str(tech).strip().lower()
            if text:
                technologies.add(text)
        raw_tech = asset.get("tech")
        if isinstance(raw_tech, str) and raw_tech.strip():
            technologies.add(raw_tech.strip().lower())
        if asset.get("crown_jewel") or asset.get("is_crown_jewel"):
            crown_jewels.append(asset_id)
        os_name = asset.get("os")
        if isinstance(os_name, str) and os_name.strip():
            os_guesses.add(os_name.strip().lower())

        raw_ports = asset.get("ports")
        if raw_ports is None and asset.get("port") is not None:
            raw_ports = [asset.get("port")]
        if isinstance(raw_ports, (list, tuple, set)):
            for port in raw_ports:
                try:
                    number = int(port)
                except (TypeError, ValueError):
                    continue
                if 0 < number < 65536:
                    ports.add(number)

    technologies.update(services)
    attack_surface = _clamp(
        0.10 * len(asset_map)
        + 0.08 * len(services)
        + 0.20 * len(crown_jewels)
        + 0.02 * len(ports)
    )
    return {
        "asset_count": len(asset_map),
        "services": sorted(services),
        "technologies": sorted(technologies),
        "crown_jewels": sorted(crown_jewels),
        "os_guesses": sorted(os_guesses),
        "ports": sorted(ports),
        "attack_surface_score": round(attack_surface, 4),
    }
