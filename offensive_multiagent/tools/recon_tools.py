"""Guarded reconnaissance tool wrappers (nmap, subfinder).

Every function returns a JSON-safe dict with a ``status`` field. By default
(dry-run) commands are only planned; they never spawn a process. Live execution
requires the active engagement policy to be authorized, live-enabled, and the
target to be in scope.
"""

from __future__ import annotations

import re
from typing import Any

from offensive_multiagent.tools.safety import run_command

_PORT_TOKEN = re.compile(r"^\d{1,5}(-\d{1,5})?$")
_NMAP_LINE = re.compile(r"^(\d{1,5})/(tcp|udp)\s+(\S+)\s+(\S+)?", re.IGNORECASE)


def _error(tool_name: str, target: str, reason: str) -> dict[str, Any]:
    return {"status": "error", "tool": tool_name, "target": target, "reason": reason}


def validate_ports(ports: str) -> str:
    """Return an error message for an invalid nmap port spec, else ``""``."""
    text = str(ports or "").strip()
    if not text:
        return "Port specification is empty"
    for part in text.split(","):
        token = part.strip()
        if not token or not _PORT_TOKEN.match(token):
            return f"Invalid port specification: '{ports}'"
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            start, end = int(start_text), int(end_text)
            if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
                return f"Invalid port range: '{token}'"
        else:
            value = int(token)
            if not 1 <= value <= 65535:
                return f"Port out of range (1-65535): '{token}'"
    return ""


def parse_nmap_ports(output: str) -> list[dict[str, Any]]:
    """Parse nmap grep-able style lines into ``{port, protocol, state, service}``."""
    parsed: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for line in str(output or "").splitlines():
        match = _NMAP_LINE.match(line.strip())
        if not match:
            continue
        port = int(match.group(1))
        protocol = match.group(2).lower()
        if (port, protocol) in seen:
            continue
        seen.add((port, protocol))
        parsed.append(
            {
                "port": port,
                "protocol": protocol,
                "state": match.group(3).lower(),
                "service": (match.group(4) or "unknown").lower(),
            }
        )
    return parsed


def scan_ports(
    target: str,
    ports: str = "",
    scan_type: str = "quick",
    timeout: int = 120,
) -> dict[str, Any]:
    """Plan or run a TCP port scan with nmap against an in-scope target.

    Args:
        target: Hostname or IP address inside the engagement scope.
        ports: Optional nmap port spec such as "22,80" or "1-1024".
        scan_type: One of "quick" (top 100 ports), "full" (all ports), or
            "service" (service/version detection on top ports).
        timeout: Command timeout in seconds.

    Returns:
        Dict with status ("dry_run", "blocked", "unavailable", "success",
        "failed", "timeout", "error") and planned_command / parsed ports.
    """
    scan = str(scan_type or "quick").strip().lower()
    if scan not in ("quick", "full", "service"):
        return _error("scan_ports", target, f"Unknown scan_type: '{scan_type}'")

    port_text = str(ports or "").strip()
    if port_text:
        port_error = validate_ports(port_text)
        if port_error:
            return _error("scan_ports", target, port_error)

    command = ["nmap"]
    if scan == "quick":
        command += ["-T4", "--top-ports", "100"]
    elif scan == "service":
        command += ["-sV", "-T4", "--top-ports", "100"]
    else:
        command += ["-p-", "-T4"]
    if port_text and scan != "full":
        command += ["-p", port_text]
    command.append(str(target))

    result = run_command(
        command, tool_name="scan_ports", target=str(target), timeout=int(timeout)
    )
    result.setdefault("ports", [])
    if result.get("status") == "success":
        result["ports"] = parse_nmap_ports(str(result.get("output", "")))
    return result


def detect_services(target: str, port: int, timeout: int = 120) -> dict[str, Any]:
    """Plan or run nmap service/version detection on one TCP port.

    Args:
        target: Hostname or IP address inside the engagement scope.
        port: TCP port number (1-65535).
        timeout: Command timeout in seconds.
    """
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        return _error("detect_services", target, f"Invalid port: '{port}'")
    if not 1 <= port_number <= 65535:
        return _error(
            "detect_services", target, f"Port out of range (1-65535): '{port}'"
        )
    command = ["nmap", "-sV", "-p", str(port_number), str(target)]
    return run_command(
        command, tool_name="detect_services", target=str(target), timeout=int(timeout)
    )


def os_fingerprint(target: str, timeout: int = 180) -> dict[str, Any]:
    """Plan or run nmap OS fingerprinting against an in-scope target.

    Args:
        target: Hostname or IP address inside the engagement scope.
        timeout: Command timeout in seconds.
    """
    command = ["nmap", "-O", "--osscan-guess", str(target)]
    return run_command(
        command, tool_name="os_fingerprint", target=str(target), timeout=int(timeout)
    )


def scan_subdomains(domain: str, timeout: int = 180) -> dict[str, Any]:
    """Plan or run passive subdomain enumeration with subfinder.

    Args:
        domain: Root domain inside the engagement scope (e.g. "example.com").
        timeout: Command timeout in seconds.
    """
    command = ["subfinder", "-d", str(domain), "-silent"]
    result = run_command(
        command, tool_name="scan_subdomains", target=str(domain), timeout=int(timeout)
    )
    result.setdefault("subdomains", [])
    if result.get("status") == "success":
        lines = {
            line.strip().lower()
            for line in str(result.get("output", "")).splitlines()
            if line.strip()
        }
        result["subdomains"] = sorted(lines)
    return result
