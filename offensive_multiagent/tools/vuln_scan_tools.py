"""Vulnerability lookup, CMS fingerprinting, and TLS inspection tools."""

from __future__ import annotations

import socket
import ssl
from typing import Any
from urllib.parse import urlsplit

from offensive_multiagent.knowledge_base.vuln_db import lookup_cves
from offensive_multiagent.tools.safety import check_live_gate
from offensive_multiagent.tools.web_recon_tools import extract_tech_stack

CMS_NAMES = (
    "wordpress",
    "drupal",
    "joomla",
    "magento",
    "shopify",
    "typo3",
    "wix",
    "squarespace",
)


def check_vulnerabilities(service: str, version: str = "") -> dict[str, Any]:
    """Look up known CVEs for a service/version in the offline knowledge base.

    This tool is purely local and does not touch the network.

    Args:
        service: Service or product name (e.g. "apache", "openssh").
        version: Optional version string (e.g. "2.4.49").
    """
    service_text = str(service or "").strip()
    if not service_text:
        return {
            "status": "error",
            "tool": "check_vulnerabilities",
            "reason": "Service name is required",
            "service": service_text,
            "version": str(version or ""),
            "cves": [],
            "count": 0,
        }
    cves = lookup_cves(service_text, str(version or "").strip() or None)
    return {
        "status": "success",
        "tool": "check_vulnerabilities",
        "service": service_text,
        "version": str(version or ""),
        "cves": cves,
        "count": len(cves),
    }


def fingerprint_cms(url: str, timeout: int = 10) -> dict[str, Any]:
    """Plan or fingerprint the CMS behind a URL from headers and HTML markers.

    Args:
        url: URL inside the engagement scope.
        timeout: Request timeout in seconds.
    """
    planned = {"method": "GET", "url": str(url)}
    gate = check_live_gate(str(url), "fingerprint_cms", planned=planned)
    if gate is not None:
        return gate
    result = extract_tech_stack(str(url), timeout=timeout)
    if result.get("status") != "success":
        return {**result, "tool": "fingerprint_cms"}
    technologies = result.get("technologies", [])
    cms = sorted(name for name in technologies if name in CMS_NAMES)
    return {
        "status": "success",
        "tool": "fingerprint_cms",
        "target": str(url),
        "cms": cms,
        "technologies": technologies,
        "status_code": result.get("status_code"),
    }


def check_ssl_tls(url: str, timeout: int = 10) -> dict[str, Any]:
    """Plan or inspect the TLS certificate/protocol for a URL's host.

    Args:
        url: URL (or host) inside the engagement scope.
        timeout: Connection timeout in seconds.
    """
    raw = str(url or "").strip()
    parsed = urlsplit(raw if "://" in raw else f"https://{raw}")
    host = parsed.hostname or ""
    port = parsed.port or 443
    planned = {"method": "TLS_HANDSHAKE", "host": host, "port": port}
    gate = check_live_gate(raw, "check_ssl_tls", planned=planned)
    if gate is not None:
        return gate
    if not host:
        return {
            "status": "error",
            "tool": "check_ssl_tls",
            "target": raw,
            "reason": "Could not determine host from URL",
        }

    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                certificate = tls_sock.getpeercert() or {}
                cipher = tls_sock.cipher()
                return {
                    "status": "success",
                    "tool": "check_ssl_tls",
                    "target": raw,
                    "host": host,
                    "port": port,
                    "tls_version": tls_sock.version(),
                    "cipher": cipher[0] if cipher else None,
                    "certificate": {
                        "subject": certificate.get("subject"),
                        "issuer": certificate.get("issuer"),
                        "not_after": certificate.get("notAfter"),
                        "subject_alt_names": certificate.get("subjectAltName", []),
                    },
                }
    except TimeoutError:
        return {
            "status": "timeout",
            "tool": "check_ssl_tls",
            "target": raw,
            "reason": f"TLS handshake timed out after {timeout}s",
        }
    except (ssl.SSLError, OSError) as exc:
        return {
            "status": "failed",
            "tool": "check_ssl_tls",
            "target": raw,
            "reason": str(exc),
        }
