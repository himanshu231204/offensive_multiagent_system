"""Tests for guarded tool wrappers.

All tests stay offline: live mode is either disabled (dry-run) or network/process
calls are monkeypatched.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import ClassVar

import pytest

from offensive_multiagent.tools import (
    ad_discovery_tools,
    exploit_tools,
    recon_tools,
    safety,
    vuln_scan_tools,
    web_recon_tools,
)
from offensive_multiagent.tools.safety import ScopePolicy, activate_policy

LIVE_POLICY = ScopePolicy(
    scope=["192.0.2.0/24", "*.example.com", "example.com"],
    out_of_scope=["192.0.2.200", "production-db.example.com"],
    authorized=True,
    live_tools=True,
    allowed_binaries=["nmap", "subfinder", "sqlmap", "hydra", "nxc", "netexec"],
)


def assert_no_process_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(safety.subprocess, "run", boom)


def assert_no_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):
        raise AssertionError("_perform_http_get must not be called")

    monkeypatch.setattr(safety, "_perform_http_get", boom)


# --------------------------------------------------------------------------- #
# Recon tools
# --------------------------------------------------------------------------- #
def test_scan_ports_dry_run_plans_nmap_command(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_process_run(monkeypatch)

    result = recon_tools.scan_ports("192.0.2.10", ports="22,80", scan_type="quick")

    assert result["status"] == "dry_run"
    assert result["planned_command"] == [
        "nmap",
        "-T4",
        "--top-ports",
        "100",
        "-p",
        "22,80",
        "192.0.2.10",
    ]
    assert result["tool"] == "scan_ports"


def test_scan_ports_blocks_out_of_scope_target(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_process_run(monkeypatch)

    result = recon_tools.scan_ports("198.51.100.5")

    assert result["status"] == "blocked"
    assert "scope" in result["reason"].lower()


def test_scan_ports_blocks_excluded_target() -> None:
    result = recon_tools.scan_ports("192.0.2.200")
    assert result["status"] == "blocked"


@pytest.mark.parametrize(
    "ports", ["abc", "0", "70000", "80-70", "80,", "22;ls", "1-2-3"]
)
def test_scan_ports_rejects_invalid_ports(ports: str) -> None:
    result = recon_tools.scan_ports("192.0.2.10", ports=ports)
    assert result["status"] == "error"
    assert "port" in result["reason"].lower()


def test_scan_ports_rejects_unknown_scan_type() -> None:
    result = recon_tools.scan_ports("192.0.2.10", scan_type="aggressive")
    assert result["status"] == "error"


def test_scan_ports_full_and_service_types() -> None:
    full = recon_tools.scan_ports("192.0.2.10", scan_type="full")
    service = recon_tools.scan_ports("192.0.2.10", scan_type="service")

    assert full["planned_command"] == ["nmap", "-p-", "-T4", "192.0.2.10"]
    assert service["planned_command"][:2] == ["nmap", "-sV"]
    assert service["planned_command"][-1] == "192.0.2.10"


def test_detect_services_validates_port() -> None:
    assert recon_tools.detect_services("192.0.2.10", 0)["status"] == "error"
    assert recon_tools.detect_services("192.0.2.10", "abc")["status"] == "error"

    result = recon_tools.detect_services("192.0.2.10", 443)
    assert result["status"] == "dry_run"
    assert result["planned_command"] == ["nmap", "-sV", "-p", "443", "192.0.2.10"]


def test_os_fingerprint_dry_run() -> None:
    result = recon_tools.os_fingerprint("192.0.2.10")
    assert result["status"] == "dry_run"
    assert result["planned_command"] == ["nmap", "-O", "--osscan-guess", "192.0.2.10"]


def test_scan_subdomains_dry_run_and_scope() -> None:
    result = recon_tools.scan_subdomains("example.com")
    assert result["status"] == "dry_run"
    assert result["planned_command"] == ["subfinder", "-d", "example.com", "-silent"]

    assert recon_tools.scan_subdomains("evil.test")["status"] == "blocked"


def test_scan_ports_parses_nmap_output_when_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(safety.shutil, "which", lambda name: f"/usr/bin/{name}")

    import subprocess

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            "PORT   STATE SERVICE\n22/tcp open  ssh\n80/tcp open  http\n",
            "",
        )

    monkeypatch.setattr(safety.subprocess, "run", fake_run)

    with activate_policy(LIVE_POLICY):
        result = recon_tools.scan_ports("192.0.2.10", ports="22,80")

    assert result["status"] == "success"
    assert result["ports"] == [
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
        {"port": 80, "protocol": "tcp", "state": "open", "service": "http"},
    ]


# --------------------------------------------------------------------------- #
# Web recon (all dry-run; no network)
# --------------------------------------------------------------------------- #
def test_web_tools_dry_run_never_touch_network(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_http(monkeypatch)

    crawl = web_recon_tools.crawl_website("https://app.example.com", max_depth=2)
    assert crawl["status"] == "dry_run"
    assert crawl["planned_request"]["method"] == "GET"
    assert crawl["planned_request"]["url"] == "https://app.example.com"
    assert crawl["planned_request"]["max_depth"] == 2

    endpoints = web_recon_tools.discover_endpoints("https://app.example.com")
    assert endpoints["status"] == "dry_run"
    assert "planned_request" in endpoints

    tech = web_recon_tools.extract_tech_stack("https://app.example.com")
    assert tech["status"] == "dry_run"
    assert tech["planned_request"]["url"] == "https://app.example.com"

    headers = web_recon_tools.grab_headers("https://app.example.com")
    assert headers["status"] == "dry_run"
    assert headers["planned_request"] == {
        "method": "GET",
        "url": "https://app.example.com",
    }


def test_web_tools_block_out_of_scope_url() -> None:
    for func in (
        web_recon_tools.crawl_website,
        web_recon_tools.discover_endpoints,
        web_recon_tools.extract_tech_stack,
        web_recon_tools.grab_headers,
        vuln_scan_tools.fingerprint_cms,
        vuln_scan_tools.check_ssl_tls,
    ):
        result = func("https://production-db.example.com/")
        assert result["status"] == "blocked", func.__name__


def test_grab_headers_live_uses_guarded_http(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResponse:
        status_code = 200
        headers: ClassVar[dict[str, str]] = {
            "Server": "nginx",
            "Content-Type": "text/html",
        }
        body = "<html><head><title>Home</title></head></html>"
        final_url = "https://app.example.com/"

    calls: list[str] = []

    def fake_fetch(url, **kwargs):
        calls.append(url)
        return FakeResponse()

    monkeypatch.setattr(safety, "_perform_http_get", fake_fetch)

    with activate_policy(LIVE_POLICY):
        result = web_recon_tools.grab_headers("https://app.example.com/")

    assert result["status"] == "success"
    assert result["headers"]["Server"] == "nginx"
    assert result["status_code"] == 200
    assert calls == ["https://app.example.com/"]


def test_extract_tech_stack_live_detects_from_headers_and_html(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeResponse:
        status_code = 200
        headers: ClassVar[dict[str, str]] = {
            "Server": "nginx",
            "X-Powered-By": "PHP/8.1",
        }
        body = '<html><script src="/wp-content/themes/x.js"></script></html>'
        final_url = "https://app.example.com/"

    monkeypatch.setattr(
        safety, "_perform_http_get", lambda url, **kwargs: FakeResponse()
    )

    with activate_policy(LIVE_POLICY):
        result = web_recon_tools.extract_tech_stack("https://app.example.com/")

    assert result["status"] == "success"
    techs = set(result["technologies"])
    assert "nginx" in techs
    assert "php" in techs
    assert "wordpress" in techs


def test_extract_tech_stack_live_handles_fetch_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(url, **kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(safety, "_perform_http_get", boom)

    with activate_policy(LIVE_POLICY):
        result = web_recon_tools.extract_tech_stack("https://app.example.com/")

    assert result["status"] == "failed"


# --------------------------------------------------------------------------- #
# Vulnerability / TLS tools
# --------------------------------------------------------------------------- #
def test_check_vulnerabilities_is_offline_and_works_without_live_flags() -> None:
    result = vuln_scan_tools.check_vulnerabilities("apache", "2.4.49")

    assert result["status"] == "success"
    assert result["count"] >= 1
    assert any(cve["cve_id"] == "CVE-2021-41773" for cve in result["cves"])
    json.dumps(result)


def test_check_vulnerabilities_handles_missing_service() -> None:
    result = vuln_scan_tools.check_vulnerabilities("")
    assert result["status"] == "error"
    assert result["cves"] == []


def test_check_vulnerabilities_no_match_is_success_empty() -> None:
    result = vuln_scan_tools.check_vulnerabilities("totally-unknown", "9.9")
    assert result["status"] == "success"
    assert result["count"] == 0


def test_fingerprint_cms_and_ssl_dry_run() -> None:
    cms = vuln_scan_tools.fingerprint_cms("https://app.example.com/")
    assert cms["status"] == "dry_run"
    assert cms["planned_request"]["url"] == "https://app.example.com/"

    tls = vuln_scan_tools.check_ssl_tls("https://app.example.com/")
    assert tls["status"] == "dry_run"
    assert tls["planned_request"]["method"] == "TLS_HANDSHAKE"
    assert tls["planned_request"]["host"] == "app.example.com"
    assert tls["planned_request"]["port"] == 443


# --------------------------------------------------------------------------- #
# Exploit tools
# --------------------------------------------------------------------------- #
def test_sql_injection_dry_run_plans_sqlmap(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_process_run(monkeypatch)

    result = exploit_tools.test_sql_injection(
        "https://app.example.com/item?id=1", parameter="id"
    )

    assert result["status"] == "dry_run"
    assert result["planned_command"] == [
        "sqlmap",
        "-u",
        "https://app.example.com/item?id=1",
        "--batch",
        "--level=1",
        "--risk=1",
        "-p",
        "id",
    ]


def test_sql_injection_blocks_out_of_scope_target() -> None:
    result = exploit_tools.test_sql_injection("https://evil.test/item?id=1")
    assert result["status"] == "blocked"


def test_brute_force_login_dry_run_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert_no_process_run(monkeypatch)

    result = exploit_tools.brute_force_login(
        target="192.0.2.10",
        service="ssh",
        username="admin",
        wordlist="C:/wordlists/users.txt",
        port=2222,
    )

    assert result["status"] == "dry_run"
    assert result["planned_command"] == [
        "hydra",
        "-l",
        "admin",
        "-P",
        "C:/wordlists/users.txt",
        "-s",
        "2222",
        "-t",
        "4",
        "192.0.2.10",
        "ssh",
    ]

    assert (
        exploit_tools.brute_force_login("192.0.2.10", service="bogus")["status"]
        == "error"
    )
    assert (
        exploit_tools.brute_force_login("192.0.2.10", port=99999)["status"] == "error"
    )


def test_brute_force_login_live_requires_existing_wordlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(safety.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert_no_process_run(monkeypatch)

    with activate_policy(LIVE_POLICY):
        result = exploit_tools.brute_force_login(
            "192.0.2.10",
            service="ssh",
            username="admin",
            wordlist="Z:/does/not/exist.txt",
        )

    assert result["status"] == "blocked"
    assert "wordlist" in result["reason"].lower()


def test_active_web_probes_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_http(monkeypatch)

    xss = exploit_tools.test_xss("https://app.example.com/search", parameter="q")
    assert xss["status"] == "dry_run"
    assert xss["planned_request"]["method"] == "GET"
    assert xss["planned_request"]["parameter"] == "q"
    assert xss["planned_request"]["probe"]

    cmdi = exploit_tools.check_command_injection(
        "https://app.example.com/ping", parameter="host"
    )
    assert cmdi["status"] == "dry_run"
    assert cmdi["planned_request"]["parameter"] == "host"

    lfi = exploit_tools.test_file_inclusion(
        "https://app.example.com/file", parameter="page"
    )
    assert lfi["status"] == "dry_run"
    assert lfi["planned_request"]["parameter"] == "page"


def test_xss_live_detects_reflection(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResponse:
        status_code = 200
        headers: ClassVar[dict[str, str]] = {}
        body = "results for <script>alert('XSS')</script>"
        final_url = "https://app.example.com/search?q=x"

    monkeypatch.setattr(
        safety, "_perform_http_get", lambda url, **kwargs: FakeResponse()
    )

    with activate_policy(LIVE_POLICY):
        result = exploit_tools.test_xss("https://app.example.com/search", parameter="q")

    assert result["status"] == "success"
    assert result["reflected"] is True


def test_run_exploit_is_dry_run_by_default_and_scope_checked() -> None:
    result = exploit_tools.run_exploit("example_module", "192.0.2.10")
    assert result["status"] == "dry_run"
    assert result["planned_action"]["exploit"] == "example_module"

    blocked = exploit_tools.run_exploit("example_module", "198.51.100.7")
    assert blocked["status"] == "blocked"


def test_capture_flag_or_proof_writes_evidence(tmp_path: Path) -> None:
    result = exploit_tools.capture_flag_or_proof(
        "192.0.2.10", "flag{offline_demo}", evidence_dir=str(tmp_path)
    )

    assert result["status"] == "success"
    assert result["saved"] is True
    path = Path(result["path"])
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["proof"] == "flag{offline_demo}"
    assert data["target"] == "192.0.2.10"

    assert (
        exploit_tools.capture_flag_or_proof("198.51.100.7", "x")["status"] == "blocked"
    )
    assert exploit_tools.capture_flag_or_proof("192.0.2.10", "")["status"] == "error"


# --------------------------------------------------------------------------- #
# AD discovery tools
# --------------------------------------------------------------------------- #
def test_active_directory_tools_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_process_run(monkeypatch)

    users = ad_discovery_tools.enum_users("192.0.2.10", domain="example.com")
    assert users["status"] == "dry_run"
    assert users["planned_command"] == [
        "nxc",
        "smb",
        "192.0.2.10",
        "--users",
        "-d",
        "example.com",
    ]

    shares = ad_discovery_tools.enum_shares(
        "192.0.2.10", username="svc", password="secret"
    )
    assert shares["status"] == "dry_run"
    assert "-u" in shares["planned_command"] and "-p" in shares["planned_command"]

    gpo = ad_discovery_tools.enum_group_policies("192.0.2.10")
    assert gpo["status"] == "dry_run"

    reuse = ad_discovery_tools.test_password_reuse("192.0.2.10", "svc", "secret")
    assert reuse["status"] == "dry_run"

    blocked = ad_discovery_tools.enum_users("198.51.100.9")
    assert blocked["status"] == "blocked"


def test_check_privilege_escalation_is_offline_checklist() -> None:
    result = ad_discovery_tools.check_privilege_escalation("192.0.2.10")

    assert result["status"] == "success"
    assert len(result["checks"]) >= 4
    assert (
        ad_discovery_tools.check_privilege_escalation("198.51.100.9")["status"]
        == "blocked"
    )
