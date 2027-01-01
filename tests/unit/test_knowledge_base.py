"""Tests for the static knowledge base modules."""

from __future__ import annotations

from offensive_multiagent.knowledge_base.pattern_library import match_patterns
from offensive_multiagent.knowledge_base.target_profiler import (
    infer_service,
    profile_targets,
)
from offensive_multiagent.knowledge_base.tool_registry import (
    get_tool_metadata,
    list_tools,
)
from offensive_multiagent.knowledge_base.vuln_db import list_cves, lookup_cves


def test_lookup_cves_matches_service_alias_and_version() -> None:
    results = lookup_cves("Apache", "2.4.49")

    assert results, "expected a CVE for Apache 2.4.49"
    assert any(item["cve_id"] == "CVE-2021-41773" for item in results)
    item = next(i for i in results if i["cve_id"] == "CVE-2021-41773")
    assert item["severity"] == "critical"
    assert item["cvss"] >= 9.0
    assert item["exploit_available"] is True


def test_lookup_cves_version_mismatch_returns_empty() -> None:
    assert lookup_cves("apache", "2.4.99") == []


def test_lookup_cves_unknown_or_empty_service() -> None:
    assert lookup_cves("unknown-service", "1.0") == []
    assert lookup_cves("", "") == []


def test_lookup_cves_returns_copies_not_shared_state() -> None:
    first = lookup_cves("apache", "2.4.49")
    first[0]["severity"] = "mutated"

    second = lookup_cves("apache", "2.4.49")
    assert second[0]["severity"] != "mutated"


def test_lookup_cves_without_version_returns_all_service_entries() -> None:
    results = lookup_cves("apache")
    assert len(results) >= 2
    ids = {r["cve_id"] for r in results}
    assert "CVE-2021-41773" in ids


def test_list_cves_is_non_empty_and_json_safe() -> None:
    entries = list_cves()
    assert len(entries) >= 5
    for entry in entries:
        assert {"cve_id", "service", "affected_versions", "cvss", "severity"} <= set(
            entry
        )


def test_get_tool_metadata_from_registry() -> None:
    meta = get_tool_metadata("scan_ports")

    assert meta is not None
    assert meta["binary"] == "nmap"
    assert meta["agent"] == "recon"
    assert "reliability" in meta


def test_get_tool_metadata_unknown_returns_none() -> None:
    assert get_tool_metadata("does_not_exist") is None
    assert get_tool_metadata("") is None


def test_list_tools_contains_expected_categories() -> None:
    tools = list_tools()

    assert "scan_ports" in tools
    assert "run_exploit" in tools
    assert "build_attack_graph" in tools
    assert isinstance(tools["scan_ports"], dict)


def test_profile_targets_summarizes_assets() -> None:
    assets = {
        "web01": {"service": "http", "technologies": ["nginx"], "os": "linux"},
        "db01": {"service": "postgres", "crown_jewel": True},
    }

    profile = profile_targets(assets)

    assert profile["asset_count"] == 2
    assert profile["services"] == ["http", "postgres"]
    assert "nginx" in profile["technologies"]
    assert profile["crown_jewels"] == ["db01"]
    assert "linux" in profile["os_guesses"]
    assert 0.0 <= profile["attack_surface_score"] <= 1.0


def test_profile_targets_handles_empty_and_list() -> None:
    assert profile_targets({})["asset_count"] == 0
    assert profile_targets({})["services"] == []
    profile = profile_targets([{"id": "host", "service": "ssh"}])
    assert profile["asset_count"] == 1
    assert profile["services"] == ["ssh"]


def test_infer_service_from_port() -> None:
    assert infer_service(22) == "ssh"
    assert infer_service(443) == "https"
    assert infer_service(445) == "smb"
    assert infer_service(3389) == "rdp"
    assert infer_service(99999) == "unknown"


def test_match_patterns_web_to_database() -> None:
    profile = {
        "services": ["http", "postgres"],
        "technologies": [],
        "crown_jewels": ["db01"],
    }

    matches = match_patterns(profile)

    names = {m["name"] for m in matches}
    assert "web_to_database" in names
    web_to_db = next(m for m in matches if m["name"] == "web_to_database")
    assert "test_sql_injection" in web_to_db["tools"]
    assert 0.0 < web_to_db["confidence"] <= 1.0


def test_match_patterns_active_directory() -> None:
    matches = match_patterns({"services": ["smb", "ldap"]})
    names = {m["name"] for m in matches}

    assert "ad_credential_reuse" in names


def test_match_patterns_empty_profile() -> None:
    assert match_patterns({}) == []
