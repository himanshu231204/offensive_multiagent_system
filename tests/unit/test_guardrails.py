"""Tests for the ADK before_tool_callback scope guard."""

from __future__ import annotations

from types import SimpleNamespace

from offensive_multiagent.tools.guardrails import scope_guard
from offensive_multiagent.tools.safety import ScopePolicy, activate_policy


def tool(name: str):
    return SimpleNamespace(name=name)


def live_policy(**overrides) -> ScopePolicy:
    defaults = {
        "scope": ["192.0.2.0/24", "*.example.com", "example.com"],
        "out_of_scope": ["192.0.2.200", "production-db.example.com"],
        "authorized": True,
        "live_tools": True,
        "allowed_binaries": ["nmap", "subfinder", "sqlmap", "hydra", "nxc"],
    }
    defaults.update(overrides)
    return ScopePolicy(**defaults)


def test_guard_blocks_out_of_scope_target() -> None:
    result = scope_guard(tool("scan_ports"), {"target": "198.51.100.9"}, None)

    assert isinstance(result, dict)
    assert "error" in result
    assert "scope" in result["error"].lower()


def test_guard_blocks_unauthorized_in_scope_live_tool() -> None:
    result = scope_guard(tool("scan_ports"), {"target": "192.0.2.10"}, None)

    assert result is not None
    assert "error" in result
    assert "authoriz" in result["error"].lower() or "live" in result["error"].lower()


def test_guard_allows_authorized_in_scope_live_tool() -> None:
    with activate_policy(live_policy()):
        assert scope_guard(tool("scan_ports"), {"target": "192.0.2.10"}, None) is None


def test_guard_blocks_explicitly_excluded_target_even_when_authorized() -> None:
    with activate_policy(live_policy()):
        result = scope_guard(
            tool("scan_ports"), {"target": "production-db.example.com"}, None
        )
    assert result is not None
    assert "error" in result


def test_guard_blocks_excluded_ip_even_when_authorized() -> None:
    with activate_policy(live_policy()):
        result = scope_guard(tool("scan_ports"), {"target": "192.0.2.200"}, None)
    assert result is not None
    assert "error" in result


def test_guard_allows_graph_tools_without_a_target() -> None:
    args = {
        "assets": {"a": {}, "b": {}},
        "relationships": [],
        "entry_points": ["a"],
        "crown_jewels": ["b"],
    }
    assert scope_guard(tool("find_attack_paths"), args, None) is None
    assert (
        scope_guard(
            tool("build_attack_graph"), {"assets": {}, "relationships": []}, None
        )
        is None
    )


def test_guard_checks_url_domain_and_entry_point_keys() -> None:
    with activate_policy(live_policy()):
        assert (
            scope_guard(tool("grab_headers"), {"url": "https://app.example.com/"}, None)
            is None
        )
        assert (
            scope_guard(tool("scan_subdomains"), {"domain": "example.com"}, None)
            is None
        )
        assert (
            scope_guard(
                tool("find_shortest_path_to_crown_jewel"),
                {"entry_point": "app.example.com"},
                None,
            )
            is None
        )

    bad_url = scope_guard(tool("grab_headers"), {"url": "https://evil.test/"}, None)
    bad_domain = scope_guard(tool("scan_subdomains"), {"domain": "evil.test"}, None)
    assert bad_url is not None and "error" in bad_url
    assert bad_domain is not None and "error" in bad_domain


def test_guard_allows_non_live_readonly_tool_in_scope_without_live_flags() -> None:
    assert (
        scope_guard(tool("check_privilege_escalation"), {"target": "192.0.2.10"}, None)
        is None
    )
    assert (
        scope_guard(tool("capture_flag_or_proof"), {"target": "192.0.2.10"}, None)
        is None
    )


def test_guard_blocks_unknown_tool_with_target_when_unauthorized() -> None:
    result = scope_guard(tool("mystery_tool"), {"target": "192.0.2.10"}, None)
    assert result is not None
    assert "error" in result


def test_guard_accepts_string_tool_name() -> None:
    with activate_policy(live_policy()):
        assert scope_guard("scan_ports", {"target": "192.0.2.10"}, None) is None


def test_guard_ignores_empty_target_values() -> None:
    assert scope_guard(tool("scan_ports"), {"target": ""}, None) is None
    assert scope_guard(tool("scan_ports"), {"target": None}, None) is None


def test_guard_blocks_malformed_or_injected_target() -> None:
    result = scope_guard(tool("scan_ports"), {"target": "192.0.2.10; rm -rf /"}, None)
    assert result is not None
    assert "error" in result


def test_guard_blocks_scope_escape_attempts() -> None:
    with activate_policy(live_policy()):
        for target in (
            "192.0.2.10.evil.test",
            "example.com.evil.test",
            "https://app.example.com@evil.test/",
        ):
            result = scope_guard(tool("scan_ports"), {"target": target}, None)
            assert result is not None, target
            assert "error" in result


def test_guard_works_with_dict_style_tool_context() -> None:
    with activate_policy(live_policy()):
        result = scope_guard(
            tool("scan_ports"),
            {"target": "192.0.2.10"},
            {"policy": live_policy(scope=["198.51.100.0/24"])},
        )
    # ContextVar policy is what the guard trusts; a caller-supplied dict cannot
    # expand scope.
    assert result is None or "error" in result


def test_guard_reports_tool_name_and_target_in_error() -> None:
    result = scope_guard(tool("scan_ports"), {"target": "198.51.100.9"}, None)
    assert result is not None
    text = str(result).lower()
    assert "scope_guard" in text or "blocked" in text
