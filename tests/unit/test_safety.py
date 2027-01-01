"""Tests for scope validation and guarded command execution."""

from __future__ import annotations

import subprocess

import pytest

from offensive_multiagent.tools import safety
from offensive_multiagent.tools.safety import (
    ScopePolicy,
    activate_policy,
    run_command,
)


def make_policy(**overrides) -> ScopePolicy:
    defaults = {
        "scope": ["192.0.2.0/24", "*.example.com", "example.com"],
        "out_of_scope": ["192.0.2.200", "production-db.example.com"],
        "authorized": False,
        "live_tools": False,
        "allowed_binaries": ["nmap", "subfinder"],
    }
    defaults.update(overrides)
    return ScopePolicy(**defaults)


@pytest.mark.parametrize(
    "target",
    [
        "192.0.2.10",
        "192.0.2.10:443",
        "https://192.0.2.10/admin",
        "app.example.com",
        "https://app.example.com:8443/login?next=/",
        "example.com",
        "EXAMPLE.COM",
    ],
)
def test_targets_in_scope_are_accepted(target: str) -> None:
    ok, reason = make_policy().validate(target)
    assert ok is True, reason


@pytest.mark.parametrize(
    "target",
    [
        "198.51.100.5",
        "192.0.2.200",
        "http://192.0.2.200:8080/",
        "production-db.example.com",
        "https://production-db.example.com/",
        "evil-example.com",
        "notexample.com",
        "example.com.evil.test",
        "*",
        "",
    ],
)
def test_targets_outside_scope_are_rejected(target: str) -> None:
    ok, reason = make_policy().validate(target)
    assert ok is False
    assert reason


def test_out_of_scope_overrides_wildcard_scope() -> None:
    policy = make_policy(scope=["*.example.com"], out_of_scope=["secret.example.com"])

    assert policy.target_in_scope("app.example.com") is True
    assert policy.target_in_scope("secret.example.com") is False
    assert policy.target_in_scope("example.com") is False


def test_scope_entries_with_ports_and_urls_are_normalized() -> None:
    policy = make_policy(scope=["https://portal.example.com:8443"], out_of_scope=[])

    assert policy.target_in_scope("portal.example.com") is True
    assert policy.target_in_scope("https://portal.example.com/path") is True


def test_malformed_scope_entries_are_ignored() -> None:
    policy = make_policy(scope=["", "not-a-cidr/99", "*.", "***"], out_of_scope=[])

    assert policy.target_in_scope("example.com") is False


def test_default_policy_blocks_live_commands() -> None:
    result = run_command(
        ["nmap", "-sV", "192.0.2.10"], tool_name="scan_ports", target="192.0.2.10"
    )

    assert result["status"] == "dry_run"
    assert result["planned_command"] == ["nmap", "-sV", "192.0.2.10"]


def test_live_command_requires_both_authorized_and_live_flags() -> None:
    policy = make_policy(authorized=True, live_tools=False)
    with activate_policy(policy):
        result = run_command(
            ["nmap", "192.0.2.10"], tool_name="scan_ports", target="192.0.2.10"
        )

    assert result["status"] == "dry_run"


def test_live_command_blocks_out_of_scope_target() -> None:
    policy = make_policy(authorized=True, live_tools=True)
    with activate_policy(policy):
        result = run_command(
            ["nmap", "production-db.example.com"],
            tool_name="scan_ports",
            target="production-db.example.com",
        )

    assert result["status"] == "blocked"


def test_live_command_rejects_binary_not_in_allowlist() -> None:
    policy = make_policy(authorized=True, live_tools=True, allowed_binaries=["nmap"])
    with activate_policy(policy):
        result = run_command(
            ["subfinder", "-d", "example.com"],
            tool_name="scan_subdomains",
            target="example.com",
        )

    assert result["status"] == "blocked"
    assert "allowlist" in result["reason"].lower()


def test_live_command_reports_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    policy = make_policy(authorized=True, live_tools=True)
    monkeypatch.setattr(safety.shutil, "which", lambda _: None)

    with activate_policy(policy):
        result = run_command(
            ["nmap", "192.0.2.10"], tool_name="scan_ports", target="192.0.2.10"
        )

    assert result["status"] == "unavailable"


def test_live_command_executes_without_shell_when_all_guards_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = make_policy(authorized=True, live_tools=True)
    calls: list[dict] = []

    monkeypatch.setattr(safety.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(cmd, **kwargs):
        calls.append({"cmd": cmd, "kwargs": kwargs})
        return subprocess.CompletedProcess(cmd, 0, "ok output", "")

    monkeypatch.setattr(safety.subprocess, "run", fake_run)

    with activate_policy(policy):
        result = run_command(
            ["nmap", "-sV", "192.0.2.10"],
            tool_name="scan_ports",
            target="192.0.2.10",
            timeout=30,
        )

    assert result["status"] == "success"
    assert result["output"] == "ok output"
    assert len(calls) == 1
    assert calls[0]["cmd"] == ["nmap", "-sV", "192.0.2.10"]
    assert calls[0]["kwargs"].get("shell") in (None, False)
    assert calls[0]["kwargs"]["timeout"] == 30


def test_live_command_timeout_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    policy = make_policy(authorized=True, live_tools=True)
    monkeypatch.setattr(safety.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))

    monkeypatch.setattr(safety.subprocess, "run", fake_run)

    with activate_policy(policy):
        result = run_command(
            ["nmap", "192.0.2.10"], tool_name="scan_ports", target="192.0.2.10"
        )

    assert result["status"] == "timeout"


def test_activate_policy_restores_previous_policy() -> None:
    before = safety.get_active_policy()
    with activate_policy(make_policy(scope=["198.51.100.0/24"])):
        assert safety.get_active_policy().target_in_scope("198.51.100.7") is True
    assert safety.get_active_policy() is before
