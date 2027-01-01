"""Guarded Active Directory / SMB discovery tool wrappers (netexec)."""

from __future__ import annotations

from typing import Any

from offensive_multiagent.tools.safety import get_active_policy, run_command


def _blocked(tool_name: str, target: str, reason: str) -> dict[str, Any]:
    return {
        "status": "blocked",
        "tool": tool_name,
        "target": target,
        "reason": reason,
    }


def enum_users(target: str, domain: str = "", timeout: int = 120) -> dict[str, Any]:
    """Plan or run SMB user enumeration with netexec.

    Args:
        target: Host inside the engagement scope.
        domain: Optional AD domain name.
        timeout: Command timeout in seconds.
    """
    command = ["nxc", "smb", str(target), "--users"]
    if str(domain or "").strip():
        command += ["-d", str(domain).strip()]
    return run_command(
        command, tool_name="enum_users", target=str(target), timeout=int(timeout)
    )


def enum_shares(
    target: str,
    username: str = "",
    password: str = "",
    timeout: int = 120,
) -> dict[str, Any]:
    """Plan or run SMB share enumeration with optional credentials.

    Args:
        target: Host inside the engagement scope.
        username: Optional username.
        password: Optional password.
        timeout: Command timeout in seconds.
    """
    command = ["nxc", "smb", str(target), "--shares"]
    if str(username or "").strip():
        command += ["-u", str(username).strip()]
    if str(password or "").strip():
        command += ["-p", str(password).strip()]
    return run_command(
        command, tool_name="enum_shares", target=str(target), timeout=int(timeout)
    )


def enum_group_policies(
    target: str,
    username: str = "",
    password: str = "",
    domain: str = "",
    timeout: int = 180,
) -> dict[str, Any]:
    """Plan or run LDAP group enumeration to identify privileged groups.

    Args:
        target: Domain controller host inside the engagement scope.
        username: Optional username.
        password: Optional password.
        domain: Optional AD domain name.
        timeout: Command timeout in seconds.
    """
    command = ["nxc", "ldap", str(target), "--groups"]
    if str(username or "").strip():
        command += ["-u", str(username).strip()]
    if str(password or "").strip():
        command += ["-p", str(password).strip()]
    if str(domain or "").strip():
        command += ["-d", str(domain).strip()]
    return run_command(
        command,
        tool_name="enum_group_policies",
        target=str(target),
        timeout=int(timeout),
    )


def test_password_reuse(
    target: str,
    username: str,
    password: str,
    domain: str = "",
    timeout: int = 120,
) -> dict[str, Any]:
    """Plan or test a single credential pair against SMB via netexec.

    Args:
        target: Host inside the engagement scope.
        username: Account name to test.
        password: Password to test.
        domain: Optional AD domain name.
        timeout: Command timeout in seconds.
    """
    if not str(username or "").strip() or not str(password or ""):
        return {
            "status": "error",
            "tool": "test_password_reuse",
            "target": str(target),
            "reason": "username and password are required",
        }
    command = [
        "nxc",
        "smb",
        str(target),
        "-u",
        str(username).strip(),
        "-p",
        str(password),
    ]
    if str(domain or "").strip():
        command += ["-d", str(domain).strip()]
    return run_command(
        command,
        tool_name="test_password_reuse",
        target=str(target),
        timeout=int(timeout),
    )


_ESCALATION_CHECKS = [
    "Enumerate local users and privileged groups",
    "Check sudo rights and SUID/SGID binaries (Linux)",
    "Review Windows token privileges and service permissions",
    "Look for unquoted service paths and writable service binaries",
    "Check scheduled tasks/cron jobs for writable scripts",
    "Review stored credentials and reusable tokens",
    "Check kernel and OS patch level for known local privilege escalation CVEs",
]


def check_privilege_escalation(target: str) -> dict[str, Any]:
    """Return a static post-compromise privilege-escalation checklist.

    This tool is offline: it validates that the target is in scope and returns
    checklist items without executing anything.

    Args:
        target: Compromised host inside the engagement scope.
    """
    target_text = str(target or "")
    in_scope, reason = get_active_policy().validate(target_text)
    if not in_scope:
        return _blocked("check_privilege_escalation", target_text, reason)
    return {
        "status": "success",
        "tool": "check_privilege_escalation",
        "target": target_text,
        "checks": list(_ESCALATION_CHECKS),
        "note": "Manual/agent review required; no commands were executed.",
    }
