"""Scope validation and guarded command execution.

Every live command must pass four checks:
1. the engagement is explicitly authorized,
2. live tool execution is enabled,
3. the target is in scope and not excluded, and
4. the binary is allowlisted and available on PATH.

When any live check is not met, commands return a dry-run/blocked result instead of
spawning a process. Commands are always executed as argument lists (never a shell).
"""

from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import shutil
import subprocess
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from offensive_multiagent.config import DEFAULT_CONFIG_PATH, load_yaml

DEFAULT_ALLOWED_BINARIES = ("nmap", "subfinder", "sqlmap", "hydra", "netexec", "nxc")


def _strip_port(entry: str) -> str:
    """Strip a trailing :port from a hostname (not from IPv6 or CIDR entries)."""
    value = entry.strip()
    if value.startswith("["):
        # Bracketed IPv6, optionally followed by :port.
        end = value.find("]")
        return value[1:end] if end > 0 else value
    if value.count(":") == 1:
        host, possible_port = value.rsplit(":", 1)
        if possible_port.isdigit():
            return host
    return value


def normalize_target(target: str) -> str:
    """Normalize a hostname, IP, host:port, or URL to a lowercase host string."""
    if not isinstance(target, str):
        return ""
    value = target.strip()
    if not value:
        return ""
    if "://" in value:
        try:
            parsed = urlsplit(value)
        except ValueError:
            return ""
        if parsed.scheme.lower() not in ("http", "https"):
            return ""
        host = parsed.hostname or ""
    else:
        host = _strip_port(value)
    host = host.strip().strip("[]").lower().rstrip(".")
    if not host or any(ch in host for ch in " \t\r\n/\\?#@*"):
        return ""
    return host


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _entry_matches(entry: str, target_host: str) -> bool:
    """Return True when one scope entry matches a normalized target host."""
    raw = (entry or "").strip()
    if not raw:
        return False

    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return False
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        raw = parsed.hostname or ""

    raw = raw.strip()
    if not raw:
        return False

    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return False
    else:
        network = None

    if network is not None:
        try:
            return ipaddress.ip_address(target_host) in network
        except ValueError:
            return False

    entry_host = _strip_port(raw).strip("[]").lower().rstrip(".")
    if not entry_host or ("*" in entry_host and not entry_host.startswith("*.")):
        return False
    if entry_host.startswith("*."):
        suffix = entry_host[2:]
        if not suffix or "*" in suffix or "." not in suffix:
            return False
        return target_host.endswith("." + suffix) and target_host != suffix

    if _is_ip(entry_host):
        try:
            return ipaddress.ip_address(target_host) == ipaddress.ip_address(entry_host)
        except ValueError:
            return False
    return target_host == entry_host


@dataclass
class ScopePolicy:
    """Authorization and scope boundaries for one engagement."""

    scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    authorized: bool = False
    live_tools: bool = False
    allowed_binaries: list[str] = field(
        default_factory=lambda: list(DEFAULT_ALLOWED_BINARIES)
    )

    def validate(self, target: str) -> tuple[bool, str]:
        """Check a target against exclusions and allowed scope."""
        host = normalize_target(target)
        if not host:
            return False, "Target is empty or malformed"

        for entry in self.out_of_scope:
            if _entry_matches(entry, host):
                return False, f"Target '{target}' is explicitly out of scope"

        for entry in self.scope:
            if _entry_matches(entry, host):
                return True, "in scope"

        return False, f"Target '{target}' is outside the engagement scope"

    def target_in_scope(self, target: str) -> bool:
        """Boolean convenience wrapper around validate()."""
        return self.validate(target)[0]

    def live_execution_allowed(self, target: str) -> tuple[bool, str]:
        """Check whether a live command may run against this target.

        Scope is validated first so an out-of-scope target is always reported as
        blocked (never downgraded to a harmless-looking dry-run).
        """
        in_scope, reason = self.validate(target)
        if not in_scope:
            return False, reason
        if not self.authorized:
            return False, "Engagement authorization is not confirmed"
        if not self.live_tools:
            return False, "Live tool execution is disabled"
        return True, "in scope"


@contextlib.contextmanager
def activate_policy(policy: ScopePolicy) -> Iterator[ScopePolicy]:
    """Temporarily bind a policy as the active context for tool wrappers."""
    token = _ACTIVE_POLICY.set(policy)
    try:
        yield policy
    finally:
        _ACTIVE_POLICY.reset(token)


def _load_default_policy() -> ScopePolicy:
    try:
        data = load_yaml(DEFAULT_CONFIG_PATH)
        engagement = data.get("engagement") or {}
        authorization = engagement.get("authorization") or {}
        tools = data.get("tools") or {}
        return ScopePolicy(
            scope=list(engagement.get("scope") or []),
            out_of_scope=list(engagement.get("out_of_scope") or []),
            authorized=bool(authorization.get("confirmed", False)),
            live_tools=bool(tools.get("live_execution", False)),
            allowed_binaries=list(
                tools.get("allowed_binaries") or DEFAULT_ALLOWED_BINARIES
            ),
        )
    except Exception:
        return ScopePolicy()


_ACTIVE_POLICY: contextvars.ContextVar[ScopePolicy | None] = contextvars.ContextVar(
    "offsec_active_policy", default=None
)
_FALLBACK_POLICY = _load_default_policy()


def get_active_policy() -> ScopePolicy:
    """Return the bound policy, or the restrictive default-config policy."""
    policy = _ACTIVE_POLICY.get()
    return policy if policy is not None else _FALLBACK_POLICY


def _truncate(text: str, limit: int = 20000) -> str:
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


def run_command(
    cmd: list[str],
    *,
    tool_name: str,
    target: str,
    timeout: int = 120,
    policy: ScopePolicy | None = None,
) -> dict[str, Any]:
    """Run an allowlisted command if all safety gates pass; otherwise dry-run/block.

    Returns a JSON-serializable dict with a ``status`` of ``dry_run``, ``blocked``,
    ``unavailable``, ``success``, ``failed``, or ``timeout``.
    """
    command = [str(part) for part in cmd]
    active = policy or get_active_policy()
    base: dict[str, Any] = {
        "tool": tool_name,
        "target": target,
        "planned_command": command,
    }

    allowed, reason = active.live_execution_allowed(target)
    if not allowed:
        if "authorization" in reason.lower() or "disabled" in reason.lower():
            return {"status": "dry_run", "reason": reason, **base}
        return {"status": "blocked", "reason": reason, **base}

    if not command:
        return {"status": "blocked", "reason": "Empty command", **base}

    binary = Path(command[0]).name
    if binary != command[0] or binary not in set(active.allowed_binaries):
        return {
            "status": "blocked",
            "reason": f"Binary '{command[0]}' is not in the configured allowlist",
            **base,
        }

    if shutil.which(binary) is None:
        return {
            "status": "unavailable",
            "reason": f"Required binary '{binary}' was not found on PATH",
            **base,
        }

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "reason": f"Command timed out after {timeout}s",
            **base,
        }
    except OSError as exc:
        return {"status": "failed", "reason": str(exc), **base}

    return {
        "status": "success" if completed.returncode == 0 else "failed",
        "returncode": completed.returncode,
        "output": _truncate(completed.stdout or ""),
        "stderr": _truncate(completed.stderr or ""),
        **base,
    }


# --------------------------------------------------------------------------- #
# Guarded HTTP helpers
# --------------------------------------------------------------------------- #
def _reason_is_dry_run(reason: str) -> bool:
    text = str(reason or "").lower()
    return "authorization" in text or "disabled" in text


def check_live_gate(
    target: str,
    tool_name: str,
    *,
    planned: dict[str, Any] | None = None,
    policy: ScopePolicy | None = None,
) -> dict[str, Any] | None:
    """Return ``None`` when live execution is allowed, else a dry-run/blocked dict.

    Dry-run occurs when authorization/live flags are missing; out-of-scope or
    malformed targets are always ``blocked``.
    """
    active = policy or get_active_policy()
    allowed, reason = active.live_execution_allowed(target)
    if allowed:
        return None
    result: dict[str, Any] = {
        "status": "dry_run" if _reason_is_dry_run(reason) else "blocked",
        "reason": reason,
        "tool": tool_name,
        "target": target,
    }
    if planned is not None:
        result["planned_request"] = planned
    return result


@dataclass
class HttpResponse:
    """Minimal HTTP response used by the guarded HTTP client."""

    status_code: int
    headers: dict[str, str]
    body: str
    final_url: str


class ScopeViolation(Exception):
    """Raised when a live request tries to leave the engagement scope."""


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every redirect target against scope."""

    def __init__(self, policy: ScopePolicy) -> None:
        super().__init__()
        self.policy = policy

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if urlsplit(newurl).scheme.lower() not in ("http", "https"):
            raise ScopeViolation("Redirect to a non-HTTP(S) scheme was blocked")
        if not self.policy.target_in_scope(newurl):
            raise ScopeViolation(
                f"Redirect to '{newurl}' is outside the engagement scope"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _decode_body(raw: bytes, headers: Any) -> str:
    charset = "utf-8"
    try:
        if headers is not None and hasattr(headers, "get_content_charset"):
            charset = headers.get_content_charset() or "utf-8"
    except Exception:
        charset = "utf-8"
    try:
        return raw.decode(charset, errors="replace")
    except (LookupError, TypeError):
        return raw.decode("utf-8", errors="replace")


def _perform_http_get(
    url: str,
    *,
    timeout: float = 10.0,
    policy: ScopePolicy | None = None,
    max_bytes: int = 200_000,
) -> HttpResponse:
    """Perform a single GET with redirect re-validation (only called when live)."""
    active = policy or get_active_policy()
    opener = urllib.request.build_opener(_ScopedRedirectHandler(active))
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "offensive-multiagent/0.1 (authorized-security-testing)",
            "Accept": "*/*",
        },
        method="GET",
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(max_bytes)
            return HttpResponse(
                status_code=int(getattr(response, "status", response.getcode())),
                headers={str(k): str(v) for k, v in response.headers.items()},
                body=_decode_body(raw, response.headers),
                final_url=str(response.geturl() or url),
            )
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(max_bytes) if exc.fp is not None else b""
        except Exception:
            raw = b""
        return HttpResponse(
            status_code=int(exc.code),
            headers={str(k): str(v) for k, v in (exc.headers or {}).items()},
            body=_decode_body(raw, exc.headers),
            final_url=str(exc.geturl() or url),
        )


def http_get(
    url: str,
    *,
    tool_name: str,
    timeout: float = 10.0,
    policy: ScopePolicy | None = None,
    max_bytes: int = 200_000,
) -> dict[str, Any]:
    """Guarded HTTP GET: dry-run/block unless live execution is authorized and in scope."""
    planned = {"method": "GET", "url": url}
    gate = check_live_gate(url, tool_name, planned=planned, policy=policy)
    if gate is not None:
        return gate

    active = policy or get_active_policy()
    try:
        response = _perform_http_get(
            url, timeout=timeout, policy=active, max_bytes=max_bytes
        )
    except ScopeViolation as exc:
        return {
            "status": "blocked",
            "tool": tool_name,
            "target": url,
            "reason": str(exc),
            "planned_request": planned,
        }
    except TimeoutError:
        return {
            "status": "timeout",
            "tool": tool_name,
            "target": url,
            "reason": f"Request timed out after {timeout}s",
            "planned_request": planned,
        }
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {
            "status": "failed",
            "tool": tool_name,
            "target": url,
            "reason": str(exc),
            "planned_request": planned,
        }

    return {
        "status": "success",
        "tool": tool_name,
        "target": url,
        "status_code": response.status_code,
        "headers": dict(response.headers),
        "body": _truncate(response.body, 100_000),
        "final_url": response.final_url,
    }
