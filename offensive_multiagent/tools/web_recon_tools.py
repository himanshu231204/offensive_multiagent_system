"""Guarded web reconnaissance tools.

All tools are dry-run unless the active policy is authorized, live-enabled, and
the URL is in scope. Live requests go through ``safety.http_get`` which
re-validates redirect targets against scope.
"""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from offensive_multiagent.tools.safety import check_live_gate, http_get

CMS_MARKERS: dict[str, tuple[str, ...]] = {
    "wordpress": ("wp-content", "wp-includes", "/wp-json", "wp-emoji"),
    "drupal": ("drupal", "/sites/default/files", "sites/default/files"),
    "joomla": ("/media/jui/", "joomla", "/components/com_"),
    "magento": ("magento", "static/version", "frontend/magento"),
}

TECH_PATTERNS: dict[str, tuple[str, ...]] = {
    "wordpress": ("wp-content", "wp-includes", "wp-json"),
    "drupal": ("sites/default/files", "drupal"),
    "joomla": ("/media/jui/", "joomla"),
    "react": ("react-dom", "data-reactroot", "react.production"),
    "angular": ("ng-app", "ng-version", "angular.min.js"),
    "vue": ("vue.js", "vue.min.js", "data-v-"),
    "jquery": ("jquery"),
    "bootstrap": ("bootstrap.min.css", "bootstrap.min.js", "bootstrap.css"),
    "laravel": ("laravel_session", "laravel"),
    "django": ("csrfmiddlewaretoken", "django"),
    "nextjs": ("__next_data__", "/_next/static/"),
    "tomcat": ("tomcat", "jsessionid"),
    "shopify": ("cdn.shopify.com", "shopify"),
}


class _PageParser(HTMLParser):
    """Collect links, form actions, and script sources from an HTML page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[str] = []
        self.scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        tag = tag.lower()
        if tag in ("a", "link", "area") and values.get("href"):
            self.links.append(values["href"].strip())
        elif tag in ("script", "img", "iframe") and values.get("src"):
            source = values["src"].strip()
            self.scripts.append(source)
            self.links.append(source)
        elif tag == "form" and values.get("action"):
            self.forms.append(values["action"].strip())


def _parse_page(html: str) -> _PageParser:
    parser = _PageParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    return parser


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _absolute_links(base_url: str, raw_links: list[str]) -> list[str]:
    host = _host(base_url)
    result: list[str] = []
    seen: set[str] = set()
    for raw in raw_links:
        if not raw or raw.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            continue
        absolute = urljoin(base_url, raw)
        try:
            parts = urlsplit(absolute)
        except ValueError:
            continue
        if parts.scheme.lower() not in ("http", "https"):
            continue
        if (parts.hostname or "").lower() != host:
            continue
        clean = parts._replace(fragment="").geturl()
        if clean not in seen:
            seen.add(clean)
            result.append(clean)
    return result


def _as_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def crawl_website(
    url: str,
    max_depth: int = 2,
    max_pages: int = 20,
    timeout: int = 10,
) -> dict[str, Any]:
    """Plan or run a same-host crawl starting from ``url``.

    Args:
        url: Starting URL inside the engagement scope.
        max_depth: Maximum link depth from the starting page (0-5).
        max_pages: Maximum number of pages to fetch (1-100).
        timeout: Per-request timeout in seconds.
    """
    depth_limit = _as_int(max_depth, 2, 0, 5)
    page_limit = _as_int(max_pages, 20, 1, 100)
    planned = {
        "method": "GET",
        "url": str(url),
        "max_depth": depth_limit,
        "max_pages": page_limit,
    }
    gate = check_live_gate(str(url), "crawl_website", planned=planned)
    if gate is not None:
        return gate

    start_host = _host(str(url))
    visited: set[str] = set()
    queue: list[tuple[str, int]] = [(str(url), 0)]
    pages: list[dict[str, Any]] = []
    while queue and len(pages) < page_limit:
        current, level = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        response = http_get(current, tool_name="crawl_website", timeout=timeout)
        if response.get("status") != "success":
            if current == str(url):
                return response
            continue
        final_url = str(response.get("final_url") or current)
        parser = _parse_page(str(response.get("body", "")))
        links = _absolute_links(final_url, parser.links)
        pages.append(
            {
                "url": current,
                "status_code": response.get("status_code"),
                "links": links,
            }
        )
        if level < depth_limit and _host(final_url) == start_host:
            for link in links:
                if link not in visited:
                    queue.append((link, level + 1))

    return {
        "status": "success",
        "tool": "crawl_website",
        "target": str(url),
        "pages": pages,
        "count": len(pages),
    }


def discover_endpoints(url: str, timeout: int = 10) -> dict[str, Any]:
    """Plan or discover links, form actions, scripts, and robots.txt paths.

    Args:
        url: Starting URL inside the engagement scope.
        timeout: Per-request timeout in seconds.
    """
    planned = {
        "method": "GET",
        "url": str(url),
        "include": ["links", "forms", "scripts", "robots.txt"],
    }
    gate = check_live_gate(str(url), "discover_endpoints", planned=planned)
    if gate is not None:
        return gate

    response = http_get(str(url), tool_name="discover_endpoints", timeout=timeout)
    if response.get("status") != "success":
        return response
    base = str(response.get("final_url") or url)
    parser = _parse_page(str(response.get("body", "")))
    endpoints = set(_absolute_links(base, parser.links + parser.forms + parser.scripts))
    endpoints.update(_absolute_links(base, parser.scripts))

    robots_url = urljoin(base, "/robots.txt")
    robots = http_get(robots_url, tool_name="discover_endpoints", timeout=timeout)
    if robots.get("status") == "success" and int(robots.get("status_code") or 0) < 400:
        for line in str(robots.get("body", "")).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            field, _, value = stripped.partition(":")
            if field.strip().lower() in ("allow", "disallow") and value.strip():
                if not value.strip().startswith("*"):
                    endpoints.add(urljoin(base, value.strip()))

    ordered = sorted(endpoints)
    return {
        "status": "success",
        "tool": "discover_endpoints",
        "target": str(url),
        "endpoints": ordered,
        "count": len(ordered),
    }


def extract_tech_stack(url: str, timeout: int = 10) -> dict[str, Any]:
    """Plan or fingerprint web technologies from headers and HTML.

    Args:
        url: URL inside the engagement scope.
        timeout: Request timeout in seconds.
    """
    planned = {"method": "GET", "url": str(url)}
    gate = check_live_gate(str(url), "extract_tech_stack", planned=planned)
    if gate is not None:
        return gate
    response = http_get(str(url), tool_name="extract_tech_stack", timeout=timeout)
    if response.get("status") != "success":
        return response
    return {
        "status": "success",
        "tool": "extract_tech_stack",
        "target": str(url),
        "status_code": response.get("status_code"),
        "technologies": detect_technologies(
            response.get("headers", {}), response.get("body", "")
        ),
        "headers": response.get("headers", {}),
    }


def detect_technologies(headers: dict[str, Any], html: str) -> list[str]:
    """Return sorted technology names inferred from response headers and HTML."""
    lowered = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    technologies: set[str] = set()

    server = lowered.get("server", "")
    for name, tokens in {
        "nginx": ("nginx", "openresty"),
        "apache": ("apache",),
        "iis": ("microsoft-iis", "iis"),
        "tomcat": ("tomcat", "coyote"),
        "cloudflare": ("cloudflare",),
        "openresty": ("openresty",),
    }.items():
        if any(token in server for token in tokens):
            technologies.add(name)
    if "openresty" in server:
        technologies.add("openresty")

    powered = lowered.get("x-powered-by", "")
    if "php" in powered:
        technologies.add("php")
    if "asp.net" in powered:
        technologies.add("asp.net")
    if "express" in powered:
        technologies.add("nodejs")
    if "next.js" in powered:
        technologies.add("nextjs")

    cookies = lowered.get("set-cookie", "")
    cookie_markers = {
        "php": "phpsessid",
        "java": "jsessionid",
        "asp.net": "asp.net_sessionid",
        "laravel": "laravel_session",
        "django": "csrftoken",
    }
    for name, marker in cookie_markers.items():
        if marker in cookies:
            technologies.add(name)

    body = str(html or "").lower()
    for name, tokens in TECH_PATTERNS.items():
        if any(token in body for token in tokens):
            technologies.add(name)
    return sorted(technologies)


def grab_headers(url: str, timeout: int = 10) -> dict[str, Any]:
    """Plan or fetch HTTP response headers for a URL.

    Args:
        url: URL inside the engagement scope.
        timeout: Request timeout in seconds.
    """
    planned = {"method": "GET", "url": str(url)}
    gate = check_live_gate(str(url), "grab_headers", planned=planned)
    if gate is not None:
        return gate
    response = http_get(str(url), tool_name="grab_headers", timeout=timeout)
    if response.get("status") != "success":
        return response
    return {
        "status": "success",
        "tool": "grab_headers",
        "target": str(url),
        "status_code": response.get("status_code"),
        "headers": response.get("headers", {}),
        "final_url": response.get("final_url", str(url)),
    }
