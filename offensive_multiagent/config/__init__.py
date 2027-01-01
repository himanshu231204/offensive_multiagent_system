"""YAML configuration helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

CONFIG_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = CONFIG_DIR / "engagement_config.yaml"
DEFAULT_WEIGHTS_PATH = CONFIG_DIR / "decision_weights.yaml"
DEFAULT_TOOL_REGISTRY_PATH = CONFIG_DIR / "tool_registry.yaml"


def resolve_config_path(source: str | Path) -> Path:
    """Resolve an absolute path, a cwd-relative path, or a file in config/."""
    path = Path(source)
    if path.exists():
        return path
    candidate = CONFIG_DIR / path
    if candidate.exists():
        return candidate
    raise FileNotFoundError(f"Configuration file not found: {source}")


def load_yaml(source: str | Path) -> dict[str, Any]:
    """Load a YAML file and return a mapping (empty dict for an empty file)."""
    path = resolve_config_path(source)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Configuration root must be a mapping: {path}")
    return data
