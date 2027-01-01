"""Shared defaults for ADK agent builders."""

from __future__ import annotations

import os
from typing import Any

DEFAULT_MODEL = "gemini-3.8-flash"


def resolve_model(model: Any = None) -> str:
    """Return the configured model, honoring ``OFFENSIVE_MODEL`` when unset."""
    if model is not None and str(model).strip():
        return str(model).strip()
    env_value = os.getenv("OFFENSIVE_MODEL", "").strip()
    return env_value or DEFAULT_MODEL
