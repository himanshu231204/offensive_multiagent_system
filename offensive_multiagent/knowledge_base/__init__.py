"""Static offensive-security knowledge base."""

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

__all__ = [
    "get_tool_metadata",
    "infer_service",
    "list_cves",
    "list_tools",
    "lookup_cves",
    "match_patterns",
    "profile_targets",
]
