"""Attack-path graph analysis built on NetworkX.

All functions are deterministic, JSON-safe, and tolerate empty or malformed
inputs. Assets may be supplied as ``{id: {...}}`` or as a list of dicts with an
``id``/``name`` field. Relationships are dicts with ``source``/``target``
(``from``/``to`` accepted) and an optional ``likelihood`` in ``[0, 1]``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from itertools import pairwise
from typing import Any

import networkx as nx

DEFAULT_EDGE_LIKELIHOOD = 0.5
DEFAULT_COMPROMISE_LIKELIHOOD = 0.6


def _clamp(
    value: Any, low: float = 0.0, high: float = 1.0, default: float = 0.0
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return max(low, min(high, number))


def _asset_map(assets: Any) -> dict[str, dict[str, Any]]:
    """Normalize asset collections into ``{asset_id: asset_dict}``."""
    result: dict[str, dict[str, Any]] = {}
    if isinstance(assets, Mapping):
        for key, value in assets.items():
            asset_id = str(key).strip()
            if not asset_id:
                continue
            result[asset_id] = dict(value) if isinstance(value, Mapping) else {}
        return result
    if isinstance(assets, (list, tuple, set)):
        for item in assets:
            if not isinstance(item, Mapping):
                continue
            asset_id = str(
                item.get("id") or item.get("name") or item.get("hostname") or ""
            ).strip()
            if asset_id:
                record = dict(item)
                record.setdefault("id", asset_id)
                result[asset_id] = record
    return result


def _is_crown_jewel(asset: Mapping[str, Any]) -> bool:
    return bool(asset.get("crown_jewel") or asset.get("is_crown_jewel"))


def _edge_pairs(relationships: Any) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    if not isinstance(relationships, (list, tuple)):
        return edges
    for rel in relationships:
        if not isinstance(rel, Mapping):
            continue
        source = str(rel.get("source") or rel.get("from") or "").strip()
        target = str(rel.get("target") or rel.get("to") or "").strip()
        if not source or not target:
            continue
        edges.append(
            {
                "source": source,
                "target": target,
                "type": str(
                    rel.get("type") or rel.get("relationship") or "network_access"
                ),
                "likelihood": _clamp(
                    rel.get("likelihood", rel.get("weight")),
                    default=DEFAULT_EDGE_LIKELIHOOD,
                ),
            }
        )
    return edges


def _build_digraph(
    asset_map: Mapping[str, Mapping[str, Any]], relationships: Any
) -> nx.DiGraph:
    graph = nx.DiGraph()
    for asset_id, asset in asset_map.items():
        graph.add_node(asset_id, **dict(asset))
    for edge in _edge_pairs(relationships):
        if edge["source"] in graph and edge["target"] in graph:
            graph.add_edge(
                edge["source"],
                edge["target"],
                type=edge["type"],
                likelihood=edge["likelihood"],
            )
    return graph


def _path_edge_details(graph: nx.DiGraph, path: list[str]) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for source, target in pairwise(path):
        data = graph.get_edge_data(source, target) or {}
        details.append(
            {
                "source": source,
                "target": target,
                "type": data.get("type", "network_access"),
                "likelihood": float(data.get("likelihood", DEFAULT_EDGE_LIKELIHOOD)),
            }
        )
    return details


# --------------------------------------------------------------------------- #
# Public tools
# --------------------------------------------------------------------------- #
def build_attack_graph(assets: Any, relationships: Any) -> dict[str, Any]:
    """Build a directed attack graph from assets and their relationships.

    Args:
        assets: Mapping ``{asset_id: asset_dict}`` or list of asset dicts.
        relationships: List of relationship dicts (source/target/likelihood).

    Returns:
        Dict with ``nodes``, ``edges``, ``node_count``, ``edge_count``, ``is_dag``.
    """
    asset_map = _asset_map(assets)
    graph = _build_digraph(asset_map, relationships)
    nodes = [
        {
            "id": node_id,
            "type": str(asset.get("type") or "unknown"),
            "service": str(asset.get("service") or ""),
            "criticality": _clamp(asset.get("criticality"), default=0.5),
            "is_crown_jewel": _is_crown_jewel(asset),
        }
        for node_id, asset in sorted(asset_map.items())
    ]
    edges = sorted(
        (
            {
                "source": edge["source"],
                "target": edge["target"],
                "type": edge["type"],
                "likelihood": edge["likelihood"],
            }
            for edge in _edge_pairs(relationships)
            if edge["source"] in graph and edge["target"] in graph
        ),
        key=lambda e: (e["source"], e["target"]),
    )
    return {
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "is_dag": nx.is_directed_acyclic_graph(graph)
        if graph.number_of_nodes()
        else True,
    }


def find_attack_paths(
    assets: Any,
    relationships: Any,
    entry_points: Iterable[str] | None = None,
    crown_jewels: Iterable[str] | None = None,
    max_depth: int = 5,
    max_paths: int = 25,
) -> dict[str, Any]:
    """Enumerate simple paths from entry points to crown jewels.

    Paths are scored by the product of edge likelihoods and sorted by
    descending score (ties: shorter path, then lexicographic).
    """
    asset_map = _asset_map(assets)
    graph = _build_digraph(asset_map, relationships)
    entries = [str(e) for e in (entry_points or []) if str(e) in graph]
    jewels = [str(j) for j in (crown_jewels or []) if str(j) in graph]
    base = {
        "paths": [],
        "count": 0,
        "reachable": False,
        "entry_points": entries,
        "crown_jewels": jewels,
    }
    if not entries or not jewels or graph.number_of_nodes() == 0:
        return base

    try:
        depth = max(1, int(max_depth))
    except (TypeError, ValueError):
        depth = 5
    try:
        limit = max(1, int(max_paths))
    except (TypeError, ValueError):
        limit = 25

    path_items: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for entry in entries:
        for jewel in jewels:
            if entry == jewel:
                candidate_path = [entry]
                if tuple(candidate_path) not in seen:
                    seen.add(tuple(candidate_path))
                    path_items.append(
                        {
                            "path": candidate_path,
                            "length": 0,
                            "score": 1.0,
                            "crown_jewel": jewel,
                            "edges": [],
                        }
                    )
                continue
            try:
                simple_paths = nx.all_simple_paths(graph, entry, jewel, cutoff=depth)
            except (nx.NetworkXError, nx.NodeNotFound, ValueError):
                continue
            for path in simple_paths:
                key = tuple(path)
                if key in seen:
                    continue
                seen.add(key)
                edges = _path_edge_details(graph, path)
                score = 1.0
                for edge in edges:
                    score *= float(edge["likelihood"])
                path_items.append(
                    {
                        "path": list(path),
                        "length": len(path) - 1,
                        "score": round(_clamp(score), 6),
                        "crown_jewel": jewel,
                        "edges": edges,
                    }
                )

    path_items.sort(key=lambda item: (-item["score"], item["length"], item["path"]))
    selected = path_items[:limit]
    return {
        "paths": selected,
        "count": len(selected),
        "reachable": bool(selected),
        "entry_points": entries,
        "crown_jewels": jewels,
    }


def find_shortest_path_to_crown_jewel(
    assets: Any,
    relationships: Any,
    entry_point: str,
    crown_jewels: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Find the fewest-hop path from ``entry_point`` to any crown jewel.

    Returns the best path plus the best path to every other reachable crown
    jewel in ``alternatives``.
    """
    asset_map = _asset_map(assets)
    graph = _build_digraph(asset_map, relationships)
    entry = str(entry_point or "")
    jewels = [str(j) for j in (crown_jewels or []) if str(j) in graph]
    empty = {
        "found": False,
        "path": [],
        "length": None,
        "crown_jewel": None,
        "alternatives": [],
    }
    if not entry or entry not in graph or not jewels:
        return empty

    candidates: list[dict[str, Any]] = []
    for index, jewel in enumerate(jewels):
        if jewel == entry:
            candidates.append(
                {"crown_jewel": jewel, "path": [entry], "length": 0, "_order": index}
            )
            continue
        try:
            path = nx.shortest_path(graph, entry, jewel)
        except (nx.NetworkXNoPath, nx.NodeNotFound, nx.NetworkXError):
            continue
        candidates.append(
            {
                "crown_jewel": jewel,
                "path": list(path),
                "length": len(path) - 1,
                "_order": index,
            }
        )

    if not candidates:
        return empty
    candidates.sort(key=lambda c: (c["length"], c["_order"], c["path"]))
    best = candidates[0]
    alternatives = [
        {"crown_jewel": c["crown_jewel"], "path": c["path"], "length": c["length"]}
        for c in candidates
    ]
    return {
        "found": True,
        "path": list(best["path"]),
        "length": best["length"],
        "crown_jewel": best["crown_jewel"],
        "alternatives": alternatives,
    }


def identify_pivot_points(assets: Any, relationships: Any) -> dict[str, Any]:
    """Rank assets by how much they bridge the graph (betweenness + degree)."""
    asset_map = _asset_map(assets)
    if not asset_map:
        return {"pivots": [], "count": 0}
    graph = _build_digraph(asset_map, relationships)
    undirected = graph.to_undirected()
    try:
        betweenness = nx.betweenness_centrality(undirected, normalized=True)
    except Exception:
        betweenness = dict.fromkeys(undirected.nodes, 0.0)
    n = max(1, undirected.number_of_nodes() - 1)
    pivots: list[dict[str, Any]] = []
    for node in undirected.nodes:
        degree = int(undirected.degree(node))
        centrality = _clamp(betweenness.get(node, 0.0))
        score = _clamp(0.7 * centrality + 0.3 * (degree / n))
        pivots.append(
            {
                "asset": node,
                "score": round(score, 6),
                "betweenness": round(centrality, 6),
                "degree": degree,
            }
        )
    pivots.sort(key=lambda p: (-p["score"], -p["degree"], p["asset"]))
    return {"pivots": pivots, "count": len(pivots)}


def map_lateral_movement(
    compromised_hosts: Iterable[Any] | None,
    credentials_found: Iterable[Any] | None,
) -> dict[str, Any]:
    """List possible lateral moves from compromised hosts using found credentials."""
    hosts: list[str] = []
    for host in compromised_hosts or []:
        text = str(host or "").strip()
        if text and text not in hosts:
            hosts.append(text)

    lateral_paths: list[dict[str, Any]] = []
    targets: set[str] = set()
    credentials = [c for c in (credentials_found or []) if isinstance(c, Mapping)]
    for credential in credentials:
        source = credential.get("source")
        if source is not None and str(source) in hosts:
            origins = [str(source)]
        elif source is None:
            origins = list(hosts)
        else:
            origins = [str(source)]

        raw_targets = credential.get("targets")
        if raw_targets is None and credential.get("target"):
            raw_targets = [credential.get("target")]
        if not isinstance(raw_targets, (list, tuple, set)):
            raw_targets = []
        destinations = sorted({str(t).strip() for t in raw_targets if str(t).strip()})

        for origin in origins:
            for destination in destinations:
                if destination == origin:
                    continue
                lateral_paths.append(
                    {
                        "from": origin,
                        "to": destination,
                        "via": str(
                            credential.get("username")
                            or credential.get("account")
                            or credential.get("name")
                            or "credential"
                        ),
                        "credential_type": str(credential.get("type") or "password"),
                    }
                )
                targets.add(destination)

    lateral_paths.sort(key=lambda p: (p["from"], p["to"], p["via"]))
    count = len(lateral_paths)
    risk = "high" if count >= 3 else ("medium" if count > 0 else "none")
    return {
        "compromised_hosts": hosts,
        "lateral_paths": lateral_paths,
        "targets": sorted(targets),
        "count": count,
        "risk": risk,
    }


def calculate_attack_likelihood(
    path: Iterable[str] | None, assets: Any
) -> dict[str, Any]:
    """Estimate the likelihood of a compromise path from per-asset likelihoods.

    ``path`` is an ordered list of asset ids. Each asset contributes its
    ``compromise_likelihood`` (default ``0.6`` when unspecified). An empty path
    yields zero likelihood and risk.
    """
    assets_by_id = _asset_map(assets)
    ordered = [str(step) for step in (path or []) if str(step)]
    if not ordered:
        return {"path": [], "likelihood": 0.0, "risk": 0.0, "steps": []}
    steps: list[dict[str, Any]] = []
    likelihood = 1.0
    for asset_id in ordered:
        asset = assets_by_id.get(asset_id, {})
        step_likelihood = _clamp(
            asset.get("compromise_likelihood", DEFAULT_COMPROMISE_LIKELIHOOD),
            default=DEFAULT_COMPROMISE_LIKELIHOOD,
        )
        steps.append({"asset": asset_id, "likelihood": step_likelihood})
        likelihood *= step_likelihood
    likelihood = _clamp(likelihood)
    return {
        "path": ordered,
        "likelihood": round(likelihood, 6),
        "risk": round(_clamp(1.0 - likelihood), 6),
        "steps": steps,
    }


def calculate_asset_importance(assets: Any, relationships: Any) -> dict[str, Any]:
    """Rank assets by degree centrality, criticality, and crown-jewel status."""
    asset_map = _asset_map(assets)
    if not asset_map:
        return {"ranked": [], "count": 0}
    graph = _build_digraph(asset_map, relationships)
    undirected = graph.to_undirected()
    try:
        centrality = nx.degree_centrality(undirected)
    except Exception:
        centrality = dict.fromkeys(undirected.nodes, 0.0)
    ranked: list[dict[str, Any]] = []
    for asset_id, asset in asset_map.items():
        criticality = _clamp(asset.get("criticality"), default=0.5)
        jewel = _is_crown_jewel(asset)
        importance = _clamp(
            0.3 * _clamp(centrality.get(asset_id, 0.0))
            + 0.4 * criticality
            + 0.3 * (1.0 if jewel else 0.0)
        )
        ranked.append(
            {
                "asset": asset_id,
                "importance": round(importance, 6),
                "degree": int(undirected.degree(asset_id))
                if asset_id in undirected
                else 0,
                "criticality": criticality,
                "is_crown_jewel": jewel,
            }
        )
    ranked.sort(key=lambda item: (-item["importance"], -item["degree"], item["asset"]))
    return {"ranked": ranked, "count": len(ranked)}
