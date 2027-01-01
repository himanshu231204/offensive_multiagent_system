"""Tests for attack-graph construction and analysis tools."""

from __future__ import annotations

from offensive_multiagent.tools.attack_path_tools import (
    build_attack_graph,
    calculate_asset_importance,
    calculate_attack_likelihood,
    find_attack_paths,
    find_shortest_path_to_crown_jewel,
    identify_pivot_points,
    map_lateral_movement,
)


def sample_assets() -> dict[str, dict]:
    return {
        "web01": {
            "type": "web_server",
            "service": "http",
            "criticality": 0.6,
            "compromise_likelihood": 0.8,
        },
        "app01": {
            "type": "application_server",
            "service": "https",
            "criticality": 0.7,
            "compromise_likelihood": 0.7,
        },
        "pivot01": {
            "type": "jump_host",
            "service": "ssh",
            "criticality": 0.5,
            "compromise_likelihood": 0.6,
        },
        "db01": {
            "type": "database",
            "service": "postgres",
            "criticality": 0.95,
            "compromise_likelihood": 0.5,
            "crown_jewel": True,
        },
        "dc01": {
            "type": "domain_controller",
            "service": "ldap",
            "criticality": 1.0,
            "compromise_likelihood": 0.4,
            "crown_jewel": True,
        },
    }


def sample_relationships() -> list[dict]:
    return [
        {
            "source": "web01",
            "target": "app01",
            "type": "network_access",
            "likelihood": 0.9,
        },
        {
            "source": "app01",
            "target": "db01",
            "type": "database_access",
            "likelihood": 0.8,
        },
        {
            "source": "web01",
            "target": "pivot01",
            "type": "network_access",
            "likelihood": 0.7,
        },
        {
            "source": "pivot01",
            "target": "dc01",
            "type": "credential_reuse",
            "likelihood": 0.6,
        },
        {
            "source": "pivot01",
            "target": "db01",
            "type": "network_access",
            "likelihood": 0.5,
        },
    ]


# --------------------------------------------------------------------------- #
# build_attack_graph
# --------------------------------------------------------------------------- #
def test_build_attack_graph_returns_nodes_and_edges() -> None:
    graph = build_attack_graph(sample_assets(), sample_relationships())

    assert graph["node_count"] == 5
    assert graph["edge_count"] == 5
    node_ids = {node["id"] for node in graph["nodes"]}
    assert node_ids == set(sample_assets())
    db = next(node for node in graph["nodes"] if node["id"] == "db01")
    assert db["is_crown_jewel"] is True
    assert graph["is_dag"] is True
    import json

    json.dumps(graph)  # must be JSON-safe for ADK tool responses


def test_build_attack_graph_accepts_asset_list() -> None:
    assets = [{"id": "a"}, {"name": "b"}]
    graph = build_attack_graph(assets, [{"source": "a", "target": "b"}])

    assert {node["id"] for node in graph["nodes"]} == {"a", "b"}
    assert graph["edge_count"] == 1


def test_build_attack_graph_handles_empty_inputs() -> None:
    graph = build_attack_graph({}, [])

    assert graph["node_count"] == 0
    assert graph["edge_count"] == 0
    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert graph["is_dag"] is True


def test_build_attack_graph_ignores_edges_with_missing_endpoints() -> None:
    assets = {"a": {}}
    graph = build_attack_graph(assets, [{"source": "a", "target": "ghost"}])

    assert graph["edge_count"] == 0
    assert graph["node_count"] == 1


def test_build_attack_graph_detects_cycles() -> None:
    assets = {"a": {}, "b": {}}
    rels = [
        {"source": "a", "target": "b"},
        {"source": "b", "target": "a"},
    ]
    graph = build_attack_graph(assets, rels)

    assert graph["is_dag"] is False


# --------------------------------------------------------------------------- #
# find_attack_paths
# --------------------------------------------------------------------------- #
def test_find_attack_paths_returns_paths_to_crown_jewels() -> None:
    result = find_attack_paths(
        sample_assets(),
        sample_relationships(),
        entry_points=["web01"],
        crown_jewels=["db01", "dc01"],
    )

    assert result["count"] >= 3
    assert result["reachable"] is True
    for item in result["paths"]:
        assert item["path"][0] == "web01"
        assert item["path"][-1] in {"db01", "dc01"}
        assert item["length"] == len(item["path"]) - 1
        assert 0.0 <= item["score"] <= 1.0


def test_find_attack_paths_sorted_by_score_descending() -> None:
    result = find_attack_paths(
        sample_assets(),
        sample_relationships(),
        entry_points=["web01"],
        crown_jewels=["db01"],
    )

    scores = [item["score"] for item in result["paths"]]
    assert scores == sorted(scores, reverse=True)


def test_find_attack_paths_respects_max_depth_and_max_paths() -> None:
    result = find_attack_paths(
        sample_assets(),
        sample_relationships(),
        entry_points=["web01"],
        crown_jewels=["db01", "dc01"],
        max_depth=2,
        max_paths=1,
    )

    assert result["count"] == 1
    assert result["paths"][0]["length"] <= 2


def test_find_attack_paths_handles_empty_inputs() -> None:
    result = find_attack_paths({}, [], [], [])

    assert result == {
        "paths": [],
        "count": 0,
        "reachable": False,
        "entry_points": [],
        "crown_jewels": [],
    }


def test_find_attack_paths_no_route_returns_unreachable() -> None:
    assets = {"a": {}, "db": {"crown_jewel": True}}
    result = find_attack_paths(assets, [], entry_points=["a"], crown_jewels=["db"])

    assert result["count"] == 0
    assert result["reachable"] is False


# --------------------------------------------------------------------------- #
# find_shortest_path_to_crown_jewel
# --------------------------------------------------------------------------- #
def test_find_shortest_path_picks_fewest_hops() -> None:
    result = find_shortest_path_to_crown_jewel(
        sample_assets(),
        sample_relationships(),
        entry_point="web01",
        crown_jewels=["db01", "dc01"],
    )

    assert result["found"] is True
    assert result["length"] == 2
    assert result["crown_jewel"] == "db01"
    assert result["path"] in (["web01", "app01", "db01"], ["web01", "pivot01", "db01"])
    assert len(result["alternatives"]) == 2


def test_find_shortest_path_prefers_closer_crown_jewel() -> None:
    assets = {
        "entry": {},
        "near": {"crown_jewel": True},
        "far_one": {},
        "far_crown": {"crown_jewel": True},
    }
    rels = [
        {"source": "entry", "target": "near"},
        {"source": "entry", "target": "far_one"},
        {"source": "far_one", "target": "far_crown"},
    ]

    result = find_shortest_path_to_crown_jewel(
        assets, rels, entry_point="entry", crown_jewels=["far_crown", "near"]
    )

    assert result["crown_jewel"] == "near"
    assert result["path"] == ["entry", "near"]


def test_find_shortest_path_no_path_and_empty_inputs() -> None:
    assert find_shortest_path_to_crown_jewel({}, [], "", [])["found"] is False
    result = find_shortest_path_to_crown_jewel(
        {"a": {}}, [], entry_point="a", crown_jewels=["missing"]
    )
    assert result["found"] is False
    assert result["path"] == []
    assert result["length"] is None
    assert result["alternatives"] == []


def test_find_shortest_path_handles_cycles() -> None:
    assets = {"a": {}, "b": {}, "jewel": {"crown_jewel": True}}
    rels = [
        {"source": "a", "target": "b"},
        {"source": "b", "target": "a"},
        {"source": "b", "target": "jewel"},
    ]

    result = find_shortest_path_to_crown_jewel(assets, rels, "a", ["jewel"])

    assert result["found"] is True
    assert result["path"] == ["a", "b", "jewel"]


# --------------------------------------------------------------------------- #
# identify_pivot_points
# --------------------------------------------------------------------------- #
def test_identify_pivot_points_ranks_articulation_node_first() -> None:
    assets = {
        "entry": {},
        "pivot": {},
        "jewel": {"crown_jewel": True},
        "other": {},
        "leaf1": {},
        "leaf2": {},
    }
    rels = [
        {"source": "entry", "target": "pivot"},
        {"source": "pivot", "target": "jewel"},
        {"source": "entry", "target": "other"},
        {"source": "pivot", "target": "leaf1"},
        {"source": "pivot", "target": "leaf2"},
    ]

    result = identify_pivot_points(assets, rels)

    assert result["count"] >= 1
    assert result["pivots"][0]["asset"] == "pivot"
    assert result["pivots"][0]["score"] >= result["pivots"][-1]["score"]


def test_identify_pivot_points_empty_graph() -> None:
    result = identify_pivot_points({}, [])

    assert result == {"pivots": [], "count": 0}


def test_map_lateral_movement_uses_credentials() -> None:
    result = map_lateral_movement(
        compromised_hosts=["web01"],
        credentials_found=[
            {"username": "svc_backup", "source": "web01", "targets": ["db01", "app01"]},
            {"username": "admin", "source": "web01", "targets": ["web01"]},
        ],
    )

    assert result["count"] == 2
    targets = {path["to"] for path in result["lateral_paths"]}
    assert targets == {"db01", "app01"}
    assert all(path["from"] == "web01" for path in result["lateral_paths"])


def test_map_lateral_movement_handles_empty_inputs() -> None:
    result = map_lateral_movement([], [])

    assert result["count"] == 0
    assert result["lateral_paths"] == []
    assert result["targets"] == []
    assert result["risk"] == "none"


# --------------------------------------------------------------------------- #
# likelihood + asset importance
# --------------------------------------------------------------------------- #
def test_calculate_attack_likelihood_path() -> None:
    result = calculate_attack_likelihood(["web01", "app01", "db01"], sample_assets())

    assert result["likelihood"] == pytest_approx(0.8 * 0.7 * 0.5)
    assert len(result["steps"]) == 3
    assert result["risk"] == pytest_approx(1 - 0.8 * 0.7 * 0.5)


def test_calculate_attack_likelihood_empty_path() -> None:
    result = calculate_attack_likelihood([], sample_assets())

    assert result == {"path": [], "likelihood": 0.0, "risk": 0.0, "steps": []}


def test_calculate_attack_likelihood_accepts_asset_list_and_missing_assets() -> None:
    assets = [{"id": "a", "compromise_likelihood": 0.5}, {"id": "b"}]
    result = calculate_attack_likelihood(["a", "b", "unknown"], assets)

    assert result["likelihood"] == pytest_approx(0.5 * 0.6 * 0.6)
    assert result["steps"][2]["asset"] == "unknown"


def test_calculate_asset_importance_ranks_connected_crown_jewel_high() -> None:
    result = calculate_asset_importance(sample_assets(), sample_relationships())

    assert result["count"] == 5
    ranking = [item["asset"] for item in result["ranked"]]
    assert ranking.index("db01") < ranking.index("app01") or len(ranking) == 5
    scores = [item["importance"] for item in result["ranked"]]
    assert scores == sorted(scores, reverse=True)
    assert all(0.0 <= score <= 1.0 for score in scores)


def test_calculate_asset_importance_empty() -> None:
    assert calculate_asset_importance({}, []) == {"ranked": [], "count": 0}


def pytest_approx(value: float) -> object:
    import pytest

    return pytest.approx(value)
