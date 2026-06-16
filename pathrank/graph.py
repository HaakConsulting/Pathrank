"""Graph model + path enumeration over a BloodHound-style export.

Input is a normalized graph (nodes + directed edges) plus a set of attacker-
owned nodes. We enumerate simple paths from owned nodes outward, which the
scorer then ranks by business impact.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    kind: str
    lastseen: str | None = None


@dataclass
class Node:
    id: str
    name: str
    type: str


@dataclass
class Graph:
    domain: str
    nodes: dict[str, Node]
    edges_from: dict[str, list[Edge]]
    owned: set[str]

    @classmethod
    def load(cls, path: str | Path) -> "Graph":
        data = json.loads(Path(path).read_text())
        if not isinstance(data, dict):
            raise ValueError("graph file must be a JSON object")
        nodes: dict[str, Node] = {}
        for n in data.get("nodes") or []:
            if not isinstance(n, dict) or not n.get("id"):
                continue
            nid = n["id"]
            nodes[nid] = Node(nid, n.get("name") or nid, n.get("type") or "Base")
        edges_from: dict[str, list[Edge]] = {}
        for e in data.get("edges") or []:
            if not isinstance(e, dict) or not e.get("source") or not e.get("target"):
                continue
            edges_from.setdefault(e["source"], []).append(
                Edge(e["source"], e["target"], e.get("kind") or "Unknown",
                     e.get("lastseen"))
            )
        meta = data.get("meta") or {}
        return cls(
            domain=meta.get("domain", "UNKNOWN") if isinstance(meta, dict) else "UNKNOWN",
            nodes=nodes,
            edges_from=edges_from,
            owned=set(data.get("owned") or []),
        )

    def name(self, node_id: str) -> str:
        n = self.nodes.get(node_id)
        return n.name if n else node_id

    def enumerate_paths(self, max_depth: int = 8,
                        max_paths: int = 200_000) -> list[list[Edge]]:
        """All simple paths starting from owned nodes (DFS, no revisits).

        Hard-capped at ``max_paths``: the input is an untrusted BloodHound
        export, and simple-path enumeration grows factorially on dense graphs
        (a 14-node complete graph yields ~62M paths). On hitting the cap we
        stop and warn rather than exhaust memory."""
        paths: list[list[Edge]] = []
        capped = False

        def dfs(current: str, visited: set[str], trail: list[Edge]):
            nonlocal capped
            if len(paths) >= max_paths:
                capped = True
                return
            if trail:
                paths.append(list(trail))
            if len(trail) >= max_depth:
                return
            for edge in self.edges_from.get(current, []):
                if edge.target in visited:
                    continue
                visited.add(edge.target)
                trail.append(edge)
                dfs(edge.target, visited, trail)
                trail.pop()
                visited.remove(edge.target)
                if capped:
                    return

        for start in self.owned:
            dfs(start, {start}, [])
            if capped:
                break
        if capped:
            print(f"  ! path enumeration capped at {max_paths:,}; results are "
                  f"partial (graph too dense or max_depth too high)",
                  file=sys.stderr)
        return paths
