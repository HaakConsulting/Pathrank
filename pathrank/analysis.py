"""Graph-theoretic analysis: the part BloodHound (CE) does not do.

BloodHound shows *paths*. This module ranks *nodes* and *edges* by their
structural leverage over the attack surface, and computes the minimal set of
fixes that disconnects the attacker's foothold from every crown jewel:

  - blast_radius(n)   how many crown jewels become reachable once you own n
                      (BFS over the viable attack graph). "What does standing
                      here buy me?"
  - choke_points(e)   how many crown-jewel paths run through edge e, and how
                      many jewels go dark if you remove it. The defender's
                      highest-ROI cut.
  - min_cut()         the smallest set of edges that, removed, disconnects all
                      owned nodes from all crown jewels. The one-line answer a
                      consultant cannot compute by hand on a large domain.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from .edges import is_structural, weight
from .graph import Edge, Graph

CROWN_JEWEL_FLOOR = 6.0
VIABILITY_FLOOR = 0.3      # ignore edges too flaky to count as real leverage
_INF = 1 << 30


def crown_jewels(graph: Graph, criticality) -> set[str]:
    jewels = set()
    for nid in graph.nodes:
        if criticality(nid) >= CROWN_JEWEL_FLOOR:
            jewels.add(nid)
    return jewels


def _viable_adjacency(graph: Graph) -> dict[str, set[str]]:
    adj: dict[str, set[str]] = defaultdict(set)
    for src, edges in graph.edges_from.items():
        for e in edges:
            if is_structural(e.kind) or weight(e.kind) >= VIABILITY_FLOOR:
                adj[src].add(e.target)
    return adj


def blast_radius(graph: Graph, criticality) -> dict[str, int]:
    """Per node: count of distinct crown jewels reachable over viable edges."""
    adj = _viable_adjacency(graph)
    jewels = crown_jewels(graph, criticality)

    def reach(start: str) -> int:
        seen = {start}
        q = deque([start])
        hit = 0
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if nxt in seen:
                    continue
                seen.add(nxt)
                if nxt in jewels:
                    hit += 1
                q.append(nxt)
        return hit

    return {nid: reach(nid) for nid in graph.nodes}


# ---- max-flow / min-cut (Edmonds-Karp on unit-ish capacities) -------------

def _build_capacities(graph: Graph, criticality):
    """Directed capacity graph: super-source -> owned, jewels -> super-sink,
    each attack edge capacity = number of parallel edges between the pair."""
    SRC, SINK = "__SRC__", "__SINK__"
    cap: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    edge_kinds: dict[tuple[str, str], list[str]] = defaultdict(list)

    for src, edges in graph.edges_from.items():
        for e in edges:
            cap[src][e.target] += 1
            edge_kinds[(src, e.target)].append(e.kind)

    for o in graph.owned:
        cap[SRC][o] = _INF
    for j in crown_jewels(graph, criticality):
        cap[j][SINK] = _INF
    return cap, edge_kinds, SRC, SINK


def _bfs_augment(cap, flow, src, sink):
    parent = {src: None}
    q = deque([src])
    while q:
        u = q.popleft()
        for v, c in cap[u].items():
            residual = c - flow[u][v]
            if residual > 0 and v not in parent:
                parent[v] = u
                if v == sink:
                    return parent
                q.append(v)
    return None


def min_cut(graph: Graph, criticality) -> list[tuple[str, str]]:
    """Minimal set of (source, target) edges disconnecting owned from jewels."""
    cap, edge_kinds, SRC, SINK = _build_capacities(graph, criticality)
    flow: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    # ensure reverse residual entries exist
    for u in list(cap):
        for v in list(cap[u]):
            cap[v][u] += 0

    while True:
        parent = _bfs_augment(cap, flow, SRC, SINK)
        if parent is None:
            break
        # bottleneck
        v, bottleneck = SINK, _INF
        while parent[v] is not None:
            u = parent[v]
            bottleneck = min(bottleneck, cap[u][v] - flow[u][v])
            v = u
        v = SINK
        while parent[v] is not None:
            u = parent[v]
            flow[u][v] += bottleneck
            flow[v][u] -= bottleneck
            v = u

    # reachable set in residual graph from SRC = source side of the cut
    reachable = {SRC}
    q = deque([SRC])
    while q:
        u = q.popleft()
        for v, c in cap[u].items():
            if c - flow[u][v] > 0 and v not in reachable:
                reachable.add(v)
                q.append(v)

    cut: list[tuple[str, str]] = []
    for u in reachable:
        for v, c in cap[u].items():
            if c > 0 and c < _INF and v not in reachable and (u, v) in edge_kinds:
                cut.append((u, v))
    return cut


# ---- choke-point scoring ---------------------------------------------------

@dataclass
class Choke:
    source: str
    target: str
    kind: str
    paths_through: int      # crown-jewel paths riding this edge
    jewels_cut: int         # jewels that go unreachable if removed


def choke_points(graph: Graph, criticality, jewel_paths: list[list[Edge]]) -> list[Choke]:
    """Rank edges by how many crown-jewel paths run through them."""
    freq: dict[tuple[str, str, str], int] = defaultdict(int)
    for path in jewel_paths:
        for e in path:
            freq[(e.source, e.target, e.kind)] += 1

    base = _reachable_jewel_set(graph, criticality)
    out: list[Choke] = []
    for (s, t, kind), n in freq.items():
        jewels_cut = len(base - _reachable_jewel_set(graph, criticality, drop=(s, t)))
        out.append(Choke(s, t, kind, n, jewels_cut))
    out.sort(key=lambda c: (c.jewels_cut, c.paths_through), reverse=True)
    return out


def _reachable_jewel_set(graph: Graph, criticality, drop: tuple[str, str] | None = None) -> set[str]:
    adj = _viable_adjacency(graph)
    jewels = crown_jewels(graph, criticality)
    found: set[str] = set()
    for start in graph.owned:
        seen = {start}
        q = deque([start])
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if drop == (cur, nxt) or nxt in seen:
                    continue
                seen.add(nxt)
                if nxt in jewels:
                    found.add(nxt)
                q.append(nxt)
    return found
