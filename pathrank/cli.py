"""CLI: rank attack paths by business impact, and contrast with BloodHound's
shortest-path view to show why impact ranking matters.

    python3 -m pathrank.cli samples/bloodhound_graph.json samples/asset_tiering.json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .analysis import choke_points, crown_jewels, min_cut
from .bhce import load_bhce
from .graph import Graph
from .scorer import Tiering, rank


def _load_graph(spec: str, owned_file: str | None) -> Graph:
    """Accept either a normalized graph JSON, or a real BloodHound CE export
    (directory of JSONs or a .zip). For an export, owned nodes come from an
    optional owned.json list (SharpHound does not record them)."""
    p = Path(spec)
    if p.is_dir() or p.suffix.lower() == ".zip":
        owned = json.loads(Path(owned_file).read_text()) if owned_file else []
        return load_bhce(p, owned)
    return Graph.load(spec)


def _arrow_path(graph: Graph, rp) -> str:
    parts = [graph.name(rp.nodes[0])]
    for e in rp.edges:
        parts.append(f"--{e.kind}-->")
        parts.append(graph.name(e.target))
    return " ".join(parts)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    owned_file = argv[2] if len(argv) > 2 else None
    try:
        graph = _load_graph(argv[0], owned_file)
        tier = Tiering.load(argv[1])
    except (json.JSONDecodeError, RecursionError, ValueError,
            KeyError, TypeError, OSError) as exc:
        print(f"  ! could not parse input: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2
    # Use export collection time as "now" so session decay is deterministic.
    now = datetime(2026, 6, 15, 9, 0, tzinfo=timezone.utc)

    ranked = rank(graph, tier, now=now)

    print(f"\n  PathRank — {graph.domain}")
    print("  by Haak Cybersecurity Consulting")
    print(f"  {'='*52}")
    print("\n  IMPACT-RANKED PATHS (what actually matters):\n")
    for i, rp in enumerate(ranked, 1):
        flags = " [crosses cloud boundary]" if rp.crosses_boundary else ""
        lev = f"  unlocks {rp.leverage} jewels" if rp.leverage else ""
        print(f"  {i}. score {rp.score:>3d}  impact {rp.impact:>6.2f}  ->  "
              f"{rp.target_name}{flags}{lev}")
        print(f"     {rp.reason}")
        print(f"     {_arrow_path(graph, rp)}")
        for a in rp.assumptions:
            print(f"       ! {a}")
        print()

    # Contrast: naive shortest-path (BloodHound-style) ignores criticality.
    by_len = sorted(ranked, key=lambda r: len(r.edges))
    print("  BLOODHOUND-STYLE (shortest path first, no business context):\n")
    for rp in by_len:
        print(f"     {len(rp.edges)} hops -> {rp.target_name} "
              f"(criticality {rp.criticality:.0f}/10)")
    print()

    # The part BloodHound CE does not do: smallest set of fixes that severs
    # every owned->crown-jewel route.
    jewels = crown_jewels(graph, tier.criticality)
    cut = min_cut(graph, tier.criticality)
    print("  REMEDIATION (min-cut: break these and the foothold loses every crown jewel):\n")
    if cut:
        for s, t in cut:
            kinds = [e.kind for e in graph.edges_from.get(s, []) if e.target == t]
            print(f"     break  {graph.name(s)} --{'/'.join(kinds)}--> {graph.name(t)}")
        print(f"\n     {len(cut)} fix(es) disconnect {len(jewels)} crown jewels "
              f"from {len(graph.owned)} owned node(s).\n")
    else:
        print("     (no owned->jewel route, or no jewels defined)\n")

    jewel_paths = [p for p in graph.enumerate_paths()
                   if p and p[-1].target in jewels]
    chokes = choke_points(graph, tier.criticality, jewel_paths)[:3]
    if chokes:
        print("  TOP CHOKE-POINTS (one edge, many paths):\n")
        for c in chokes:
            print(f"     {graph.name(c.source)} --{c.kind}--> {graph.name(c.target)}"
                  f"   ({c.paths_through} paths, cuts {c.jewels_cut} jewels)")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
