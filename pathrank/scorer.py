"""Business-impact scoring for attack paths.

The core idea -- and the whole reason this exists -- is that BloodHound ranks
paths by *length* ("six degrees of Domain Admin"). PathRank ranks them by
*impact*, on three axes a real operator weighs:

    impact = value(target)          # business criticality of what you reach
           x viability(path)        # reliability of the *weakest real step*
           x freshness(path)        # session edges decay over time
           x (1 + crown_jewel_bonus + boundary_bonus)
           / (1 + opsec_cost)       # how loud / how long the path is

Two deliberate departures from a naive product-of-edges score:

  - Viability is the geometric mean of the non-structural steps, not their
    product. A chain fails at its flakiest link, not in proportion to its
    length -- so a long, reliable path to SAP-PROD is not unfairly crushed
    versus a short flaky one. (Product-of-edges + a length penalty was double
    counting, and it punished exactly the long-but-real paths that make this
    tool different from shortest-path.)

  - opsec_cost adds the axis BloodHound has no concept of: noise. A path is as
    loud as its loudest step. "Highest impact AND quietest" is something no
    operator can eyeball on a large graph -- and it's what a SOC client pays
    to see.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .edges import (
    SESSION_EDGES,
    TRUST_BOUNDARY_EDGES,
    detection,
    is_structural,
    profile,
    weight,
)
from .graph import Edge, Graph

SESSION_HALFLIFE_HOURS = 4.0

# Edges whose abuse assumes credentials/material you do not yet hold at the
# foothold. The path is still valid, but the report must say so.
ASSUMES_CREDS = {"CanRDP", "CanPSRemote", "SQLAdmin", "ExecuteDCOM"}

CROWN_JEWEL_FLOOR = 6.0   # criticality at/above which a node is "high value"
OPSEC_LENGTH_COST = 0.05  # per extra real step; longer = marginally louder/slower
LEVERAGE_K = 4.0          # damps the blast-radius bonus (log1p / K)


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


@dataclass
class Tiering:
    default: float
    assets: dict[str, dict]

    @classmethod
    def load(cls, path: str | Path) -> "Tiering":
        data = json.loads(Path(path).read_text())
        return cls(default=float(data.get("default", 1)), assets=data.get("assets", {}))

    def criticality(self, node_id: str) -> float:
        return float(self.assets.get(node_id, {}).get("criticality", self.default))

    def note(self, node_id: str) -> str:
        return self.assets.get(node_id, {}).get("note", "")


@dataclass
class RankedPath:
    impact: float
    score: int                 # 0-100, for display
    target: str
    target_name: str
    criticality: float
    viability: float           # reliability of the weakest real step (0-1)
    freshness: float
    stealth: float             # 1 - loudest step's detection (0-1)
    opsec_cost: float
    leverage: int              # crown jewels the best pivot on this path unlocks
    edges: list[Edge]
    reason: str = ""
    assumptions: list[str] = field(default_factory=list)
    crosses_boundary: bool = False
    nodes: list[str] = field(default_factory=list)


def _freshness(edge: Edge, now: datetime) -> float:
    if edge.kind not in SESSION_EDGES or not edge.lastseen:
        return 1.0
    age_h = (now - _parse_ts(edge.lastseen)).total_seconds() / 3600.0
    if age_h <= 0:
        return 1.0
    return 0.5 ** (age_h / SESSION_HALFLIFE_HOURS)


def _geomean(values: list[float]) -> float:
    if not values:
        return 1.0
    return math.exp(sum(math.log(max(v, 1e-9)) for v in values) / len(values))


def score_path(path: list[Edge], graph: Graph, tier: Tiering, now: datetime,
               blast: dict[str, int] | None = None) -> RankedPath:
    real_steps = [e for e in path if not is_structural(e.kind)]

    # Viability: weakest real link drives it; geometric mean keeps long-but-
    # reliable paths competitive instead of collapsing them.
    step_viab = [weight(e.kind) for e in real_steps]
    viability = _geomean(step_viab)

    # Freshness: product over (decaying) session edges.
    fresh = 1.0
    for e in path:
        fresh *= _freshness(e, now)

    # Crown-jewel bonus: reward routing through other high-value assets, capped.
    crit_touched = 0.0
    for e in path:
        c = tier.criticality(e.target)
        if c >= CROWN_JEWEL_FLOOR:
            crit_touched += c / 10.0
    crit_bonus = 0.15 * math.tanh(crit_touched)

    # Trust-boundary crossing (on-prem -> cloud) is the high-value finding
    # BloodHound undervalues.
    crosses_boundary = any(e.kind in TRUST_BOUNDARY_EDGES for e in path)
    boundary_bonus = 0.10 if crosses_boundary else 0.0

    # OPSEC cost: a path is as loud as its loudest step; length adds a little.
    noise = max((detection(e.kind) for e in path), default=0.0)
    opsec_cost = noise + OPSEC_LENGTH_COST * max(len(real_steps) - 1, 0)

    node_ids = [path[0].source] + [e.target for e in path]

    # Blast radius: a path that routes through a node unlocking many crown
    # jewels is worth more. Count only nodes you *gain* (exclude the already-
    # owned foothold, which trivially reaches everything). Bounded with log1p
    # so a super-pivot does not run away. This is the leverage BloodHound never
    # ranks on.
    gained = node_ids[1:]
    leverage = max((blast.get(n, 0) for n in gained), default=0) if blast else 0
    leverage_bonus = math.log1p(leverage) / LEVERAGE_K

    target = path[-1].target
    criticality = tier.criticality(target)
    impact = (
        criticality * viability * fresh
        * (1.0 + crit_bonus + boundary_bonus + leverage_bonus)
        / (1.0 + opsec_cost)
    )

    assumptions = _assumptions(path, real_steps)
    return RankedPath(
        impact=round(impact, 3),
        score=max(0, min(100, round(impact * 10))),
        target=target,
        target_name=graph.name(target),
        criticality=criticality,
        viability=round(viability, 3),
        freshness=round(fresh, 3),
        stealth=round(1.0 - noise, 3),
        opsec_cost=round(opsec_cost, 3),
        leverage=leverage,
        edges=path,
        nodes=node_ids,
        crosses_boundary=crosses_boundary,
        assumptions=assumptions,
        reason=_explain(graph, tier, target, criticality, viability,
                        fresh, noise, real_steps),
    )


def _assumptions(path: list[Edge], real_steps: list[Edge]) -> list[str]:
    out: list[str] = []
    cred_edges = sorted({e.kind for e in real_steps if e.kind in ASSUMES_CREDS})
    if cred_edges:
        out.append(f"assumes valid credentials for {', '.join(cred_edges)}")
    if any(e.kind in SESSION_EDGES for e in path):
        out.append("assumes the captured session stays live")
    return out


def _explain(graph, tier, target, crit, viability, fresh, noise, real_steps):
    bits = [f"reaches {graph.name(target)} (criticality {crit:.0f}/10)"]
    if tier.note(target):
        bits.append(tier.note(target))
    bits.append(f"viability {viability:.0%}")
    if real_steps:
        weakest = min(real_steps, key=lambda e: weight(e.kind))
        bits.append(f"weakest link {weakest.kind} ({weight(weakest.kind):.0%})")
    bits.append(_noise_label(noise))
    if fresh < 0.99:
        bits.append(f"session freshness {fresh:.0%}")
    return "; ".join(bits)


def _noise_label(noise: float) -> str:
    if noise <= 0.25:
        tag = "quiet"
    elif noise <= 0.5:
        tag = "moderate noise"
    else:
        tag = "loud"
    return f"{tag} ({noise:.0%} detection risk)"


def rank(graph: Graph, tier: Tiering, now: datetime | None = None,
         top: int | None = None) -> list[RankedPath]:
    now = now or datetime.now(timezone.utc)
    from .analysis import blast_radius
    blast = blast_radius(graph, tier.criticality)
    scored = [score_path(p, graph, tier, now, blast) for p in graph.enumerate_paths()]
    # keep the best path per target (operators want one route per crown jewel)
    best: dict[str, RankedPath] = {}
    for rp in scored:
        if rp.target not in best or rp.impact > best[rp.target].impact:
            best[rp.target] = rp
    ranked = sorted(best.values(), key=lambda r: r.impact, reverse=True)
    return ranked[:top] if top else ranked
