"""Zero-build local UI for PathRank.

Serves a static, hand-rolled web app (no bundler, no framework) plus one JSON
endpoint with the impact-ranked paths. Designed for the constraint of the dev
box: Python 3.9 stdlib only, vendored Cytoscape, served on loopback.

    python3 -m pathrank.server samples/bloodhound_graph.json samples/asset_tiering.json

Then open http://127.0.0.1:8765
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .analysis import choke_points, crown_jewels, min_cut
from .edges import detection, is_structural, profile
from .graph import Graph
from .scorer import _freshness, rank
from .scorer import Tiering

WEB_ROOT = (Path(__file__).resolve().parent.parent / "web").resolve()

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}

# Tight CSP: everything is same-origin. No external calls, no inline-eval.
_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


def _edge_dict(e, now) -> dict:
    p = profile(e.kind)
    return {
        "source": e.source,
        "target": e.target,
        "kind": e.kind,
        "viability": p.viability,
        "detection": detection(e.kind),
        "freshness": round(_freshness(e, now), 3),
        "structural": is_structural(e.kind),
        "category": p.category,
    }


def build_payload(graph: Graph, tier: Tiering, now: datetime) -> dict:
    ranked = rank(graph, tier, now=now)
    paths = []
    for i, rp in enumerate(ranked, 1):
        seen, nodes = set(), []
        for nid in rp.nodes:
            if nid in seen:
                continue
            seen.add(nid)
            n = graph.nodes.get(nid)
            nodes.append({
                "id": nid,
                "name": graph.name(nid),
                "type": n.type if n else "Unknown",
                "criticality": tier.criticality(nid),
                "owned": nid in graph.owned,
                "target": nid == rp.target,
            })
        paths.append({
            "rank": i,
            "score": rp.score,
            "impact": rp.impact,
            "hops": len(rp.edges),
            "target": rp.target,
            "target_name": rp.target_name,
            "criticality": rp.criticality,
            "viability": rp.viability,
            "freshness": rp.freshness,
            "stealth": rp.stealth,
            "opsec_cost": rp.opsec_cost,
            "crosses_boundary": rp.crosses_boundary,
            "leverage": rp.leverage,
            "reason": rp.reason,
            "assumptions": rp.assumptions,
            "nodes": nodes,
            "edges": [_edge_dict(e, now) for e in rp.edges],
        })

    jewels = crown_jewels(graph, tier.criticality)
    cut = []
    for s, t in min_cut(graph, tier.criticality):
        kinds = [e.kind for e in graph.edges_from.get(s, []) if e.target == t]
        cut.append({"source": s, "source_name": graph.name(s),
                    "target": t, "target_name": graph.name(t), "kinds": kinds})
    jewel_paths = [p for p in graph.enumerate_paths() if p and p[-1].target in jewels]
    chokes = [{
        "source_name": graph.name(c.source), "target_name": graph.name(c.target),
        "kind": c.kind, "paths_through": c.paths_through, "jewels_cut": c.jewels_cut,
    } for c in choke_points(graph, tier.criticality, jewel_paths)[:5]]

    return {
        "domain": graph.domain,
        "now": now.isoformat(),
        "owned": sorted(graph.owned),
        "jewels": len(jewels),
        "remediation": cut,
        "chokes": chokes,
        "paths": paths,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "PathRank"
    payload: dict = {}

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _serve_static(self, rel: str) -> None:
        if not rel or rel.endswith("/"):
            rel = "index.html"
        # Resolve and confine strictly under WEB_ROOT (path-traversal guard).
        target = (WEB_ROOT / rel).resolve()
        if not (target == WEB_ROOT or WEB_ROOT in target.parents):
            return self._send(403, b"forbidden", "text/plain; charset=utf-8")
        if not target.is_file():
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        ctype = _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self._send(200, target.read_bytes(), ctype)

    def do_GET(self) -> None:
        try:
            path = self.path.split("?", 1)[0]
            if path == "/api/paths":
                body = json.dumps(self.payload).encode("utf-8")
                return self._send(200, body, _CONTENT_TYPES[".json"])
            rel = path.lstrip("/")
            self._serve_static(rel)
        except Exception:
            # never leak a traceback to the client
            self._send(500, b"internal error", "text/plain; charset=utf-8")

    do_HEAD = do_GET

    def log_message(self, *args) -> None:  # quiet by default
        pass


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    from .cli import _load_graph
    p = Path(argv[0])
    is_export = p.is_dir() or p.suffix.lower() == ".zip"
    # For an export, argv[2] is the owned-nodes file; host/port shift right.
    owned_file = argv[2] if is_export and len(argv) > 2 else None
    rest = argv[3:] if is_export else argv[2:]
    try:
        graph = _load_graph(argv[0], owned_file)
        tier = Tiering.load(argv[1])
    except (json.JSONDecodeError, RecursionError, ValueError,
            KeyError, TypeError, OSError) as exc:
        print(f"  ! could not parse input: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2
    now = datetime(2026, 6, 15, 9, 0, tzinfo=timezone.utc)
    host = rest[0] if len(rest) > 0 else "127.0.0.1"
    port = int(rest[1]) if len(rest) > 1 else 8765

    # The payload contains the client's AD topology and is served without auth.
    # Loopback is the only safe default; warn loudly if the operator widens it.
    if host not in ("127.0.0.1", "::1", "localhost"):
        print(f"  ! WARNING: binding to {host} exposes unauthenticated client "
              f"AD data on the network; use 127.0.0.1 unless you mean this.",
              file=sys.stderr)

    Handler.payload = build_payload(graph, tier, now)
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"  PathRank UI  ->  http://{host}:{port}   ({graph.domain})")
    print("  Ctrl-C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
