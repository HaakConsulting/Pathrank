"""Ingest a real BloodHound CE / SharpHound export into our normalized Graph.

SharpHound drops one JSON file per object type (users, computers, groups,
domains, gpos, ous, containers, ...), usually zipped for transport. Each file
is ``{"data": [...], "meta": {"type": ..., "count": ..., "version": 6}}``.

Most attack edges are already present inside each object:
  - ``Aces``               inbound ACL rights: Principal --RightName--> object
  - group ``Members``      member --MemberOf--> group
  - computer ``Sessions``  computer --HasSession--> user
  - ``LocalAdmins``        principal --AdminTo--> computer
  - ``RemoteDesktopUsers`` principal --CanRDP--> computer
  - ``PSRemoteUsers``      principal --CanPSRemote--> computer
  - ``DcomUsers``          principal --ExecuteDCOM--> computer
  - ``AllowedToAct``       principal --AllowedToAct--> computer  (RBCD)
  - ``AllowedToDelegate``  principal --AllowedToDelegate--> target
  - GPO/OU ``Links`` / ``ChildObjects``  --GpLink-- / --Contains-->

Composite edges BloodHound derives in Cypher post-ingest (ADCS ESCx, full
DCSync) are out of scope here; we ingest what SharpHound emits directly.

    python3 -m pathrank.cli <export-dir-or-zip> <tiering.json> [owned.json]
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from .graph import Edge, Graph, Node

# ACL RightName -> our edge kind (identity where names already match).
_ACE_MAP = {
    "GenericAll": "GenericAll", "GenericWrite": "GenericWrite",
    "WriteDacl": "WriteDacl", "WriteOwner": "WriteOwner", "Owns": "Owns",
    "AllExtendedRights": "AllExtendedRights",
    "ForceChangePassword": "ForceChangePassword",
    "AddMember": "AddMember", "AddSelf": "AddSelf",
    "AddKeyCredentialLink": "AddKeyCredentialLink",
    "ReadLAPSPassword": "ReadLAPSPassword", "ReadGMSAPassword": "ReadGMSAPassword",
}

# computer membership lists -> edge kind (principal -> computer)
_COMPUTER_LISTS = {
    "LocalAdmins": "AdminTo",
    "RemoteDesktopUsers": "CanRDP",
    "PSRemoteUsers": "CanPSRemote",
    "DcomUsers": "ExecuteDCOM",
}


def _iter_files(path: Path):
    if path.is_dir():
        for f in sorted(path.glob("*.json")):
            yield json.loads(f.read_text())
    elif path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            for name in sorted(z.namelist()):
                if name.lower().endswith(".json"):
                    yield json.loads(z.read(name))
    else:
        raise ValueError(f"expected a directory or .zip export, got {path}")


def _results(block) -> list:
    """SharpHound wraps collected lists as {"Results": [...], "Collected": bool}."""
    if isinstance(block, dict):
        return block.get("Results") or []
    if isinstance(block, list):
        return block
    return []


def load_bhce(path: str | Path, owned: list[str] | None = None) -> Graph:
    path = Path(path)
    nodes: dict[str, Node] = {}
    edges_from: dict[str, list[Edge]] = {}
    domain = "UNKNOWN"

    def add_node(oid: str, name: str | None, kind: str) -> None:
        if not oid:
            return
        existing = nodes.get(oid)
        if existing is None:
            nodes[oid] = Node(oid, name or oid, kind)
        elif name and existing.name == oid:
            # a real name (from the object's own record) supersedes the SID
            # placeholder added earlier from a reference.
            nodes[oid] = Node(oid, name, existing.type)

    def add_edge(src: str, dst: str, kind: str) -> None:
        if src and dst:
            edges_from.setdefault(src, []).append(Edge(src, dst, kind))

    for doc in _iter_files(path):
        meta_type = (doc.get("meta", {}) or {}).get("type", "")
        for obj in doc.get("data", []) or []:
            oid = obj.get("ObjectIdentifier")
            props = obj.get("Properties", {}) or {}
            kind = obj.get("PrimaryKind") or meta_type.rstrip("s").title() or "Base"
            add_node(oid, props.get("name"), kind)
            if kind.lower().startswith("domain") and props.get("name"):
                domain = props["name"]

            # inbound ACL rights: principal --right--> this object
            for ace in obj.get("Aces", []) or []:
                right = _ACE_MAP.get(ace.get("RightName"))
                principal = ace.get("PrincipalSID")
                if right and principal:
                    add_node(principal, None, ace.get("PrincipalType", "Base"))
                    add_edge(principal, oid, right)

            # group membership: member --MemberOf--> group
            for m in _results(obj.get("Members")):
                msid = m.get("ObjectIdentifier")
                add_node(msid, None, m.get("ObjectType", "Base"))
                add_edge(msid, oid, "MemberOf")

            # container/OU/domain hierarchy: parent --Contains--> child
            for c in _results(obj.get("ChildObjects")):
                csid = c.get("ObjectIdentifier")
                add_node(csid, None, c.get("ObjectType", "Base"))
                add_edge(oid, csid, "Contains")

            # GPO links: gpo --GpLink--> ou/domain
            for link in _results(obj.get("Links")):
                guid = link.get("GUID")
                if guid:
                    add_edge(guid, oid, "GpLink")

            # computer access lists: principal --kind--> computer
            for field, edge_kind in _COMPUTER_LISTS.items():
                for p in _results(obj.get(field)):
                    psid = p.get("ObjectIdentifier")
                    add_node(psid, None, p.get("ObjectType", "Base"))
                    add_edge(psid, oid, edge_kind)

            # sessions: computer --HasSession--> user
            for s in _results(obj.get("Sessions")):
                usid = s.get("UserSID")
                csid = s.get("ComputerSID") or oid
                add_node(usid, None, "User")
                add_edge(csid, usid, "HasSession")

            # delegation
            for d in _results(obj.get("AllowedToAct")):
                psid = d.get("ObjectIdentifier")
                add_node(psid, None, d.get("ObjectType", "Base"))
                add_edge(psid, oid, "AllowedToAct")
            for d in _results(obj.get("AllowedToDelegate")):
                tsid = d.get("ObjectIdentifier")
                add_node(tsid, None, d.get("ObjectType", "Base"))
                add_edge(oid, tsid, "AllowedToDelegate")

    return Graph(
        domain=domain,
        nodes=nodes,
        edges_from=edges_from,
        owned=set(owned or []),
    )
