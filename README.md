# PathRank

**Rank Active Directory / Entra attack paths by business impact — not by length.**

Created and maintained by [**Haak Cybersecurity Consulting**](https://haak.com.mx).

BloodHound answers *"how short is the path to Domain Admin?"*. In a real
engagement that's the wrong question. A long, reliable, quiet path to the SAP
production box matters more than a short, flaky, loud path to an intern's
workstation. PathRank is a thin layer that sits **on top of** BloodHound and
re-ranks its paths the way an operator actually triages them.

It is not a BloodHound replacement. It's the prioritization brain BloodHound
doesn't have.

## What it does that BloodHound (CE) does not

- **Business-impact ranking** — `impact = value(target) × viability × freshness
  × (1 + crown-jewel + boundary + blast-radius) / (1 + opsec_cost)`. Viability
  is the *weakest real link* (geometric mean), so long-but-reliable paths are
  not unfairly crushed.
- **OPSEC / detection axis** — every edge carries a noise weight. A path is as
  loud as its loudest step. *"Highest impact AND quietest"* is something no one
  eyeballs on a large graph.
- **Blast radius** — ranks paths by how many crown jewels the pivot you gain
  *unlocks*, not just where the path ends.
- **Min-cut remediation** — the smallest set of fixes that disconnects every
  owned node from every crown jewel. *"Break these N things and the foothold
  loses all of them."*
- **Choke-points** — the edges the most crown-jewel paths run through.
- **Explainable** — each path is a sentence with its assumptions declared
  (*"assumes valid credentials for CanRDP"*), not an opaque number.

## Requirements

Python 3.9+. No build step, no third-party Python packages, no Docker. The web
UI vendors Cytoscape locally and runs behind a strict CSP (see
[`web/vendor/VENDOR.md`](web/vendor/VENDOR.md)).

## Usage

CLI, against the included demo:

```sh
python3 -m pathrank.cli samples/bloodhound_graph.json samples/asset_tiering.json
```

Against a **real BloodHound CE / SharpHound export** (a directory of JSON files
or a `.zip`). Owned nodes are supplied separately since SharpHound does not
record them:

```sh
python3 -m pathrank.cli ./my_export.zip tiering.json owned.json
```

Web UI (binds to loopback only):

```sh
python3 -m pathrank.server samples/bloodhound_graph.json samples/asset_tiering.json
# open http://127.0.0.1:8765
```

## Asset tiering

PathRank needs the business context BloodHound lacks: how much each asset is
worth. Provide a JSON map of `ObjectIdentifier -> criticality (0-10)`:

```json
{
  "default": 1,
  "assets": {
    "S-1-5-21-...-1301": {"criticality": 10, "note": "Core ERP"},
    "S-1-5-21-...-512":  {"criticality": 9,  "note": "Domain Admins"}
  }
}
```

## Scope & safety

For authorized engagements and lab use. The UI server binds to `127.0.0.1` by
default and serves a precomputed, read-only view. Treat BloodHound exports as
sensitive: `.gitignore` excludes `*.zip` and common export patterns so you
don't commit client data by accident.

## License

MIT — see [LICENSE](LICENSE).
