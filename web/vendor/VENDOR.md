# Vendored dependencies

This project ships its frontend dependencies locally (no CDN, no build step) so
the UI runs fully offline behind a strict Content-Security-Policy.

| File | Version | License | SHA-256 | Source |
|------|---------|---------|---------|--------|
| `cytoscape.min.js` | 3.30.2 | MIT | `83e8c54a6bec655bfd81df07df605649c268af69aeca67a5ea2da54ea42dac81` | https://github.com/cytoscape/cytoscape.js |

Verify integrity with:

```sh
shasum -a 256 web/vendor/cytoscape.min.js
```
