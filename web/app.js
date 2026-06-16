"use strict";

const state = {
  data: null,
  mode: "impact",     // "impact" | "length"
  selected: null,     // path rank
  cy: null,
};

const el = (id) => document.getElementById(id);

// Escape any export-derived string before it touches innerHTML. The CSP
// already blocks script execution; this also stops cosmetic markup injection
// from a hostile node name like `<img onerror=...>`.
const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function noiseClass(stealth) {
  const noise = 1 - stealth;
  if (noise <= 0.25) return "quiet";
  if (noise <= 0.5) return "mod";
  return "loud";
}
function noiseLabel(stealth) {
  const c = noiseClass(stealth);
  const pct = Math.round((1 - stealth) * 100);
  return { c, txt: (c === "quiet" ? "quiet" : c === "loud" ? "loud" : "moderate") + ` ${pct}% noise` };
}
function impactColor(score) {
  // phosphor green (low) -> amber -> conti red (high)
  if (score >= 70) return "#ff3052";
  if (score >= 45) return "#ffb020";
  if (score >= 20) return "#9ad06a";
  return "#00d67a";
}

function sortedPaths() {
  const ps = [...state.data.paths];
  if (state.mode === "length") {
    ps.sort((a, b) => a.hops - b.hops || b.score - a.score);
  } else {
    ps.sort((a, b) => b.impact - a.impact);
  }
  return ps;
}

function rowMarkup(p, displayRank) {
  const crit = p.criticality >= 8 ? "crit" : "";
  const sel = state.selected === p.rank ? "sel" : "";
  const nl = noiseLabel(p.stealth);
  const boundary = p.crosses_boundary
    ? `<span class="chip boundary">crosses cloud boundary</span>` : "";
  const assumes = p.assumptions.length
    ? `<span class="chip assume">${p.assumptions.length} assumption${p.assumptions.length > 1 ? "s" : ""}</span>` : "";
  const lev = p.leverage
    ? `<span class="chip" style="color:var(--amber);border-color:#5a4410">unlocks ${p.leverage} jewels</span>` : "";
  return `
    <div class="row ${crit} ${sel}" data-rank="${p.rank}">
      <div class="row-top">
        <span class="rk">#${displayRank}</span>
        <span class="target">${esc(p.target_name)}</span>
        <span class="score" style="color:${impactColor(p.score)}">${p.score}</span>
      </div>
      <div class="bar"><span data-w="${p.score}" style="width:0;background:${impactColor(p.score)}"></span></div>
      <div class="reason">${esc(p.reason)}</div>
      <div class="chips">
        <span class="chip hops">${p.hops} hops</span>
        <span class="chip">criticality ${p.criticality}/10</span>
        <span class="chip">viability ${Math.round(p.viability * 100)}%</span>
        <span class="chip ${nl.c}">${nl.txt}</span>
        ${lev}${boundary}${assumes}
      </div>
    </div>`;
}

// FLIP reorder: capture positions, re-render, animate from old -> new.
function render() {
  const list = el("list");
  const first = new Map();
  list.querySelectorAll(".row").forEach((r) =>
    first.set(r.dataset.rank, r.getBoundingClientRect().top));

  const ps = sortedPaths();
  list.innerHTML = ps.map((p, i) => rowMarkup(p, i + 1)).join("");

  // animate bars in
  requestAnimationFrame(() => {
    list.querySelectorAll(".bar > span").forEach((s) => {
      s.style.width = s.dataset.w + "%";
    });
  });

  // FLIP
  list.querySelectorAll(".row").forEach((r) => {
    const prev = first.get(r.dataset.rank);
    if (prev == null) return;
    const dy = prev - r.getBoundingClientRect().top;
    if (!dy) return;
    r.style.transform = `translateY(${dy}px)`;
    r.style.transition = "transform 0s";
    requestAnimationFrame(() => {
      r.style.transition = "transform .55s cubic-bezier(.2,.7,.2,1)";
      r.style.transform = "";
    });
  });

  list.querySelectorAll(".row").forEach((r) =>
    r.addEventListener("click", () => select(+r.dataset.rank)));
}

function renderVerdict() {
  const ps = state.data.paths;
  const byImpact = [...ps].sort((a, b) => b.impact - a.impact);
  const byLen = [...ps].sort((a, b) => a.hops - b.hops || b.score - a.score);
  // crown jewels BloodHound would bury (high impact, not in shortest top-3)
  const topShort = new Set(byLen.slice(0, 3).map((p) => p.target));
  const buried = byImpact.slice(0, 3).filter((p) => !topShort.has(p.target)).length;
  // noise BloodHound surfaces (shortest top-3 that are low impact)
  const noise = byLen.slice(0, 3).filter((p) => p.criticality < 5).length;
  el("verdict").innerHTML =
    `BloodHound surfaces <b>${noise}</b> low-value paths first &nbsp;·&nbsp; buries <b>${buried}</b> of your real crown jewels`;
}

function renderRemediation() {
  const rem = state.data.remediation || [];
  const fixes = rem.map((f) =>
    `<span class="fix">${esc(f.source_name)} <span class="e">──${esc(f.kinds.join("/"))}──▸</span> ${esc(f.target_name)}</span>`
  ).join("");
  const n = rem.length, j = state.data.jewels;
  el("remediation").innerHTML = n
    ? `<span class="hd">Min-cut remediation</span>${fixes}` +
      `<span class="punch">— break ${n} fix${n > 1 ? "es" : ""} and all ${j} crown jewels go unreachable from the foothold</span>`
    : `<span class="hd">Min-cut remediation</span><span class="punch">no owned→jewel route to sever</span>`;
}

function select(rank) {
  state.selected = rank;
  render();
  const p = state.data.paths.find((x) => x.rank === rank);
  drawGraph(p);
  drawEvidence(p);
}

function drawEvidence(p) {
  const weakest = p.edges
    .filter((e) => !e.structural)
    .sort((a, b) => a.viability - b.viability)[0];
  const hops = p.edges.map((e) => {
    const cls = e.structural ? "struct" : (weakest && e.kind === weakest.kind ? "weak" : "");
    const fr = e.kind === "HasSession" ? ` <span style="color:#6b7280">(fresh ${Math.round(e.freshness * 100)}%)</span>` : "";
    return `<div class="hop">${esc(nodeName(p, e.source))} <span class="e ${cls}">──${esc(e.kind)}──▸</span> ${esc(nodeName(p, e.target))}${fr}</div>`;
  }).join("");
  const noisePct = Math.round(p.opsec_cost * 100);
  el("evidence").innerHTML = `
    <h3>${esc(p.target_name)}</h3>
    <div class="sub">criticality ${p.criticality}/10 · ${p.hops} hops · impact ${p.impact.toFixed(2)}</div>
    <div class="metrics">
      <div class="metric"><div class="k">Score</div><div class="v" style="color:${impactColor(p.score)}">${p.score}</div></div>
      <div class="metric"><div class="k">Viability</div><div class="v green">${Math.round(p.viability * 100)}%</div></div>
      <div class="metric"><div class="k">Stealth</div><div class="v ${p.stealth >= 0.6 ? "green" : "red"}">${Math.round(p.stealth * 100)}%</div></div>
      <div class="metric"><div class="k">OPSEC cost</div><div class="v amber">${noisePct}</div></div>
    </div>
    ${hops}
    ${p.assumptions.length ? `<div class="assumptions">${p.assumptions.map((a) => `<div>${esc(a)}</div>`).join("")}</div>` : ""}
  `;
}

function nodeName(p, id) {
  const n = p.nodes.find((x) => x.id === id);
  return n ? n.name : id;
}

function drawGraph(p) {
  const elements = [];
  p.nodes.forEach((n) => {
    let role = "mid";
    if (n.owned) role = "owned";
    else if (n.target) role = "target";
    elements.push({ data: { id: n.id, label: n.name, crit: n.criticality, role } });
  });
  p.edges.forEach((e, i) => {
    elements.push({
      data: {
        id: "e" + i, source: e.source, target: e.target,
        label: e.kind, viab: e.viability, structural: e.structural ? 1 : 0,
        fresh: e.freshness,
      },
    });
  });

  if (state.cy) state.cy.destroy();
  state.cy = cytoscape({
    container: el("graph"),
    elements,
    layout: { name: "breadthfirst", directed: true, spacingFactor: 1.25, padding: 30 },
    style: [
      {
        selector: "node",
        style: {
          "label": "data(label)",
          "color": "#e7eaf0",
          "font-family": "ui-monospace, monospace",
          "font-size": 11,
          "text-margin-y": -6,
          "text-valign": "top",
          "background-color": "#23272f",
          "border-width": 2,
          "border-color": "#34404f",
          "width": "mapData(crit, 0, 10, 22, 58)",
          "height": "mapData(crit, 0, 10, 22, 58)",
        },
      },
      { selector: 'node[role="owned"]', style: { "background-color": "#0a8a52", "border-color": "#00d67a" } },
      {
        selector: 'node[role="target"]',
        style: {
          "background-color": "#3a0f17", "border-color": "#ff3052", "border-width": 3,
          "shadow-blur": 26, "shadow-color": "#ff3052", "shadow-opacity": 0.7,
        },
      },
      {
        selector: "edge",
        style: {
          "label": "data(label)",
          "font-family": "ui-monospace, monospace",
          "font-size": 9,
          "color": "#9aa3b2",
          "text-rotation": "autorotate",
          "text-background-color": "#0a0a0a",
          "text-background-opacity": 0.85,
          "text-background-padding": 2,
          "curve-style": "bezier",
          "target-arrow-shape": "triangle",
          "width": "mapData(viab, 0, 1, 1.2, 4)",
          "line-color": "mapData(viab, 0, 1, #5a1b27, #00d67a)",
          "target-arrow-color": "mapData(viab, 0, 1, #5a1b27, #00d67a)",
          "opacity": "mapData(fresh, 0, 1, 0.4, 1)",
        },
      },
      { selector: 'edge[structural = 1]', style: { "line-style": "dashed", "line-color": "#34404f", "target-arrow-color": "#34404f" } },
    ],
  });
  state.cy.fit(undefined, 40);
  state.cy.userZoomingEnabled(true);
}

async function boot() {
  const res = await fetch("/api/paths");
  state.data = await res.json();
  el("domain").textContent = state.data.domain;
  const crit = state.data.paths.filter((p) => p.criticality >= 8).length;
  el("counts").innerHTML = `${state.data.paths.length} paths &nbsp;·&nbsp; <b>${crit}</b> critical`;
  renderVerdict();
  renderRemediation();
  render();
  if (state.data.paths.length) {
    const top = sortedPaths()[0];
    select(top.rank);
  }
}

el("toggle").addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  if (!btn) return;
  state.mode = btn.dataset.mode;
  document.querySelectorAll("#toggle button").forEach((b) =>
    b.classList.toggle("active", b === btn));
  render();
});

boot();
