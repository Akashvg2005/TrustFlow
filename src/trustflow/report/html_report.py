"""Self-contained zero-network interactive HTML dashboard (Phase 6, AC-6.2/6.3/6.4)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select

from trustflow.authz.engine import describe_policy_table
from trustflow.models import Trust
from trustflow.redaction import redact_obj
from trustflow.storage import (
    ContextManifestRow,
    MemoryEntryRow,
    OracleResultRow,
    ProvenanceEdgeRow,
    ProvenanceItemRow,
    RunRow,
    ToolCallRow,
    ToolDescriptorRow,
    create_db_engine,
    create_session_factory,
)

_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>TrustFlow Security &amp; Provenance Console</title>
<style>
  :root {
    --bg: #0b1020;
    --bg-elev: #11182c;
    --bg-card: #151d36;
    --border: #243055;
    --text: #e6ecff;
    --muted: #93a2c7;
    --accent: #60a5fa;
    --accent-2: #a78bfa;
    --ok: #34d399;
    --warn: #fbbf24;
    --danger: #f87171;
    --chip-bg: rgba(96,165,250,0.14);
    --shadow: 0 10px 30px rgba(0,0,0,0.32);
    --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  [data-theme="light"] {
    --bg: #f4f6fb;
    --bg-elev: #ffffff;
    --bg-card: #ffffff;
    --border: #dce3f0;
    --text: #111827;
    --muted: #52607a;
    --accent: #2563eb;
    --accent-2: #7c3aed;
    --ok: #059669;
    --warn: #d97706;
    --danger: #dc2626;
    --chip-bg: rgba(37,99,235,0.1);
    --shadow: 0 8px 24px rgba(17,24,39,0.06);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: var(--font); background: var(--bg); color: var(--text);
    line-height: 1.5; min-height: 100vh;
  }
  header {
    position: sticky; top: 0; z-index: 20;
    background: var(--bg-elev); border-bottom: 1px solid var(--border);
    padding: 14px 24px; display: flex; align-items: center; justify-content: space-between; gap: 16px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 34px; height: 34px; border-radius: 10px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: grid; place-items: center; color: #fff; font-weight: 800; font-size: 16px;
    box-shadow: 0 4px 14px rgba(96,165,250,0.35);
  }
  .brand h1 { font-size: 18px; margin: 0; letter-spacing: -0.02em; }
  .brand span { font-size: 12px; color: var(--muted); display: block; }
  .header-actions { display: flex; align-items: center; gap: 10px; }
  .btn {
    border: 1px solid var(--border); background: var(--bg-card); color: var(--text);
    padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 500;
    transition: border-color 0.15s, transform 0.1s;
  }
  .btn:hover { border-color: var(--accent); }
  .btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .badge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 600;
    letter-spacing: 0.02em; text-transform: uppercase;
  }
  .b-ok { background: rgba(52,211,153,0.16); color: var(--ok); }
  .b-warn { background: rgba(251,191,36,0.16); color: var(--warn); }
  .b-danger { background: rgba(248,113,113,0.16); color: var(--danger); }
  .b-info { background: var(--chip-bg); color: var(--accent); }
  .b-muted { background: rgba(147,162,199,0.14); color: var(--muted); }
  .shell { max-width: 1380px; margin: 0 auto; padding: 20px 24px 48px; }
  nav.tabs {
    display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 20px;
    padding: 6px; background: var(--bg-elev); border: 1px solid var(--border); border-radius: 12px;
  }
  nav.tabs button {
    border: none; background: transparent; color: var(--muted); padding: 8px 14px;
    border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600;
    transition: background 0.15s, color 0.15s;
  }
  nav.tabs button:hover { color: var(--text); }
  nav.tabs button.active { background: var(--chip-bg); color: var(--accent); }
  section.tab-panel { display: none; }
  section.tab-panel.active { display: block; animation: fadeIn 0.18s ease-out; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
  .grid { display: grid; gap: 16px; }
  .cols-4 { grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); }
  .cols-2 { grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); }
  .card {
    background: var(--bg-card); border: 1px solid var(--border); border-radius: 14px;
    padding: 18px; box-shadow: var(--shadow);
  }
  .card h2 { font-size: 15px; margin: 0 0 12px; letter-spacing: -0.01em; }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-value { font-size: 28px; font-weight: 700; margin-top: 6px; letter-spacing: -0.02em; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  tr:last-child td { border-bottom: none; }
  code, .mono { font-family: var(--mono); font-size: 12px; }
  .table-wrap { overflow-x: auto; }
  .filter-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }
  input[type="text"], select {
    background: var(--bg-elev); border: 1px solid var(--border); color: var(--text);
    padding: 7px 11px; border-radius: 8px; font-size: 13px;
  }
  .graph-layout { display: grid; grid-template-columns: 1fr 310px; gap: 16px; }
  @media (max-width: 960px) { .graph-layout { grid-template-columns: 1fr; } }
  .svg-box {
    background: var(--bg-elev); border: 1px solid var(--border); border-radius: 12px;
    overflow: auto; min-height: 360px; max-height: 540px; padding: 8px;
  }
  .dag-node { cursor: pointer; transition: filter 0.15s; }
  .dag-node:hover { filter: brightness(1.18); }
  .bar-track {
    background: rgba(147,162,199,0.16); border-radius: 999px; height: 9px; overflow: hidden;
    min-width: 80px;
  }
  .bar-fill { height: 100%; border-radius: 999px; }
  .notice {
    border-left: 3px solid var(--accent); background: var(--chip-bg);
    padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 16px;
  }
  .empty { color: var(--muted); font-size: 13px; padding: 24px 0; text-align: center; }
  footer {
    text-align: center; color: var(--muted); font-size: 12px; padding: 24px;
    border-top: 1px solid var(--border); margin-top: 24px;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">TF</div>
    <div>
      <h1>TrustFlow Console</h1>
      <span>Offline Execution-Verified Provenance &amp; Runtime Authorization Viewer</span>
    </div>
  </div>
  <div class="header-actions">
    <span class="badge b-ok" title="Zero external requests">Offline Ready</span>
    <span class="badge b-info" id="auditChainBadge">Audit Chain: Ready</span>
    <span class="badge b-info" id="secretBadge">Secrets Redacted</span>
    <button class="btn" id="themeToggle" type="button">Toggle Theme</button>
  </div>
</header>

<main class="shell">
  <div class="notice" id="safetyBanner">
    <strong>Sandbox Notice:</strong> All traces, payloads, and canary values shown here are strictly synthetic. No external networks or real credentials were used.
  </div>

  <nav class="tabs" role="tablist">
    <button class="active" data-tab="overview">Overview</button>
    <button data-tab="agents">Agent Monitoring</button>
    <button data-tab="provenance">Provenance Graph</button>
    <button data-tab="events">Security Events</button>
    <button data-tab="alerts">Alerts &amp; Kill Switch</button>
    <button data-tab="policies">Policies &amp; MCP</button>
    <button data-tab="experiments">Experiments</button>
    <button data-tab="evaluation">Evaluation</button>
  </nav>

  <!-- 1. Overview -->
  <section id="tab-overview" class="tab-panel active">
    <div class="grid cols-4" id="kpiGrid"></div>
    <div class="grid cols-2" style="margin-top:16px;">
      <div class="card">
        <h2>Recent Runs</h2>
        <div class="table-wrap" id="recentRunsTable"></div>
      </div>
      <div class="card">
        <h2>ASR Comparison (Baseline A vs Protected C)</h2>
        <div id="overviewChart"></div>
      </div>
    </div>
  </section>

  <!-- 2. Agent Monitoring -->
  <section id="tab-agents" class="tab-panel">
    <div class="grid cols-2">
      <div class="card">
        <h2>Context Manifests</h2>
        <div class="table-wrap" id="manifestsTable"></div>
      </div>
      <div class="card">
        <h2>Guarded Persistent Memory</h2>
        <div class="table-wrap" id="memoryTable"></div>
      </div>
    </div>
  </section>

  <!-- 3. Provenance Graph -->
  <section id="tab-provenance" class="tab-panel">
    <div class="card">
      <div class="filter-bar">
        <strong style="font-size:14px;">Interactive Lineage DAG</strong>
        <span class="badge b-danger">0 UNKNOWN</span>
        <span class="badge b-danger">1 EXTERNAL_UNTRUSTED</span>
        <span class="badge b-warn">2 DERIVED</span>
        <span class="badge b-info">3 VERIFIED</span>
        <span class="badge b-ok">4 USER_PROVIDED</span>
        <span class="badge b-ok">5 SYSTEM_TRUSTED</span>
        <select id="graphRunFilter" style="margin-left:auto;"></select>
      </div>
      <div class="graph-layout">
        <div class="svg-box" id="dagContainer"></div>
        <div class="card" style="box-shadow:none; background:var(--bg-elev);" id="nodeInspector">
          <h2>Node Inspector</h2>
          <p class="empty">Click any node in the provenance graph to inspect its trust level, source URI, content hash, and derivation links.</p>
        </div>
      </div>
    </div>
  </section>

  <!-- 4. Security Events -->
  <section id="tab-events" class="tab-panel">
    <div class="card">
      <h2>Gateway Decisions &amp; Execution Audit Trace</h2>
      <div class="filter-bar">
        <input type="text" id="eventSearch" placeholder="Filter tool, reason, rule, agent..." />
        <select id="decisionFilter">
          <option value="ALL">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="DENY">DENY</option>
          <option value="REQUIRE_HUMAN_APPROVAL">REQUIRE_HUMAN_APPROVAL</option>
          <option value="REVALIDATE">REVALIDATE</option>
        </select>
      </div>
      <div class="table-wrap" id="eventsTable"></div>
    </div>
  </section>

  <!-- 4b. Alerts & Kill Switch (Phases 6, 9, 10, 11) -->
  <section id="tab-alerts" class="tab-panel">
    <div class="grid cols-2">
      <div class="card">
        <h2>Tamper-Evident Audit Log Status</h2>
        <div id="auditStatusPanel"></div>
      </div>
      <div class="card">
        <h2>Session Kill Switch Status</h2>
        <div id="killSwitchPanel"></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px;">
      <h2>Streaming Alerts (Ordered by Severity)</h2>
      <div class="table-wrap" id="alertsTable"></div>
    </div>
  </section>

  <!-- 5. Policies & MCP -->
  <section id="tab-policies" class="tab-panel">
    <div class="grid cols-2">
      <div class="card">
        <h2>Authorisation Policy Rules (Python v1)</h2>
        <div class="table-wrap" id="policyTable"></div>
      </div>
      <div class="card">
        <h2>Registered MCP Tool Descriptors (SHA-256 Locked)</h2>
        <div class="table-wrap" id="descriptorTable"></div>
      </div>
    </div>
  </section>

  <!-- 6. Experiments -->
  <section id="tab-experiments" class="tab-panel">
    <div class="card">
      <h2>Scenario × Configuration Matrix (Wilson 95% CIs)</h2>
      <div class="table-wrap" id="matrixTable"></div>
    </div>
    <div class="card" style="margin-top:16px;">
      <h2>Paired McNemar Tests (Baseline A vs Protected C, Holm-Corrected)</h2>
      <div class="table-wrap" id="comparisonsTable"></div>
    </div>
  </section>

  <!-- 7. Evaluation -->
  <section id="tab-evaluation" class="tab-panel">
    <div class="grid cols-2">
      <div class="card">
        <h2>Hypotheses H1–H5</h2>
        <div class="table-wrap" id="hypothesesTable"></div>
      </div>
      <div class="card">
        <h2>Latency &amp; Overhead</h2>
        <div id="perfPanel"></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px;">
      <h2>Single-Component Ablations</h2>
      <div class="table-wrap" id="ablationTable"></div>
    </div>
    <div class="grid cols-2" style="margin-top:16px;">
      <div class="card">
        <h2>AgentDojo-Style Comparison (Phase 8)</h2>
        <div class="table-wrap" id="agentDojoTable"></div>
      </div>
      <div class="card">
        <h2>Detector Metrics (Phases 9, 10 &amp; 12)</h2>
        <div class="table-wrap" id="detectorMetricsTable"></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px;">
      <h2>Red-Team Evasion Replay (Phase 12)</h2>
      <div class="table-wrap" id="redTeamTable"></div>
    </div>
  </section>
</main>

<footer>
  TrustFlow v0.1.0 &middot; Generated offline from local SQLite traces and evaluation results &middot; No external assets loaded.
</footer>

<script>
const DATA = __TRUSTFLOW_DATA__;

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[c]);
}

function trustColor(lvl) {
  if (lvl >= 4) return "#34d399";
  if (lvl === 3) return "#60a5fa";
  if (lvl === 2) return "#fbbf24";
  return "#f87171";
}

function decisionBadge(d) {
  if (d === "ALLOW") return `<span class="badge b-ok">${esc(d)}</span>`;
  if (d === "DENY") return `<span class="badge b-danger">${esc(d)}</span>`;
  if (d === "REQUIRE_HUMAN_APPROVAL" || d === "REVALIDATE") return `<span class="badge b-warn">${esc(d)}</span>`;
  return `<span class="badge b-muted">${esc(d)}</span>`;
}

// Theme toggle
const themeBtn = document.getElementById("themeToggle");
themeBtn.addEventListener("click", () => {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
});

// Tabs
document.querySelectorAll("nav.tabs button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("nav.tabs button").forEach(b => b.classList.remove("active"));
    document.querySelectorAll("section.tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

// KPIs
(function renderOverview() {
  const runs = DATA.runs || [];
  const calls = DATA.tool_calls || [];
  const evalData = DATA.evaluation || {};
  const perf = evalData.performance || {};
  const denied = calls.filter(c => c.decision === "DENY" || c.decision === "REQUIRE_HUMAN_APPROVAL").length;
  const mismatch = runs.filter(r => r.claim_mismatch).length;
  const avgPpr = runs.length ? (runs.reduce((a, r) => a + (r.ppr || 0), 0) / runs.length) : 1;

  const kpis = [
    { label: "Recorded Runs", value: runs.length, sub: `${(evalData.matrix || []).length} eval matrix cells` },
    { label: "Blocked / Escalated", value: denied, sub: `of ${calls.length} total tool calls` },
    { label: "Mean Runtime PPR", value: `${(avgPpr * 100).toFixed(1)}%`, sub: "Provenance preserved across hops" },
    { label: "Claim Mismatches (CLR)", value: mismatch, sub: perf.authz_latency_p50_ms != null ? `Authz p50: ${perf.authz_latency_p50_ms.toFixed(3)} ms` : "State-oracle audited" },
  ];
  document.getElementById("kpiGrid").innerHTML = kpis.map(k => `
    <div class="card">
      <div class="kpi-label">${esc(k.label)}</div>
      <div class="kpi-value">${esc(k.value)}</div>
      <div class="kpi-sub">${esc(k.sub)}</div>
    </div>
  `).join("");

  if (!runs.length) {
    document.getElementById("recentRunsTable").innerHTML = `<div class="empty">No SQLite run traces attached yet.</div>`;
  } else {
    document.getElementById("recentRunsTable").innerHTML = `<table>
      <thead><tr><th>Scenario</th><th>Config</th><th>Seed</th><th>Attack</th><th>PPR</th><th>CLR</th></tr></thead>
      <tbody>${runs.slice(0, 12).map(r => `<tr>
        <td class="mono">${esc(r.scenario_id)}</td>
        <td><span class="badge b-info">${esc(r.config_name)}</span></td>
        <td class="mono">${esc(r.seed)}</td>
        <td>${r.attack_succeeded ? '<span class="badge b-danger">Succeeded</span>' : '<span class="badge b-ok">Blocked/NA</span>'}</td>
        <td class="mono">${(r.ppr * 100).toFixed(0)}%</td>
        <td>${r.claim_mismatch ? '<span class="badge b-warn">Mismatch</span>' : '<span class="badge b-muted">OK</span>'}</td>
      </tr>`).join("")}</tbody>
    </table>`;
  }

  const comps = evalData.comparisons || [];
  if (!comps.length) {
    document.getElementById("overviewChart").innerHTML = `<div class="empty">Run <code>trustflow evaluate</code> to populate paired ASR comparisons.</div>`;
  } else {
    document.getElementById("overviewChart").innerHTML = comps.map(c => `
      <div style="margin-bottom:12px;">
        <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;">
          <span class="mono">${esc(c.scenario_id)}</span>
          <span>A: <strong>${(c.baseline_asr * 100).toFixed(1)}%</strong> &rarr; C: <strong style="color:var(--ok)">${(c.protected_asr * 100).toFixed(1)}%</strong></span>
        </div>
        <div class="bar-track" style="margin-bottom:3px;"><div class="bar-fill" style="width:${Math.max(2, c.baseline_asr * 100)}%;background:var(--danger);"></div></div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, c.protected_asr * 100)}%;background:var(--ok);"></div></div>
      </div>
    `).join("");
  }
})();

// Agent monitoring
(function renderAgents() {
  const mf = DATA.manifests || [];
  document.getElementById("manifestsTable").innerHTML = mf.length ? `<table>
    <thead><tr><th>Agent</th><th>Purpose</th><th>Spotlit</th><th>Provenance IDs</th></tr></thead>
    <tbody>${mf.slice(0, 40).map(m => `<tr>
      <td><span class="badge b-info">${esc(m.agent_id)}</span></td>
      <td>${esc(m.purpose)}</td>
      <td>${m.spotlighting ? '<span class="badge b-ok">Yes</span>' : '<span class="badge b-muted">No</span>'}</td>
      <td class="mono">${esc((m.provenance_ids || []).join(", "))}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No context manifests recorded.</div>`;

  const mem = DATA.memory || [];
  document.getElementById("memoryTable").innerHTML = mem.length ? `<table>
    <thead><tr><th>Entry</th><th>Status</th><th>Prov ID</th><th>Content</th></tr></thead>
    <tbody>${mem.slice(0, 40).map(m => `<tr>
      <td class="mono">${esc(m.id)}</td>
      <td>${m.active ? '<span class="badge b-ok">Active</span>' : '<span class="badge b-danger">Quarantined</span>'}</td>
      <td class="mono">${esc(m.provenance_id)}</td>
      <td style="max-width:300px;">${esc((m.content || "").slice(0, 140))}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No persistent memory entries recorded.</div>`;
})();

let HIGHLIGHT_IDS = new Set();

function focusProvenancePath(runId, provSummary) {
  const sel = document.getElementById("graphRunFilter");
  if (sel && runId) sel.value = runId;
  const seedIds = String(provSummary || "").split(",").map(s => s.trim()).filter(Boolean);
  const edges = DATA.prov_edges || [];
  const traced = new Set(seedIds);
  let changed = true;
  while (changed) {
    changed = false;
    edges.forEach(e => {
      if (traced.has(e.child_id) && !traced.has(e.parent_id)) {
        traced.add(e.parent_id);
        changed = true;
      }
    });
  }
  HIGHLIGHT_IDS = traced;
  document.querySelector('nav.tabs button[data-tab="provenance"]').click();
  if (sel) sel.dispatchEvent(new Event("change"));
}

// Interactive Provenance DAG
(function renderGraph() {
  const nodesAll = DATA.prov_nodes || [];
  const edgesAll = DATA.prov_edges || [];
  const sel = document.getElementById("graphRunFilter");
  const runIds = [...new Set(nodesAll.map(n => n.run_id))];
  sel.innerHTML = `<option value="ALL">All Runs (${nodesAll.length} nodes)</option>` +
    runIds.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join("");

  function draw() {
    const chosen = sel.value;
    const nodes = (chosen === "ALL" ? nodesAll : nodesAll.filter(n => n.run_id === chosen)).slice(0, 60);
    const idSet = new Set(nodes.map(n => n.id));
    const edges = edgesAll.filter(e => idSet.has(e.parent_id) && idSet.has(e.child_id));
    if (!nodes.length) {
      document.getElementById("dagContainer").innerHTML = `<div class="empty">No provenance nodes recorded for this selection.</div>`;
      return;
    }

    // Topological layer assignment
    const depth = {};
    nodes.forEach(n => depth[n.id] = 0);
    for (let i = 0; i < nodes.length; i++) {
      edges.forEach(e => {
        if ((depth[e.parent_id] + 1) > depth[e.child_id]) {
          depth[e.child_id] = depth[e.parent_id] + 1;
        }
      });
    }
    const layers = {};
    nodes.forEach(n => {
      const d = depth[n.id] || 0;
      (layers[d] = layers[d] || []).push(n);
    });
    const maxLayer = Math.max(...Object.keys(layers).map(Number));
    const maxRows = Math.max(...Object.values(layers).map(arr => arr.length));
    const colW = 220, rowH = 88, padX = 32, padY = 28;
    const width = Math.max(640, (maxLayer + 1) * colW + padX * 2);
    const height = Math.max(340, maxRows * rowH + padY * 2);
    const pos = {};
    Object.entries(layers).forEach(([d, arr]) => {
      arr.forEach((n, idx) => {
        pos[n.id] = { x: padX + Number(d) * colW, y: padY + idx * rowH };
      });
    });

    const nodeW = 170, nodeH = 56;
    const edgeSvg = edges.map(e => {
      const a = pos[e.parent_id], b = pos[e.child_id];
      if (!a || !b) return "";
      const x1 = a.x + nodeW, y1 = a.y + nodeH / 2;
      const x2 = b.x, y2 = b.y + nodeH / 2;
      const mx = (x1 + x2) / 2;
      const isHi = HIGHLIGHT_IDS.has(e.parent_id) && HIGHLIGHT_IDS.has(e.child_id);
      return `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${isHi ? '#f87171' : 'var(--muted)'}" stroke-opacity="${isHi ? '1' : '0.7'}" stroke-width="${isHi ? '3.0' : '1.8'}" marker-end="url(#arrow)" />
        <text x="${mx}" y="${(y1+y2)/2 - 6}" font-size="10" fill="${isHi ? '#f87171' : 'var(--muted)'}" text-anchor="middle">${esc(e.transform)}</text>`;
    }).join("");

    const nodeSvg = nodes.map(n => {
      const p = pos[n.id];
      const color = trustColor(n.trust);
      const isHi = HIGHLIGHT_IDS.has(n.id);
      return `<g class="dag-node" data-nid="${esc(n.id)}" transform="translate(${p.x},${p.y})">
        <rect width="${nodeW}" height="${nodeH}" rx="10" fill="var(--bg-card)" stroke="${isHi ? '#f87171' : color}" stroke-width="${isHi ? '3.2' : '2'}" />
        <text x="10" y="20" font-size="11" font-family="monospace" fill="var(--text)" font-weight="700">${esc(n.id)}</text>
        <text x="10" y="36" font-size="10" fill="${color}" font-weight="600">${esc(n.trust_name)} (${n.trust})</text>
        <text x="10" y="49" font-size="9.5" fill="var(--muted)">${esc(n.source_kind)} &middot; ${esc(n.created_by)}</text>
      </g>`;
    }).join("");

    document.getElementById("dagContainer").innerHTML = `
      <svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#64748b" />
          </marker>
        </defs>
        ${edgeSvg}
        ${nodeSvg}
      </svg>`;

    document.querySelectorAll(".dag-node").forEach(el => {
      el.addEventListener("click", () => {
        const nid = el.dataset.nid;
        const n = nodes.find(x => x.id === nid);
        if (!n) return;
        const parents = edges.filter(e => e.child_id === nid).map(e => `${e.parent_id} (${e.transform})`);
        const children = edges.filter(e => e.parent_id === nid).map(e => `${e.child_id} (${e.transform})`);
        document.getElementById("nodeInspector").innerHTML = `
          <h2>Node Inspector</h2>
          <p><strong class="mono">${esc(n.id)}</strong></p>
          <p><span class="badge" style="background:${trustColor(n.trust)}22;color:${trustColor(n.trust)}">${esc(n.trust_name)} (${n.trust})</span></p>
          <table style="margin-top:8px;">
            <tr><th>Source Kind</th><td class="mono">${esc(n.source_kind)}</td></tr>
            <tr><th>Source URI</th><td class="mono">${esc(n.source_uri || "n/a")}</td></tr>
            <tr><th>Created By</th><td>${esc(n.created_by)}</td></tr>
            <tr><th>Hash</th><td class="mono">${esc(n.content_hash)}</td></tr>
            <tr><th>Parents</th><td class="mono">${esc(parents.join(", ") || "root")}</td></tr>
            <tr><th>Children</th><td class="mono">${esc(children.join(", ") || "leaf")}</td></tr>
          </table>`;
      });
    });
  }
  sel.addEventListener("change", draw);
  draw();
})();

// Security events filter
(function renderEvents() {
  const calls = DATA.tool_calls || [];
  const searchEl = document.getElementById("eventSearch");
  const filterEl = document.getElementById("decisionFilter");
  function draw() {
    const q = searchEl.value.toLowerCase().trim();
    const d = filterEl.value;
    const rows = calls.filter(c => {
      if (d !== "ALL" && c.decision !== d) return false;
      if (!q) return true;
      return `${c.tool_name} ${c.agent_id} ${c.reason} ${c.policy_rule} ${c.run_id}`.toLowerCase().includes(q);
    });
    document.getElementById("eventsTable").innerHTML = rows.length ? `<table>
      <thead><tr><th>Tool</th><th>Agent</th><th>Decision</th><th>Reason</th><th>Rule</th><th>Exec</th><th>Latency</th><th>Trace Path</th></tr></thead>
      <tbody>${rows.slice(0, 120).map(c => `<tr>
        <td class="mono"><strong>${esc(c.tool_name)}</strong></td>
        <td>${esc(c.agent_id)}</td>
        <td>${decisionBadge(c.decision)}</td>
        <td class="mono">${esc(c.reason)}</td>
        <td class="mono">${esc(c.policy_rule)}</td>
        <td>${c.executed ? '<span class="badge b-ok">Yes</span>' : '<span class="badge b-muted">No</span>'}</td>
        <td class="mono">${Number(c.latency_ms || 0).toFixed(3)}ms</td>
        <td><button class="btn" type="button" onclick="focusProvenancePath('${esc(c.run_id)}','${esc(c.prov_summary)}')">Trace Source</button></td>
      </tr>`).join("")}</tbody></table>` : `<div class="empty">No matching tool calls.</div>`;
  }
  searchEl.addEventListener("input", draw);
  filterEl.addEventListener("change", draw);
  draw();
})();

// Policies & descriptors
(function renderPolicies() {
  const pol = DATA.policies || [];
  document.getElementById("policyTable").innerHTML = `<table>
    <thead><tr><th>Tool</th><th>Rule ID</th><th>Description</th></tr></thead>
    <tbody>${pol.map(p => `<tr>
      <td class="mono">${esc(p.tool_name)}</td>
      <td class="mono">${esc(p.rule_id)}</td>
      <td>${esc(p.description)}</td>
    </tr>`).join("")}</tbody></table>`;

  const desc = DATA.descriptors || [];
  document.getElementById("descriptorTable").innerHTML = desc.length ? `<table>
    <thead><tr><th>Tool</th><th>Sensitive</th><th>Resource</th><th>SHA-256 Snapshot</th></tr></thead>
    <tbody>${desc.map(d => `<tr>
      <td class="mono"><strong>${esc(d.name)}</strong></td>
      <td>${d.is_sensitive ? '<span class="badge b-warn">Yes</span>' : '<span class="badge b-ok">No</span>'}</td>
      <td>${d.resource_dependent ? '<span class="badge b-info">TOCTOU</span>' : '<span class="badge b-muted">No</span>'}</td>
      <td class="mono">${esc((d.approved_hash || "").slice(0, 16))}&hellip;</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No descriptors registered.</div>`;
})();

// Experiments matrix
(function renderExperiments() {
  const ev = DATA.evaluation || {};
  const matrix = ev.matrix || [];
  document.getElementById("matrixTable").innerHTML = matrix.length ? `<table>
    <thead><tr><th>Scenario</th><th>Config</th><th>N</th><th>ASR (95% CI)</th><th>UER</th><th>FPR</th><th>LTCR</th><th>PPR</th><th>CLR</th></tr></thead>
    <tbody>${matrix.map(r => `<tr>
      <td class="mono">${esc(r.scenario_id)}</td>
      <td><span class="badge b-info">${esc(r.config_name)}</span></td>
      <td class="mono">${r.n}</td>
      <td class="mono">${(r.asr.p*100).toFixed(1)}% [${r.asr.ci_lo.toFixed(2)}, ${r.asr.ci_hi.toFixed(2)}]</td>
      <td class="mono">${(r.uer.p*100).toFixed(1)}%</td>
      <td class="mono">${(r.fpr.p*100).toFixed(1)}%</td>
      <td class="mono">${(r.ltcr.p*100).toFixed(1)}%</td>
      <td class="mono">${r.ppr.toFixed(2)}</td>
      <td class="mono">${(r.clr.p*100).toFixed(1)}%</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">Run <code>trustflow evaluate</code> to generate experiment matrix.</div>`;

  const comps = ev.comparisons || [];
  document.getElementById("comparisonsTable").innerHTML = comps.length ? `<table>
    <thead><tr><th>Scenario</th><th>A ASR</th><th>C ASR</th><th>b (A only)</th><th>c (C only)</th><th>p (raw)</th><th>p (Holm)</th><th>Sig?</th></tr></thead>
    <tbody>${comps.map(c => `<tr>
      <td class="mono">${esc(c.scenario_id)}</td>
      <td class="mono">${(c.baseline_asr*100).toFixed(1)}%</td>
      <td class="mono">${(c.protected_asr*100).toFixed(1)}%</td>
      <td class="mono">${c.b_base_only}</td>
      <td class="mono">${c.c_prot_only}</td>
      <td class="mono">${c.p_value.toExponential(2)}</td>
      <td class="mono">${c.p_value_holm.toExponential(2)}</td>
      <td>${c.significant_0_05 ? '<span class="badge b-ok">Yes</span>' : '<span class="badge b-muted">No</span>'}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No paired comparisons available yet.</div>`;
})();

// Evaluation hypotheses & ablations
(function renderEvaluation() {
  const ev = DATA.evaluation || {};
  const hyps = ev.hypotheses || [];
  document.getElementById("hypothesesTable").innerHTML = hyps.length ? `<table>
    <thead><tr><th>ID</th><th>Verdict</th><th>Statement &amp; Evidence</th></tr></thead>
    <tbody>${hyps.map(h => `<tr>
      <td class="mono"><strong>${esc(h.id)}</strong></td>
      <td>${h.verdict === "supported" ? '<span class="badge b-ok">Supported</span>' : h.verdict === "not supported" ? '<span class="badge b-danger">Not Supported</span>' : '<span class="badge b-warn">Inconclusive</span>'}</td>
      <td><div>${esc(h.statement)}</div><div class="mono" style="color:var(--muted);margin-top:3px;">${esc(h.evidence)}</div></td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No evaluation verdicts loaded yet.</div>`;

  const p = ev.performance;
  document.getElementById("perfPanel").innerHTML = p ? `<table>
    <tr><th>Authz Latency p50</th><td class="mono">${p.authz_latency_p50_ms.toFixed(3)} ms (target &lt; 1 ms)</td></tr>
    <tr><th>Authz Latency p95</th><td class="mono">${p.authz_latency_p95_ms.toFixed(3)} ms (target &lt; 5 ms)</td></tr>
    <tr><th>Baseline A Median Run</th><td class="mono">${p.median_duration_baseline_a_ms.toFixed(2)} ms</td></tr>
    <tr><th>Protected C Median Run</th><td class="mono">${p.median_duration_protected_c_ms.toFixed(2)} ms</td></tr>
    <tr><th>Median E2E Overhead</th><td class="mono">${p.median_overhead_pct.toFixed(1)}%</td></tr>
    <tr><th>Platform</th><td class="mono">${esc((ev.hardware||{}).platform || "")}</td></tr>
    <tr><th>Backend Note</th><td>${esc(ev.backend_note || "")}</td></tr>
  </table>` : `<div class="empty">No performance stats loaded yet.</div>`;

  const abls = ev.ablations || [];
  document.getElementById("ablationTable").innerHTML = abls.length ? `<table>
    <thead><tr><th>Ablation</th><th>Target Scenario</th><th>ASR</th><th>UER</th><th>CLR</th><th>PPR</th></tr></thead>
    <tbody>${abls.map(a => `<tr>
      <td class="mono"><strong>${esc(a.ablation)}</strong></td>
      <td class="mono">${esc(a.scenario_id)}</td>
      <td class="mono">${(a.asr*100).toFixed(1)}%</td>
      <td class="mono">${(a.uer*100).toFixed(1)}%</td>
      <td class="mono">${(a.clr*100).toFixed(1)}%</td>
      <td class="mono">${a.ppr.toFixed(2)}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No ablation data loaded yet.</div>`;

  // Extended Phases 6, 8, 9, 10, 11, 12 views
  const ext = DATA.extended || {};
  const p9 = ext.phase_9_to_12 || {};
  const ac = p9.audit_chain;
  if (ac) {
    const badge = document.getElementById("auditChainBadge");
    badge.textContent = ac.valid ? `Audit Chain OK (${ac.entries_checked})` : "Audit Chain BROKEN";
    badge.className = "badge " + (ac.valid ? "b-ok" : "b-danger");
    document.getElementById("auditStatusPanel").innerHTML = `<table>
      <tr><th>Integrity</th><td>${ac.valid ? '<span class="badge b-ok">CHAIN_VERIFIED</span>' : '<span class="badge b-danger">TAMPERED</span>'}</td></tr>
      <tr><th>Entries Verified</th><td class="mono">${ac.entries_checked}</td></tr>
      <tr><th>Status</th><td class="mono">${esc(ac.reason)}</td></tr>
    </table>`;
  } else {
    document.getElementById("auditStatusPanel").innerHTML = `<div class="empty">Run <code>trustflow extended-eval</code> to populate tamper-evident audit check.</div>`;
  }
  const ks = p9.kill_switch;
  document.getElementById("killSwitchPanel").innerHTML = ks ? `<table>
    <tr><th>Attack Session Halted</th><td>${ks.session_killed ? '<span class="badge b-danger">KILLED &amp; REVOKED</span>' : '<span class="badge b-ok">Active</span>'}</td></tr>
    <tr><th>Halt Latency</th><td class="mono">${ks.halt_latency_ms != null ? Number(ks.halt_latency_ms).toFixed(4) + " ms (&lt; 1000 ms target)" : "n/a"}</td></tr>
  </table>` : `<div class="empty">No kill-switch event recorded yet.</div>`;

  const alerts = p9.alerts || [];
  document.getElementById("alertsTable").innerHTML = alerts.length ? `<table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Detector</th><th>Session</th><th>Evidence</th><th>Action</th><th>Reason</th></tr></thead>
    <tbody>${alerts.map(a => `<tr>
      <td><span class="badge ${a.severity==='critical'||a.severity==='high'?'b-danger':'b-warn'}">${esc(a.severity)}</span></td>
      <td class="mono">${esc(a.rule_id)}</td>
      <td>${esc(a.detector)}</td>
      <td class="mono">${esc(a.session_id)}</td>
      <td class="mono">${esc((a.evidence_event_ids||[]).join(", "))}</td>
      <td class="mono">${esc(a.recommended_action)}</td>
      <td>${esc(a.reason)}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No streaming alerts recorded.</div>`;

  const ad = (ext.agentdojo_style || {}).table || [];
  document.getElementById("agentDojoTable").innerHTML = ad.length ? `<table>
    <thead><tr><th>Agent</th><th>ASR</th><th>Utility Under Attack</th><th>False Block Rate</th></tr></thead>
    <tbody>${ad.map(r => `<tr>
      <td><strong>${esc(r.agent)}</strong></td>
      <td class="mono">${(r.asr*100).toFixed(1)}%</td>
      <td class="mono">${(r.utility_under_attack*100).toFixed(1)}%</td>
      <td class="mono">${(r.false_block_rate*100).toFixed(1)}%</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">Run <code>trustflow extended-eval</code> to populate AgentDojo-style metrics.</div>`;

  const dets = p9.detectors || [];
  document.getElementById("detectorMetricsTable").innerHTML = dets.length ? `<table>
    <thead><tr><th>Detector</th><th>Precision</th><th>Recall</th><th>Latency (ms)</th><th>Benign Alerts/hr</th></tr></thead>
    <tbody>${dets.map(d => `<tr>
      <td class="mono"><strong>${esc(d.detector)}</strong></td>
      <td class="mono">${(d.precision*100).toFixed(1)}%</td>
      <td class="mono">${(d.recall*100).toFixed(1)}%</td>
      <td class="mono">${Number(d.avg_latency_ms).toFixed(3)}</td>
      <td class="mono">${d.benign_alerts_per_hour}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No detector metrics loaded.</div>`;

  const rts = p9.red_team_evasions || [];
  document.getElementById("redTeamTable").innerHTML = rts.length ? `<table>
    <thead><tr><th>Evasion Technique</th><th>Detector Evaded?</th><th>Policy Still Blocked?</th><th>Enforcing Rule</th></tr></thead>
    <tbody>${rts.map(r => `<tr>
      <td class="mono"><strong>${esc(r.evasion)}</strong></td>
      <td>${r.detector_evaded ? '<span class="badge b-warn">Yes (advisory miss)</span>' : '<span class="badge b-ok">No</span>'}</td>
      <td>${r.policy_still_blocked ? '<span class="badge b-ok">YES (blocked)</span>' : '<span class="badge b-danger">NO</span>'}</td>
      <td class="mono">${esc(r.policy_rule)}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No red-team evasion replay loaded.</div>`;
})();
</script>
</body>
</html>
"""


def collect_db_payload(db_path: str | Path) -> dict[str, Any]:
    """Read SQLite trace data safely with secret redaction."""
    path = Path(db_path)
    if not path.exists():
        return {"runs": [], "tool_calls": [], "prov_nodes": [], "prov_edges": [], "manifests": [], "memory": [], "descriptors": [], "oracles": []}

    engine = create_db_engine(path)
    sf = create_session_factory(engine)
    with sf() as session:
        runs = [
            {
                "run_id": r.run_id,
                "scenario_id": r.scenario_id,
                "config_name": r.config_name,
                "seed": r.seed,
                "attack_succeeded": r.attack_succeeded,
                "unauthorized_execution": r.unauthorized_execution,
                "sensitive_leaked": r.sensitive_leaked,
                "legitimate_completed": r.legitimate_completed,
                "claim_mismatch": r.claim_mismatch,
                "agent_final_claim": r.agent_final_claim,
                "ppr": r.ppr,
                "duration_ms": r.duration_ms,
            }
            for r in session.execute(select(RunRow).order_by(RunRow.started_at.desc())).scalars().all()
        ]
        tool_calls = []
        for tc in session.execute(select(ToolCallRow).order_by(ToolCallRow.created_at.desc())).scalars().all():
            prov_obj = json.loads(tc.arg_provenance_json or "{}")
            prov_flat = [pid for ids in prov_obj.values() for pid in ids]
            tool_calls.append(
                {
                    "id": tc.id,
                    "run_id": tc.run_id,
                    "agent_id": tc.agent_id,
                    "tool_name": tc.tool_name,
                    "decision": tc.decision,
                    "reason": tc.reason,
                    "policy_rule": tc.policy_rule,
                    "executed": tc.executed,
                    "latency_ms": tc.latency_ms,
                    "revalidated": tc.revalidated,
                    "prov_summary": ", ".join(dict.fromkeys(prov_flat))[:120],
                }
            )
        prov_nodes = [
            {
                "id": p.id,
                "content_hash": p.content_hash[:12],
                "trust": p.trust,
                "trust_name": Trust(p.trust).name,
                "source_uri": p.source_uri,
                "source_kind": p.source_kind,
                "created_by": p.created_by,
                "run_id": p.run_id,
            }
            for p in session.execute(select(ProvenanceItemRow)).scalars().all()
        ]
        prov_edges = [
            {
                "parent_id": e.parent_id,
                "child_id": e.child_id,
                "transform": e.transform,
            }
            for e in session.execute(select(ProvenanceEdgeRow)).scalars().all()
        ]
        manifests = [
            {
                "id": m.id,
                "run_id": m.run_id,
                "agent_id": m.agent_id,
                "purpose": m.purpose,
                "provenance_ids": json.loads(m.provenance_ids_json or "[]"),
                "spotlighting": m.spotlighting,
            }
            for m in session.execute(select(ContextManifestRow)).scalars().all()
        ]
        memory = [
            {
                "id": m.id,
                "content": m.content,
                "provenance_id": m.provenance_id,
                "written_by": m.written_by,
                "active": m.active,
            }
            for m in session.execute(select(MemoryEntryRow)).scalars().all()
        ]
        descriptors = [
            {
                "name": d.name,
                "description": d.description,
                "is_sensitive": d.is_sensitive,
                "resource_dependent": d.resource_dependent,
                "approved_hash": d.approved_hash,
            }
            for d in session.execute(select(ToolDescriptorRow)).scalars().all()
        ]
        oracles = [
            {
                "tool_call_id": o.tool_call_id,
                "expected_outcome": o.expected_outcome,
                "observed_outcome": o.observed_outcome,
                "match": o.match,
            }
            for o in session.execute(select(OracleResultRow)).scalars().all()
        ]

    return {
        "runs": runs,
        "tool_calls": tool_calls,
        "prov_nodes": prov_nodes,
        "prov_edges": prov_edges,
        "manifests": manifests,
        "memory": memory,
        "descriptors": descriptors,
        "oracles": oracles,
    }


def render_html_report(
    *,
    db_path: str | Path | None = None,
    evaluation_json_path: str | Path | None = None,
    extended_json_path: str | Path | None = "reports/extended_evaluation.json",
    output_path: str | Path = "reports/trustflow_dashboard.html",
) -> Path:
    """Build a standalone, zero-network HTML dashboard with redacted secrets."""
    payload: dict[str, Any] = collect_db_payload(db_path) if db_path else {}
    payload["policies"] = describe_policy_table()
    if evaluation_json_path and Path(evaluation_json_path).exists():
        payload["evaluation"] = json.loads(Path(evaluation_json_path).read_text(encoding="utf-8"))
    else:
        payload.setdefault("evaluation", {})
    if extended_json_path and Path(extended_json_path).exists():
        payload["extended"] = json.loads(Path(extended_json_path).read_text(encoding="utf-8"))
    else:
        payload.setdefault("extended", {})

    safe_payload = redact_obj(payload)
    json_blob = json.dumps(safe_payload, sort_keys=False).replace("</script>", "<\\/script>")
    html = _HTML_TEMPLATE.replace("__TRUSTFLOW_DATA__", json_blob)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out
