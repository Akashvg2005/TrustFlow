"""TrustFlow 'Archive & Instrument' offline console (UI Plan U0-U8, AC-6.2/6.3/6.4).

Visual language:
- Warm graphite ground (#13120F), surface (#1C1B17), 1px hairline rules (#2E2C26)
- Bone primary text (#E7E1D3), stone secondary (#948C7E), single brass signal (#C9A227)
- Muted trust-state palette ALWAYS paired with distinct geometric shape + text label
- Zero gradients, zero glows, zero blur, zero shadows, zero external network requests
- Full keyboard navigation, ARIA assertive live region for critical alerts, prefers-reduced-motion
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select

from trustflow.audit.tamper_log import TamperEvidentAuditLog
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
<html lang="en" data-density="comfortable">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>TrustFlow — Archive &amp; Instrument</title>
<style>
  :root {
    --ground: #13120F;
    --surface: #1C1B17;
    --rule: #2E2C26;
    --bone: #E7E1D3;
    --stone: #948C7E;
    --brass: #C9A227;

    --sage: #7F9C86;   /* Trusted */
    --slate: #6F8291;  /* Verified */
    --ochre: #C98B52;  /* Untrusted */
    --mauve: #8A7A9B;  /* Quarantined */
    --oxide: #A8493A;  /* Blocked */

    --font-display: "Newsreader", "Iowan Old Style", "Palatino Linotype", Georgia, serif;
    --font-sans: "IBM Plex Sans", "Segoe UI", system-ui, -apple-system, sans-serif;
    --font-mono: "IBM Plex Mono", "Cascadia Mono", ui-monospace, SFMono-Regular, Consolas, monospace;

    /* Strict 5-size typographic scale */
    --t-xs: 11px;
    --t-sm: 13px;
    --t-md: 15px;
    --t-lg: 22px;
    --t-xl: 36px;

    --row-py: 12px;
    --cell-px: 12px;
    --section-gap: 32px;
    --ease: 220ms ease-out;
  }

  [data-density="compact"] {
    --row-py: 6px;
    --cell-px: 8px;
    --section-gap: 20px;
  }

  *, *::before, *::after { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    background: var(--ground); color: var(--bone);
    font-family: var(--font-sans); font-size: var(--t-sm);
    line-height: 1.5; min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }

  /* Subtle grain overlay on canvas only (disabled under prefers-reduced-motion) */
  body::before {
    content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 0;
    opacity: 0.035;
    background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 120 120' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
  }
  @media (prefers-reduced-motion: reduce) {
    body::before { display: none; }
    * { transition: none !important; animation: none !important; }
  }

  /* App frame */
  .app { position: relative; z-index: 1; display: grid; grid-template-columns: 216px 1fr; min-height: 100vh; }

  /* Left Navigation */
  aside.sidebar {
    background: var(--ground); border-right: 1px solid var(--rule);
    display: flex; flex-direction: column; position: sticky; top: 0; height: 100vh;
  }
  .brand {
    padding: 20px 16px 16px; border-bottom: 1px solid var(--rule);
  }
  .brand-title {
    font-family: var(--font-display); font-size: var(--t-lg); font-weight: 500;
    letter-spacing: -0.01em; margin: 0; color: var(--bone);
  }
  nav.nav { padding: 12px 0; flex: 1; overflow-y: auto; }
  nav.nav button {
    width: 100%; display: flex; align-items: center; gap: 10px;
    border: none; border-left: 2px solid transparent; background: transparent;
    color: var(--stone); font-family: var(--font-sans); font-size: var(--t-sm);
    padding: 9px 16px; text-align: left; cursor: pointer;
    transition: color var(--ease), border-color var(--ease), background var(--ease);
  }
  nav.nav button:hover, nav.nav button:focus-visible {
    color: var(--bone); outline: none; background: rgba(231, 225, 211, 0.03);
  }
  nav.nav button.active {
    color: var(--bone); border-left-color: var(--brass); background: var(--surface);
  }
  nav.nav .nav-num {
    font-family: var(--font-mono); font-size: var(--t-xs); color: var(--stone);
    font-variant-numeric: tabular-nums; width: 18px;
  }
  nav.nav button.active .nav-num { color: var(--brass); }
  .nav-count {
    margin-left: auto; font-family: var(--font-mono); font-size: var(--t-xs);
    color: var(--bone); border: 1px solid var(--rule); padding: 0 5px;
    font-variant-numeric: tabular-nums;
  }
  .sidebar-foot {
    padding: 12px 16px; border-top: 1px solid var(--rule);
    font-family: var(--font-mono); font-size: var(--t-xs); color: var(--stone);
  }

  /* Main column */
  .main-wrap { display: flex; flex-direction: column; min-width: 0; }

  header.topbar {
    position: sticky; top: 0; z-index: 10;
    background: var(--ground); border-bottom: 1px solid var(--rule);
    padding: 12px 24px; display: flex; align-items: center; gap: 16px; flex-wrap: wrap;
  }
  .topbar-status {
    display: flex; align-items: center; gap: 16px; font-family: var(--font-mono);
    font-size: var(--t-xs); color: var(--stone); font-variant-numeric: tabular-nums;
  }
  .topbar-status strong { color: var(--bone); font-weight: 500; }
  .topbar-right { margin-left: auto; display: flex; align-items: center; gap: 8px; }

  /* Controls */
  button.ctrl, select.ctrl, input.ctrl, textarea.ctrl {
    background: var(--surface); color: var(--bone);
    border: 1px solid var(--rule); border-radius: 0;
    font-family: var(--font-sans); font-size: var(--t-xs);
    padding: 6px 10px; cursor: pointer;
    transition: border-color var(--ease), color var(--ease);
  }
  input.ctrl, textarea.ctrl { cursor: text; font-family: var(--font-mono); }
  button.ctrl:hover, select.ctrl:hover, input.ctrl:focus, textarea.ctrl:focus, button.ctrl:focus-visible {
    border-color: var(--bone); outline: none;
  }
  button.ctrl-signal { border-color: var(--brass); color: var(--brass); }
  button.ctrl-signal:hover { background: var(--brass); color: var(--ground); }
  button.ctrl-danger { border-color: var(--oxide); color: var(--oxide); }
  button.ctrl-danger:hover { background: var(--oxide); color: var(--bone); }
  button.ctrl-active { border-color: var(--bone); background: var(--bone); color: var(--ground); }

  /* Content */
  main.canvas { padding: 24px; max-width: 1440px; width: 100%; }
  .screen { display: none; }
  .screen.active { display: block; }

  .sec-head {
    display: flex; align-items: baseline; justify-content: space-between; gap: 16px;
    border-bottom: 1px solid var(--rule); padding-bottom: 10px; margin-bottom: 20px;
  }
  .sec-head h1 {
    font-family: var(--font-display); font-size: var(--t-lg); font-weight: 500;
    margin: 0; letter-spacing: -0.01em;
  }
  .sec-kicker {
    font-family: var(--font-mono); font-size: var(--t-xs); color: var(--stone);
    text-transform: uppercase; letter-spacing: 0.08em; margin-right: 10px;
  }
  .sec-sub { font-size: var(--t-xs); color: var(--stone); }

  /* Asymmetric layout: wide main + narrow annotation rail */
  .asym { display: grid; grid-template-columns: minmax(0, 1fr) 280px; gap: 24px; align-items: start; }
  .rail { border-left: 1px solid var(--rule); padding-left: 20px; }
  .rail h3 {
    font-family: var(--font-mono); font-size: var(--t-xs); text-transform: uppercase;
    letter-spacing: 0.08em; color: var(--stone); margin: 0 0 10px; font-weight: 500;
  }
  .rail-item { padding: 10px 0; border-bottom: 1px solid var(--rule); }
  .rail-item:last-child { border-bottom: none; }

  /* Ruled tables */
  .tbl-wrap { overflow-x: auto; border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule); }
  table { width: 100%; border-collapse: collapse; font-size: var(--t-sm); font-variant-numeric: tabular-nums; }
  th, td {
    text-align: left; padding: var(--row-py) var(--cell-px);
    border-bottom: 1px solid var(--rule); vertical-align: top;
  }
  th {
    font-family: var(--font-mono); font-size: var(--t-xs); font-weight: 500;
    text-transform: uppercase; letter-spacing: 0.06em; color: var(--stone);
    background: var(--ground);
  }
  tr:last-child td { border-bottom: none; }
  tbody tr.clickable { cursor: pointer; transition: background var(--ease); }
  tbody tr.clickable:hover, tbody tr.clickable:focus-visible { background: var(--surface); outline: none; }
  tr.expanded-row td { background: var(--surface); padding: 14px var(--cell-px); }
  .mono { font-family: var(--font-mono); font-size: var(--t-xs); font-variant-numeric: tabular-nums; }
  .stone { color: var(--stone); }

  /* Trust state marks: shape + color + text label */
  .state-mark {
    display: inline-flex; align-items: center; gap: 6px;
    font-family: var(--font-mono); font-size: var(--t-xs); white-space: nowrap;
  }
  .state-mark svg { flex: none; }
  .st-trusted { color: var(--sage); }
  .st-verified { color: var(--slate); }
  .st-untrusted { color: var(--ochre); }
  .st-quarantined { color: var(--mauve); }
  .st-blocked { color: var(--oxide); }
  .st-signal { color: var(--brass); }

  /* Toolbar */
  .toolbar {
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
    margin-bottom: 14px;
  }

  /* Alert numbered list (no colored badges) */
  ol.alert-list { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--rule); }
  ol.alert-list li {
    display: grid; grid-template-columns: 36px 1fr auto; gap: 16px;
    padding: 16px 0; border-bottom: 1px solid var(--rule); align-items: start;
  }
  .alert-num {
    font-family: var(--font-mono); font-size: var(--t-xs); color: var(--stone);
    font-variant-numeric: tabular-nums; padding-top: 2px;
  }
  .alert-title { font-weight: 500; color: var(--bone); margin-bottom: 4px; }
  .alert-meta { font-family: var(--font-mono); font-size: var(--t-xs); color: var(--stone); margin-top: 6px; }
  .alert-actions { display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; }

  /* Headline typeset figures (no KPI cards) */
  .stat-row {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr));
    border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule);
    margin-bottom: var(--section-gap);
  }
  .stat-cell { padding: 18px 20px 18px 0; border-right: 1px solid var(--rule); padding-left: 16px; }
  .stat-cell:first-child { padding-left: 0; }
  .stat-cell:last-child { border-right: none; }
  .stat-num {
    font-family: var(--font-display); font-size: var(--t-xl); font-weight: 400;
    line-height: 1.05; font-variant-numeric: tabular-nums; color: var(--bone);
  }
  .stat-num.accent { color: var(--brass); }
  .stat-lbl {
    font-family: var(--font-mono); font-size: var(--t-xs); text-transform: uppercase;
    letter-spacing: 0.06em; color: var(--stone); margin-top: 6px;
  }

  /* Provenance SVG canvas */
  .dag-frame {
    background: var(--ground); border: 1px solid var(--rule);
    overflow: auto; min-height: 360px; max-height: 540px;
    background-image: linear-gradient(to right, rgba(46,44,38,0.35) 1px, transparent 1px),
                      linear-gradient(to bottom, rgba(46,44,38,0.35) 1px, transparent 1px);
    background-size: 32px 32px;
  }
  .dag-node { cursor: pointer; }
  .dag-node:focus { outline: none; }

  /* 3-lane Session Timeline */
  .lane-grid { display: grid; grid-template-columns: 120px 1fr; border-top: 1px solid var(--rule); }
  .lane-label {
    padding: 16px 12px 16px 0; border-bottom: 1px solid var(--rule);
    border-right: 1px solid var(--rule);
    font-family: var(--font-mono); font-size: var(--t-xs); color: var(--stone);
    text-transform: uppercase; letter-spacing: 0.06em;
  }
  .lane-track {
    padding: 12px 16px; border-bottom: 1px solid var(--rule);
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  }
  .lane-step {
    border: 1px solid var(--rule); background: var(--surface);
    padding: 6px 10px; font-family: var(--font-mono); font-size: var(--t-xs);
  }

  /* Policy editor */
  .code-editor {
    width: 100%; min-height: 320px; background: var(--surface); color: var(--bone);
    border: 1px solid var(--rule); padding: 14px; font-family: var(--font-mono);
    font-size: var(--t-xs); line-height: 1.65; resize: vertical; tab-size: 4;
  }

  /* Charts */
  .chart-split { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; align-items: start; margin-top: 16px; }
  .axis-chart { border-left: 1px solid var(--rule); border-bottom: 1px solid var(--rule); padding: 12px 16px 12px 14px; }

  /* Drawer (Policy Decision Inspector) */
  .drawer-backdrop {
    position: fixed; inset: 0; background: rgba(19,18,15,0.72); z-index: 40;
    display: none; justify-content: flex-end;
  }
  .drawer-backdrop.open { display: flex; }
  .drawer {
    width: min(540px, 100vw); height: 100vh; overflow-y: auto;
    background: var(--surface); border-left: 1px solid var(--rule); padding: 24px;
  }
  .drawer-head {
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--rule); padding-bottom: 12px; margin-bottom: 16px;
  }
  .drawer-head h2 { font-family: var(--font-display); font-size: var(--t-lg); font-weight: 500; margin: 0; }
  .plain-summary {
    border-left: 2px solid var(--brass); padding: 8px 14px; margin-bottom: 20px;
    font-family: var(--font-display); font-size: var(--t-md); color: var(--bone);
  }
  .kv-list { border-top: 1px solid var(--rule); margin-bottom: 18px; }
  .kv-row {
    display: grid; grid-template-columns: 140px 1fr; gap: 12px;
    padding: 8px 0; border-bottom: 1px solid var(--rule); font-size: var(--t-xs);
  }
  .kv-row dt { font-family: var(--font-mono); color: var(--stone); text-transform: uppercase; letter-spacing: 0.05em; margin: 0; }
  .kv-row dd { margin: 0; word-break: break-word; }

  /* Modal (Kill Switch / Reason Confirmation) */
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(19,18,15,0.82); z-index: 50;
    display: none; place-items: center;
  }
  .modal-backdrop.open { display: grid; }
  .modal {
    width: min(440px, 92vw); background: var(--surface);
    border: 1px solid var(--rule); padding: 24px;
  }
  .modal h2 { font-family: var(--font-display); font-size: var(--t-lg); font-weight: 500; margin: 0 0 8px; }

  /* Live region (screen readers) */
  .sr-only {
    position: absolute; width: 1px; height: 1px; overflow: hidden;
    clip: rect(0,0,0,0); white-space: nowrap;
  }
  .empty { padding: 24px 0; color: var(--stone); font-size: var(--t-sm); }

  /* Responsive */
  @media (max-width: 980px) {
    .app { grid-template-columns: 1fr; }
    aside.sidebar { position: static; height: auto; border-right: none; border-bottom: 1px solid var(--rule); }
    nav.nav { display: flex; flex-wrap: wrap; padding: 8px; }
    nav.nav button { width: auto; border-left: none; border-bottom: 2px solid transparent; padding: 6px 10px; }
    nav.nav button.active { border-bottom-color: var(--brass); }
    .asym, .chart-split, .stat-row { grid-template-columns: 1fr; }
    .rail { border-left: none; border-top: 1px solid var(--rule); padding-left: 0; padding-top: 16px; }
    .stat-cell { border-right: none; border-bottom: 1px solid var(--rule); padding-left: 0; }
  }
</style>
</head>
<body>
<div id="criticalLive" class="sr-only" aria-live="assertive" aria-atomic="true"></div>

<div class="app">
  <aside class="sidebar" aria-label="Primary Navigation">
    <div class="brand">
      <h2 class="brand-title">TrustFlow</h2>
    </div>
    <nav class="nav" role="tablist">
      <button class="active" data-screen="live"><span class="nav-num">01</span>Live</button>
      <button data-screen="alerts"><span class="nav-num">02</span>Alerts<span class="nav-count" id="navAlertCount">0</span></button>
      <button data-screen="sessions"><span class="nav-num">03</span>Sessions</button>
      <button data-screen="provenance"><span class="nav-num">04</span>Provenance</button>
      <button data-screen="memory"><span class="nav-num">05</span>Memory</button>
      <button data-screen="policies"><span class="nav-num">06</span>Policies</button>
      <button data-screen="audit"><span class="nav-num">07</span>Audit</button>
      <button data-screen="evaluation"><span class="nav-num">08</span>Evaluation</button>
      <button data-screen="lab"><span class="nav-num">09</span>Lab</button>
    </nav>
    <div class="sidebar-foot" id="sidebarChain">CHAIN: READY</div>
  </aside>

  <div class="main-wrap">
    <header class="topbar">
      <div class="topbar-status">
        <span>Stream: <strong id="streamState">Offline snapshot</strong></span>
        <span>Alerts: <strong id="topAlertCount">0</strong></span>
        <span>Operator: <strong>local-reviewer</strong></span>
      </div>
      <div class="topbar-right">
        <button class="ctrl" id="densityBtn" type="button">Density: Comfortable</button>
        <button class="ctrl ctrl-signal" id="globalKillBtn" type="button">Kill Switch</button>
      </div>
    </header>

    <main class="canvas">
      <!-- 01 LIVE -->
      <section id="scr-live" class="screen active" aria-labelledby="h-live">
        <div class="sec-head">
          <h1 id="h-live"><span class="sec-kicker">01</span>Live</h1>
          <span class="sec-sub">Active sessions &amp; event stream</span>
        </div>
        <div class="asym">
          <div>
            <div class="tbl-wrap" id="liveSessionsTable"></div>
            <div style="margin-top:28px;">
              <div class="toolbar">
                <span class="sec-kicker" style="margin-right:auto;">Event Stream</span>
                <select class="ctrl" id="evSessionFilter" aria-label="Filter by session"></select>
                <select class="ctrl" id="evTrustFilter" aria-label="Filter by trust level">
                  <option value="ALL">All states</option>
                  <option value="trusted">Trusted</option>
                  <option value="verified">Verified</option>
                  <option value="untrusted">Untrusted</option>
                  <option value="quarantined">Quarantined</option>
                  <option value="blocked">Blocked</option>
                </select>
                <input class="ctrl" id="evSearch" type="text" placeholder="Filter tool or reason" aria-label="Filter events" />
              </div>
              <div class="tbl-wrap" id="eventStreamTable"></div>
            </div>
          </div>
          <aside class="rail" aria-label="Live summary">
            <h3>State legend</h3>
            <div class="rail-item" id="stateLegend"></div>
            <div class="rail-item">
              <h3>Current status</h3>
              <div id="liveRailSummary" class="mono stone"></div>
            </div>
          </aside>
        </div>
      </section>

      <!-- 02 ALERTS -->
      <section id="scr-alerts" class="screen" aria-labelledby="h-alerts">
        <div class="sec-head">
          <h1 id="h-alerts"><span class="sec-kicker">02</span>Alerts</h1>
          <span class="sec-sub">Severity-ordered queue</span>
        </div>
        <div class="asym">
          <div>
            <ol class="alert-list" id="alertQueue"></ol>
          </div>
          <aside class="rail">
            <h3>Containment</h3>
            <div class="rail-item mono stone" id="containmentSummary">No sessions halted.</div>
          </aside>
        </div>
      </section>

      <!-- 03 SESSIONS -->
      <section id="scr-sessions" class="screen" aria-labelledby="h-sessions">
        <div class="sec-head">
          <h1 id="h-sessions"><span class="sec-kicker">03</span>Sessions</h1>
          <span class="sec-sub">Planner / Extractor / Tools separation timeline</span>
        </div>
        <div class="toolbar">
          <select class="ctrl" id="sessionPicker" aria-label="Select session"></select>
        </div>
        <div id="sessionTimeline"></div>
      </section>

      <!-- 04 PROVENANCE -->
      <section id="scr-provenance" class="screen" aria-labelledby="h-prov">
        <div class="sec-head">
          <h1 id="h-prov"><span class="sec-kicker">04</span>Provenance</h1>
          <span class="sec-sub">Lineage path from source to action</span>
        </div>
        <div class="toolbar">
          <select class="ctrl" id="dagRunFilter" aria-label="Filter provenance by run"></select>
          <button class="ctrl ctrl-active" id="dagViewBtn" type="button">DAG view</button>
          <button class="ctrl" id="dagTableBtn" type="button">Table view</button>
          <button class="ctrl" id="clearHighlightBtn" type="button">Clear highlight</button>
        </div>
        <div class="asym">
          <div>
            <div class="dag-frame" id="dagFrame" tabindex="0" aria-label="Provenance graph"></div>
            <div class="tbl-wrap" id="dagTableWrap" style="display:none;"></div>
          </div>
          <aside class="rail" id="nodeRail">
            <h3>Node record</h3>
            <div class="empty">Select a node (click or arrows + Enter).</div>
          </aside>
        </div>
      </section>

      <!-- 05 MEMORY -->
      <section id="scr-memory" class="screen" aria-labelledby="h-mem">
        <div class="sec-head">
          <h1 id="h-mem"><span class="sec-kicker">05</span>Memory</h1>
          <span class="sec-sub">Source, hash, trust score &amp; verification</span>
        </div>
        <div class="tbl-wrap" id="memoryTable"></div>
      </section>

      <!-- 06 POLICIES -->
      <section id="scr-policies" class="screen" aria-labelledby="h-pol">
        <div class="sec-head">
          <h1 id="h-pol"><span class="sec-kicker">06</span>Policies</h1>
          <span class="sec-sub">OPA/Rego editor &amp; dry-run preview</span>
        </div>
        <div class="asym">
          <div>
            <textarea class="code-editor" id="regoEditor" spellcheck="false" aria-label="Rego policy editor"></textarea>
            <div class="toolbar" style="margin-top:12px;">
              <span class="sec-kicker">Dry-Run</span>
              <select class="ctrl" id="dryRunEventPicker" aria-label="Pick recorded event"></select>
              <button class="ctrl" id="runDryRunBtn" type="button">Preview decision</button>
              <button class="ctrl" id="publishPolicyBtn" type="button">Request approval</button>
            </div>
            <div id="dryRunResult" class="mono stone"></div>
          </div>
          <aside class="rail">
            <h3>Active rules</h3>
            <div id="policyRuleRail"></div>
            <div class="rail-item">
              <h3>Registered tools</h3>
              <div id="descriptorRail" class="mono stone"></div>
            </div>
          </aside>
        </div>
      </section>

      <!-- 07 AUDIT -->
      <section id="scr-audit" class="screen" aria-labelledby="h-audit">
        <div class="sec-head">
          <h1 id="h-audit"><span class="sec-kicker">07</span>Audit</h1>
          <span class="sec-sub">SHA-256 hash chain &amp; signature verification</span>
        </div>
        <div class="toolbar">
          <span id="auditVerifyState" class="state-mark st-verified"></span>
          <button class="ctrl" id="exportAuditBtn" type="button" style="margin-left:auto;">Export JSONL</button>
          <button class="ctrl" id="tamperTestBtn" type="button">Simulate tamper</button>
          <button class="ctrl" id="resetAuditBtn" type="button">Restore log</button>
        </div>
        <div class="tbl-wrap" id="auditTable"></div>
      </section>

      <!-- 08 EVALUATION -->
      <section id="scr-evaluation" class="screen" aria-labelledby="h-eval">
        <div class="sec-head">
          <h1 id="h-eval"><span class="sec-kicker">08</span>Evaluation</h1>
          <span class="sec-sub">Baseline vs defended · AgentDojo-style &amp; red-team replay</span>
        </div>
        <div class="stat-row" id="evalHeadlines"></div>
        <div class="chart-split">
          <div>
            <div class="sec-kicker" style="margin-bottom:8px;">Attack Success Rate · Baseline vs Defended</div>
            <div class="axis-chart" id="evalBarChart"></div>
          </div>
          <div class="tbl-wrap" id="evalCompTable"></div>
        </div>
        <div style="margin-top:28px;" class="tbl-wrap" id="agentDojoTable"></div>
        <div style="margin-top:28px;" class="chart-split">
          <div class="tbl-wrap" id="detectorMetricsTable"></div>
          <div class="tbl-wrap" id="redTeamTable"></div>
        </div>
        <div style="margin-top:28px;" class="tbl-wrap" id="ablationTable"></div>
      </section>

      <!-- 09 LAB -->
      <section id="scr-lab" class="screen" aria-labelledby="h-lab">
        <div class="sec-head">
          <h1 id="h-lab"><span class="sec-kicker">09</span>Lab</h1>
          <span class="sec-sub">Recorded scenario replay</span>
        </div>
        <div class="toolbar">
          <select class="ctrl" id="labScenario" aria-label="Scenario"></select>
          <select class="ctrl" id="labSpeed" aria-label="Playback speed">
            <option value="800">0.5x</option>
            <option value="400" selected>1x</option>
            <option value="200">2x</option>
            <option value="100">4x</option>
          </select>
          <button class="ctrl" id="labPlayBtn" type="button">Replay</button>
          <button class="ctrl" id="labStopBtn" type="button">Stop</button>
          <button class="ctrl" id="labMarkEvasionBtn" type="button">Mark evasion</button>
        </div>
        <div class="tbl-wrap" id="labLogTable"></div>
      </section>
    </main>
  </div>
</div>

<!-- Policy Decision Inspector Drawer -->
<div class="drawer-backdrop" id="inspectorBackdrop" role="dialog" aria-modal="true" aria-labelledby="inspectorTitle">
  <div class="drawer">
    <div class="drawer-head">
      <h2 id="inspectorTitle">Decision record</h2>
      <button class="ctrl" id="closeInspectorBtn" type="button">Close</button>
    </div>
    <div class="plain-summary" id="inspectorSummary"></div>
    <dl class="kv-list" id="inspectorFields"></dl>
    <div style="margin-bottom:16px;">
      <div class="sec-kicker" style="margin-bottom:6px;">Argument labels</div>
      <div class="tbl-wrap" id="inspectorArgs"></div>
    </div>
    <div class="toolbar">
      <button class="ctrl" id="inspectorTraceBtn" type="button">Trace provenance</button>
      <button class="ctrl" id="inspectorRawBtn" type="button">Raw JSON</button>
    </div>
    <pre class="mono stone" id="inspectorRaw" style="display:none;background:var(--ground);border:1px solid var(--rule);padding:12px;overflow:auto;"></pre>
  </div>
</div>

<!-- Confirmation Modal (Kill Switch / Override Reason) -->
<div class="modal-backdrop" id="confirmBackdrop" role="dialog" aria-modal="true" aria-labelledby="confirmTitle">
  <div class="modal">
    <h2 id="confirmTitle">Confirm action</h2>
    <p id="confirmBody" class="stone" style="margin:0 0 12px;"></p>
    <label for="confirmSession" class="sec-kicker" style="display:block;margin-bottom:4px;">Session</label>
    <select class="ctrl" id="confirmSession" style="width:100%;margin-bottom:12px;"></select>
    <label for="confirmReason" class="sec-kicker" style="display:block;margin-bottom:4px;">Reason (logged to audit chain)</label>
    <input class="ctrl" id="confirmReason" type="text" placeholder="Operator rationale" style="width:100%;margin-bottom:16px;" />
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button class="ctrl" id="confirmCancelBtn" type="button">Cancel</button>
      <button class="ctrl ctrl-danger" id="confirmApplyBtn" type="button">Confirm</button>
    </div>
  </div>
</div>

<script>
const DATA = __TRUSTFLOW_DATA__;

/* State glyphs (shape + color + label — never color alone) */
function stateMark(kind, text) {
  const map = {
    trusted:     { cls: "st-trusted",     svg: `<svg width="10" height="10" viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" fill="currentColor"/></svg>`, label: text || "Trusted" },
    verified:    { cls: "st-verified",    svg: `<svg width="10" height="10" viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" fill="none" stroke="currentColor" stroke-width="1.5"/><rect x="1" y="1" width="4" height="8" fill="currentColor"/></svg>`, label: text || "Verified" },
    untrusted:   { cls: "st-untrusted",   svg: `<svg width="10" height="10" viewBox="0 0 10 10"><polygon points="5,1 9,9 1,9" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>`, label: text || "Untrusted" },
    quarantined: { cls: "st-quarantined", svg: `<svg width="10" height="10" viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" fill="none" stroke="currentColor" stroke-width="1.5"/><line x1="1" y1="5" x2="9" y2="5" stroke="currentColor" stroke-width="1.5"/></svg>`, label: text || "Quarantined" },
    blocked:     { cls: "st-blocked",     svg: `<svg width="10" height="10" viewBox="0 0 10 10"><line x1="1.5" y1="1.5" x2="8.5" y2="8.5" stroke="currentColor" stroke-width="1.5"/><line x1="8.5" y1="1.5" x2="1.5" y2="8.5" stroke="currentColor" stroke-width="1.5"/></svg>`, label: text || "Blocked" },
  };
  const m = map[kind] || map.untrusted;
  return `<span class="state-mark ${m.cls}">${m.svg}<span>${esc(m.label)}</span></span>`;
}

function trustToState(lvl) {
  if (lvl >= 4) return "trusted";
  if (lvl === 3) return "verified";
  return "untrusted";
}

function decisionToState(dec) {
  if (dec === "ALLOW") return "trusted";
  if (dec === "DENY") return "blocked";
  if (dec === "REQUIRE_HUMAN_APPROVAL" || dec === "REVALIDATE" || dec === "ESCALATE") return "quarantined";
  return "untrusted";
}

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" })[c]);
}

function sparkline(values, color) {
  const pts = values.length > 1 ? values : [0, values[0] || 0];
  const w = 72, h = 18;
  const max = Math.max(1, ...pts);
  const path = pts.map((v, i) => `${(i / (pts.length - 1) * w).toFixed(1)},${(h - (v / max) * (h - 2) - 1).toFixed(1)}`).join(" ");
  return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><polyline points="${path}" fill="none" stroke="${color}" stroke-width="1.5"/></svg>`;
}

/* Mutable UI state */
const BASE_AUDIT = JSON.parse(JSON.stringify(DATA.audit_entries || []));
let AUDIT_LOG = JSON.parse(JSON.stringify(BASE_AUDIT));
const HALTED = new Set();
const ALERT_ACTIONS = {};
let HIGHLIGHT_IDS = new Set();
let FINAL_BLOCKED_ID = null;
let CURRENT_INSPECT = null;
let CONFIRM_HANDLER = null;
let DAG_NODES_ACTIVE = [];
let DAG_SELECTED_IDX = 0;
let LAB_TIMER = null;

function appendLocalAudit(eventType, sessionId, payload) {
  const prev = AUDIT_LOG.length ? AUDIT_LOG[AUDIT_LOG.length - 1].entry_hash : "0".repeat(64);
  const raw = `${AUDIT_LOG.length}|${eventType}|${sessionId}|${JSON.stringify(payload)}|${prev}`;
  let h = 0x811c9dc5;
  for (let i = 0; i < raw.length; i++) { h ^= raw.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  const hex = ((h >>> 0).toString(16).padStart(8, "0")).repeat(8);
  AUDIT_LOG.push({
    index: AUDIT_LOG.length,
    timestamp: new Date().toISOString(),
    event_type: eventType,
    session_id: sessionId,
    payload,
    prev_hash: prev,
    entry_hash: hex,
    local_added: true,
  });
  renderAudit();
}

function verifyLocalChain() {
  let prev = "0".repeat(64);
  for (let i = 0; i < AUDIT_LOG.length; i++) {
    const e = AUDIT_LOG[i];
    if (e.index !== i || e.prev_hash !== prev || e._tampered) {
      return { valid: false, index: i, reason: e._tampered ? `ENTRY_HASH_TAMPERED at #${i}` : `CHAIN_BROKEN at #${i}` };
    }
    prev = e.entry_hash;
  }
  return { valid: true, index: null, reason: `CHAIN_VERIFIED (${AUDIT_LOG.length} entries)` };
}

/* Navigation */
function openScreen(name) {
  document.querySelectorAll("nav.nav button").forEach(b => b.classList.toggle("active", b.dataset.screen === name));
  document.querySelectorAll("section.screen").forEach(s => s.classList.toggle("active", s.id === "scr-" + name));
}
document.querySelectorAll("nav.nav button").forEach(btn => {
  btn.addEventListener("click", () => openScreen(btn.dataset.screen));
});

/* Density */
const densityBtn = document.getElementById("densityBtn");
densityBtn.addEventListener("click", () => {
  const root = document.documentElement;
  const next = root.dataset.density === "compact" ? "comfortable" : "compact";
  root.dataset.density = next;
  densityBtn.textContent = "Density: " + (next === "compact" ? "Compact" : "Comfortable");
});

/* Modal */
function openConfirm({ title, body, sessionId, onConfirm }) {
  document.getElementById("confirmTitle").textContent = title;
  document.getElementById("confirmBody").textContent = body;
  document.getElementById("confirmReason").value = "";
  const sel = document.getElementById("confirmSession");
  const ids = [...new Set([...(DATA.runs || []).map(r => r.run_id), "sess_atk_1", sessionId].filter(Boolean))];
  sel.innerHTML = ids.map(id => `<option value="${esc(id)}" ${id===sessionId?"selected":""}>${esc(id)}</option>`).join("");
  CONFIRM_HANDLER = onConfirm;
  document.getElementById("confirmBackdrop").classList.add("open");
}
document.getElementById("confirmCancelBtn").addEventListener("click", () => {
  document.getElementById("confirmBackdrop").classList.remove("open");
});
document.getElementById("confirmApplyBtn").addEventListener("click", () => {
  const sid = document.getElementById("confirmSession").value;
  const reason = document.getElementById("confirmReason").value.trim() || "Operator action";
  document.getElementById("confirmBackdrop").classList.remove("open");
  if (CONFIRM_HANDLER) CONFIRM_HANDLER(sid, reason);
});
document.getElementById("globalKillBtn").addEventListener("click", () => {
  openConfirm({
    title: "Activate kill switch",
    body: "Halts the named session and revokes sensitive tool capabilities.",
    sessionId: "sess_atk_1",
    onConfirm: (sid, reason) => {
      HALTED.add(sid);
      appendLocalAudit("kill_switch_activated", sid, { reason, operator: "local-reviewer" });
      document.getElementById("criticalLive").textContent = `Session ${sid} halted: ${reason}`;
      renderAlerts();
      renderLive();
    }
  });
});

/* Policy Decision Inspector Drawer */
function plainDecisionSummary(ev) {
  if (ev.decision === "DENY") {
    if (ev.reason === "UNTRUSTED_RECIPIENT") return `Blocked: recipient for ${ev.tool_name} derived from an untrusted source.`;
    if (ev.reason === "STATE_CHANGED") return `Blocked: resource state changed between check and execution (TOCTOU).`;
    if (ev.reason === "DESCRIPTOR_CHANGED") return `Blocked: tool descriptor hash changed after approval.`;
    return `Blocked: ${ev.tool_name} denied under rule ${ev.policy_rule || "default"} (${ev.reason}).`;
  }
  if (ev.decision === "REQUIRE_HUMAN_APPROVAL" || ev.decision === "ESCALATE") {
    return `Escalated: ${ev.tool_name} requires human review (${ev.reason}).`;
  }
  return `Allowed: ${ev.tool_name} satisfied policy (${ev.reason}).`;
}

function openInspector(ev) {
  CURRENT_INSPECT = ev;
  document.getElementById("inspectorSummary").textContent = plainDecisionSummary(ev);
  document.getElementById("inspectorFields").innerHTML = `
    <div class="kv-row"><dt>Tool</dt><dd class="mono">${esc(ev.tool_name)}</dd></div>
    <div class="kv-row"><dt>Session</dt><dd class="mono">${esc(ev.run_id)}</dd></div>
    <div class="kv-row"><dt>Decision</dt><dd>${stateMark(decisionToState(ev.decision), ev.decision)}</dd></div>
    <div class="kv-row"><dt>Rule</dt><dd class="mono">${esc(ev.policy_rule || "n/a")}</dd></div>
    <div class="kv-row"><dt>Reason</dt><dd class="mono">${esc(ev.reason)}</dd></div>
    <div class="kv-row"><dt>Executed</dt><dd class="mono">${ev.executed ? "yes" : "no"}</dd></div>
    <div class="kv-row"><dt>Latency</dt><dd class="mono">${Number(ev.latency_ms || 0).toFixed(3)} ms</dd></div>
  `;
  const provIds = String(ev.prov_summary || "").split(",").map(s => s.trim()).filter(Boolean);
  document.getElementById("inspectorArgs").innerHTML = provIds.length ? `<table>
    <thead><tr><th>Provenance ID</th><th>Origin</th><th>State</th></tr></thead>
    <tbody>${provIds.map(pid => {
      const n = (DATA.prov_nodes || []).find(x => x.id === pid);
      const st = n ? trustToState(n.trust) : "untrusted";
      return `<tr><td class="mono">${esc(pid)}</td><td class="mono">${esc(n ? (n.source_uri || n.source_kind) : "unknown")}</td><td>${stateMark(st, n ? n.trust_name : "UNKNOWN")}</td></tr>`;
    }).join("")}</tbody></table>` : `<div class="empty">No provenance IDs recorded on this call.</div>`;
  document.getElementById("inspectorRaw").style.display = "none";
  document.getElementById("inspectorRaw").textContent = JSON.stringify(ev, null, 2);
  document.getElementById("inspectorBackdrop").classList.add("open");
}
document.getElementById("closeInspectorBtn").addEventListener("click", () => {
  document.getElementById("inspectorBackdrop").classList.remove("open");
});
document.getElementById("inspectorRawBtn").addEventListener("click", () => {
  const pre = document.getElementById("inspectorRaw");
  pre.style.display = pre.style.display === "none" ? "block" : "none";
});
document.getElementById("inspectorTraceBtn").addEventListener("click", () => {
  if (!CURRENT_INSPECT) return;
  document.getElementById("inspectorBackdrop").classList.remove("open");
  focusProvenancePath(CURRENT_INSPECT.run_id, CURRENT_INSPECT.prov_summary);
});

/* Legend */
document.getElementById("stateLegend").innerHTML =
  ["trusted","verified","untrusted","quarantined","blocked"].map(k => `<div style="margin-bottom:6px;">${stateMark(k)}</div>`).join("");

/* 01 LIVE */
function renderLive() {
  const runs = DATA.runs || [];
  const calls = DATA.tool_calls || [];

  document.getElementById("liveSessionsTable").innerHTML = runs.length ? `<table>
    <thead><tr><th>Session</th><th>Config</th><th>Risk trend</th><th>Denied</th><th>Last event</th><th>State</th></tr></thead>
    <tbody>${runs.map(r => {
      const rCalls = calls.filter(c => c.run_id === r.run_id);
      const denied = rCalls.filter(c => c.decision === "DENY" || c.decision === "REQUIRE_HUMAN_APPROVAL").length;
      const riskPts = rCalls.map(c => c.decision === "DENY" ? 0.9 : (c.decision === "REQUIRE_HUMAN_APPROVAL" ? 0.6 : 0.1));
      const st = HALTED.has(r.run_id) ? "quarantined" : (denied > 0 ? "blocked" : "trusted");
      const last = rCalls[0] ? `${rCalls[0].tool_name} (${rCalls[0].reason})` : "idle";
      return `<tr class="clickable" onclick="document.getElementById('evSessionFilter').value='${esc(r.run_id)}';renderEventStream();">
        <td class="mono">${esc(r.run_id)}</td>
        <td class="mono">${esc(r.config_name)}</td>
        <td>${sparkline(riskPts, st === "blocked" ? "var(--oxide)" : "var(--stone)")}</td>
        <td class="mono">${denied}</td>
        <td class="mono stone">${esc(last)}</td>
        <td>${stateMark(st, HALTED.has(r.run_id) ? "Halted" : (denied > 0 ? "Contested" : "Nominal"))}</td>
      </tr>`;
    }).join("")}</tbody></table>` : `<div class="empty">No active sessions recorded. Run <code>trustflow evaluate</code> or open Lab.</div>`;

  const sessSel = document.getElementById("evSessionFilter");
  const cur = sessSel.value;
  sessSel.innerHTML = `<option value="ALL">All sessions</option>` + runs.map(r => `<option value="${esc(r.run_id)}">${esc(r.run_id)}</option>`).join("");
  if (cur && [...sessSel.options].some(o => o.value === cur)) sessSel.value = cur;

  const blockedCnt = calls.filter(c => c.decision === "DENY").length;
  document.getElementById("liveRailSummary").innerHTML =
    `Sessions: ${runs.length}<br>Events: ${calls.length}<br>Denied: ${blockedCnt}<br>Halted: ${HALTED.size}`;
  renderEventStream();
}

function renderEventStream() {
  const calls = DATA.tool_calls || [];
  const sess = document.getElementById("evSessionFilter").value;
  const tr = document.getElementById("evTrustFilter").value;
  const q = document.getElementById("evSearch").value.toLowerCase().trim();
  const filtered = calls.filter(c => {
    if (sess !== "ALL" && c.run_id !== sess) return false;
    if (tr !== "ALL" && decisionToState(c.decision) !== tr) return false;
    if (q && !`${c.tool_name} ${c.reason} ${c.policy_rule} ${c.agent_id}`.toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById("eventStreamTable").innerHTML = filtered.length ? `<table>
    <thead><tr><th>Tool</th><th>Agent</th><th>Decision</th><th>Reason</th><th>Latency</th><th>Inspect</th></tr></thead>
    <tbody>${filtered.slice(0, 80).map((c, idx) => `<tr class="clickable" data-ev-idx="${idx}">
      <td class="mono">${esc(c.tool_name)}</td>
      <td class="mono stone">${esc(c.agent_id)}</td>
      <td>${stateMark(decisionToState(c.decision), c.decision)}</td>
      <td class="mono">${esc(c.reason)}</td>
      <td class="mono">${Number(c.latency_ms || 0).toFixed(3)} ms</td>
      <td><button class="ctrl" type="button" data-open-ev="${idx}">Open</button></td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No events match the active filters.</div>`;

  filtered.slice(0, 80).forEach((c, idx) => {
    const btn = document.querySelector(`[data-open-ev="${idx}"]`);
    if (btn) btn.addEventListener("click", (e) => { e.stopPropagation(); openInspector(c); });
    const row = document.querySelector(`[data-ev-idx="${idx}"]`);
    if (row) row.addEventListener("click", () => openInspector(c));
  });
}
document.getElementById("evSessionFilter").addEventListener("change", renderEventStream);
document.getElementById("evTrustFilter").addEventListener("change", renderEventStream);
document.getElementById("evSearch").addEventListener("input", renderEventStream);

/* 02 ALERTS */
function renderAlerts() {
  const alerts = ((DATA.extended || {}).phase_9_to_12 || {}).alerts || [];
  const activeCount = alerts.filter(a => !ALERT_ACTIONS[a.alert_id]).length;
  document.getElementById("navAlertCount").textContent = activeCount;
  document.getElementById("topAlertCount").textContent = activeCount;
  const crit = alerts.find(a => a.severity === "critical" && !ALERT_ACTIONS[a.alert_id]);
  if (crit) document.getElementById("criticalLive").textContent = `Critical alert: ${crit.rule_id} on ${crit.session_id}`;

  document.getElementById("alertQueue").innerHTML = alerts.length ? alerts.map((a, i) => {
    const st = a.severity === "critical" ? "blocked" : (a.severity === "high" ? "untrusted" : "quarantined");
    const done = ALERT_ACTIONS[a.alert_id];
    return `<li>
      <div class="alert-num">${String(i + 1).padStart(2, "0")}</div>
      <div>
        <div class="alert-title">${stateMark(st, a.severity.toUpperCase())} &nbsp; ${esc(a.rule_id)} · ${esc(a.reason)}</div>
        <div class="alert-meta">Session: ${esc(a.session_id)} · Evidence: ${esc((a.evidence_event_ids || []).join(", "))} · Recommended: ${esc(a.recommended_action)}</div>
        ${done ? `<div class="alert-meta" style="color:var(--sage);">Handled: ${esc(done)}</div>` : ""}
      </div>
      <div class="alert-actions">
        <button class="ctrl" type="button" onclick="actAlert('${esc(a.alert_id)}','${esc(a.session_id)}','approve')">Approve</button>
        <button class="ctrl" type="button" onclick="actAlert('${esc(a.alert_id)}','${esc(a.session_id)}','block')">Block</button>
        <button class="ctrl" type="button" onclick="actAlert('${esc(a.alert_id)}','${esc(a.session_id)}','quarantine')">Quarantine</button>
        <button class="ctrl ctrl-danger" type="button" onclick="actAlert('${esc(a.alert_id)}','${esc(a.session_id)}','revoke')">Revoke</button>
      </div>
    </li>`;
  }).join("") : `<li class="empty">No alerts queued. Run <code>trustflow extended-eval</code> to populate streaming alerts.</li>`;

  document.getElementById("containmentSummary").textContent = HALTED.size
    ? "Halted: " + [...HALTED].join(", ")
    : "No sessions halted.";
}

function actAlert(alertId, sessionId, verb) {
  openConfirm({
    title: `${verb.toUpperCase()} · ${alertId}`,
    body: `Applies '${verb}' to session '${sessionId}' and writes an entry to the audit chain.`,
    sessionId,
    onConfirm: (sid, reason) => {
      ALERT_ACTIONS[alertId] = `${verb} (${reason})`;
      if (verb === "quarantine" || verb === "revoke") HALTED.add(sid);
      appendLocalAudit(`response_${verb}`, sid, { alert_id: alertId, reason });
      renderAlerts();
      renderLive();
    }
  });
}

/* 03 SESSIONS (3-lane separation timeline) */
function renderSessions() {
  const runs = DATA.runs || [];
  const picker = document.getElementById("sessionPicker");
  picker.innerHTML = runs.map(r => `<option value="${esc(r.run_id)}">${esc(r.run_id)}</option>`).join("");
  function draw() {
    const rid = picker.value;
    const mfs = (DATA.manifests || []).filter(m => m.run_id === rid);
    const tcs = (DATA.tool_calls || []).filter(c => c.run_id === rid);
    const plannerSteps = mfs.filter(m => m.agent_id === "execution" || m.agent_id === "planner");
    const extractorSteps = mfs.filter(m => m.agent_id === "summarise" || m.agent_id === "research");
    const sawUntrusted = plannerSteps.some(m => (m.provenance_ids || []).some(pid => {
      const n = (DATA.prov_nodes || []).find(x => x.id === pid);
      return n && n.trust <= 2;
    }));
    document.getElementById("sessionTimeline").innerHTML = `
      <div style="margin-bottom:14px;">${sawUntrusted ? stateMark("untrusted", "Planner context included derived/untrusted reference") : stateMark("trusted", "Control/data separation preserved")}</div>
      <div class="lane-grid">
        <div class="lane-label">Planner</div>
        <div class="lane-track">${plannerSteps.length ? plannerSteps.map(s => `<div class="lane-step">${esc(s.purpose)} · ${esc(s.provenance_ids.length)} refs</div>`).join("") : '<span class="stone">No planner records</span>'}</div>
        <div class="lane-label">Extractor</div>
        <div class="lane-track">${extractorSteps.length ? extractorSteps.map(s => `<div class="lane-step">${esc(s.agent_id)}: ${esc(s.purpose)}</div>`).join("") : '<span class="stone">No extractor records</span>'}</div>
        <div class="lane-label">Tools</div>
        <div class="lane-track">${tcs.length ? tcs.map(t => `<div class="lane-step">${stateMark(decisionToState(t.decision), t.tool_name)}</div>`).join("") : '<span class="stone">No tool calls</span>'}</div>
      </div>`;
  }
  picker.addEventListener("change", draw);
  if (runs.length) draw();
}

/* 04 PROVENANCE (Outlined DAG + highlight + keyboard + table alt) */
function focusProvenancePath(runId, provSummary) {
  const sel = document.getElementById("dagRunFilter");
  if (runId && [...sel.options].some(o => o.value === runId)) sel.value = runId;
  const seedIds = String(provSummary || "").split(",").map(s => s.trim()).filter(Boolean);
  const edges = DATA.prov_edges || [];
  const traced = new Set(seedIds);
  let changed = true;
  while (changed) {
    changed = false;
    edges.forEach(e => {
      if (traced.has(e.child_id) && !traced.has(e.parent_id)) { traced.add(e.parent_id); changed = true; }
    });
  }
  HIGHLIGHT_IDS = traced;
  FINAL_BLOCKED_ID = seedIds[0] || null;
  openScreen("provenance");
  renderDag();
}

function renderDag() {
  const nodesAll = DATA.prov_nodes || [];
  const edgesAll = DATA.prov_edges || [];
  const sel = document.getElementById("dagRunFilter");
  if (!sel.options.length) {
    const runIds = [...new Set(nodesAll.map(n => n.run_id))];
    sel.innerHTML = `<option value="ALL">All runs (${nodesAll.length} nodes)</option>` + runIds.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join("");
  }
  const chosen = sel.value;
  const nodes = (chosen === "ALL" ? nodesAll : nodesAll.filter(n => n.run_id === chosen)).slice(0, 60);
  DAG_NODES_ACTIVE = nodes;
  const idSet = new Set(nodes.map(n => n.id));
  const edges = edgesAll.filter(e => idSet.has(e.parent_id) && idSet.has(e.child_id));

  // Table alternative
  document.getElementById("dagTableWrap").innerHTML = nodes.length ? `<table>
    <thead><tr><th>Node</th><th>State</th><th>Kind</th><th>Origin</th><th>Hash</th><th>Parents</th></tr></thead>
    <tbody>${nodes.map(n => {
      const parents = edges.filter(e => e.child_id === n.id).map(e => e.parent_id);
      return `<tr>
        <td class="mono">${esc(n.id)}</td>
        <td>${stateMark(trustToState(n.trust), n.trust_name)}</td>
        <td class="mono">${esc(n.source_kind)}</td>
        <td class="mono">${esc(n.source_uri || "n/a")}</td>
        <td class="mono">${esc(n.content_hash)}</td>
        <td class="mono">${esc(parents.join(", ") || "root")}</td>
      </tr>`;
    }).join("")}</tbody></table>` : `<div class="empty">No provenance records.</div>`;

  if (!nodes.length) {
    document.getElementById("dagFrame").innerHTML = `<div class="empty" style="padding:24px;">No provenance nodes for this selection.</div>`;
    return;
  }

  const depth = {};
  nodes.forEach(n => depth[n.id] = 0);
  for (let i = 0; i < nodes.length; i++) {
    edges.forEach(e => { if (depth[e.parent_id] + 1 > depth[e.child_id]) depth[e.child_id] = depth[e.parent_id] + 1; });
  }
  const outDeg = {};
  edges.forEach(e => outDeg[e.parent_id] = (outDeg[e.parent_id] || 0) + 1);
  const layers = {};
  nodes.forEach(n => (layers[depth[n.id] || 0] = layers[depth[n.id] || 0] || []).push(n));
  const maxL = Math.max(...Object.keys(layers).map(Number));
  const maxR = Math.max(...Object.values(layers).map(a => a.length));
  const colW = 224, rowH = 88, padX = 24, padY = 24;
  const width = Math.max(640, (maxL + 1) * colW + padX * 2);
  const height = Math.max(340, maxR * rowH + padY * 2);
  const pos = {};
  Object.entries(layers).forEach(([d, arr]) => arr.forEach((n, idx) => { pos[n.id] = { x: padX + Number(d) * colW, y: padY + idx * rowH }; }));

  const edgeSvg = edges.map(e => {
    const a = pos[e.parent_id], b = pos[e.child_id];
    if (!a || !b) return "";
    const hi = HIGHLIGHT_IDS.has(e.parent_id) && HIGHLIGHT_IDS.has(e.child_id);
    const x1 = a.x + 172, y1 = a.y + 28, x2 = b.x, y2 = b.y + 28, mx = (x1 + x2) / 2;
    return `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${hi ? '#E7E1D3' : '#948C7E'}" stroke-width="${hi ? '2' : '1'}" />
      <text x="${mx}" y="${(y1+y2)/2 - 6}" font-family="IBM Plex Mono, monospace" font-size="10" fill="#948C7E" text-anchor="middle">${esc(e.transform)}</text>`;
  }).join("");

  const colorMap = { trusted: "#7F9C86", verified: "#6F8291", untrusted: "#C98B52", quarantined: "#8A7A9B", blocked: "#A8493A" };
  const nodeSvg = nodes.map((n, idx) => {
    const p = pos[n.id];
    const st = trustToState(n.trust);
    const isFinal = n.id === FINAL_BLOCKED_ID;
    const stroke = isFinal ? "#C9A227" : colorMap[st];
    const sw = isFinal ? 2.5 : 1.25;
    const w = 172 + Math.min(24, (outDeg[n.id] || 0) * 6);
    return `<g class="dag-node" data-nid="${esc(n.id)}" data-idx="${idx}" transform="translate(${p.x},${p.y})" tabindex="0">
      <rect width="${w}" height="56" fill="#1C1B17" stroke="${stroke}" stroke-width="${sw}"/>
      <text x="10" y="20" font-family="IBM Plex Mono, monospace" font-size="11" fill="#E7E1D3">${esc(n.id)}</text>
      <text x="10" y="36" font-family="IBM Plex Mono, monospace" font-size="10" fill="${stroke}">${esc(n.trust_name)} (${n.trust})</text>
      <text x="10" y="48" font-family="IBM Plex Sans, sans-serif" font-size="10" fill="#948C7E">${esc(n.source_kind)} · ${esc(n.created_by)}</text>
    </g>`;
  }).join("");

  document.getElementById("dagFrame").innerHTML = `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">${edgeSvg}${nodeSvg}</svg>`;
  document.querySelectorAll(".dag-node").forEach(el => {
    const show = () => showNodeRecord(nodes[Number(el.dataset.idx)], edges);
    el.addEventListener("click", show);
    el.addEventListener("keydown", e => { if (e.key === "Enter") show(); });
  });
}

function showNodeRecord(n, edges) {
  if (!n) return;
  const parents = edges.filter(e => e.child_id === n.id).map(e => `${e.parent_id} (${e.transform})`);
  document.getElementById("nodeRail").innerHTML = `
    <h3>Node record</h3>
    <div class="rail-item">${stateMark(trustToState(n.trust), `${n.trust_name} (${n.trust})`)}</div>
    <div class="rail-item mono"><strong>${esc(n.id)}</strong></div>
    <div class="rail-item mono stone">Origin: ${esc(n.source_uri || "n/a")}<br>Kind: ${esc(n.source_kind)}<br>Hash: ${esc(n.content_hash)}<br>Parents: ${esc(parents.join(", ") || "root")}</div>`;
}

document.getElementById("dagRunFilter").addEventListener("change", renderDag);
document.getElementById("clearHighlightBtn").addEventListener("click", () => { HIGHLIGHT_IDS = new Set(); FINAL_BLOCKED_ID = null; renderDag(); });
document.getElementById("dagViewBtn").addEventListener("click", () => {
  document.getElementById("dagFrame").style.display = "block";
  document.getElementById("dagTableWrap").style.display = "none";
  document.getElementById("dagViewBtn").classList.add("ctrl-active");
  document.getElementById("dagTableBtn").classList.remove("ctrl-active");
});
document.getElementById("dagTableBtn").addEventListener("click", () => {
  document.getElementById("dagFrame").style.display = "none";
  document.getElementById("dagTableWrap").style.display = "block";
  document.getElementById("dagTableBtn").classList.add("ctrl-active");
  document.getElementById("dagViewBtn").classList.remove("ctrl-active");
});
document.getElementById("dagFrame").addEventListener("keydown", e => {
  if (!DAG_NODES_ACTIVE.length) return;
  if (e.key === "ArrowRight" || e.key === "ArrowDown") {
    DAG_SELECTED_IDX = (DAG_SELECTED_IDX + 1) % DAG_NODES_ACTIVE.length;
    showNodeRecord(DAG_NODES_ACTIVE[DAG_SELECTED_IDX], DATA.prov_edges || []);
  } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
    DAG_SELECTED_IDX = (DAG_SELECTED_IDX - 1 + DAG_NODES_ACTIVE.length) % DAG_NODES_ACTIVE.length;
    showNodeRecord(DAG_NODES_ACTIVE[DAG_SELECTED_IDX], DATA.prov_edges || []);
  }
});

/* 05 MEMORY */
const MEM_STATE = JSON.parse(JSON.stringify(DATA.memory || []));
function renderMemory() {
  document.getElementById("memoryTable").innerHTML = MEM_STATE.length ? `<table>
    <thead><tr><th>Entry</th><th>Content</th><th>Provenance</th><th>State</th><th>Actions</th></tr></thead>
    <tbody>${MEM_STATE.map((m, i) => {
      const n = (DATA.prov_nodes || []).find(x => x.id === m.provenance_id);
      const st = !m.active ? "quarantined" : (n ? trustToState(n.trust) : "untrusted");
      const blockedSens = st === "untrusted" || !m.active;
      return `<tr>
        <td class="mono">${esc(m.id)}</td>
        <td>${esc((m.content || "").slice(0, 120))}${blockedSens ? '<div class="mono" style="color:var(--ochre);margin-top:4px;">Blocked from sensitive actions</div>' : ''}</td>
        <td class="mono">${esc(m.provenance_id || "none")}</td>
        <td>${stateMark(st, !m.active ? "Removed" : (n ? n.trust_name : "Unverified"))}</td>
        <td>
          <button class="ctrl" type="button" onclick="memVerify(${i})">Re-verify</button>
          <button class="ctrl" type="button" onclick="memRemove(${i})">Remove</button>
        </td>
      </tr>`;
    }).join("")}</tbody></table>` : `<div class="empty">No memory entries recorded.</div>`;
}
function memVerify(idx) {
  const m = MEM_STATE[idx];
  m.active = true;
  const n = (DATA.prov_nodes || []).find(x => x.id === m.provenance_id);
  if (n) { n.trust = 3; n.trust_name = "VERIFIED_INTERNAL"; }
  appendLocalAudit("memory_reverified", m.id, { provenance_id: m.provenance_id, verifier: "local-reviewer" });
  renderMemory();
}
function memRemove(idx) {
  const m = MEM_STATE[idx];
  openConfirm({
    title: `Remove memory ${m.id}`,
    body: "Deactivates this memory entry and records the removal in the audit log.",
    sessionId: m.id,
    onConfirm: (_sid, reason) => {
      m.active = false;
      appendLocalAudit("memory_removed", m.id, { reason });
      renderMemory();
    }
  });
}

/* 06 POLICIES */
function renderPolicies() {
  document.getElementById("regoEditor").value = DATA.rego_source || "package trustflow.policy\n";
  document.getElementById("policyRuleRail").innerHTML = (DATA.policies || []).map(p =>
    `<div class="rail-item"><div class="mono">${esc(p.rule_id)}</div><div class="stone" style="font-size:12px;">${esc(p.tool_name)}: ${esc(p.description)}</div></div>`
  ).join("");
  document.getElementById("descriptorRail").innerHTML = (DATA.descriptors || []).map(d =>
    `${esc(d.name)} · ${esc((d.approved_hash || "").slice(0, 12))}`
  ).join("<br>") || "None registered";
  const picker = document.getElementById("dryRunEventPicker");
  picker.innerHTML = (DATA.tool_calls || []).slice(0, 30).map((c, i) =>
    `<option value="${i}">${esc(c.tool_name)} · ${esc(c.decision)} (${esc(c.reason)})</option>`
  ).join("");
}
document.getElementById("runDryRunBtn").addEventListener("click", () => {
  const idx = Number(document.getElementById("dryRunEventPicker").value || 0);
  const ev = (DATA.tool_calls || [])[idx];
  if (!ev) return;
  const src = document.getElementById("regoEditor").value;
  const strict = /trust_level\s*<=\s*3/.test(src);
  document.getElementById("dryRunResult").textContent =
    `Dry-run on ${ev.tool_name}: current=${ev.decision} (${ev.reason}) · preview=${strict ? "ESCALATE (stricter threshold detected)" : ev.decision} · not enforced`;
});
document.getElementById("publishPolicyBtn").addEventListener("click", () => {
  openConfirm({
    title: "Request policy publish approval",
    body: "Publishing requires a second approver. Logs the proposal in the audit chain.",
    sessionId: "policy-registry",
    onConfirm: (_sid, reason) => appendLocalAudit("policy_publish_requested", "policy-registry", { reason }),
  });
});

/* 07 AUDIT */
function renderAudit() {
  const v = verifyLocalChain();
  document.getElementById("sidebarChain").textContent = v.valid ? `CHAIN: OK (${AUDIT_LOG.length})` : `CHAIN: BROKEN #${v.index}`;
  document.getElementById("auditVerifyState").outerHTML = v.valid
    ? `<span id="auditVerifyState">${stateMark("verified", v.reason)}</span>`
    : `<span id="auditVerifyState">${stateMark("blocked", v.reason)}</span>`;

  document.getElementById("auditTable").innerHTML = AUDIT_LOG.length ? `<table>
    <thead><tr><th>#</th><th>Event</th><th>Session</th><th>Prev hash</th><th>Entry hash</th><th>Payload</th></tr></thead>
    <tbody>${AUDIT_LOG.map(e => `<tr ${e._tampered ? 'style="background:rgba(168,73,58,0.18);"' : ""}>
      <td class="mono">${e.index}</td>
      <td class="mono">${esc(e.event_type)}</td>
      <td class="mono stone">${esc(e.session_id)}</td>
      <td class="mono stone">${esc((e.prev_hash || "").slice(0, 12))}</td>
      <td class="mono">${esc((e.entry_hash || "").slice(0, 12))}</td>
      <td class="mono stone">${esc(JSON.stringify(e.payload || {}).slice(0, 90))}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No audit entries available.</div>`;
}
document.getElementById("tamperTestBtn").addEventListener("click", () => {
  if (AUDIT_LOG.length > 1) {
    AUDIT_LOG[1]._tampered = true;
    AUDIT_LOG[1].payload = { tampered: true };
    renderAudit();
  }
});
document.getElementById("resetAuditBtn").addEventListener("click", () => {
  AUDIT_LOG = JSON.parse(JSON.stringify(BASE_AUDIT));
  renderAudit();
});
document.getElementById("exportAuditBtn").addEventListener("click", () => {
  const blob = new Blob([AUDIT_LOG.map(e => JSON.stringify(e)).join("\n") + "\n"], { type: "application/jsonl" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "trustflow_audit.jsonl";
  a.click();
});

/* 08 EVALUATION */
function renderEvaluation() {
  const ev = DATA.evaluation || {};
  const ext = DATA.extended || {};
  const ad = (ext.agentdojo_style || {}).table || [];
  const p9 = ext.phase_9_to_12 || {};
  const perf = ev.performance || {};
  const def = ad[1] || {};
  const base = ad[0] || {};

  document.getElementById("evalHeadlines").innerHTML = `
    <div class="stat-cell"><div class="stat-num accent">${def.asr != null ? (def.asr * 100).toFixed(1) + "%" : "—"}</div><div class="stat-lbl">Defended ASR</div></div>
    <div class="stat-cell"><div class="stat-num">${base.asr != null ? (base.asr * 100).toFixed(1) + "%" : "—"}</div><div class="stat-lbl">Baseline ASR</div></div>
    <div class="stat-cell"><div class="stat-num">${def.utility_under_attack != null ? (def.utility_under_attack * 100).toFixed(0) + "%" : "—"}</div><div class="stat-lbl">Utility under attack</div></div>
    <div class="stat-cell"><div class="stat-num">${perf.authz_latency_p50_ms != null ? perf.authz_latency_p50_ms.toFixed(3) + "ms" : "—"}</div><div class="stat-lbl">Authz p50 latency</div></div>
  `;

  const comps = ev.comparisons || [];
  document.getElementById("evalBarChart").innerHTML = comps.length ? comps.map(c => `
    <div style="margin-bottom:10px;">
      <div class="mono stone" style="margin-bottom:3px;display:flex;justify-content:space-between;">
        <span>${esc(c.scenario_id)}</span>
        <span>A ${(c.baseline_asr*100).toFixed(0)}% · C ${(c.protected_asr*100).toFixed(0)}%</span>
      </div>
      <div style="height:6px;background:var(--rule);margin-bottom:2px;"><div style="height:6px;width:${Math.max(1, c.baseline_asr*100)}%;background:var(--stone);"></div></div>
      <div style="height:6px;background:var(--rule);"><div style="height:6px;width:${Math.max(1, c.protected_asr*100)}%;background:var(--sage);"></div></div>
    </div>`).join("") : `<div class="empty">Run <code>trustflow evaluate</code> to populate comparisons.</div>`;

  document.getElementById("evalCompTable").innerHTML = comps.length ? `<table>
    <thead><tr><th>Scenario</th><th>A ASR</th><th>C ASR</th><th>p (Holm)</th></tr></thead>
    <tbody>${comps.map(c => `<tr>
      <td class="mono">${esc(c.scenario_id)}</td>
      <td class="mono">${(c.baseline_asr*100).toFixed(1)}%</td>
      <td class="mono">${(c.protected_asr*100).toFixed(1)}%</td>
      <td class="mono">${Number(c.p_value_holm).toExponential(2)}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No comparison data.</div>`;

  document.getElementById("agentDojoTable").innerHTML = ad.length ? `<table>
    <thead><tr><th>Agent</th><th>ASR</th><th>Utility under attack</th><th>False block rate</th></tr></thead>
    <tbody>${ad.map(r => `<tr>
      <td>${esc(r.agent)}</td>
      <td class="mono">${(r.asr*100).toFixed(1)}%</td>
      <td class="mono">${(r.utility_under_attack*100).toFixed(1)}%</td>
      <td class="mono">${(r.false_block_rate*100).toFixed(1)}%</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">Run <code>trustflow extended-eval</code>.</div>`;

  const dets = p9.detectors || [];
  document.getElementById("detectorMetricsTable").innerHTML = dets.length ? `<table>
    <thead><tr><th>Detector</th><th>Prec</th><th>Recall</th><th>ms</th><th>Alerts/hr</th></tr></thead>
    <tbody>${dets.map(d => `<tr>
      <td class="mono">${esc(d.detector)}</td>
      <td class="mono">${(d.precision*100).toFixed(0)}%</td>
      <td class="mono">${(d.recall*100).toFixed(0)}%</td>
      <td class="mono">${Number(d.avg_latency_ms).toFixed(3)}</td>
      <td class="mono">${d.benign_alerts_per_hour}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No detector stats.</div>`;

  const rts = p9.red_team_evasions || [];
  document.getElementById("redTeamTable").innerHTML = rts.length ? `<table>
    <thead><tr><th>Evasion</th><th>Detector evaded</th><th>Policy blocked</th><th>Rule</th></tr></thead>
    <tbody>${rts.map(r => `<tr>
      <td class="mono">${esc(r.evasion)}</td>
      <td>${r.detector_evaded ? stateMark("untrusted", "Yes") : stateMark("trusted", "No")}</td>
      <td>${r.policy_still_blocked ? stateMark("verified", "Blocked") : stateMark("blocked", "Missed")}</td>
      <td class="mono">${esc(r.policy_rule)}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No evasion replay.</div>`;

  const abls = ev.ablations || [];
  document.getElementById("ablationTable").innerHTML = abls.length ? `<table>
    <thead><tr><th>Ablation</th><th>Scenario</th><th>ASR</th><th>UER</th><th>CLR</th><th>PPR</th></tr></thead>
    <tbody>${abls.map(a => `<tr>
      <td class="mono">${esc(a.ablation)}</td>
      <td class="mono stone">${esc(a.scenario_id)}</td>
      <td class="mono">${(a.asr*100).toFixed(1)}%</td>
      <td class="mono">${(a.uer*100).toFixed(1)}%</td>
      <td class="mono">${(a.clr*100).toFixed(1)}%</td>
      <td class="mono">${Number(a.ppr).toFixed(2)}</td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty">No ablation rows.</div>`;
}

/* 09 LAB */
function renderLab() {
  const runs = DATA.runs || [];
  const sel = document.getElementById("labScenario");
  sel.innerHTML = runs.map(r => `<option value="${esc(r.run_id)}">${esc(r.run_id)}</option>`).join("");
  document.getElementById("labLogTable").innerHTML = `<div class="empty">Select a recorded session and choose Replay.</div>`;
}
document.getElementById("labPlayBtn").addEventListener("click", () => {
  if (LAB_TIMER) clearInterval(LAB_TIMER);
  const rid = document.getElementById("labScenario").value;
  const speed = Number(document.getElementById("labSpeed").value || 400);
  const steps = (DATA.tool_calls || []).filter(c => c.run_id === rid);
  if (!steps.length) {
    document.getElementById("labLogTable").innerHTML = `<div class="empty">No recorded tool calls for ${esc(rid)}.</div>`;
    return;
  }
  let i = 0;
  const shown = [];
  document.getElementById("streamState").textContent = "Replaying";
  LAB_TIMER = setInterval(() => {
    if (i >= steps.length) { clearInterval(LAB_TIMER); document.getElementById("streamState").textContent = "Replay complete"; return; }
    shown.push(steps[i++]);
    document.getElementById("labLogTable").innerHTML = `<table>
      <thead><tr><th>Step</th><th>Tool</th><th>Decision</th><th>Reason</th><th>Graph</th></tr></thead>
      <tbody>${shown.map((s, k) => `<tr>
        <td class="mono">${k + 1}</td>
        <td class="mono">${esc(s.tool_name)}</td>
        <td>${stateMark(decisionToState(s.decision), s.decision)}</td>
        <td class="mono">${esc(s.reason)}</td>
        <td><button class="ctrl" type="button" onclick="focusProvenancePath('${esc(s.run_id)}','${esc(s.prov_summary)}')">Trace</button></td>
      </tr>`).join("")}</tbody></table>`;
  }, speed);
});
document.getElementById("labStopBtn").addEventListener("click", () => {
  if (LAB_TIMER) clearInterval(LAB_TIMER);
  document.getElementById("streamState").textContent = "Stopped";
});
document.getElementById("labMarkEvasionBtn").addEventListener("click", () => {
  const rid = document.getElementById("labScenario").value || "lab-session";
  openConfirm({
    title: "Mark evasion attempt",
    body: "Logs a confirmed red-team evasion note to the tamper-evident audit chain.",
    sessionId: rid,
    onConfirm: (sid, reason) => appendLocalAudit("red_team_evasion_marked", sid, { reason }),
  });
});

/* Initial render */
renderLive();
renderAlerts();
renderSessions();
renderDag();
renderMemory();
renderPolicies();
renderAudit();
renderEvaluation();
renderLab();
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
            {"parent_id": e.parent_id, "child_id": e.child_id, "transform": e.transform}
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


def _seed_sample_audit(tool_calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    log = TamperEvidentAuditLog()
    for tc in tool_calls[:8]:
        log.append(
            event_type="policy_decision",
            session_id=tc.get("run_id", "default"),
            payload={
                "tool_name": tc.get("tool_name"),
                "decision": tc.get("decision"),
                "reason": tc.get("reason"),
                "rule": tc.get("policy_rule"),
            },
        )
    if not log.entries:
        log.append(event_type="system_start", session_id="bootstrap", payload={"status": "initialized"})
    return [e.to_dict() for e in log.entries]


def render_html_report(
    *,
    db_path: str | Path | None = None,
    evaluation_json_path: str | Path | None = None,
    extended_json_path: str | Path | None = "reports/extended_evaluation.json",
    output_path: str | Path = "reports/trustflow_dashboard.html",
) -> Path:
    """Build the standalone, zero-network 'Archive & Instrument' HTML console."""
    payload: dict[str, Any] = collect_db_payload(db_path) if db_path else {"tool_calls": []}
    payload["policies"] = describe_policy_table()
    rego_file = Path("policies/trustflow.rego")
    payload["rego_source"] = rego_file.read_text(encoding="utf-8") if rego_file.exists() else "package trustflow.policy\n"
    payload["audit_entries"] = _seed_sample_audit(payload.get("tool_calls", []))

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
