#!/usr/bin/env python3
"""
map_libs_relationships.py

Scans a repository for ELF binaries (executables and shared libraries) on Linux
and produces an interactive 2D link-analysis graph (HTML) showing which
binaries depend on which libraries.

Usage:
    ./map_libs_relationships.py <path_to_repo> [-o output.html]
"""

import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path


# ---------- ELF detection / parsing ---------------------------------------- #

ELF_MAGIC = b"\x7fELF"

# ELF e_type values we care about
ET_EXEC = 2  # Executable file
ET_DYN  = 3  # Shared object (also PIE executables)


def read_elf_header(path):
    """
    Return (is_elf, e_type, ei_class) or (False, None, None) if not an ELF.
    ei_class: 1 = 32-bit, 2 = 64-bit.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(20)
    except (OSError, PermissionError):
        return False, None, None

    if len(head) < 20 or head[:4] != ELF_MAGIC:
        return False, None, None

    ei_class = head[4]      # 1=32, 2=64
    ei_data  = head[5]      # 1=little endian, 2=big endian
    endian = "<" if ei_data == 1 else ">"

    # e_type is at offset 16, 2 bytes
    e_type = struct.unpack(endian + "H", head[16:18])[0]
    return True, e_type, ei_class


def is_pie_executable(path):
    """
    Heuristic: ET_DYN files that have a PT_INTERP segment are PIE executables,
    not pure shared libraries. We use `file` if available, otherwise fall back
    to checking for an interpreter via readelf-style parsing.

    To keep dependencies minimal, we just check whether the dynamic section
    has a DT_SONAME (libraries) or not. If no SONAME, it's likely an executable.
    """
    try:
        out = run_cmd(["file", "-b", str(path)])
        if not out:
            return False
        # `file` says: "ELF 64-bit LSB pie executable, ..." for PIE binaries
        return "executable" in out.lower()
    except Exception:
        return False


def classify_binary(path):
    """
    Returns one of: 'executable', 'library', or None (not an ELF binary).
    """
    is_elf, e_type, _ = read_elf_header(path)
    if not is_elf:
        return None

    if e_type == ET_EXEC:
        return "executable"
    if e_type == ET_DYN:
        # Could be a shared library OR a PIE executable.
        # Check filename heuristic first (cheap), then fall back to `file`.
        name = path.name
        if name.startswith("lib") and (".so" in name):
            return "library"
        if is_pie_executable(path):
            return "executable"
        return "library"
    return None


# ---------- Dependency extraction ------------------------------------------ #

def run_cmd(cmd):
    """Run a command and return stdout as text, or '' on failure."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def get_needed_libs(path):
    """
    Extract DT_NEEDED entries from an ELF binary using `readelf -d`.
    Returns a list of library SONAMEs (e.g. ['libc.so.6', 'libssl.so.3']).
    Falls back to objdump if readelf is missing.
    """
    needed = []

    # Try readelf first
    out = run_cmd(["readelf", "-d", str(path)])
    if out:
        for line in out.splitlines():
            # Lines look like: " 0x00000001 (NEEDED) Shared library: [libc.so.6]"
            if "(NEEDED)" in line and "[" in line and "]" in line:
                start = line.rfind("[")
                end = line.rfind("]")
                if start != -1 and end > start:
                    needed.append(line[start + 1 : end])
        return needed

    # Fallback: objdump -p
    out = run_cmd(["objdump", "-p", str(path)])
    if out:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("NEEDED"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    needed.append(parts[1].strip())
    return needed


def get_soname(path):
    """
    Return the SONAME of a shared library, or None.
    """
    out = run_cmd(["readelf", "-d", str(path)])
    if out:
        for line in out.splitlines():
            if "(SONAME)" in line and "[" in line and "]" in line:
                start = line.rfind("[")
                end = line.rfind("]")
                if start != -1 and end > start:
                    return line[start + 1 : end]

    out = run_cmd(["objdump", "-p", str(path)])
    if out:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("SONAME"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    return parts[1].strip()
    return None


# ---------- Repository scanning -------------------------------------------- #

# Directories we typically want to skip (build caches, VCS, etc.)
SKIP_DIRS = {
    ".git", ".svn", ".hg", "__pycache__", ".cache",
    "node_modules", ".venv", "venv", ".tox",
}


def scan_repo(repo_root):
    """
    Walk the repository and return a list of (path, kind) tuples for every
    ELF binary found.
    """
    repo_root = Path(repo_root).resolve()
    if not repo_root.is_dir():
        raise NotADirectoryError(f"{repo_root} is not a directory")

    binaries = []
    total_files = 0

    for dirpath, dirnames, filenames in os.walk(repo_root):
        # Filter skip dirs in-place so os.walk does not descend into them
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for fname in filenames:
            total_files += 1
            fpath = Path(dirpath) / fname

            # Skip symlinks to avoid double-counting / cycles
            if fpath.is_symlink():
                continue
            if not fpath.is_file():
                continue

            kind = classify_binary(fpath)
            if kind:
                binaries.append((fpath, kind))

    return binaries, total_files


# ---------- Graph construction --------------------------------------------- #

def build_graph(repo_root, binaries):
    """
    Build node and edge lists for the visualization.

    Internal binaries (inside the repo) are first-class nodes. External
    libraries (system libs referenced via DT_NEEDED but not present in the
    repo) are added as nodes too, marked as 'external'.
    """
    repo_root = Path(repo_root).resolve()

    # Map SONAME -> internal node id (so we can match DT_NEEDED entries
    # against libraries that live inside the repo).
    soname_to_id = {}
    nodes = {}     # id -> dict
    edges = []     # list of {source, target}

    # First pass: register every internal binary as a node
    for path, kind in binaries:
        rel = path.relative_to(repo_root).as_posix()
        node_id = rel  # use repo-relative path as stable ID

        soname = get_soname(path) if kind == "library" else None
        nodes[node_id] = {
            "id": node_id,
            "label": path.name,
            "path": rel,
            "kind": kind,           # 'executable' or 'library'
            "scope": "internal",
            "soname": soname,
            "size": path.stat().st_size if path.exists() else 0,
        }
        if soname:
            # If multiple internal libs share a SONAME (rare), keep the first
            soname_to_id.setdefault(soname, node_id)
        # Also let plain filename match, for libs without an SONAME
        soname_to_id.setdefault(path.name, node_id)

    # Second pass: extract DT_NEEDED edges
    external_nodes = {}
    for path, kind in binaries:
        rel = path.relative_to(repo_root).as_posix()
        src_id = rel
        for needed in get_needed_libs(path):
            if needed in soname_to_id:
                tgt_id = soname_to_id[needed]
                if tgt_id == src_id:
                    continue  # skip self-loops
                edges.append({"source": src_id, "target": tgt_id})
            else:
                # External library (system / not in repo)
                ext_id = f"ext::{needed}"
                if ext_id not in external_nodes:
                    external_nodes[ext_id] = {
                        "id": ext_id,
                        "label": needed,
                        "path": needed,
                        "kind": "library",
                        "scope": "external",
                        "soname": needed,
                        "size": 0,
                    }
                edges.append({"source": src_id, "target": ext_id})

    nodes.update(external_nodes)

    # Compute incoming edge counts (popularity) for sizing
    in_count = {nid: 0 for nid in nodes}
    out_count = {nid: 0 for nid in nodes}
    for e in edges:
        if e["target"] in in_count:
            in_count[e["target"]] += 1
        if e["source"] in out_count:
            out_count[e["source"]] += 1
    for nid, node in nodes.items():
        node["in_degree"] = in_count[nid]
        node["out_degree"] = out_count[nid]

    return list(nodes.values()), edges


# ---------- HTML rendering ------------------------------------------------- #

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Library &amp; Executable Dependency Graph — __REPO_NAME__</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/d3/7.8.5/d3.min.js"></script>
<style>
  :root {
    --bg: #0f1115;
    --panel: #181b22;
    --text: #e6e8ec;
    --muted: #8a92a3;
    --border: #2a2f3a;
    --exec: #ff8a3d;
    --lib-internal: #4ea3ff;
    --lib-external: #6b7280;
    --highlight: #ffd166;
    --edge: #3a4150;
    --edge-active: #ffd166;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; height: 100%;
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 13px;
    overflow: hidden;
  }
  #app { display: flex; height: 100vh; }
  #sidebar {
    width: 320px; background: var(--panel); border-right: 1px solid var(--border);
    display: flex; flex-direction: column; padding: 16px; gap: 12px;
    overflow-y: auto;
  }
  #sidebar h1 { font-size: 15px; margin: 0 0 4px 0; }
  #sidebar h2 { font-size: 12px; margin: 12px 0 6px; color: var(--muted);
                text-transform: uppercase; letter-spacing: 0.05em; }
  .stat { display: flex; justify-content: space-between; padding: 2px 0; }
  .stat span:last-child { font-variant-numeric: tabular-nums; color: var(--muted); }
  input[type=text] {
    width: 100%; padding: 8px 10px; background: #0f1115; color: var(--text);
    border: 1px solid var(--border); border-radius: 6px; font-size: 13px;
  }
  input[type=text]:focus { outline: none; border-color: var(--lib-internal); }
  label.toggle {
    display: flex; align-items: center; gap: 8px; padding: 4px 0; cursor: pointer;
    user-select: none;
  }
  label.toggle input { accent-color: var(--lib-internal); }
  .legend-item { display: flex; align-items: center; gap: 8px; padding: 2px 0; }
  .legend-dot { width: 12px; height: 12px; border-radius: 50%; flex: 0 0 auto; }
  #graph { flex: 1; position: relative; }
  svg { width: 100%; height: 100%; display: block; cursor: grab; }
  svg:active { cursor: grabbing; }
  .node circle { stroke: #0f1115; stroke-width: 1.5px; cursor: pointer; }
  .node text {
    pointer-events: none; fill: var(--text); font-size: 10px;
    text-anchor: middle; paint-order: stroke; stroke: #0f1115; stroke-width: 3px;
    stroke-linejoin: round;
  }
  .link { stroke: var(--edge); stroke-opacity: 0.5; fill: none; }
  .link.active { stroke: var(--edge-active); stroke-opacity: 1; stroke-width: 2px; }
  .node.dimmed { opacity: 0.15; }
  .link.dimmed { opacity: 0.05; }
  .node.highlighted circle { stroke: var(--highlight); stroke-width: 2.5px; }
  #details {
    background: #0f1115; border: 1px solid var(--border); border-radius: 6px;
    padding: 10px; font-size: 12px; min-height: 60px;
  }
  #details .det-row { display: flex; justify-content: space-between; gap: 8px;
                      padding: 2px 0; }
  #details .det-row span:first-child { color: var(--muted); }
  #details .det-row span:last-child {
    font-family: ui-monospace, "SFMono-Regular", Menlo, monospace;
    text-align: right; word-break: break-all;
  }
  #details ul { padding: 0 0 0 16px; margin: 4px 0; }
  #details li { font-family: ui-monospace, Menlo, monospace; font-size: 11px; }
  #details li.clickable { cursor: pointer; color: var(--lib-internal); }
  #details li.clickable:hover { text-decoration: underline; }
  .controls { display: flex; gap: 6px; flex-wrap: wrap; }
  button {
    background: #0f1115; color: var(--text); border: 1px solid var(--border);
    padding: 6px 10px; border-radius: 6px; cursor: pointer; font-size: 12px;
  }
  button:hover { border-color: var(--lib-internal); }
  .footer { color: var(--muted); font-size: 11px; margin-top: auto; }
  .arrow { fill: var(--edge); }
  .arrow.active { fill: var(--edge-active); }
</style>
</head>
<body>
<div id="app">
  <aside id="sidebar">
    <h1>Dependency Graph</h1>
    <div style="color: var(--muted); font-size: 11px; word-break: break-all;">__REPO_PATH__</div>

    <h2>Stats</h2>
    <div class="stat"><span>Executables</span><span id="stat-exec">0</span></div>
    <div class="stat"><span>Internal libraries</span><span id="stat-libint">0</span></div>
    <div class="stat"><span>External libraries</span><span id="stat-libext">0</span></div>
    <div class="stat"><span>Edges</span><span id="stat-edges">0</span></div>

    <h2>Search</h2>
    <input type="text" id="search" placeholder="Filter by name or path…" autocomplete="off">

    <h2>Filters</h2>
    <label class="toggle"><input type="checkbox" id="show-exec" checked> Executables</label>
    <label class="toggle"><input type="checkbox" id="show-libint" checked> Internal libraries</label>
    <label class="toggle"><input type="checkbox" id="show-libext" checked> External libraries</label>
    <label class="toggle"><input type="checkbox" id="hide-orphans"> Hide isolated nodes</label>

    <h2>Legend</h2>
    <div class="legend-item"><span class="legend-dot" style="background: var(--exec)"></span>Executable</div>
    <div class="legend-item"><span class="legend-dot" style="background: var(--lib-internal)"></span>Internal library</div>
    <div class="legend-item"><span class="legend-dot" style="background: var(--lib-external)"></span>External library</div>

    <h2>Controls</h2>
    <div class="controls">
      <button id="reset-zoom">Reset view</button>
      <button id="spread">Spread out</button>
      <button id="freeze">Freeze layout</button>
    </div>

    <h2>Selection</h2>
    <div id="details">
      <em style="color: var(--muted)">Click a node to inspect it. Drag nodes to rearrange. Scroll to zoom.</em>
    </div>

    <div class="footer">Click background to deselect.</div>
  </aside>

  <main id="graph">
    <svg>
      <defs>
        <marker id="arrow" viewBox="0 -5 10 10" refX="18" refY="0"
                markerWidth="6" markerHeight="6" orient="auto">
          <path class="arrow" d="M0,-5L10,0L0,5"></path>
        </marker>
        <marker id="arrow-active" viewBox="0 -5 10 10" refX="18" refY="0"
                markerWidth="6" markerHeight="6" orient="auto">
          <path class="arrow active" d="M0,-5L10,0L0,5"></path>
        </marker>
      </defs>
      <g id="zoom-layer">
        <g id="links"></g>
        <g id="nodes"></g>
      </g>
    </svg>
  </main>
</div>

<script>
const DATA = __DATA_JSON__;

// ---------- Setup ---------- //
const svg = d3.select("svg");
const zoomLayer = d3.select("#zoom-layer");
const linkLayer = d3.select("#links");
const nodeLayer = d3.select("#nodes");

const width  = () => document.getElementById("graph").clientWidth;
const height = () => document.getElementById("graph").clientHeight;

const zoom = d3.zoom()
  .scaleExtent([0.1, 5])
  .on("zoom", (e) => zoomLayer.attr("transform", e.transform));
svg.call(zoom);

// ---------- Stats ---------- //
let exec = 0, libInt = 0, libExt = 0;
DATA.nodes.forEach(n => {
  if (n.kind === "executable") exec++;
  else if (n.scope === "internal") libInt++;
  else libExt++;
});
document.getElementById("stat-exec").textContent = exec;
document.getElementById("stat-libint").textContent = libInt;
document.getElementById("stat-libext").textContent = libExt;
document.getElementById("stat-edges").textContent = DATA.edges.length;

// ---------- Index ---------- //
const nodeById = new Map(DATA.nodes.map(n => [n.id, n]));
DATA.edges.forEach(e => {
  e.source = nodeById.get(e.source);
  e.target = nodeById.get(e.target);
});

// Build adjacency for highlighting
const outAdj = new Map();
const inAdj  = new Map();
DATA.nodes.forEach(n => { outAdj.set(n.id, new Set()); inAdj.set(n.id, new Set()); });
DATA.edges.forEach(e => {
  outAdj.get(e.source.id).add(e.target.id);
  inAdj.get(e.target.id).add(e.source.id);
});

// ---------- Node sizing ---------- //
const maxIn = Math.max(1, ...DATA.nodes.map(n => n.in_degree));
function nodeRadius(n) {
  // Bigger circles for more-depended-on libs.
  return 5 + Math.sqrt(n.in_degree) * 3;
}
function nodeColor(n) {
  if (n.kind === "executable") return "var(--exec)";
  if (n.scope === "internal")  return "var(--lib-internal)";
  return "var(--lib-external)";
}

// ---------- Bounding box for collision ---------- //
// Each node is a circle with a label floating above it. Labels can be wide
// (e.g. "libsystemd.so.0"), so a circle-only collision force lets labels
// overlap badly. We pre-compute an axis-aligned bounding box that covers
// the circle AND the label, then write a custom collision force that keeps
// these boxes from overlapping.
const LABEL_FONT = "10px -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif";
const _measureCanvas = document.createElement("canvas");
const _measureCtx = _measureCanvas.getContext("2d");
_measureCtx.font = LABEL_FONT;
const LABEL_PAD_X = 6;       // extra horizontal padding around label text
const LABEL_PAD_Y = 2;       // extra vertical padding around label text
const NODE_GAP    = 10;      // minimum empty space between two nodes' boxes
const LABEL_GAP   = 4;       // gap between top of circle and bottom of label

DATA.nodes.forEach(n => {
  const r = nodeRadius(n);
  const labelW = _measureCtx.measureText(n.label).width;
  // Half-width / half-height of the bounding box centred on the node's (x, y).
  // The label sits above the circle with a small gap.
  const halfW = Math.max(r, labelW / 2 + LABEL_PAD_X);
  const labelH = 12;  // 10px font + leading
  const halfHTop    = r + LABEL_GAP + labelH + LABEL_PAD_Y;
  const halfHBottom = r;
  // Use the larger half-height for symmetric AABB collision — slight
  // overestimate downward, but we'd rather have too much space than too little.
  const halfH = Math.max(halfHTop, halfHBottom);
  n._bbox = { halfW, halfH, r };
});

// Custom AABB-based collision force. Runs several iterations per tick,
// nudging overlapping boxes apart along the axis of minimum penetration.
// This is what actually prevents label overlap. We use a coarse spatial grid
// so it stays O(n) rather than O(n²) per tick.
function rectCollideForce() {
  let nodes;
  function force(alpha) {
    // Strong push (k near 1) so collision wins against link force pulling
    // connected pairs together each tick. Without this, hubs (libc, libstdc++)
    // end up with their dependents piled on their labels.
    const k = Math.min(1.0, alpha * 4);
    // 4 iterations per tick gives noticeably tighter packing than 2.
    // Each iteration is cheap because of the spatial grid below.
    for (let iter = 0; iter < 4; iter++) {
      const cellSize = 80;
      const grid = new Map();
      const cellKey = (cx, cy) => cx * 100000 + cy;
      for (const n of nodes) {
        const cx = Math.floor(n.x / cellSize);
        const cy = Math.floor(n.y / cellSize);
        for (let dx = -1; dx <= 1; dx++) {
          for (let dy = -1; dy <= 1; dy++) {
            const key = cellKey(cx + dx, cy + dy);
            if (!grid.has(key)) grid.set(key, []);
            grid.get(key).push(n);
          }
        }
      }
      const seen = new Set();
      for (const a of nodes) {
        const cx = Math.floor(a.x / cellSize);
        const cy = Math.floor(a.y / cellSize);
        const bucket = grid.get(cellKey(cx, cy)) || [];
        for (const b of bucket) {
          if (a === b) continue;
          const pairKey = a.index < b.index ? a.index * 1e6 + b.index
                                            : b.index * 1e6 + a.index;
          if (seen.has(pairKey)) continue;
          seen.add(pairKey);

          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const minDx = a._bbox.halfW + b._bbox.halfW + NODE_GAP;
          const minDy = a._bbox.halfH + b._bbox.halfH + NODE_GAP;

          const overlapX = minDx - Math.abs(dx);
          const overlapY = minDy - Math.abs(dy);
          if (overlapX <= 0 || overlapY <= 0) continue;

          // Push apart along the axis of *minimum* penetration.
          // Use sign of distance, and break ties (dx === 0) deterministically.
          if (overlapX < overlapY) {
            const sign = dx === 0 ? (a.index < b.index ? -1 : 1) : Math.sign(dx);
            const push = (overlapX / 2) * k * sign;
            if (a.fx == null) a.x -= push;
            if (b.fx == null) b.x += push;
          } else {
            const sign = dy === 0 ? (a.index < b.index ? -1 : 1) : Math.sign(dy);
            const push = (overlapY / 2) * k * sign;
            if (a.fy == null) a.y -= push;
            if (b.fy == null) b.y += push;
          }
        }
      }
    }
  }
  force.initialize = (n) => { nodes = n; };
  return force;
}

// ---------- Force simulation ---------- //
// Tuning notes:
// - Charge scales with node count: more nodes need stronger repulsion.
// - Link distance scales with the *combined degree* of endpoints, so hub
//   nodes get more breathing room (otherwise they'd be crushed inward by
//   their many incoming links).
// - Link strength is reduced for high-degree nodes so the rect-collide
//   force can actually win against the link force when they conflict.
// - alphaDecay lowered so the simulation runs longer to resolve overlaps.
const N = DATA.nodes.length;
const baseCharge = -400 - Math.min(1200, N * 4);   // -400 .. -1600
const baseLinkDist = 130;

const simulation = d3.forceSimulation(DATA.nodes)
  .force("link", d3.forceLink(DATA.edges).id(d => d.id)
    .distance(e => baseLinkDist + Math.sqrt(
      (e.source.in_degree || 0) + (e.target.in_degree || 0)
      + (e.source.out_degree || 0) + (e.target.out_degree || 0)) * 10)
    .strength(e => {
      // Weaken links connected to hubs: the more total degree at the
      // endpoints, the less each individual link pulls. Without this, every
      // dependent of libc tries to be at the same distance from libc.
      const totalDeg = (e.source.in_degree || 0) + (e.target.in_degree || 0)
                     + (e.source.out_degree || 0) + (e.target.out_degree || 0);
      return Math.min(0.3, 2.5 / (1 + totalDeg));
    }))
  .force("charge", d3.forceManyBody().strength(baseCharge).distanceMax(1200))
  .force("center", d3.forceCenter(width() / 2, height() / 2).strength(0.04))
  .force("x", d3.forceX(width() / 2).strength(0.015))
  .force("y", d3.forceY(height() / 2).strength(0.015))
  .force("rect-collide", rectCollideForce())
  .alphaDecay(0.012)
  .velocityDecay(0.4);

// ---------- Render edges ---------- //
const link = linkLayer.selectAll("line")
  .data(DATA.edges)
  .join("line")
  .attr("class", "link")
  .attr("marker-end", "url(#arrow)");

// ---------- Render nodes ---------- //
const node = nodeLayer.selectAll("g.node")
  .data(DATA.nodes)
  .join("g")
  .attr("class", "node")
  .call(d3.drag()
    .on("start", (e, d) => { if (!e.active) simulation.alphaTarget(0.3).restart();
                              d.fx = d.x; d.fy = d.y; })
    .on("drag",  (e, d) => { d.fx = e.x; d.fy = e.y; })
    .on("end",   (e, d) => { if (!e.active) simulation.alphaTarget(0);
                              if (!frozen) { d.fx = null; d.fy = null; } }))
  .on("click", (e, d) => { e.stopPropagation(); selectNode(d); });

node.append("circle")
  .attr("r", d => nodeRadius(d))
  .attr("fill", d => nodeColor(d));

node.append("title").text(d => `${d.label}\n${d.path}`);

node.append("text")
  .attr("dy", d => -nodeRadius(d) - 4)
  .text(d => d.label);

// ---------- Tick ---------- //
simulation.on("tick", () => {
  link.attr("x1", d => d.source.x).attr("y1", d => d.source.y)
      .attr("x2", d => d.target.x).attr("y2", d => d.target.y);
  node.attr("transform", d => `translate(${d.x},${d.y})`);
});

// ---------- Selection / highlighting ---------- //
let selected = null;

function selectNode(d) {
  selected = d;
  const related = new Set([d.id]);
  outAdj.get(d.id).forEach(id => related.add(id));
  inAdj.get(d.id).forEach(id => related.add(id));

  node.classed("dimmed", n => !related.has(n.id))
      .classed("highlighted", n => n.id === d.id);
  link.classed("dimmed", e => e.source.id !== d.id && e.target.id !== d.id)
      .classed("active", e => e.source.id === d.id || e.target.id === d.id)
      .attr("marker-end", e =>
        (e.source.id === d.id || e.target.id === d.id)
          ? "url(#arrow-active)" : "url(#arrow)");

  renderDetails(d);
}

function clearSelection() {
  selected = null;
  node.classed("dimmed", false).classed("highlighted", false);
  link.classed("dimmed", false).classed("active", false)
      .attr("marker-end", "url(#arrow)");
  document.getElementById("details").innerHTML =
    '<em style="color: var(--muted)">Click a node to inspect it. Drag nodes to rearrange. Scroll to zoom.</em>';
}

svg.on("click", clearSelection);

function renderDetails(d) {
  const deps    = [...outAdj.get(d.id)].map(id => nodeById.get(id));
  const dependedBy = [...inAdj.get(d.id)].map(id => nodeById.get(id));

  const sizeKb = d.size ? (d.size / 1024).toFixed(1) + " KB" : "—";
  let html = `
    <div class="det-row"><span>Name</span><span>${escape(d.label)}</span></div>
    <div class="det-row"><span>Type</span><span>${d.kind} (${d.scope})</span></div>
    <div class="det-row"><span>Path</span><span>${escape(d.path)}</span></div>`;
  if (d.soname)
    html += `<div class="det-row"><span>SONAME</span><span>${escape(d.soname)}</span></div>`;
  if (d.scope === "internal")
    html += `<div class="det-row"><span>Size</span><span>${sizeKb}</span></div>`;
  html += `<div class="det-row"><span>Depends on</span><span>${deps.length}</span></div>`;
  html += `<div class="det-row"><span>Used by</span><span>${dependedBy.length}</span></div>`;

  if (deps.length) {
    html += `<h2 style="margin-top:10px">Depends on</h2><ul>`;
    deps.sort((a,b) => a.label.localeCompare(b.label));
    deps.forEach(n => {
      html += `<li class="clickable" data-id="${escape(n.id)}">${escape(n.label)}</li>`;
    });
    html += `</ul>`;
  }
  if (dependedBy.length) {
    html += `<h2 style="margin-top:10px">Used by</h2><ul>`;
    dependedBy.sort((a,b) => a.label.localeCompare(b.label));
    dependedBy.forEach(n => {
      html += `<li class="clickable" data-id="${escape(n.id)}">${escape(n.label)}</li>`;
    });
    html += `</ul>`;
  }
  document.getElementById("details").innerHTML = html;
  document.querySelectorAll("#details li.clickable").forEach(el => {
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      const target = nodeById.get(el.dataset.id);
      if (target) selectNode(target);
    });
  });
}

function escape(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"
  }[c]));
}

// ---------- Filters / search ---------- //
const filters = {
  exec:   document.getElementById("show-exec"),
  libint: document.getElementById("show-libint"),
  libext: document.getElementById("show-libext"),
  orphans: document.getElementById("hide-orphans"),
  search:  document.getElementById("search"),
};

function applyFilters() {
  const q = filters.search.value.trim().toLowerCase();
  const showExec   = filters.exec.checked;
  const showLibInt = filters.libint.checked;
  const showLibExt = filters.libext.checked;
  const hideOrph   = filters.orphans.checked;

  const visible = new Set();
  DATA.nodes.forEach(n => {
    let ok = true;
    if (n.kind === "executable" && !showExec) ok = false;
    if (n.kind === "library" && n.scope === "internal" && !showLibInt) ok = false;
    if (n.kind === "library" && n.scope === "external" && !showLibExt) ok = false;
    if (q && !(n.label.toLowerCase().includes(q) || n.path.toLowerCase().includes(q))) ok = false;
    if (hideOrph && (n.in_degree + n.out_degree) === 0) ok = false;
    if (ok) visible.add(n.id);
  });

  node.style("display", n => visible.has(n.id) ? null : "none");
  link.style("display", e =>
    (visible.has(e.source.id) && visible.has(e.target.id)) ? null : "none");
}

Object.values(filters).forEach(el =>
  el.addEventListener("input", applyFilters));

// ---------- Buttons ---------- //
document.getElementById("reset-zoom").addEventListener("click", () => {
  svg.transition().duration(400).call(zoom.transform, d3.zoomIdentity);
});

// Re-heat the simulation with extra-strong repulsion for a brief moment so
// any remaining overlaps get pushed apart. Useful when the layout has
// settled into a tight cluster.
document.getElementById("spread").addEventListener("click", () => {
  if (frozen) return;
  DATA.nodes.forEach(n => { n.fx = null; n.fy = null; });
  const charge = simulation.force("charge");
  charge.strength(baseCharge * 2);
  simulation.alpha(0.9).restart();
  setTimeout(() => charge.strength(baseCharge), 1500);
});

let frozen = false;
document.getElementById("freeze").addEventListener("click", (e) => {
  frozen = !frozen;
  e.target.textContent = frozen ? "Unfreeze layout" : "Freeze layout";
  if (frozen) {
    DATA.nodes.forEach(n => { n.fx = n.x; n.fy = n.y; });
    simulation.alphaTarget(0).stop();
  } else {
    DATA.nodes.forEach(n => { n.fx = null; n.fy = null; });
    simulation.alpha(0.5).restart();
  }
});

// Resize
window.addEventListener("resize", () => {
  simulation.force("center", d3.forceCenter(width() / 2, height() / 2));
  simulation.alpha(0.3).restart();
});
</script>
</body>
</html>
"""


def render_html(repo_root, nodes, edges, output_path):
    repo_root = Path(repo_root).resolve()
    payload = {"nodes": nodes, "edges": edges}
    html = (
        HTML_TEMPLATE
        .replace("__REPO_NAME__", repo_root.name)
        .replace("__REPO_PATH__", str(repo_root))
        .replace("__DATA_JSON__", json.dumps(payload))
    )
    Path(output_path).write_text(html, encoding="utf-8")


# ---------- CLI ------------------------------------------------------------ #

def main():
    parser = argparse.ArgumentParser(
        description="Map ELF library/executable relationships in a repository "
                    "and produce an interactive HTML graph."
    )
    parser.add_argument("repo", help="Path to the repository to scan")
    parser.add_argument(
        "-o", "--output", default="dependency_graph.html",
        help="Output HTML file (default: dependency_graph.html)",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="Suppress progress output",
    )
    args = parser.parse_args()

    repo_path = Path(args.repo).expanduser().resolve()
    if not repo_path.is_dir():
        print(f"error: {repo_path} is not a directory", file=sys.stderr)
        sys.exit(1)

    # Sanity check: we need readelf or objdump
    if not (run_cmd(["readelf", "--version"]) or run_cmd(["objdump", "--version"])):
        print("error: neither 'readelf' nor 'objdump' found in PATH. "
              "Install binutils (e.g. `apt install binutils`).", file=sys.stderr)
        sys.exit(2)

    if not args.quiet:
        print(f"Scanning {repo_path} for ELF binaries…")

    binaries, total = scan_repo(repo_path)

    if not args.quiet:
        print(f"  Examined {total} files, found {len(binaries)} ELF binaries.")
        execs = sum(1 for _, k in binaries if k == "executable")
        libs  = sum(1 for _, k in binaries if k == "library")
        print(f"  ({execs} executables, {libs} libraries)")

    if not binaries:
        print("warning: no ELF binaries found. Nothing to graph.", file=sys.stderr)
        # Still emit an empty graph so the user gets a file
    if not args.quiet:
        print("Extracting dependencies…")

    nodes, edges = build_graph(repo_path, binaries)

    if not args.quiet:
        print(f"  {len(nodes)} nodes, {len(edges)} edges.")
        print(f"Writing {args.output}…")

    render_html(repo_path, nodes, edges, args.output)

    if not args.quiet:
        print(f"Done. Open {args.output} in a browser.")


if __name__ == "__main__":
    main()
