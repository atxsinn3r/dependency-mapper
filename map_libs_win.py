#!/usr/bin/env python3
"""
map_libs_relationships_windows.py

Scans a repository for PE (Portable Executable) binaries — .exe and .dll files
— and produces an interactive 2D link-analysis graph (HTML) showing which
binaries depend on which DLLs.

This script parses the PE format directly in pure Python, so it has no
external dependencies and can be run on any OS (Windows, Linux, macOS) to
analyze a repository of Windows binaries.

Usage:
    python map_libs_relationships_windows.py <path_to_repo> [-o output.html]
"""

import argparse
import json
import os
import struct
import sys
from pathlib import Path


# ---------- PE (Portable Executable) parsing ------------------------------- #
#
# PE layout (simplified):
#
#    +--------------------+
#    | DOS header (64 B)  |  -- starts with 'MZ' (0x5A4D)
#    |   ...              |
#    |   e_lfanew (u32)   |  -- offset 0x3C, points to PE header
#    +--------------------+
#    |   ...              |
#    |  (DOS stub)        |
#    +--------------------+
#    | PE\0\0 signature   |  -- 4 bytes 'PE\0\0' (0x00004550)
#    | COFF header (20 B) |  -- machine, NumberOfSections, Characteristics, ...
#    | Optional header    |  -- variable size (~224 B for PE32, ~240 B for PE32+)
#    |   includes Magic   |       0x10B = PE32 (32-bit), 0x20B = PE32+ (64-bit)
#    |   DataDirectory[]  |       array of (RVA, size); index 1 = Import Table
#    +--------------------+
#    | Section headers    |  -- one per section; needed to map RVAs to file offsets
#    +--------------------+
#    | Section data       |  -- where the import table actually lives
#    +--------------------+
#
# The import table is found via DataDirectory[1]. It's an array of
# IMAGE_IMPORT_DESCRIPTOR structs (20 bytes each), terminated by a zeroed
# entry. Each entry's `Name` field is an RVA (Relative Virtual Address)
# pointing to the imported DLL's name as a null-terminated ASCII string.
#
# To translate an RVA to a file offset, we walk the section table and find
# which section contains it, then apply:
#     file_offset = rva - section.VirtualAddress + section.PointerToRawData
#
# Reference: Microsoft PE/COFF specification:
# https://learn.microsoft.com/en-us/windows/win32/debug/pe-format

DOS_MAGIC    = b"MZ"
PE_SIGNATURE = b"PE\x00\x00"

OPT_MAGIC_PE32  = 0x10B  # 32-bit
OPT_MAGIC_PE32P = 0x20B  # 64-bit (PE32+)

# COFF Characteristics flags
IMAGE_FILE_DLL              = 0x2000
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002


def _u16(buf, off): return struct.unpack_from("<H", buf, off)[0]
def _u32(buf, off): return struct.unpack_from("<I", buf, off)[0]


class _Section:
    __slots__ = ("name", "virt_addr", "virt_size", "raw_off", "raw_size")

    def __init__(self, name, virt_addr, virt_size, raw_off, raw_size):
        self.name = name
        self.virt_addr = virt_addr
        self.virt_size = virt_size
        self.raw_off = raw_off
        self.raw_size = raw_size

    def contains_rva(self, rva):
        # Use the larger of virt_size / raw_size so we don't reject valid RVAs
        # that fall in zero-padding at the end of a section.
        size = max(self.virt_size, self.raw_size)
        return self.virt_addr <= rva < self.virt_addr + size


def _rva_to_offset(rva, sections):
    """Translate an RVA to a file offset. Returns None if no section covers it."""
    for s in sections:
        if s.contains_rva(rva):
            return rva - s.virt_addr + s.raw_off
    return None


def parse_pe(path):
    """
    Parse a PE binary. Returns a dict with keys:
        kind:    'executable' or 'library'
        bits:    32 or 64
        imports: list of imported DLL names, lowercased and de-duplicated

    Returns None if the file is not a valid PE binary (or is malformed in a
    way we can't recover from). Errors during parsing are swallowed because
    we routinely scan thousands of files and don't want one bad binary to
    abort the whole run.
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except (OSError, PermissionError):
        return None

    # ---- DOS header ----
    if len(data) < 64 or data[:2] != DOS_MAGIC:
        return None
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew + 24 > len(data):
        return None
    if data[e_lfanew:e_lfanew + 4] != PE_SIGNATURE:
        return None

    # ---- COFF header (20 bytes after PE signature) ----
    coff_off = e_lfanew + 4
    if coff_off + 20 > len(data):
        return None
    n_sections      = _u16(data, coff_off + 2)
    size_opt_header = _u16(data, coff_off + 16)
    characteristics = _u16(data, coff_off + 18)

    # ---- Optional header ----
    opt_off = coff_off + 20
    if size_opt_header < 2 or opt_off + size_opt_header > len(data):
        return None
    opt_magic = _u16(data, opt_off)

    # The DataDirectory array sits at different offsets in PE32 vs PE32+ because
    # PE32+ uses 64-bit fields for ImageBase, SizeOfStackReserve, etc.
    if opt_magic == OPT_MAGIC_PE32:
        bits = 32
        n_rva_sizes_off = opt_off + 92
        data_dir_off    = opt_off + 96
    elif opt_magic == OPT_MAGIC_PE32P:
        bits = 64
        n_rva_sizes_off = opt_off + 108
        data_dir_off    = opt_off + 112
    else:
        # ROM image (0x107) or invalid magic — can't analyze.
        return None

    if n_rva_sizes_off + 4 > len(data):
        return None
    n_rva_sizes = _u32(data, n_rva_sizes_off)
    # DataDirectory[1] is the Import Table; each entry is 8 bytes (u32 RVA, u32 size).
    if n_rva_sizes < 2:
        import_rva = 0  # PE with no import table — valid but no deps to record
    else:
        if data_dir_off + 16 > len(data):
            return None
        import_rva = _u32(data, data_dir_off + 8)

    # ---- Classify as executable or library ----
    is_dll  = bool(characteristics & IMAGE_FILE_DLL)
    is_exec = bool(characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)
    if is_dll:
        kind = "library"
    elif is_exec:
        kind = "executable"
    else:
        # Object files and other non-image PEs have neither flag set.
        return None

    # ---- Read section table (immediately after optional header) ----
    sections_off = opt_off + size_opt_header
    sections = []
    SECTION_HEADER_SIZE = 40
    for i in range(n_sections):
        off = sections_off + i * SECTION_HEADER_SIZE
        if off + SECTION_HEADER_SIZE > len(data):
            break
        # Section header layout:
        #   8 bytes Name (null-padded ASCII)
        #   u32 VirtualSize, u32 VirtualAddress
        #   u32 SizeOfRawData, u32 PointerToRawData
        #   ... (relocations, line numbers, characteristics — we don't need these)
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        virt_size = _u32(data, off + 8)
        virt_addr = _u32(data, off + 12)
        raw_size  = _u32(data, off + 16)
        raw_off   = _u32(data, off + 20)
        sections.append(_Section(name, virt_addr, virt_size, raw_off, raw_size))

    # ---- Walk the import directory ----
    imports = []
    if import_rva:
        imp_off = _rva_to_offset(import_rva, sections)
        if imp_off is not None:
            # IMAGE_IMPORT_DESCRIPTOR is 20 bytes; the array is terminated
            # by a fully-zeroed entry.
            DESC_SIZE = 20
            cursor = imp_off
            # Cap the loop to avoid runaway parsing on a corrupt file.
            for _ in range(4096):
                if cursor + DESC_SIZE > len(data):
                    break
                descriptor = data[cursor:cursor + DESC_SIZE]
                if descriptor == b"\x00" * DESC_SIZE:
                    break
                name_rva = _u32(descriptor, 12)  # `Name` field at offset 12
                cursor += DESC_SIZE
                if name_rva == 0:
                    continue
                name_off = _rva_to_offset(name_rva, sections)
                if name_off is None or name_off >= len(data):
                    continue
                # Read null-terminated ASCII DLL name (cap at 256 chars to
                # guard against malformed entries).
                end = data.find(b"\x00", name_off, name_off + 256)
                if end == -1:
                    continue
                try:
                    dll_name = data[name_off:end].decode("ascii")
                except UnicodeDecodeError:
                    continue
                # DLL names are case-insensitive on Windows; normalize so that
                # KERNEL32.dll and kernel32.dll match each other.
                imports.append(dll_name.lower())

    # De-duplicate while preserving first-seen order (a DLL can appear twice
    # if it's both regularly imported and delay-loaded).
    seen = set()
    unique = []
    for name in imports:
        if name not in seen:
            seen.add(name)
            unique.append(name)

    return {"kind": kind, "bits": bits, "imports": unique}


def classify_binary(path):
    """Returns 'executable', 'library', or None — same interface as the
    other platform variants. Reads the full file (which the import-table
    walk needs anyway), so callers shouldn't classify and re-parse."""
    info = parse_pe(path)
    return info["kind"] if info else None


# ---------- Repository scanning -------------------------------------------- #

# Directories typically worth skipping (build caches, VCS, package managers).
SKIP_DIRS = {
    ".git", ".svn", ".hg", "__pycache__", ".cache",
    "node_modules", ".venv", "venv", ".tox",
    "obj", "Debug", "Release", "x64", "x86",   # MSBuild output
    ".vs",                                       # Visual Studio metadata
    "packages",                                  # NuGet
}

# Extensions that are PE binaries on Windows. We restrict to these so we
# don't have to read the header of every source file in the repo.
PE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi",
}


def scan_repo(repo_root):
    """
    Walk the repository and return a list of (path, info) tuples for every
    PE binary found, where `info` is the dict returned by parse_pe().
    """
    repo_root = Path(repo_root).resolve()
    if not repo_root.is_dir():
        raise NotADirectoryError(f"{repo_root} is not a directory")

    binaries = []
    total_files = 0

    for dirpath, dirnames, filenames in os.walk(repo_root):
        # Filter skip dirs in-place so os.walk does not descend into them.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for fname in filenames:
            total_files += 1

            # Fast-path: only examine files with PE-like extensions.
            ext = os.path.splitext(fname)[1].lower()
            if ext not in PE_EXTENSIONS:
                continue

            fpath = Path(dirpath) / fname
            # Symlinks are uncommon on Windows but possible on NTFS / WSL —
            # skip them so we don't double-count or follow cycles.
            if fpath.is_symlink():
                continue
            if not fpath.is_file():
                continue

            info = parse_pe(fpath)
            if info:
                binaries.append((fpath, info))

    return binaries, total_files


# ---------- Graph construction --------------------------------------------- #

def build_graph(repo_root, binaries):
    """
    Build node and edge lists for the visualization.

    Internal binaries (inside the repo) are first-class nodes. External DLLs
    (referenced via the import table but not present in the repo — typically
    KERNEL32.dll, msvcrt.dll, etc.) are added as nodes too, marked 'external'.

    Matching is by lowercased filename — DLL imports record the dependency
    by name (e.g. "kernel32.dll"), and Windows resolves them at load time
    via a search path. We don't simulate the search path; we just match any
    internal DLL whose filename equals the imported name (case-insensitive).
    """
    repo_root = Path(repo_root).resolve()

    # Map lowercased filename -> internal node id, so import-table entries
    # like "libfoo.dll" find the internal repo file lib/libfoo.dll.
    name_to_id = {}
    nodes = {}     # id -> dict
    edges = []     # list of {source, target}

    # First pass: register every internal binary as a node.
    for path, info in binaries:
        rel = path.relative_to(repo_root).as_posix()
        node_id = rel  # repo-relative path = stable ID

        nodes[node_id] = {
            "id": node_id,
            "label": path.name,
            "path": rel,
            "kind": info["kind"],
            "scope": "internal",
            "bits": info["bits"],
            "size": path.stat().st_size if path.exists() else 0,
        }
        # If two internal binaries share a filename (e.g. a 32-bit and 64-bit
        # build of the same DLL in different folders), keep the first match.
        # The user can disambiguate visually via the "path" field in details.
        name_to_id.setdefault(path.name.lower(), node_id)

    # Second pass: extract dependency edges from each binary's import table.
    external_nodes = {}
    for path, info in binaries:
        src_id = path.relative_to(repo_root).as_posix()
        for needed in info["imports"]:
            # `needed` is already lowercased by the parser.
            if needed in name_to_id:
                tgt_id = name_to_id[needed]
                if tgt_id == src_id:
                    continue  # skip self-loops
                edges.append({"source": src_id, "target": tgt_id})
            else:
                # External DLL (system / not in this repo).
                ext_id = f"ext::{needed}"
                if ext_id not in external_nodes:
                    external_nodes[ext_id] = {
                        "id": ext_id,
                        "label": needed,
                        "path": needed,
                        "kind": "library",
                        "scope": "external",
                        "bits": None,
                        "size": 0,
                    }
                edges.append({"source": src_id, "target": ext_id})

    nodes.update(external_nodes)

    # Compute in-degree / out-degree for sizing & details panel.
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
  if (d.bits)
    html += `<div class="det-row"><span>Architecture</span><span>${d.bits}-bit</span></div>`;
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
        description="Map PE (Windows .exe / .dll) library/executable "
                    "relationships in a repository and produce an interactive "
                    "HTML graph. Pure Python — no external tools required.",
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

    if not args.quiet:
        print(f"Scanning {repo_path} for PE binaries…")

    binaries, total = scan_repo(repo_path)

    if not args.quiet:
        print(f"  Examined {total} files, found {len(binaries)} PE binaries.")
        execs = sum(1 for _, info in binaries if info["kind"] == "executable")
        libs  = sum(1 for _, info in binaries if info["kind"] == "library")
        print(f"  ({execs} executables, {libs} libraries)")

    if not binaries:
        print("warning: no PE binaries found. Nothing to graph.", file=sys.stderr)
        # Still emit a (mostly empty) graph so the user gets a file.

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
