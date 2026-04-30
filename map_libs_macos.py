#!/usr/bin/env python
"""
map_libs_relationships_macos.py

Scans a repository for Mach-O binaries (executables and dynamic libraries) on
macOS and produces an interactive 2D link-analysis graph (HTML) showing which
binaries depend on which libraries.

Usage:
    ./map_libs_relationships_macos.py <path_to_repo> [-o output.html]
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path


# ---------- Mach-O detection / parsing ------------------------------------- #
#
# Mach-O magic numbers:
#   0xFEEDFACE  / 0xCEFAEDFE  -> 32-bit (host / swapped endian)
#   0xFEEDFACF  / 0xCFFAEDFE  -> 64-bit (host / swapped endian)
#   0xCAFEBABE  / 0xBEBAFECA  -> "Fat" / Universal binary (multiple archs)
#                                NOTE: 0xCAFEBABE is also the Java class magic,
#                                but Mach-O fat headers are easily verified
#                                via the architecture count field.
#
# Mach-O filetype values (header field `filetype`) we care about:
MH_EXECUTE = 0x2   # Executable
MH_DYLIB   = 0x6   # Dynamic library
MH_BUNDLE  = 0x8   # Loadable bundle (e.g. plugins) — treated as library


# Canonical (host-order) magic values
MACHO_MAGIC_32 = 0xFEEDFACE
MACHO_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC      = 0xCAFEBABE


def _detect_macho_magic(buf, off):
    """
    Read 4 bytes at `off` and decide whether they are a Mach-O / fat magic.

    Mach-O magic is stored in *native* byte order on disk, so a file produced
    on a little-endian host has bytes `CF FA ED FE` for a 64-bit Mach-O. To
    avoid endian-confusion bugs, we try both interpretations and decide based
    on which one matches a known magic.

    Returns (kind, endian) where:
        kind   ∈ {'macho32', 'macho64', 'fat', None}
        endian ∈ {'<', '>'} — the byte order to use for *the rest* of the header
                             that follows this magic.
    """
    if len(buf) < off + 4:
        return None, None
    le = struct.unpack("<I", buf[off:off + 4])[0]
    be = struct.unpack(">I", buf[off:off + 4])[0]

    # Mach-O 64-bit
    if le == MACHO_MAGIC_64:
        return "macho64", "<"
    if be == MACHO_MAGIC_64:
        return "macho64", ">"
    # Mach-O 32-bit
    if le == MACHO_MAGIC_32:
        return "macho32", "<"
    if be == MACHO_MAGIC_32:
        return "macho32", ">"
    # Fat / universal — fat headers are *always* big-endian per the ABI.
    if be == FAT_MAGIC:
        return "fat", ">"
    return None, None


def read_macho_header(path):
    """
    Return (is_macho, filetype) or (False, None) if not a Mach-O.
    Handles fat (universal) binaries by reading the first slice's filetype.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(4096)  # plenty for the header + first arch slice header
    except (OSError, PermissionError):
        return False, None

    if len(head) < 28:
        return False, None

    kind, endian = _detect_macho_magic(head, 0)
    if kind is None:
        return False, None

    # ---- Fat (universal) binary: read first arch's offset, then its header ---
    if kind == "fat":
        # struct fat_header { uint32_t magic; uint32_t nfat_arch; }  (BE)
        nfat = struct.unpack(">I", head[4:8])[0]
        # Sanity check: a real fat Mach-O has a small, positive arch count.
        # This disambiguates from Java .class files which also start with
        # 0xCAFEBABE — there the next 4 bytes are minor+major version (e.g.
        # 0x0000003C for Java 8) which would be implausibly many archs.
        if nfat == 0 or nfat > 32:
            return False, None
        # First fat_arch entry begins at offset 8.
        # struct fat_arch { uint32_t cputype, cpusubtype, offset, size, align; }
        slice_off = struct.unpack(">I", head[8 + 8:8 + 12])[0]  # offset field
        try:
            with open(path, "rb") as f:
                f.seek(slice_off)
                head = f.read(32)
        except (OSError, PermissionError):
            return False, None
        if len(head) < 16:
            return False, None
        kind, endian = _detect_macho_magic(head, 0)
        if kind not in ("macho32", "macho64"):
            return False, None

    # ---- Thin Mach-O ---------------------------------------------------------
    # struct mach_header / mach_header_64:
    #   uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags
    # filetype is the 4th uint32 -> offset 12.
    try:
        filetype = struct.unpack(endian + "I", head[12:16])[0]
    except struct.error:
        return False, None

    return True, filetype


def classify_binary(path):
    """
    Returns one of: 'executable', 'library', or None (not a Mach-O binary).
    """
    is_macho, filetype = read_macho_header(path)
    if not is_macho:
        return None
    if filetype == MH_EXECUTE:
        return "executable"
    if filetype in (MH_DYLIB, MH_BUNDLE):
        return "library"
    # Other types (object files, dSYMs, kexts, etc.) — ignore.
    return None


# ---------- Dependency extraction ------------------------------------------ #

def run_cmd(cmd):
    """Run a command and return stdout as text, or '' on failure."""
    try:
        result = subprocess.run(
            cmd,
            #capture_output=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=os.environ,
            text=True,
            timeout=15,
            check=False,
        )
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


# Regex for an `otool -L` dependency line. Format:
#     \tname (compatibility version X.Y.Z, current version A.B.C)
_OTOOL_LINE_RE = re.compile(
    r"^\s+(?P<name>\S.*?)\s+\(compatibility version [\d.]+,\s*current version [\d.]+\)"
)


def get_load_dylibs(path):
    """
    Extract LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB entries from
    a Mach-O binary using `otool -L`.

    Returns a list of dylib install names, e.g.:
      ['/usr/lib/libSystem.B.dylib', '@rpath/libfoo.dylib', '@loader_path/...']

    The first line of `otool -L` output for a dylib is its OWN install name,
    which we exclude.
    """
    out = run_cmd(["otool", "-L", str(path)])
    if not out:
        return []

    lines = out.splitlines()
    deps = []
    # The first line is the filename header: "path/to/binary:"
    # For dylibs, the very next line is the dylib's own install name, not a dep.
    # We detect that by checking whether classify_binary said 'library'.
    saw_header = False
    own_name_skipped = False
    is_lib = (classify_binary(path) == "library")

    for line in lines:
        # Header line ends with ':' and isn't indented
        if not saw_header:
            if line.rstrip().endswith(":") and not line.startswith("\t") and not line.startswith(" "):
                saw_header = True
            continue

        m = _OTOOL_LINE_RE.match(line)
        if not m:
            continue
        name = m.group("name").strip()

        if is_lib and not own_name_skipped:
            # Skip the dylib's own install name (always the first matched line)
            own_name_skipped = True
            continue
        deps.append(name)

    return deps


def get_install_name(path):
    """
    Return the install name (LC_ID_DYLIB) of a dylib, or None.

    `otool -D` prints two lines:
        path/to/lib.dylib:
        /actual/install/name.dylib
    """
    out = run_cmd(["otool", "-D", str(path)])
    if not out:
        return None
    lines = [ln for ln in out.splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    # The second non-empty line is the install name
    candidate = lines[1].strip()
    # Some tools include the filename header; guard against that
    if candidate.endswith(":"):
        return None
    return candidate or None


# ---------- Repository scanning -------------------------------------------- #

# Directories we typically want to skip (build caches, VCS, etc.)
SKIP_DIRS = {
    ".git", ".svn", ".hg", "__pycache__", ".cache",
    "node_modules", ".venv", "venv", ".tox",
    "DerivedData",  # Xcode build cache
}

# File extensions we'll fast-path skip (definitely not Mach-O)
SKIP_EXTS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".m", ".mm", ".swift",
    ".py", ".pyc", ".js", ".ts", ".json", ".yml", ".yaml", ".toml",
    ".md", ".txt", ".rst", ".html", ".css", ".xml", ".plist",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".pdf",
    ".zip", ".tar", ".gz", ".tgz", ".bz2",
}


def scan_repo(repo_root):
    """
    Walk the repository and return a list of (path, kind) tuples for every
    Mach-O binary found.

    On macOS, .app, .framework, .bundle, and .xcframework are *directories*
    that os.walk will descend into normally — their executable payloads will
    be picked up by the same Mach-O classification logic.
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

            # Cheap extension-based filter to avoid hitting every source file
            ext = os.path.splitext(fname)[1].lower()
            if ext in SKIP_EXTS:
                continue

            fpath = Path(dirpath) / fname

            # Skip symlinks to avoid double-counting / cycles. macOS frameworks
            # rely heavily on symlinks (Versions/Current, Headers, etc.) so this
            # also avoids picking up the same dylib N times.
            if fpath.is_symlink():
                continue
            if not fpath.is_file():
                continue

            kind = classify_binary(fpath)
            if kind:
                binaries.append((fpath, kind))

    return binaries, total_files


# ---------- Install-name resolution ---------------------------------------- #

def basename_of_install_name(name):
    """
    Reduce '/usr/lib/libSystem.B.dylib' or '@rpath/libfoo.dylib' to 'libfoo.dylib'.
    Used to match dependency references against internal binaries when paths
    don't line up exactly (which is common because of @rpath / @loader_path).
    """
    # Strip the @rpath / @loader_path / @executable_path prefix if present
    bare = name
    for prefix in ("@rpath/", "@loader_path/", "@executable_path/"):
        if bare.startswith(prefix):
            bare = bare[len(prefix):]
            break
    return os.path.basename(bare)


# ---------- Graph construction --------------------------------------------- #

def build_graph(repo_root, binaries):
    """
    Build node and edge lists for the visualization.

    Internal binaries (inside the repo) are first-class nodes. External dylibs
    (referenced via LC_LOAD_DYLIB but not present in the repo — typically
    /usr/lib/* or /System/Library/*) are added as nodes too, marked 'external'.
    """
    repo_root = Path(repo_root).resolve()

    # We resolve dependencies by trying multiple keys, in order:
    #   1) full install name (e.g. '@rpath/libfoo.dylib')
    #   2) basename of the install name (e.g. 'libfoo.dylib')
    #   3) basename of the file on disk
    install_to_id = {}     # full install name -> internal node id
    basename_to_id = {}    # basename only      -> internal node id
    nodes = {}             # id -> dict
    edges = []             # list of {source, target}

    # First pass: register every internal binary as a node
    for path, kind in binaries:
        rel = path.relative_to(repo_root).as_posix()
        node_id = rel  # repo-relative path = stable ID

        install_name = get_install_name(path) if kind == "library" else None
        nodes[node_id] = {
            "id": node_id,
            "label": path.name,
            "path": rel,
            "kind": kind,           # 'executable' or 'library'
            "scope": "internal",
            "install_name": install_name,
            "size": path.stat().st_size if path.exists() else 0,
        }
        if install_name:
            install_to_id.setdefault(install_name, node_id)
            basename_to_id.setdefault(basename_of_install_name(install_name), node_id)
        # Always allow matching by raw filename too (covers libs with no
        # explicit install name and bundles).
        basename_to_id.setdefault(path.name, node_id)

    # Second pass: extract dependency edges
    external_nodes = {}
    for path, kind in binaries:
        src_id = path.relative_to(repo_root).as_posix()
        for needed in get_load_dylibs(path):
            tgt_id = None

            # 1. Exact install-name match
            if needed in install_to_id:
                tgt_id = install_to_id[needed]
            else:
                # 2. Basename match (handles @rpath/libfoo.dylib -> libfoo.dylib)
                base = basename_of_install_name(needed)
                if base in basename_to_id:
                    tgt_id = basename_to_id[base]

            if tgt_id:
                if tgt_id == src_id:
                    continue  # skip self-loops
                edges.append({"source": src_id, "target": tgt_id})
            else:
                # External library (system / not in repo). Use install name as id.
                ext_id = f"ext::{needed}"
                if ext_id not in external_nodes:
                    external_nodes[ext_id] = {
                        "id": ext_id,
                        "label": basename_of_install_name(needed),
                        "path": needed,
                        "kind": "library",
                        "scope": "external",
                        "install_name": needed,
                        "size": 0,
                    }
                edges.append({"source": src_id, "target": ext_id})

    nodes.update(external_nodes)

    # Compute incoming/outgoing edge counts for sizing & details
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
// (e.g. "libsystem_kernel.dylib"), so a circle-only collision force lets
// labels overlap badly. We pre-compute an axis-aligned bounding box that
// covers the circle AND the label, then write a custom collision force that
// keeps these boxes from overlapping.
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
    // connected pairs together each tick. Without this, hubs (libcore,
    // libutils) end up with their dependents piled on their labels.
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
      // dependent of libcore tries to be at the same distance from libcore.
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
  if (d.install_name)
    html += `<div class="det-row"><span>Install name</span><span>${escape(d.install_name)}</span></div>`;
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
        description="Map Mach-O library/executable relationships in a repository "
                    "and produce an interactive HTML graph (macOS).",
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

    # Sanity check: we need otool. It ships with the Xcode Command Line Tools.
    if not run_cmd(["otool", "--version"]):
        print(
            "error: 'otool' not found in PATH. Install the Xcode Command Line "
            "Tools with `xcode-select --install`.",
            file=sys.stderr,
        )
        sys.exit(2)

    if not args.quiet:
        print(f"Scanning {repo_path} for Mach-O binaries…")

    binaries, total = scan_repo(repo_path)

    if not args.quiet:
        print(f"  Examined {total} files, found {len(binaries)} Mach-O binaries.")
        execs = sum(1 for _, k in binaries if k == "executable")
        libs  = sum(1 for _, k in binaries if k == "library")
        print(f"  ({execs} executables, {libs} libraries/bundles)")

    if not binaries:
        print("warning: no Mach-O binaries found. Nothing to graph.", file=sys.stderr)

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
