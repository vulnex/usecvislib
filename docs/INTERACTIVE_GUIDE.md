# Interactive Visualizations Guide

Pictures drawn by the **SVG engine** (`render_engine="svg"`) are interactive: in
the web UI, and as a single offline HTML file you can share. Click a node or
connection for its details, search and filter, focus a node's neighbours,
show overlays (STRIDE, coverage, critical nodes, attack paths...) and fold
attack-tree subtrees.

Interactivity is available for the ten modules the SVG engine paints:
Attack Trees, Threat Modeling (DFD), Attack Graphs, Privilege Gradient,
Component Diagrams, Dependency Graphs, Kill Chain, Incident Timeline,
Vulnerability Dependency Tree and MAESTRO (graph view). Graphviz-engine
pictures, Binary Visualization, Cloud, Mermaid and Custom diagrams stay static.

## Contents

- [In the web UI](#in-the-web-ui)
- [Interactive HTML export](#interactive-html-export)
- [What each module offers](#what-each-module-offers)
- [Keyboard](#keyboard)
- [The interactive model (for developers)](#the-interactive-model-for-developers)
- [Security of exported pages](#security-of-exported-pages)
- [Limits](#limits)

## In the web UI

1. Open a module tab and load a configuration.
2. Keep **Engine** at *SVG (modern)*, the default for these modules. The
   **Output Format** only decides what **Download** saves (PNG, PDF or SVG);
   the preview is interactive either way, and opens fitted to the view.
3. Click **Generate**.

The preview becomes interactive (a Graphviz preview shows a tip pointing
here):

| Action | How |
|--------|-----|
| Details | Hover a node or connection for a tooltip; click it for the details panel (fields, lists such as threats, CVEs or incidents, filter values, and any fields of your own in the configuration, such as an owner or a ticket). CVE, CWE, MITRE ATT&CK and ATLAS ids link to their reference pages. |
| Follow | In the details panel, **Connects to** / **Connected from**, the group chip, a connection's ends and a group's members select that element and bring it into view. |
| Search | Type in the search box (or press `/`). Matches are highlighted, the rest dims. **Enter** / **Shift+Enter** step through matches and centre each one. |
| Filters | **Filters** shows one row of chips per dimension: kind, severity, group (trust boundary, zone, phase, layer...) and the module's own (zone, coverage, lane, role, STRIDE...). Chips in one row are OR'd; rows are AND'd. A group includes its nested groups. |
| Neighbours | In the details panel: **Neighbours** (1 hop) or **2 hops**. |
| Reachability | In the details panel: **Reaches →** shows everything the node leads to, **← Reached from** everything that leads to it, following the connections in their direction, with the number of hops on each node. Attack graphs also follow the links their path search uses without drawing them (a privilege on a host leads to that host). Not offered on attack trees, which fold instead. |
| Overlays | **View** opens a row per overlay the module offers (see below), the response metrics and folding; one overlay at a time. |
| Attack paths | Attack graphs, under **Paths**: pick a source and a target. Precomputed pairs show at once; any other pair is asked of the API. **‹ ›** step through paths; the summary shows the steps and the CVSS sum. |
| Folding | Attack trees: **Fold** depth 1 / 2 / 3, **Expand all**, or **Collapse** / **Expand** in a node's details. Folded nodes show `+N`. |
| Clear | **Clear** resets search, filters, focus, path and overlay. **Esc** closes the details. |
| Export | **Export HTML** downloads the interactive page; **minimal** exports one without the details (see below). |

## Interactive HTML export

One `.html` file holds the picture, its data and the interactive UI. It works
offline (open it from disk), loads nothing from the network, and has the same
search, filters, overlays, folding, precomputed attack paths and keyboard
support as the web UI.

```bash
# CLI: -f html needs the SVG engine
usecvis -i attack_tree.toml -o tree -m 0 -f html --render-engine svg
usecvis -i model.tml -o model -m 1 -f html --render-engine svg --details minimal
```

```python
from usecvislib import AttackGraphs

ag = AttackGraphs("network.tml", "network", format="html", render_engine="svg")
ag.interactive_details = "minimal"  # optional: "full" (default) or "minimal"
ag.build()  # writes network.html
```

```bash
# API: any SVG-engine visualize route
curl -X POST "http://localhost:8003/visualize/attack-graph?format=html&render_engine=svg&details=full" \
     -H "X-API-Key: $KEY" -F "file=@network.tml" -o network.html
```

**Details level.** `full` (default) carries everything from the configuration
behind the picture: descriptions, fields, threat lists, mitigations, CVEs.
That can be more than the picture shows. For sharing outside the team use
`minimal`: labels, kinds, severity and structure only (overlays still work).

**Links.** A page opened as `report.html#node=web01` selects that node;
`#path=internet,web01,db01` highlights a path. Selecting a node updates the
address bar, so the URL can be copied.

`format=html` without the SVG engine is an error (HTTP 400 in the API), as is
`html` for Binary Visualization and Custom diagrams.

## What each module offers

| Module | Filters (besides kind / severity / group) | Overlays and extras |
|--------|-------------------------------------------|---------------------|
| Attack Trees | – | Folding |
| Threat Modeling | STRIDE letter | STRIDE (letter badges, data flows included) |
| Attack Graphs | Zone | Critical nodes (scores), attack paths |
| Privilege Gradient | Role | Inversions |
| Component Diagram | – | – |
| Dependency Graph | – | Cycles |
| Kill Chain | Coverage | Coverage (detected / mitigated / gap) |
| Incident Timeline | Lane | Response metrics (time to detect / contain / resolve) |
| Vuln Dependency Tree | – | Impact (exploited / critical path) |
| MAESTRO | Layer | Cross-layer chains |

## Keyboard

| Key | Action |
|-----|--------|
| `Tab` | Focus the picture (one tab stop) |
| Arrow keys | Move the focus ring to the nearest node in that direction |
| `Home` / `End` | First / last node |
| `Enter` / `Space` | Select the focused node |
| `Esc` | Clear the selection |
| `/` | Focus the search box |

Screen readers hear each focused node's label, kind and severity; nodes carry
accessible names.

## The interactive model (for developers)

Behind every interactive picture is a JSON **interactive model**: every node,
edge and group exactly as drawn (ids match the SVG's `data-node-id`,
`data-from` / `data-to`, `data-group-id`), with each module's details, filter
facets and overlay views.

```python
from usecvislib import KillChain

kc = KillChain("apt.tml", "apt", format="svg", render_engine="svg")
model = kc.interactive_model()                 # paints in memory
model = kc.interactive_model(svg=svg_text)     # or from an SVG you already rendered
model = kc.interactive_model(details="minimal")
```

`POST /interactive/<module>` returns `{"svg": ..., "model": ...}` from one
render. The schema ships with the package:
`usecvislib/models/interactive_model.schema.json`. Shape (abridged):

```json
{
  "version": 1, "module": "killchain", "title": "APT Intrusion",
  "nodes": {"T1566": {"label": "Spearphishing Attachment", "kind": "technique", "severity": "high",
            "group": "Delivery", "facets": {"coverage": "covered"},
            "fields": [{"label": "Detected", "value": "yes"}], "lists": [{"label": "Incidents", "items": ["..."]}]}},
  "edges": [{"id": "T1566>T1204#0", "from": "T1566", "to": "T1204", "kind": "incident"}],
  "groups": {"Delivery": {"label": "Delivery", "kind": "phase", "members": ["T1566"]}},
  "facets": {"kind": ["technique"], "severity": ["high", "medium"], "coverage": ["covered", "gap"]},
  "views": {"coverage": {"detected": ["T1566"], "mitigated": [], "gap": ["T1589"]}}
}
```

Node ids are the sanitized ids the pictures use (characters outside
`A-Z a-z 0-9 _ -` become `_`). `validate()` reports two ids that would become
the same one (`web.01` and `web_01`), which would otherwise be drawn as a
single node.

The interaction code is one framework-free module,
`usecvislib/svgengine/static/usv_interactive.js` (`attach(svg, model)`); the
web UI and the HTML export both use it.

## Security of exported pages

- A Content-Security-Policy allows only the page's own inline script, by its
  SHA-256 hash: no other scripts, network requests, frames or forms. Images
  are data URIs only (how icons are embedded).
- The model is inert JSON (`<script type="application/json">`) with `<`, `>`,
  `&` escaped, so no label can close the block.
- Configuration text is shown as text, never parsed as HTML; only `http(s)`
  values become links (`rel="noopener noreferrer"`).
- The output is deterministic for a given input, options and version.

## Limits

- Only SVG-engine pictures are interactive (see the module list above).
- Folding hides nodes in place; nothing is re-laid out. Shared rails keep
  their length, and small junction dots / crossing marks stay drawn.
- The HTML export knows the attack paths precomputed in the model (up to 25
  source / target pairs); the web UI can ask the API for any other pair.
- A large picture means a large file (a 571-node tree: about 800 KB); it
  stays responsive (search and filters apply in a few milliseconds).
