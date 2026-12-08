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
- [What-if scenarios](#what-if-scenarios)
- [Drift pictures](#drift-pictures)
- [Engagements: several pictures, linked](#engagements-several-pictures-linked)
- [Reports](#reports)
- [What each module offers](#what-each-module-offers)
- [Keyboard](#keyboard)
- [The interactive model (for developers)](#the-interactive-model-for-developers)
- [Security of exported pages](#security-of-exported-pages)
- [Limits](#limits)

## In the web UI

1. Open a module tab and load a configuration.
2. Keep **Engine** at *SVG (modern)*, the default for these modules. The
   **Output Format** only decides what **Download** saves (PNG, PDF or SVG);
   the preview is interactive either way, and opens fitted to the view. The
   **Style** starts at `sv_dark` when your browser prefers a dark colour
   scheme, `sv_default` otherwise.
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
| Attack paths | Attack graphs, under **Paths**: pick a source and a target. Paths are searched in the browser with the library's limits (10 paths of up to 20 nodes), so they follow a what-if scenario. **‹ ›** step through paths; the summary shows the steps and the CVSS sum. |
| What-if | In the details panel: **Mark patched**, **Block**, **Remove influence**, or **Mitigate** on a threat. See [What-if scenarios](#what-if-scenarios). |
| Folding | Attack trees: **Fold** depth 1 / 2 / 3, **Expand all**, or **Collapse** / **Expand** in a node's details. Folded nodes show `+N`. |
| Clear | **Clear** resets search, filters, focus, path and overlay. **Esc** closes the details. |
| Export | **Export HTML** downloads the interactive page; **minimal** exports one without the details (see below); **Report ▾** makes it a [report](#reports). |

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

**Light and dark.** The page follows the viewer's light/dark setting: it
holds the picture in the style you chose and the same picture in the other
colour scheme (`sv_dark` for a light style, `sv_default` for a dark one), and
shows the one that matches. **Dark** / **Light** in the header switches; the
selection and the what-if scenario stay. Engagement pages do the same for
every picture. Without scripts the page shows the picture in your chosen style.

**Links.** A page opened as `report.html#node=web01` selects that node;
`#path=internet,web01,db01` highlights a path; `#whatif=n:vuln_web,e:a>b#0,m:S-1`
sets a [what-if scenario](#what-if-scenarios) (removed nodes, blocked edges,
mitigated threats; ids percent-encoded). Selecting a node or changing the
scenario updates the address bar, so the URL can be copied.

`format=html` without the SVG engine is an error (HTTP 400 in the API), as is
`html` for Binary Visualization and Custom diagrams.

## What-if scenarios

Take elements out of the picture and see what changes, in the web UI and in
an exported page; everything is computed in the browser.

| Module | In the details panel | The scenario bar shows |
|--------|----------------------|------------------------|
| Attack Graphs | **Mark patched** on a vulnerability or an exploit (an exploit goes with the vulnerability it needs), **Block** on a connection | Attack paths before → after, targets still reachable and those cut off, nodes reachable from the entry points (attack surfaces) |
| Privilege Gradient | **Remove influence** on an influence | Inversions left, zones reachable from the lowest-trust components, the zones no longer reached |
| Threat Modeling | **Mitigate** on each threat in the **Threats** list | Open threats, per STRIDE letter; the STRIDE overlay and badges drop mitigated threats |

Removed elements are struck through; **Undo** on an element or **Reset** in
the bar takes changes back. Reachability (**Reaches →**, **← Reached
from**) and the Paths picker follow the scenario. In an exported page the
address bar carries it (`#whatif=`), so a scenario can be shared as a link.

The searches match the library's: the same links (attack graphs include the
privilege → host links the path search follows but the picture does not
draw) and the same limits as `AttackGraphs.find_attack_paths` (10 paths of
up to 20 nodes per pair), tested against the library on the bundled
templates.

## Drift pictures

**Tools > File Compare** compares two versions of a configuration. For an
attack graph or a privilege gradient it also draws the **drift picture**:
the merged graph with what was added, removed and modified marked, as an
interactive view with a **change** filter, an *only changes and their
neighbours* option and **Export HTML**.

```bash
# API: the drift picture with its interactive model
curl -X POST "http://localhost:8003/interactive/drift" -H "X-API-Key: $KEY" \
     -F "old_file=@week1.tml" -F "new_file=@week2.tml"
# ... or as an interactive page
curl -X POST "http://localhost:8003/diff/render?format=html&render_engine=svg" -H "X-API-Key: $KEY" \
     -F "old_file=@week1.tml" -F "new_file=@week2.tml" -o drift.html
```

The model's `views.drift` lists the added, removed and modified elements
(and, for privilege gradients, new, fixed and changed inversions).

## Engagements: several pictures, linked

An **engagement manifest** lists the pictures of one assessment. Built
together, the pictures link what they share: CVE, CWE, MITRE ATT&CK and
ATLAS identifiers found in an element's text, and elements with the same
name.

```toml
[engagement]
name = "Log4Shell response: payments-svc"
description = "Exposure, attack paths and intrusion timeline"
ignore_labels = ["Internet"]      # optional: names not to link; link_labels = false links by ids only

[[pictures]]
id = "dependencies"               # letters, digits, _ and -
module = "vuln_tree"              # attack_tree, threat_model, attack_graph, privilege_gradient,
                                  # component_diagram, dependency_graph, kill_chain,
                                  # incident_timeline, vuln_tree, maestro
config = "dependencies.tml"       # relative to the manifest, inside its folder
title = "How log4j-core gets in"  # optional
options = { mode = "critical_path" }  # optional, those the module takes: mode, view, group_by, collapse, max_nodes, keep, keep_ids

[[pictures]]
id = "attack_paths"
module = "attack_graph"
config = "attack_graph.tml"
```

The bundled example is `templates/engagements/log4shell_response` (a
dependency tree, an attack graph and a kill chain sharing CVE-2021-44228,
CWE-502, T1190, T1078 and payments-svc).

```python
from usecvislib.engagement import Engagement

engagement = Engagement("templates/engagements/log4shell_response/engagement.toml")
engagement.validate()          # [] or the problems, per picture
built = engagement.build()     # {"name", "pictures": [{"id", "title", "svg", "model"}], "links": [...]}
```

```bash
# API: the manifest and the config files it names (by file name)
curl -X POST "http://localhost:8003/interactive/engagement" -H "X-API-Key: $KEY" \
     -F "manifest=@engagement.toml" -F "files=@dependencies.tml" \
     -F "files=@attack_graph.tml" -F "files=@kill_chain.tml"
```

In the web UI, **Tools > Engagement**: choose the manifest and its config
files together. Each picture gets a tab; an element's details list **Also
in: <picture> · <element>**, and a click opens that picture on it.
**Export HTML** saves the whole engagement as one offline page with the same
tabs and links.

```bash
# One offline page for the engagement (a tab per picture, Also-in links)
usecvis -i templates/engagements/log4shell_response/engagement.toml -o log4shell --engagement
curl -X POST "http://localhost:8003/interactive/engagement?format=html" -H "X-API-Key: $KEY" \
     -F "manifest=@engagement.toml" -F "files=@dependencies.tml" \
     -F "files=@attack_graph.tml" -F "files=@kill_chain.tml" -o log4shell.html
```

```python
html = Engagement("engagement.toml").build_html()  # details="minimal" for sharing
```

The page shows one picture at a time; `#picture=attack_paths&node=log4shell`
opens a picture on an element.

With `details=minimal` only labels and ids are compared (fields such as a
CVE column are left out of minimal models).

**Links by name.** Within one assessment, an element named the same in two
pictures is usually one thing: the threat model's "Web Server" is the
attack graph's. Where a name is reused for different things, list it in
`ignore_labels` (any case), or set `link_labels = false` to link by
identifiers only. In **Also in**, a link by name alone is marked
"(same name)"; a link by CVE, CWE or ATT&CK id is not.

## Reports

A report is the interactive page with the picture's **findings** and your
branding: a title, a logo, a classification banner (top and bottom) and a
footer. Each findings row names an element; clicking it (or Enter) selects
it in the picture. The findings are plain HTML, so the report prints.

| Module | Findings |
|--------|----------|
| Attack Trees | Steps by CVSS |
| Threat Modeling | STRIDE threats (category, element, threat, CVSS) |
| Attack Graphs | Attack paths, critical nodes, vulnerabilities (CVE, host, CVSS) |
| Privilege Gradient | Privilege inversions (from, to, influence, severity, trust gap) |
| Dependency Graph | Dependency cycles |
| Kill Chain | Coverage gaps (techniques neither detected nor mitigated) |
| Incident Timeline | Response metrics, events |
| Vuln Dependency Tree | Vulnerabilities and remediation, critical path |
| Matrix | Cells in the worst state (column, row, detail) |
| Section Map | Regions in the top entropy band |
| Control Flow | Sink calls with their paths from the entry, input calls, loops, unreachable blocks, indirect jumps; call graph: functions by complexity, functions reaching an input and a sink |
| MAESTRO | Threats by element, cross-layer chains |

**Redaction** leaves out the field and list labels you name (any case;
`description` removes descriptions) from the details, the findings and the
embedded model. It does not change the drawn picture: keep values you must
not share out of labels.

```bash
usecvis -i network.tml -o review -m 3 -f html --render-engine svg --html-report \
        --report-title "Perimeter review" --classification "CONFIDENTIAL" \
        --report-footer "ACME · Q4" --report-logo logo.png --redact "IP,Owner"
```

```python
from usecvislib import AttackGraphs
from usecvislib.svgengine.report import ReportOptions

ag = AttackGraphs("network.tml", "review", format="html", render_engine="svg")
ag.report_options = ReportOptions(title="Perimeter review", classification="CONFIDENTIAL",
                                  footer="ACME · Q4", logo="logo.png", redact=["IP", "Owner"])
ag.build()  # writes review.html
```

```bash
# API: report options on any SVG-engine visualize route with format=html
curl -X POST "http://localhost:8003/visualize/attack-graph?format=html&render_engine=svg&report=true&report_title=Perimeter%20review&classification=CONFIDENTIAL&redact=IP,Owner" \
     -H "X-API-Key: $KEY" -F "file=@network.tml" -F "logo=@logo.png" -o review.html
```

The logo is PNG, JPEG, GIF, SVG or WebP, at most 512 KB, embedded as a data
URI. `findings=false` (`ReportOptions(findings=False)`) leaves the tables
out. In the web UI: **Report ▾** next to **Export HTML**.

## What each module offers

| Module | Filters (besides kind / severity / group) | Overlays and extras |
|--------|-------------------------------------------|---------------------|
| Attack Trees | – | Folding |
| Threat Modeling | STRIDE letter | STRIDE (letter badges, data flows included), what-if (mitigate threats) |
| Attack Graphs | Zone | Critical nodes (scores), attack paths, reachability, what-if (patch, block) |
| Privilege Gradient | Role | Inversions, reachability, what-if (remove influence) |
| Component Diagram | – | – |
| Dependency Graph | – | Cycles |
| Kill Chain | Coverage | Coverage (detected / mitigated / gap) |
| Incident Timeline | Lane | Response metrics (time to detect / contain / resolve) |
| Vuln Dependency Tree | – | Impact (exploited / critical path) |
| Matrix | State, column | States |
| Section Map | Band | Entropy bands |
| Control Flow | Loop, calls (sink / input), sink category; call graph: role, library | Loops, sinks, inputs, unreachable (function view); complexity, exposure (call graph); paths (control-flow reachability, not data flow); what-if (remove block or function, block edge) |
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

Views used by reachability and what-if (ids only, kept in minimal models):
`implied` (attack graphs: links followed but not drawn, `[from, to]`),
`requires` (attack graphs: exploit -> the vulnerability it needs),
`entries` (attack graphs: attack surfaces; privilege gradients: the
lowest-trust components), `threats` (threat models: `{id, category, ref,
cvss}` per threat, in the order of each element's Threats list), `drift`
(drift pictures).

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
- Reports: the title, banner, footer and findings are escaped HTML; the
  logo is an image data URI (allowed by `img-src data:`), checked for type
  and size.
- The output is deterministic for a given input, options and version.

## Limits

- Only SVG-engine pictures are interactive (see the module list above).
- Folding hides nodes in place; nothing is re-laid out. Shared rails keep
  their length, and small junction dots / crossing marks stay drawn.
- The HTML export offers the source / target pairs precomputed in the model
  (up to 25); the web UI can search any pair.
- What-if covers attack graphs, privilege gradients and threat models.
  Removing an element is a model of the change, not a re-analysis: an
  attack graph's critical-node scores, for one, are not recomputed.
- Engagement uploads name configs by file name (no folders); a manifest has
  at most 25 pictures. An engagement page has no report options.
- Report redaction does not change the drawn picture.
- A large picture means a large file (a 571-node tree: about 800 KB); it
  stays responsive (search and filters apply in a few milliseconds).
