# USecVisLib Python API Guide

Complete Python API reference for the Universal Security Visualization Library.

---

## Table of Contents

1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [Module Reference](#module-reference)
   - [AttackTrees](#attacktrees)
   - [AttackGraphs](#attackgraphs)
     - [NetworkX Advanced Analysis](#networkx-advanced-analysis)
   - [ThreatModeling](#threatmodeling)
   - [BinVis](#binvis)
     - [Configuration System](#configuration-system)
   - [CustomDiagrams](#customdiagrams)
   - [MermaidDiagrams](#mermaiddiagrams)
   - [CloudDiagrams](#clouddiagrams)
   - [ComponentDiagram](#componentdiagram)
   - [DependencyGraph](#dependencygraph)
   - [PrivilegeGradient](#privilegegradient)
   - [KillChain](#killchain)
   - [IncidentTimeline](#incidenttimeline)
   - [MatrixChart](#matrixchart)
   - [SectionMap](#sectionmap)
   - [ControlFlowGraph](#controlflowgraph)
   - [CVSS Module](#cvss-module)
   - [Settings Module](#settings-module)
   - [Templates](#templates)
4. [Fluent Interface](#fluent-interface)
5. [Builder Pattern](#builder-pattern)
6. [Result Classes](#result-classes)
7. [Batch Processing](#batch-processing)
8. [Export Functionality](#export-functionality)
9. [Async Support](#async-support)
10. [Diff and Comparison](#diff-and-comparison)
11. [Engagements and Reports](#engagements-and-reports)
12. [Constants and Enums](#constants-and-enums)
13. [Utility Functions](#utility-functions)
14. [Error Handling](#error-handling)
15. [Advanced Usage](#advanced-usage)
16. [Integration Examples](#integration-examples)

---

## Installation

```bash
# Install from source
pip install -e .

# Or install dependencies directly
pip install -r requirements.txt
```

### Verify Installation

```python
import usecvislib
print(usecvislib.__version__)  # 0.7.2
```

---

## Quick Start

### Classic API

```python
from usecvislib import (
    AttackTrees, AttackGraphs, ThreatModeling, BinVis,
    CustomDiagrams, MermaidDiagrams, CloudDiagrams
)

# Attack Tree
at = AttackTrees("attack.toml", "output", format="png", styleid="at_neon")
at.BuildAttackTree()

# Attack Graph
ag = AttackGraphs("network.toml", "graph", format="png", styleid="ag_security")
ag.BuildAttackGraph()
paths = ag.find_attack_paths("attacker", "database")

# Threat Model
tm = ThreatModeling("threat.toml", "diagram", format="png")
tm.BuildThreatModel()
threats = tm.analyze_stride()

# Binary Visualization
bv = BinVis("binary.exe", "analysis", format="png")
bv.BuildBinVis("all")
stats = bv.get_file_stats()

# Mermaid Diagrams
md = MermaidDiagrams()
md.load("flowchart.toml")
result = md.render("output", format="png", theme="default")

# Cloud Diagrams
cloud = CloudDiagrams()
cloud.load("architecture.toml")
result = cloud.render("output", format="png")
```

### Modern Fluent API

```python
from usecvislib import AttackTrees, AttackGraphs

# Method chaining
at = AttackTrees("attack.toml", "output").load().render().draw()

# Or use build() shorthand
ag = AttackGraphs("network.toml", "graph").build()

# Context manager
with AttackGraphs("network.toml", "graph") as ag:
    ag.build()
    stats = ag.get_stats()
```

### Builder Pattern

```python
from usecvislib import AttackTreeBuilder

# Programmatic tree creation
tree = (
    AttackTreeBuilder("Web Attack", "Compromise Server")
    .add_node("Compromise Server", fillcolor="red")
    .add_node("SQL Injection", fillcolor="orange")
    .add_node("XSS Attack", fillcolor="orange")
    .add_edge("Compromise Server", "SQL Injection", label="OR")
    .add_edge("Compromise Server", "XSS Attack", label="OR")
    .to_attack_tree("output")
    .build()
)
```

### Batch Processing

```python
from usecvislib import BatchProcessor

processor = BatchProcessor("attack_graph", "./output", format="png")
result = processor.process_directory("./configs")
print(f"Success: {result.success_count}/{result.total}")
```

### Async Support

```python
import asyncio
from usecvislib import AttackGraphs, async_wrap

async def main():
    ag = AttackGraphs("network.toml", "output")
    async_ag = async_wrap(ag)
    await async_ag.build()
    stats = await async_ag.get_stats()
    return stats

stats = asyncio.run(main())
```

### Interactive Model and HTML Export

SVG-engine pictures (`render_engine="svg"`) have an interactive model: every
drawn node, edge and group with its details, filter facets and overlay views.
`format="html"` writes the interactive page (one offline file).

```python
from usecvislib import ThreatModeling

tm = ThreatModeling("model.tml", "model", format="svg", render_engine="svg")
model = tm.interactive_model()                     # dict; paints in memory
minimal = tm.interactive_model(details="minimal")  # labels, kinds, severity, structure

page = ThreatModeling("model.tml", "model", format="html", render_engine="svg")
page.interactive_details = "full"  # or "minimal"
page.build()                       # writes model.html
```

Schema: `usecvislib/models/interactive_model.schema.json`. See the
[Interactive Guide](INTERACTIVE_GUIDE.md). For several linked pictures in one
page, and for report pages, see [Engagements and Reports](#engagements-and-reports).

---

## Module Reference

### AttackTrees

Create hierarchical attack tree visualizations with AND/OR gates.

#### Import

```python
from usecvislib import AttackTrees, AttackTreeError
```

#### Constructor

```python
AttackTrees(
    inputfile: str,      # Path to configuration file (TOML/JSON/YAML)
    outputfile: str,     # Output file path (without extension)
    format: str = "png", # Output format: png, pdf, svg, dot
    styleid: str = "at_default"  # Style identifier
)
```

#### Methods

##### `load(inputfile: str = None) -> Dict[str, Any]`

Load attack tree data from configuration file.

```python
at = AttackTrees("attack.toml", "output")
data = at.load()
print(data["tree"]["name"])  # "Web Application Attack"
```

##### `Render() -> None`

Build the attack tree graph from loaded data. Must call `load()` first.

```python
at.load()
at.Render()  # Creates internal Graphviz object
```

##### `draw(outputfile: str = None) -> None`

Render the graph to file. Must call `Render()` first.

```python
at.load()
at.Render()
at.draw()  # Saves to output.png
```

##### `BuildAttackTree() -> None`

Main entry point - loads, renders, and draws in one call.

```python
at = AttackTrees("attack.toml", "output")
at.BuildAttackTree()  # Complete workflow
```

##### `get_tree_stats() -> Dict[str, Any]`

Get statistical summary of the attack tree.

```python
at = AttackTrees("attack.toml", "output")
stats = at.get_tree_stats()
print(stats)
# {
#     "name": "Web Application Attack",
#     "root": "Compromise Web App",
#     "total_nodes": 12,
#     "total_edges": 14,
#     "leaf_nodes": 5,
#     "internal_nodes": 7
# }
```

##### `validate() -> List[str]`

Validate the attack tree structure. Returns list of error messages.

```python
at = AttackTrees("attack.toml", "output")
errors = at.validate()
if errors:
    for error in errors:
        print(f"Validation error: {error}")
else:
    print("Attack tree is valid")
```

##### `loadstyle() -> None`

Load style configuration. Called automatically in constructor.

```python
at = AttackTrees("attack.toml", "output", styleid="at_neon")
# Style is loaded automatically
print(at.style)  # Style configuration dict
```

#### Attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `inputfile` | `str` | Input configuration file path |
| `outputfile` | `str` | Output file path |
| `format` | `str` | Output format |
| `styleid` | `str` | Style identifier |
| `inputdata` | `Dict` | Parsed configuration data |
| `style` | `Dict` | Style configuration |
| `dot` | `Digraph` | Graphviz Digraph object |

#### Configuration Format

```toml
[tree]
name = "Attack Tree Name"
root = "Root Node"
params = { rankdir = "TB" }  # TB, LR, BT, RL

[nodes]
"Root Node" = {style="filled", fillcolor="red", fontcolor="white"}
"Child Node" = {style="filled", fillcolor="orange"}

[edges]
"Root Node" = [
    {to = "Child Node", label = "OR"},
    {to = "Another Child", label = "AND"}
]
```

#### Available Styles

```python
# Use any of these style IDs
styles = [
    "at_default", "at_white_black", "at_black_white", "at_corporate",
    "at_neon", "at_pastel", "at_forest", "at_fire", "at_blueprint",
    "at_sunset", "at_hacker", "at_minimal", "at_plain"
]
```

---

### AttackGraphs

Create network attack path visualizations with path finding and critical node analysis.

#### Import

```python
from usecvislib import AttackGraphs, AttackGraphError
```

#### Constructor

```python
AttackGraphs(
    inputfile: str,      # Path to configuration file (TOML/JSON/YAML)
    outputfile: str,     # Output file path (without extension)
    format: str = "png", # Output format: png, pdf, svg, dot
    styleid: str = "ag_default",  # Style identifier
    render_engine: str = "graphviz",  # or "svg"
    group_by: str = None,   # cluster hosts by a host field, or "ip/24" / "ip6/64"
    collapse = None,        # True | "auto" | ["dmz", ...]: draw groups as one summary node
    max_nodes: int = None,  # target for collapse="auto" (default 300)
)
```

`group_by`, `collapse` and `max_nodes` override the same keys in the file's `[graph]` section. See "Grouping and collapse" in the template guide.

```python
ag = AttackGraphs("scan.toml", "overview", group_by="ip/24", collapse="auto", max_nodes=200)
ag.build()
ag.get_stats()["groups"]   # {"10.0.1.0/24": {"hosts": 12, "vulnerabilities": 7, "max_cvss": 9.8}, ...}
```

#### Methods

##### `load(inputfile: str = None) -> Dict[str, Any]`

Load attack graph data from configuration file.

```python
ag = AttackGraphs("network.toml", "graph")
data = ag.load()
print(data["graph"]["name"])  # "Corporate Network"
```

##### `Render() -> None`

Build the attack graph from loaded data.

```python
ag.load()
ag.Render()
```

##### `draw(outputfile: str = None) -> None`

Render the graph to file.

```python
ag.load()
ag.Render()
ag.draw()
```

##### `BuildAttackGraph() -> None`

Main entry point - complete workflow.

```python
ag = AttackGraphs("network.toml", "graph", styleid="ag_security")
ag.BuildAttackGraph()
```

##### `find_attack_paths(source: str, target: str, max_paths: int = 10, max_depth: int = 20) -> List[List[str]]`

Find all attack paths from source to target using DFS.

```python
ag = AttackGraphs("network.toml", "graph")
ag.load()

# Find paths from attacker to database admin privilege
paths = ag.find_attack_paths("attacker", "priv_db_admin")

for i, path in enumerate(paths, 1):
    print(f"Path {i}: {' -> '.join(path)}")
# Path 1: attacker -> exploit_rce -> priv_web_shell -> exploit_sqli -> priv_db_admin
```

##### `shortest_path(source: str, target: str) -> List[str]`

Find shortest attack path using BFS.

```python
ag = AttackGraphs("network.toml", "graph")
ag.load()

shortest = ag.shortest_path("attacker", "priv_db_admin")
print(f"Shortest path: {' -> '.join(shortest)}")
print(f"Length: {len(shortest)}")
```

##### `analyze_critical_nodes(top_n: int = 10) -> List[Dict[str, Any]]`

Identify critical nodes based on connectivity (degree centrality).

```python
ag = AttackGraphs("network.toml", "graph")
ag.load()

critical = ag.analyze_critical_nodes(top_n=5)

for node in critical:
    print(f"{node['label']} ({node['type']})")
    print(f"  In-degree: {node['in_degree']}")
    print(f"  Out-degree: {node['out_degree']}")
    print(f"  Criticality: {node['criticality_score']}")
```

**Returns:**

```python
[
    {
        "id": "webserver",
        "label": "Web Server",
        "type": "host",
        "in_degree": 2,
        "out_degree": 3,
        "total_degree": 5,
        "criticality_score": 5
    },
    # ...
]
```

##### `get_graph_stats() -> Dict[str, Any]`

Get statistical summary of the attack graph.

```python
ag = AttackGraphs("network.toml", "graph")
stats = ag.get_graph_stats()
print(stats)
# {
#     "name": "Corporate Network",
#     "total_hosts": 4,
#     "total_vulnerabilities": 3,
#     "total_privileges": 5,
#     "total_services": 3,
#     "total_exploits": 5,
#     "network_edges": 3,
#     "exploit_edges": 10,
#     "total_nodes": 15,
#     "total_edges": 13,
#     "average_cvss": 8.43,
#     "critical_vulnerabilities": 1
# }
```

##### `validate() -> List[str]`

Validate the attack graph structure.

```python
ag = AttackGraphs("network.toml", "graph")
errors = ag.validate()
if errors:
    for error in errors:
        print(f"Error: {error}")
```

---

#### NetworkX Advanced Analysis

These methods leverage NetworkX for advanced graph analysis. They provide deeper insights into attack graph structure and security implications.

##### `betweenness_centrality(top_n: int = 10) -> List[Dict[str, Any]]`

Calculate betweenness centrality - nodes that appear on many shortest paths.

```python
ag = AttackGraphs("network.toml", "graph")
ag.load()

centrality = ag.betweenness_centrality(top_n=5)
for node in centrality:
    print(f"{node['label']}: {node['betweenness_centrality']:.4f}")
```

##### `closeness_centrality(top_n: int = 10) -> List[Dict[str, Any]]`

Calculate closeness centrality - nodes closest to all other nodes.

```python
closeness = ag.closeness_centrality(top_n=5)
for node in closeness:
    print(f"{node['label']}: {node['closeness_centrality']:.4f}")
```

##### `pagerank(top_n: int = 10, alpha: float = 0.85) -> List[Dict[str, Any]]`

Calculate PageRank centrality - node importance based on incoming connections.

```python
pr = ag.pagerank(top_n=5)
for node in pr:
    print(f"{node['label']}: {node['pagerank']:.4f}")
```

##### `k_shortest_paths(source: str, target: str, k: int = 5) -> List[List[str]]`

Find the k shortest paths between two nodes.

```python
paths = ag.k_shortest_paths("attacker", "priv_db_admin", k=3)
for i, path in enumerate(paths, 1):
    print(f"Path {i} (length {len(path)}): {' -> '.join(path)}")
```

##### `all_paths_between(source: str, target: str, cutoff: int = 10) -> Iterator[List[str]]`

Generator that yields all simple paths between two nodes (up to cutoff length).

```python
for path in ag.all_paths_between("attacker", "database", cutoff=8):
    print(f"Path: {' -> '.join(path)}")
```

##### `find_cycles() -> List[List[str]]`

Find all cycles in the attack graph.

```python
cycles = ag.find_cycles()
print(f"Found {len(cycles)} cycles")
for cycle in cycles:
    print(f"  Cycle: {' -> '.join(cycle)}")
```

##### `strongly_connected_components() -> List[Set[str]]`

Find strongly connected components (SCCs).

```python
sccs = ag.strongly_connected_components()
print(f"Found {len(sccs)} strongly connected components")
for i, scc in enumerate(sccs, 1):
    print(f"  SCC {i}: {scc}")
```

##### `graph_density() -> float`

Calculate the density of the graph (0 to 1).

```python
density = ag.graph_density()
print(f"Graph density: {density:.4f}")
```

##### `diameter() -> int`

Calculate the diameter (longest shortest path) of the graph.

```python
d = ag.diameter()
print(f"Graph diameter: {d}")
```

##### `find_chokepoints(top_n: int = 10) -> List[Dict[str, Any]]`

Find network chokepoints - critical nodes that many attack paths traverse.

```python
chokepoints = ag.find_chokepoints(top_n=5)
for cp in chokepoints:
    print(f"{cp['label']} ({cp['type']})")
    print(f"  Betweenness score: {cp['betweenness_score']:.4f}")
    print(f"  Is critical: {cp['is_critical']}")
```

**Returns:**

```python
[
    {
        "id": "webserver",
        "label": "Web Server",
        "type": "host",
        "betweenness_score": 0.4523,
        "in_degree": 2,
        "out_degree": 3,
        "is_critical": True
    },
    # ...
]
```

##### `find_attack_surfaces() -> List[Dict[str, Any]]`

Find attack entry points sorted by reachability.

```python
surfaces = ag.find_attack_surfaces()
for ep in surfaces:
    print(f"{ep['label']}: {ep['reachable_nodes']} nodes reachable")
```

**Returns:**

```python
[
    {
        "id": "attacker",
        "label": "External Attacker",
        "type": "host",
        "out_degree": 3,
        "reachable_nodes": 12
    },
    # ...
]
```

##### `vulnerability_impact_score(vuln_id: str) -> Dict[str, Any]`

Calculate the network-wide impact of a specific vulnerability.

```python
impact = ag.vulnerability_impact_score("vuln_rce")
print(f"Impact score: {impact['impact_score']:.2f}")
print(f"Reachable nodes: {impact['reachable_nodes']}")
print(f"Affected hosts: {impact['affected_hosts']}")
```

**Returns:**

```python
{
    "vulnerability_id": "vuln_rce",
    "cvss_score": 9.8,
    "impact_score": 8.75,
    "reachable_nodes": 8,
    "affected_hosts": 3,
    "paths_through": 5
}
```

##### `get_graph_metrics() -> Dict[str, Any]`

Get comprehensive graph metrics in one call.

```python
metrics = ag.get_graph_metrics()
print(f"Density: {metrics['density']:.4f}")
print(f"Diameter: {metrics['diameter']}")
print(f"Number of cycles: {metrics['num_cycles']}")
print(f"SCCs: {metrics['num_strongly_connected_components']}")
print(f"Is DAG: {metrics['is_dag']}")
print(f"Avg clustering: {metrics['average_clustering']:.4f}")
```

**Returns:**

```python
{
    "density": 0.1234,
    "diameter": 5,
    "num_cycles": 0,
    "num_strongly_connected_components": 1,
    "is_dag": True,
    "average_clustering": 0.0
}
```

---

#### Configuration Format

```toml
[graph]
name = "Network Attack Graph"
description = "Description of the network"

[[hosts]]
id = "attacker"
label = "External Attacker"
zone = "external"

[[hosts]]
id = "webserver"
label = "Web Server"
ip = "10.0.1.10"
zone = "dmz"
os = "Linux"

[[vulnerabilities]]
id = "vuln_rce"
label = "Remote Code Execution"
cvss = 9.8
affected_host = "webserver"

[[privileges]]
id = "priv_shell"
label = "Shell Access"
host = "webserver"
level = "user"

[[services]]
id = "svc_http"
label = "HTTP"
host = "webserver"
port = 80

[[exploits]]
id = "exploit_rce"
label = "Exploit RCE"
vulnerability = "vuln_rce"
precondition = "attacker"
postcondition = "priv_shell"

[[network_edges]]
from = "attacker"
to = "webserver"
label = "Internet Access"
```

#### Node Types

| Type | Prefix | Description |
|------|--------|-------------|
| Host | H | Network machines/servers |
| Vulnerability | V | CVEs or weaknesses |
| Privilege | P | Access levels (user, root, admin) |
| Service | S | Running services/ports |

---

### ThreatModeling

Create Data Flow Diagrams with STRIDE threat analysis.

#### Import

```python
from usecvislib import ThreatModeling
```

#### Constructor

```python
ThreatModeling(
    inputfile: str,           # Path to configuration file
    outputfile: str,          # Output file path
    format: str = "png",      # Output format
    styleid: str = "tm_default",  # Style identifier
    engine: str = "usecvislib"    # Engine: "usecvislib" or "pytm"
)
```

#### Methods

##### `load(inputfile: str = None) -> Dict[str, Any]`

Load threat model data from configuration file.

```python
tm = ThreatModeling("threat.toml", "diagram")
data = tm.load()
print(data["model"]["name"])
```

##### `Render() -> None`

Build the threat model graph from loaded data.

```python
tm.load()
tm.Render()
```

##### `draw(outputfile: str = None) -> None`

Render the graph to file.

```python
tm.load()
tm.Render()
tm.draw()
```

##### `BuildThreatModel() -> None`

Main entry point - complete workflow.

```python
tm = ThreatModeling("threat.toml", "diagram")
tm.BuildThreatModel()
```

##### `analyze_stride() -> Dict[str, List[Dict[str, str]]]`

Perform STRIDE threat analysis based on element properties.

```python
tm = ThreatModeling("threat.toml", "diagram")
tm.load()

threats = tm.analyze_stride()

for category, threat_list in threats.items():
    print(f"\n{category}:")
    for threat in threat_list[:3]:  # Top 3 per category
        print(f"  - {threat['element']}: {threat['threat']}")
        print(f"    Mitigation: {threat['mitigation']}")
```

**Returns:**

```python
{
    "Spoofing": [
        {
            "element": "Customer",
            "threat": "An attacker could impersonate Customer",
            "mitigation": "Implement strong authentication"
        }
    ],
    "Tampering": [...],
    "Repudiation": [...],
    "Information Disclosure": [...],
    "Denial of Service": [...],
    "Elevation of Privilege": [...]
}
```

##### `generate_stride_report(output: str = None) -> str`

Generate a STRIDE threat analysis report in Markdown format.

```python
tm = ThreatModeling("threat.toml", "diagram")
tm.load()

# Save to file
tm.generate_stride_report("stride_report.md")

# Or get as string
report = tm.generate_stride_report()
print(report)
```

##### `get_model_stats() -> Dict[str, Any]`

Get statistical summary of the threat model.

```python
tm = ThreatModeling("threat.toml", "diagram")
stats = tm.get_model_stats()
print(stats)
# {
#     "total_processes": 5,
#     "total_datastores": 3,
#     "total_externals": 2,
#     "total_dataflows": 8,
#     "total_boundaries": 2,
#     "flows_crossing_boundaries": 3,
#     "total_elements": 10
# }
```

##### `get_pytm_threats() -> List[Dict[str, Any]]`

Get threats from PyTM engine (only when using `engine="pytm"`).

```python
tm = ThreatModeling("threat.toml", "diagram", engine="pytm")
tm.BuildThreatModel()
pytm_threats = tm.get_pytm_threats()
```

##### `is_pytm_available() -> bool` (static)

Check if PyTM is installed.

```python
if ThreatModeling.is_pytm_available():
    tm = ThreatModeling("threat.toml", "diagram", engine="pytm")
else:
    tm = ThreatModeling("threat.toml", "diagram", engine="usecvislib")
```

##### `get_available_engines() -> List[str]` (static)

Get list of available engines.

```python
engines = ThreatModeling.get_available_engines()
print(engines)  # ["usecvislib", "pytm"]
```

#### Configuration Format

```toml
[model]
name = "System Name"
description = "System description"

[externals.user]
label = "User"
isAdmin = false
isTrusted = false

[externals.admin]
label = "Administrator"
isAdmin = true
isTrusted = true

[processes.webserver]
label = "Web Server"
authenticatesSource = true
sanitizesInput = true
checksInputBounds = true
hasAccessControl = true
isHardened = true

[datastores.database]
label = "Database"
isSQL = true
isEncrypted = true
storesPII = true
storesCredentials = true
hasBackup = true
isAuditLogged = true

[dataflows.user_to_web]
from = "user"
to = "webserver"
label = "HTTPS Request"
protocol = "HTTPS"
isEncrypted = true
authenticatesDestination = true

[boundaries.dmz]
label = "DMZ"
elements = ["webserver"]
trustLevel = 50
```

#### Element Properties

**Processes:**

| Property | Type | STRIDE Impact |
|----------|------|---------------|
| `authenticatesSource` | bool | Spoofing |
| `sanitizesInput` | bool | Tampering |
| `checksInputBounds` | bool | Tampering, DoS |
| `hasAccessControl` | bool | Elevation of Privilege |
| `isHardened` | bool | DoS |
| `implementsCSRFToken` | bool | Tampering |
| `handlesResourceConsumption` | bool | DoS |

**Data Stores:**

| Property | Type | STRIDE Impact |
|----------|------|---------------|
| `isEncrypted` | bool | Information Disclosure |
| `isSQL` | bool | Tampering |
| `storesPII` | bool | Information Disclosure |
| `storesCredentials` | bool | Information Disclosure |
| `hasAccessControl` | bool | Tampering |
| `hasBackup` | bool | DoS |
| `isAuditLogged` | bool | Repudiation |

**Data Flows:**

| Property | Type | STRIDE Impact |
|----------|------|---------------|
| `isEncrypted` | bool | Tampering, Info Disclosure |
| `authenticatesSource` | bool | Spoofing |
| `authenticatesDestination` | bool | Spoofing |
| `isPII` | bool | Information Disclosure |
| `isCredentials` | bool | Information Disclosure |
| `checksDestinationRevocation` | bool | Spoofing |

---

### BinVis

Visualize binary file patterns, entropy, and structure.

#### Import

```python
from usecvislib import BinVis
```

#### Constructor

```python
BinVis(
    inputfile: str,      # Path to binary file
    outputfile: str,     # Output file path (without extension)
    format: str = "png", # Output format: png, pdf, svg
    styleid: str = "bv_default"  # Style identifier
)
```

#### Methods

##### `load() -> bytes`

Load binary data from input file.

```python
bv = BinVis("binary.exe", "analysis")
data = bv.load()
print(f"Loaded {len(data)} bytes")
```

##### `calculate_entropy(data: bytes, base: int = 2) -> float`

Calculate Shannon entropy of binary data.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()

entropy = bv.calculate_entropy(bv.data)
print(f"Entropy: {entropy:.4f} bits")
# 0.0 = completely uniform (e.g., all zeros)
# 8.0 = maximum randomness (encrypted/compressed)
```

##### `sliding_entropy(window_size: int = 256, step: int = 64) -> Tuple[ndarray, ndarray]`

Calculate entropy using a sliding window across the file.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()

positions, entropies = bv.sliding_entropy(window_size=512, step=128)

# Find sections with high entropy (possibly encrypted)
high_entropy_sections = positions[entropies > 7.5]
```

##### `byte_distribution() -> ndarray`

Calculate byte frequency distribution (256 values).

```python
bv = BinVis("binary.exe", "analysis")
bv.load()

dist = bv.byte_distribution()
print(f"Null byte frequency: {dist[0]:.4f}")
print(f"Most common printable: {dist[32:127].argmax() + 32}")
```

##### `visualize_entropy(window_size: int = 256, step: int = 64, output: str = None) -> None`

Create entropy visualization with sliding window.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()
bv.visualize_entropy(window_size=512)
# Creates: analysis_entropy.png
```

##### `visualize_distribution(output: str = None) -> None`

Create byte frequency distribution visualization.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()
bv.visualize_distribution()
# Creates: analysis_distribution.png
```

##### `visualize_windrose(output: str = None) -> None`

Create a wind rose: a polar histogram of byte values (log scale), one direction per byte value.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()
bv.visualize_windrose()
# Creates: analysis_windrose.png
```

##### `visualize_heatmap(block_size: int = 256, output: str = None) -> None`

Create a 2D heatmap visualization of the binary file.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()
bv.visualize_heatmap(block_size=512)
# Creates: analysis_heatmap.png
```

##### `visualize_digraph(output: str = None) -> None`

Create a byte-pair (digraph) plot: a 256x256 image of how often byte B follows byte A, log scale, with guides at the printable ASCII range. `byte_pair_counts()` returns the underlying counts as a NumPy array.

```python
bv = BinVis("binary.exe", "analysis")
bv.load()
bv.visualize_digraph()
# Creates: analysis_digraph.png
```

Chart titles include the input file's name. Pass `display_name="..."` to `BinVis()` to show another name, or `display_name=""` for titles without one.

##### `visualize_all(output_prefix: str = None) -> List[str]`

Generate all visualization types.

```python
bv = BinVis("binary.exe", "analysis")
outputs = bv.visualize_all()
print(outputs)
# ['analysis_entropy.png', 'analysis_distribution.png',
#  'analysis_windrose.png', 'analysis_heatmap.png', 'analysis_digraph.png']
```

##### `BuildBinVis(visualization: str = "all") -> None`

Main entry point for binary visualization.

```python
bv = BinVis("binary.exe", "analysis")

# All visualizations
bv.BuildBinVis("all")

# Specific visualization
bv.BuildBinVis("entropy")
bv.BuildBinVis("distribution")
bv.BuildBinVis("windrose")
bv.BuildBinVis("heatmap")
bv.BuildBinVis("digraph")
```

##### `get_file_stats() -> Dict[str, Any]`

Get statistical summary of the binary file.

```python
bv = BinVis("binary.exe", "analysis")
stats = bv.get_file_stats()
print(stats)
# {
#     "file_size": 1234567,
#     "entropy": 7.4523,
#     "unique_bytes": 256,
#     "most_common": [(0, 12345), (255, 9876), ...],
#     "null_percentage": 2.34,
#     "printable_percentage": 45.67,
#     "high_byte_percentage": 28.90
# }
```

#### Interpreting Results

| Entropy Range | Typical Content | Interpretation |
|---------------|-----------------|----------------|
| 0.0 - 1.0 | Sparse data | Repeated patterns, padding |
| 1.0 - 4.0 | Text, code | Source code, ASCII text |
| 4.0 - 6.0 | Mixed content | Compiled code, structured data |
| 6.0 - 7.5 | Complex data | Compressed data |
| 7.5 - 8.0 | Random data | Encrypted or highly compressed |

#### Configuration System

BinVis supports user-configurable visualization parameters via TOML configuration files.

##### Loading Configuration

```python
# Load with configuration file
bv = BinVis("binary.exe", "analysis", configfile="binvis_config.toml")

# Or load configuration after initialization
bv = BinVis("binary.exe", "analysis")
bv.loadconfig("binvis_config.toml")
```

##### Configuration Parameters

```toml
# binvis_config.toml

[entropy]
window_size = 256       # Sliding window size
step = 64               # Step between windows
dpi = 150               # Output DPI
show_thresholds = true  # Show threshold lines
fill_alpha = 0.3        # Fill transparency
show_grid = true        # Show grid
grid_alpha = 0.3        # Grid transparency

[[entropy.thresholds]]
value = 7.0
label = "Encrypted"
color = "red"

[[entropy.thresholds]]
value = 6.0
label = "Compressed"
color = "orange"

[distribution]
bar_width = 0.8         # Bar width
bar_alpha = 0.8         # Bar transparency
dpi = 150               # Output DPI
show_regions = true     # Show byte regions

[[distribution.regions]]
start = 0
end = 31
label = "Control"
color = "lightblue"

[[distribution.regions]]
start = 32
end = 126
label = "Printable"
color = "lightgreen"

[windrose]
bar_alpha = 0.8         # Bar transparency
dpi = 150               # Output DPI
rticks = [25, 50, 75, 100]  # Radial tick marks
rlabel_position = 45    # Label position (degrees)

[heatmap]
block_size = 256        # Bytes per block
dpi = 150               # Output DPI
interpolation = "nearest"  # Image interpolation
aspect = "auto"         # Aspect ratio
show_colorbar = true    # Show color bar
colorbar_label = "Byte Value"  # Colorbar label
```

##### Method Parameter Override

```python
# Config values can be overridden by method parameters
bv = BinVis("binary.exe", "analysis", configfile="config.toml")
bv.visualize_entropy(window_size=512)  # Overrides config value
```

---

### CustomDiagrams

Create flexible, schema-driven diagrams with custom node and edge types.

#### Import

```python
from usecvislib import CustomDiagrams
```

#### Constructor

```python
CustomDiagrams()
```

Unlike other modules, CustomDiagrams doesn't take constructor arguments. Configuration is loaded separately.

#### Methods

##### `load(filepath: str) -> Dict[str, Any]`

Load diagram configuration from file (TOML/JSON/YAML).

```python
cd = CustomDiagrams()
data = cd.load("diagram.toml")
print(data["diagram"]["title"])  # "My Diagram"
```

##### `load_template(template_name: str) -> Dict[str, Any]`

Load a built-in template.

```python
cd = CustomDiagrams()

# Load by name (searches in templates/custom-diagrams/)
cd.load_template("flowchart")

# Load by category/name
cd.load_template("software/architecture")
cd.load_template("network/topology")
```

##### `load_from_content(content: str, format: str = "toml") -> Dict[str, Any]`

Load configuration from string content.

```python
toml_content = """
[diagram]
title = "My Diagram"
layout = "hierarchical"

[schema.nodes.process]
shape = "rectangle"
style = { fillcolor = "#3498DB" }

[[nodes]]
id = "node1"
type = "process"
name = "Process 1"
"""

cd = CustomDiagrams()
cd.load_from_content(toml_content, format="toml")
```

##### `BuildCustomDiagram(output: str, format: str = "png", style: str = None) -> VisualizationResult`

Generate the diagram visualization.

```python
cd = CustomDiagrams()
cd.load("diagram.toml")

result = cd.BuildCustomDiagram(
    output="diagram",      # Output filename (without extension)
    format="png",          # Output format (png, svg, pdf, dot)
    style="cd_default"     # Style preset (optional)
)

print(f"Output: {result.output_path}")
print(f"Nodes: {result.stats['node_count']}")
print(f"Edges: {result.stats['edge_count']}")
```

**Returns:** `VisualizationResult`

```python
@dataclass
class VisualizationResult:
    output_path: str        # Path to generated file
    format: str             # Output format
    stats: Dict[str, Any]   # Diagram statistics
    success: bool           # Operation success
```

##### `validate() -> List[str]`

Validate the diagram configuration. Returns list of error messages.

```python
cd = CustomDiagrams()
cd.load("diagram.toml")
errors = cd.validate()

if errors:
    for error in errors:
        print(f"Error: {error}")
else:
    print("Configuration is valid")
```

##### `get_stats() -> Dict[str, Any]`

Get diagram statistics.

```python
cd = CustomDiagrams()
cd.load("diagram.toml")
stats = cd.get_stats()

print(stats)
# {
#     "title": "My Diagram",
#     "description": "...",
#     "node_count": 10,
#     "edge_count": 12,
#     "node_types": ["server", "database"],
#     "edge_types": ["connection"],
#     "layout": "hierarchical",
#     "direction": "TB"
# }
```

##### `get_available_shapes(category: str = None) -> List[Dict]`

Get available shapes from the gallery.

```python
cd = CustomDiagrams()

# Get all shapes
all_shapes = cd.get_available_shapes()

# Get shapes by category
security_shapes = cd.get_available_shapes(category="security")

for shape in security_shapes:
    print(f"{shape['id']}: {shape['name']}")
    # server: Server
    # database: Database
    # firewall: Firewall
    # ...
```

**Returns:**

```python
[
    {
        "id": "server",
        "name": "Server",
        "category": "security",
        "description": "A server or computing node",
        "graphviz": { "shape": "box3d", "style": "filled" },
        "default_style": { "fillcolor": "#4A90D9", "fontcolor": "white" },
        "tags": ["infrastructure", "compute"]
    },
    # ...
]
```

##### `get_available_templates() -> Dict[str, List[str]]`

Get available templates organized by category.

```python
cd = CustomDiagrams()
templates = cd.get_available_templates()

for category, template_list in templates.items():
    print(f"\n{category}:")
    for template in template_list:
        print(f"  - {template}")

# general:
#   - flowchart
#   - mindmap
#   - hierarchy
# software:
#   - architecture
#   - class-diagram
# ...
```

##### `get_shape_categories() -> List[str]`

Get list of available shape categories.

```python
cd = CustomDiagrams()
categories = cd.get_shape_categories()
print(categories)  # ["basic", "security", "network", "flow", "uml", "containers"]
```

#### Configuration Format

```toml
# Diagram settings
[diagram]
title = "My Diagram"
description = "Diagram description"
layout = "hierarchical"    # hierarchical, circular, force, grid
direction = "TB"           # TB, LR, BT, RL
style = "cd_default"       # Style preset
splines = "ortho"          # ortho, polyline, curved, line, spline
nodesep = 0.5              # Horizontal node spacing
ranksep = 1.0              # Vertical rank spacing

# Schema: Define node types
[schema.nodes.my_node_type]
shape = "rectangle"        # Shape from gallery
required_fields = ["name"] # Required fields
optional_fields = ["desc"] # Optional fields
style = { fillcolor = "#3498DB", fontcolor = "white" }
label_template = "{name}"  # Label format

# Schema: Define edge types
[schema.edges.my_edge_type]
style = "solid"            # solid, dashed, dotted, bold
color = "#333333"
arrowhead = "normal"       # normal, vee, dot, none, diamond

# Node data
[[nodes]]
id = "unique_id"
type = "my_node_type"
name = "Node Name"

# Edge data
[[edges]]
from = "node1_id"
to = "node2_id"
type = "my_edge_type"
label = "Optional label"

# Clusters (optional)
[[clusters]]
id = "cluster1"
label = "Group Name"
style = { bgcolor = "#F0F0F0" }
nodes = ["node1", "node2"]
```

#### Shape Categories

| Category | Description | Examples |
|----------|-------------|----------|
| `basic` | Geometric shapes | rectangle, circle, diamond, ellipse, hexagon |
| `security` | Security elements | server, database, firewall, cloud, user, attacker |
| `network` | Network components | router, switch, endpoint, laptop, mobile |
| `flow` | Flowchart shapes | process, decision, document, terminator |
| `uml` | UML elements | class, interface, package, component, actor |
| `containers` | Grouping elements | cluster, boundary, zone, subnet |

#### Available Styles

```python
styles = [
    "cd_default",      # Default light theme
    "cd_dark",         # Dark theme
    "cd_corporate",    # Professional colors
    "cd_neon",         # Vibrant neon
    "cd_minimal",      # Clean minimal
    "cd_blueprint",    # Blueprint style
    "cd_hacker",       # Green on black
    "cd_pastel",       # Soft pastels
    "cd_plain"         # No styling
]
```

#### Complete Example

```python
from usecvislib import CustomDiagrams

# Create instance
cd = CustomDiagrams()

# Load configuration
cd.load("network_diagram.toml")

# Validate
errors = cd.validate()
if errors:
    print("Validation errors:")
    for e in errors:
        print(f"  - {e}")
    exit(1)

# Get statistics
stats = cd.get_stats()
print(f"Diagram: {stats['title']}")
print(f"Nodes: {stats['node_count']}")
print(f"Edges: {stats['edge_count']}")

# Generate visualization
result = cd.BuildCustomDiagram(
    output="network",
    format="png",
    style="cd_corporate"
)

if result.success:
    print(f"Generated: {result.output_path}")
else:
    print("Failed to generate diagram")
```

See [Custom Diagrams Guide](CUSTOM_DIAGRAMS_GUIDE.md) for complete documentation.

---

### MermaidDiagrams

Render Mermaid syntax to PNG/SVG images using mermaid-cli.

#### Import

```python
from usecvislib import MermaidDiagrams
```

#### Constructor

```python
MermaidDiagrams()
```

Creates a new MermaidDiagrams instance.

#### Methods

##### `load(source: str) -> MermaidDiagrams`

Load Mermaid content from a file or string.

```python
md = MermaidDiagrams()

# Load from file (TOML, JSON, YAML, or raw .mmd)
md.load("diagram.toml")
md.load("flowchart.mmd")

# Load from string
md.load("""
flowchart TD
    A[Start] --> B{Decision}
    B -->|Yes| C[Process]
    B -->|No| D[End]
""")
```

##### `render(output: str, format: str = "png", theme: str = "default", background: str = "white", width: int = None, height: int = None) -> Dict`

Render the Mermaid diagram to an image file.

```python
md = MermaidDiagrams()
md.load("flowchart.toml")

result = md.render(
    output="diagram",
    format="png",
    theme="dark",
    background="transparent"
)

print(result)
# {
#     "success": True,
#     "output_path": "diagram.png",
#     "format": "png",
#     "theme": "dark"
# }
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `output` | `str` | required | Output file path (without extension) |
| `format` | `str` | `"png"` | Output format: png, svg, pdf |
| `theme` | `str` | `"default"` | Mermaid theme: default, dark, forest, neutral |
| `background` | `str` | `"white"` | Background color (CSS color or "transparent") |
| `width` | `int` | `None` | Image width in pixels |
| `height` | `int` | `None` | Image height in pixels |

##### `get_diagram_type() -> str`

Detect the type of Mermaid diagram.

```python
md = MermaidDiagrams()
md.load("diagram.mmd")
diagram_type = md.get_diagram_type()
print(diagram_type)  # "flowchart", "sequence", "class", etc.
```

#### Configuration Format

```toml
[mermaid]
title = "Authentication Flow"
theme = "default"
background = "white"

[mermaid.content]
syntax = """
sequenceDiagram
    participant User
    participant App
    participant Auth

    User->>App: Login
    App->>Auth: Validate
    Auth-->>App: Token
    App-->>User: Success
"""
```

#### Supported Diagram Types

- `flowchart` / `graph` - Flowcharts and process flows
- `sequenceDiagram` - Sequence diagrams
- `classDiagram` - UML class diagrams
- `stateDiagram` - State machine diagrams
- `erDiagram` - Entity-relationship diagrams
- `gantt` - Gantt charts
- `pie` - Pie charts
- `mindmap` - Mind maps
- `timeline` - Timelines

#### Example

```python
from usecvislib import MermaidDiagrams

# Create a sequence diagram
md = MermaidDiagrams()
md.load("""
sequenceDiagram
    participant Browser
    participant Server
    participant Database

    Browser->>Server: HTTP Request
    Server->>Database: Query
    Database-->>Server: Results
    Server-->>Browser: HTTP Response
""")

result = md.render("sequence_diagram", format="png", theme="default")
print(f"Generated: {result['output_path']}")
```

---

### CloudDiagrams

Create cloud architecture diagrams with provider-specific icons.

#### Import

```python
from usecvislib import CloudDiagrams
```

#### Constructor

```python
CloudDiagrams()
```

Creates a new CloudDiagrams instance.

#### Methods

##### `load(source: str) -> CloudDiagrams`

Load cloud diagram configuration from a file.

```python
cloud = CloudDiagrams()
cloud.load("architecture.toml")
```

##### `render(output: str, format: str = "png", direction: str = "TB", show: bool = False) -> Dict`

Render the cloud architecture diagram.

```python
cloud = CloudDiagrams()
cloud.load("architecture.toml")

result = cloud.render(
    output="diagram",
    format="png",
    direction="LR"
)

print(result)
# {
#     "success": True,
#     "output_path": "diagram.png",
#     "format": "png",
#     "node_count": 5,
#     "edge_count": 6
# }
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `output` | `str` | required | Output file path (without extension) |
| `format` | `str` | `"png"` | Output format: png, svg, pdf |
| `direction` | `str` | `"TB"` | Graph direction: TB, BT, LR, RL |
| `show` | `bool` | `False` | Open diagram after generation |

##### `get_providers() -> List[str]`

Get list of supported cloud providers.

```python
cloud = CloudDiagrams()
providers = cloud.get_providers()
print(providers)  # ["aws", "azure", "gcp", "k8s", "generic"]
```

##### `get_icons(provider: str = None) -> Dict`

Get available icons, optionally filtered by provider.

```python
cloud = CloudDiagrams()

# Get all icons
icons = cloud.get_icons()

# Get AWS icons only
aws_icons = cloud.get_icons(provider="aws")
```

#### Configuration Format

```toml
[diagram]
title = "AWS Architecture"
direction = "TB"
outformat = "png"

[[clusters]]
id = "vpc"
label = "VPC"

    [[clusters.nodes]]
    id = "alb"
    icon = "aws.network.ElasticLoadBalancing"
    label = "Load Balancer"

    [[clusters.nodes]]
    id = "ec2"
    icon = "aws.compute.EC2"
    label = "Web Server"

[[nodes]]
id = "users"
icon = "aws.general.User"
label = "Users"

[[nodes]]
id = "rds"
icon = "aws.database.RDS"
label = "Database"

[[edges]]
from = "users"
to = "alb"

[[edges]]
from = "alb"
to = "ec2"

[[edges]]
from = "ec2"
to = "rds"
label = "SQL"
```

#### Supported Providers

| Provider | Prefix | Categories |
|----------|--------|------------|
| **AWS** | `aws.` | compute, database, network, security, storage, analytics, ml |
| **Azure** | `azure.` | compute, database, network, security, storage, ai, devops |
| **GCP** | `gcp.` | compute, database, network, security, storage, ml |
| **Kubernetes** | `k8s.` | compute, network, storage, others |
| **Generic** | `generic.` | compute, database, network, storage |

#### Icon Naming Convention

Icons follow the pattern: `provider.category.ServiceName`

```python
# AWS examples
"aws.compute.EC2"
"aws.database.RDS"
"aws.network.VPC"
"aws.security.IAM"
"aws.storage.S3"

# Azure examples
"azure.compute.VirtualMachine"
"azure.database.SQLDatabase"

# GCP examples
"gcp.compute.ComputeEngine"
"gcp.database.CloudSQL"
```

#### Example

```python
from usecvislib import CloudDiagrams

cloud = CloudDiagrams()
cloud.load("architecture.toml")

# Generate with left-to-right layout
result = cloud.render(
    output="architecture",
    format="png",
    direction="LR"
)

if result["success"]:
    print(f"Generated: {result['output_path']}")
    print(f"Nodes: {result['node_count']}, Edges: {result['edge_count']}")
```

---

### ComponentDiagram

Create layered software architecture visualizations with typed components and connections.

```python
from usecvislib import ComponentDiagram

cd = ComponentDiagram("architecture.toml", "output", format="png", styleid="cd_default")
cd.build()
```

#### Constructor Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `inputfile` | str | required | Path to configuration file (TOML, JSON, or YAML) |
| `outputfile` | str | required | Output file path (without extension) |
| `format` | str | `"png"` | Output format: `"png"`, `"svg"`, `"pdf"` |
| `styleid` | str | `None` | Style preset ID (uses `cd_default` if None) |

#### Methods

| Method | Description | Returns |
|--------|-------------|---------|
| `load()` | Parse and normalize input data | `self` |
| `render()` | Build the Graphviz graph | `self` |
| `draw()` | Save to output file | `self` |
| `build()` | Shorthand for load().render().draw() | `self` |
| `validate()` | Check for structural errors | `List[str]` |
| `get_stats()` | Get layer/component/connection counts | `Dict` |
| `get_metadata()` | Get template metadata | `TemplateMetadata` |

#### Input Format

```toml
title = "My Architecture"

[[layers]]
name = "Client Tier"
order = 1

  [[layers.components]]
  id = "browser"
  name = "Web Browser"
  type = "frontend"
  tech = "React SPA"

[[connections]]
from = "browser"
to = "gateway"
label = "HTTPS"
style = "sync"
```

#### Component Types

`frontend`, `service`, `database`, `cache`, `storage`, `queue`, `external_service`, `cli`

#### Connection Styles

`sync` (solid), `async` (dashed), `bidirectional` (both arrows), `event` (dotted)

#### Style Presets

`cd_default`, `cd_blueprint`, `cd_minimal`, `cd_dark`

#### Stats Output

```python
stats = cd.get_stats()
# {
#   "title": "My Architecture",
#   "total_layers": 4,
#   "total_components": 12,
#   "total_connections": 15,
#   "components_per_layer": {"Client Tier": 2, "API Tier": 3, ...}
# }
```

---

### DependencyGraph

Visualize module dependencies with SLOC-based node sizing, group clustering, and circular dependency detection.

```python
from usecvislib import DependencyGraph

dg = DependencyGraph("dependencies.toml", "output", format="png", styleid="dg_default")
dg.build()
```

#### Constructor Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `inputfile` | str | required | Path to configuration file (TOML, JSON, or YAML) |
| `outputfile` | str | required | Output file path (without extension) |
| `format` | str | `"png"` | Output format: `"png"`, `"svg"`, `"pdf"` |
| `styleid` | str | `None` | Style preset ID (uses `dg_default` if None) |

#### Methods

| Method | Description | Returns |
|--------|-------------|---------|
| `load()` | Parse and normalize input data | `self` |
| `render()` | Build the Graphviz graph (fdp layout) | `self` |
| `draw()` | Save to output file | `self` |
| `build()` | Shorthand for load().render().draw() | `self` |
| `validate()` | Check for structural errors | `List[str]` |
| `get_stats()` | Get module/dependency/circular counts | `Dict` |
| `get_metadata()` | Get template metadata | `TemplateMetadata` |

#### Input Format

```toml
title = "Module Dependencies"

[[modules]]
id = "app_main"
name = "app.main"
group = "core"
sloc = 350

[[modules]]
id = "fastapi"
name = "fastapi"
type = "external"
sloc = 0

[[dependencies]]
from = "app_main"
to = "fastapi"
type = "framework"
weight = "heavy"

[[circular]]
cycle = ["config", "logging"]
severity = "low"
```

#### Module Fields

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Unique identifier |
| `name` | Yes | Display name |
| `group` | No | Clustering group (core, features, api, infrastructure, tests, utils) |
| `type` | No | `"internal"` (default) or `"external"` |
| `sloc` | No | Source lines of code (0 = smallest node, scales linearly to max) |

#### Dependency Types

`import` (solid), `framework` (dotted), `runtime` (dashed)

#### Edge Weights

`light` (1px), `medium` (2px), `heavy` (3px)

#### Style Presets

`dg_default`, `dg_dark`, `dg_minimal`, `dg_coupling`

#### Stats Output

```python
stats = dg.get_stats()
# {
#   "title": "Module Dependencies",
#   "total_modules": 19,
#   "total_dependencies": 36,
#   "total_circular": 1,
#   "internal_count": 15,
#   "external_count": 4,
#   "groups": ["core", "api", "infrastructure", ...]
# }
```

---

### PrivilegeGradient

Trust zones ordered by trust level, components in them, typed influences between them, and inversions (a lower-trust component influencing a higher-trust one) detected and drawn in red. Both engines (`render_engine="graphviz"` or `"svg"`).

```python
from usecvislib import PrivilegeGradient

pg = PrivilegeGradient("ad_tiers.toml", "tiers", format="svg", render_engine="svg",
                       group_by="role", collapse="auto", max_nodes=200)
pg.build()
pg.detect_inversions()          # [{"from", "to", "from_zone", "to_zone", "trust_gap", "severity", ...}]
pg.get_stats()["groups"]        # per group: {"label", "zone", "members", "inversions", "max_severity"}
```

#### Constructor Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `inputfile` | str | required | Path to configuration file (TOML, JSON, or YAML) |
| `outputfile` | str | required | Output file path (without extension) |
| `format` | str | `"png"` | Output format: `"png"`, `"svg"`, `"pdf"` |
| `styleid` | str | `None` | Style preset (`pg_*` for Graphviz, `sv_*` for the SVG engine) |
| `render_engine` | str | `"graphviz"` | `"graphviz"` or `"svg"` |
| `group_by` | str | `None` | Group components within their zone by this component field (overrides `gradient.group_by`) |
| `collapse` | bool / str / list | `None` | `False` / `"none"`, `True` / `"all"`, `"auto"`, or group ids `<zone>/<value>` (overrides `gradient.collapse`) |
| `max_nodes` | int | `None` | Component target for `collapse="auto"` (default 300) |
| `keep` | str | `None` | `"inversions"`: members taking part in an inversion stay drawn next to their collapsed group's card (overrides `gradient.keep`) |
| `keep_ids` | list / str | `None` | Component ids kept drawn the same way (a list, or comma-separated; overrides `gradient.keep_ids`) |

The grouping options are described in "Grouping and collapse" under Privilege Gradients in the template guide. Inversions, statistics and analysis always use the full model; grouping only changes the picture.

#### Methods

| Method | Description |
|--------|-------------|
| `detect_inversions()` | Influences from a lower-trust zone into a higher-trust one, with trust gap and severity |
| `get_inversion_summary()` | Inversion counts by severity |
| `get_zone_influence_matrix()` | Influence counts between zones |
| `find_influence_paths(source, target, max_paths=10)` | Influence paths between two components |
| `analyze_critical_components(top_n=10)` | Components ranked by centrality |
| `render_view()` | What both engines draw: zones, components, influences, inversions after grouping (and drift marks) |

---

### KillChain

Techniques placed on a kill chain, MITRE ATT&CK or ATLAS axis (or your own phases), colored by detection and mitigation coverage. Both engines.

```python
from usecvislib import KillChain, KillChainBuilder

kc = KillChain("apt_intrusion.tml", "killchain", format="svg", render_engine="svg")
kc.build()
kc.analyze_coverage_gaps()      # {"undetected": [...], "unmitigated": [...], ...}
```

**Legend wording.** The legend says "Detected + Mitigated / Partial coverage / No coverage" and the chips "D = detected, M = mitigated". When `detected` means something else, for example that a run of a sample *observed* the technique, rename them in the file:

```toml
[killchain.legend]
full = "observed, mitigated"
partial = "observed"
none = "not observed"
detected = "observed"
mitigated = "mitigated"
chip_detected = "O"            # chip letters (default D and M)
```

or with `KillChainBuilder(...).set_legend(detected="observed", none="not observed", chip_detected="O")`. The wording also renames the Graphviz coverage line, the Detected / Mitigated details fields, the coverage filter values and the report's gap section. Colors and layout do not change.

---

### IncidentTimeline

Events of an incident on a time axis, by lane (asset or actor), with response phase bands and MTTD / MTTC / MTTR. Both engines (`render_engine="graphviz"` is Matplotlib).

```python
from usecvislib import IncidentTimeline

tl = IncidentTimeline("ransomware_incident.tml", "timeline", format="svg", render_engine="svg", mode="swimlane")
tl.build()
tl.response_metrics()           # {"time_to_detect": "1h 5m", ...}
```

#### Constructor Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `inputfile` | str | required | Path to configuration file (TOML, JSON, or YAML) |
| `outputfile` | str | required | Output file path (without extension) |
| `format` | str | `"png"` | `"png"`, `"svg"`, `"pdf"` (and `"html"` with the SVG engine) |
| `styleid` | str | `None` | Style preset (`tl_*` for Matplotlib, `sv_*` for the SVG engine) |
| `mode` | str | `"swimlane"` | `"swimlane"`, `"gantt"`, `"vertical"` or `"compact"` |
| `render_engine` | str | `"graphviz"` | `"graphviz"` (Matplotlib) or `"svg"` |
| `axis` | str | `None` | `"time"`, `"relative"` or `"ordinal"` (SVG engine); overrides `[incident] axis` |
| `time_format` | str | `None` | `"clock"`, `"relative"`, `"none"` or a strftime pattern; overrides `[incident] time_format` |

#### Timelines of short runs

A program run lasts milliseconds to minutes, and its events are often less than a second apart. On the clock axis they all read `10:00`. Set a relative axis instead:

```toml
[incident]
name = "Sample run"
axis = "relative"              # ticks on offsets from the first event: +0 ms, +200 ms, +5 s, +2:05
time_format = "relative"       # tick and vertical-mode labels: clock (default), relative, none, or "%H:%M:%S.%f"
```

Offsets are in ms for runs under a second, s under two minutes, then m:ss and h:mm:ss.

A run of minutes with bursts of events milliseconds apart squashes each burst on a linear axis. `axis = "ordinal"` gives each event its own slot, in time order (events at the same time side by side), with its offset as the tick: the slots are equal whatever the time between events, so read the gaps from the labels, which carry just enough decimals to tell neighbours apart (`+0:05.00`, `+0:05.01`). Phase bands span the slots of the events in them; a duration ends at the slot of its end time, and an instant in gantt mode gets a half-slot bar. Ordinal is drawn by the SVG engine; Matplotlib draws a relative axis instead, with a `validate()` warning. With relative time the details gain an **Offset** field and the HTML report lists events by offset. `TimelineBuilder(...).set_time_display(axis="relative")` sets both keys. The API takes `axis` and `time_format` query parameters on `/visualize/timeline` and `/interactive/timeline`, and the web UI has **Time axis** and **Time labels** selects; both override the file.

#### Your own attributes on events

An application that embeds the SVG can tag each drawn event with its own `data-*` attributes, for example the id of the record to open on click:

```toml
[[events]]
id = "e1"
timestamp = "2026-11-30T10:00:00.420Z"
title = "net.connect 94.154.43.46:1337"
attrs = { "data-record" = "s-run-0001" }
```

(`TimelineBuilder.add_event(..., attrs={"data-record": "s-run-0001"})`.) The names must be `data-` followed by lower-case letters, digits and dashes, and the values strings or numbers (at most 1024 characters); ElementTree escapes them. Names the picture uses itself are refused with a `validate()` warning: the interactivity contract's (`data-node-id`, `data-from`, `data-kind`, `data-label`, …, listed in `svgengine.shapes.USER_ATTR_DENY`), anything starting `data-usv-`, and the event's own `data-lane`, `data-timestamp` and `data-technique*`. The attributes do not enter the interactive model.

---

### MatrixChart

Rows by columns, each cell in one of a few named states with its own color: a hardening scorecard, control coverage, compliance or ATT&CK mitigations by asset (mode 13). Drawn by the SVG engine only; `render_engine="graphviz"` (the default of the CLI, API and batch) is accepted and drawn the same way. Input format: Matrix / Scorecard in the [Template Guide](TEMPLATE_GUIDE.md#matrix--scorecard).

```python
from usecvislib import MatrixChart, MatrixBuilder

m = MatrixChart("control_coverage.toml", "coverage", format="svg", styleid="sv_default")
m.build()
m.get_stats()["weakest_columns"]        # [{"column": "patching", "count": 2}, ...]

b = MatrixBuilder("Hardening scorecard", row_header="binary", default_state="na")
b.add_column("pie", "PIE").add_column("nx", "NX")
b.add_row("bin-1", "agent-a (x86_64)", cells={"pie": "present", "nx": {"state": "absent", "tooltip": "exec stack"}},
          attrs={"data-record": "bin-1"})
b.to_matrix("scorecard").build()
```

- `add_state(id, label, color, text_color=None)` declares your own states (best to worst); declaring any replaces the defaults.
- `get_stats()`: `rows`, `columns`, `cells`, `state_counts`, `per_column`, `per_row`, `worst_state`, `worst_cells`, `weakest_columns`, `warnings`.
- `validate()` reports unknown states and columns, duplicate row ids, colliding cell ids and refused `attrs`.
- Interactive model: cell details (row, column, state, tooltip), `state` and `column` filters with their labels, a **States** overlay; the HTML report lists the cells in the worst state.
- `compare_files(old, new, "matrix")` diffs two matrices' data; there is no drift picture for matrices.

---

### SectionMap

A binary's sections and load segments with their entropy: name (segments in bold), file offset, size, flags and a 0-8 bits/byte bar colored by band, under a verdict line. You supply the entropy (measured by your own tool, for example in a sandbox); the library never reads the binary. SVG engine only (`render_engine="graphviz"` is accepted and drawn the same way); library and API, no CLI mode. Examples: `templates/section-maps/`.

```python
from usecvislib import SectionMap, SectionMapBuilder

sm = SectionMap("elf_service.toml", "sections", format="svg")
sm.build()
sm.get_stats()["top_band_regions"]      # regions in the highest band, e.g. ["UPX1"]

b = SectionMapBuilder(verdict="not packed · file entropy 2.239 bits/byte", status="ok")
b.add_region(".text", offset=4432, size=852, flags="rx", entropy=5.63, small_sample=True,
             attrs={"data-record": "s-sec-0014"})
b.add_region(".init", offset=4096, size=27, flags="rx")          # no entropy: "too small"
b.to_section_map("sections").build()
```

```toml
[sections]
title = "Sections and entropy"
verdict = { text = "PACKED (signature): UPX", status = "bad", tooltip = "UPX magic" }   # or a plain string
max_rows = 60                   # rows drawn; "+N more" past it (0: all)
size_format = "bytes"           # or "human" (85.9 KiB)
[sections.notes]                # footnote wording
small_sample = "small sample (512 B to 4 KiB): approximate"
too_small = "under 512 bytes"

bands = [[4.0, "padding, tables, strings", "#93c5fd"], [6.5, "code and data", "#2563eb"],
         [7.2, "near-compressed", "#d97706"], [8.0, "compressed or encrypted", "#b91c1c"]]   # the defaults

[[regions]]
name = ".text"
kind = "section"                # "segment" is drawn bold
offset = 4432
size = 852
flags = "rx"
entropy = 5.63                  # leave out: "too small", no bar
small_sample = true             # lighter bar, value marked *
```

- `status` colors the verdict: `ok` (green), `warn` (amber), `bad` (red), `info` (text color).
- Bands are `[upper bound, label, color]`, ascending, the last one 8.0; a value below a bound falls in that band. Other bands fall back to the defaults with a `validate()` warning. The legend lists the bands shown.
- Each row has a tooltip (built from the fields, or `tooltip`) and takes `attrs` (your own `data-*`, see IncidentTimeline). A repeated name (a Mach-O `__text` in two segments) is kept as `__text#2`.
- `validate()` reports bad bands, entropy outside 0-8 (clamped), non-numeric entropy, negative or non-integer offsets and sizes, and refused `attrs`.
- Interactive model: region details (kind, offset, size, flags, entropy, band), a band filter and an **Entropy bands** overlay; the HTML report lists the regions in the top band.

---

### ControlFlowGraph

A control flow graph you supply (mode 14): a function's basic blocks with their instructions (`view="function"`, the default), or the call graph (`view="callgraph"`), with cyclomatic complexity, natural loops, irreducible cycles, unreachable blocks, calls to dangerous APIs (sinks) and input APIs (sources) from a catalog with CWE / ATT&CK ids, and bounded path search. It does not disassemble: write the graph, or import it from radare2 / rizin (`usecvislib.importers.radare2`) or Ghidra (`scripts/ghidra/ExportControlFlow.py`). Both engines. Full guide: [Control Flow Graph Guide](CONTROL_FLOW_GUIDE.md); input format: Control Flow Graphs in the [Template Guide](TEMPLATE_GUIDE.md#control-flow-graphs).

```python
from usecvislib import ControlFlowGraph

cfg = ControlFlowGraph("parse_packet_overflow.toml", "parse_packet", format="svg", styleid="cf_ida")
cfg.build()
cfg.get_stats()["functions"]["parse_packet"]["complexity"]        # 3
cfg.find_paths("parse_packet", "b0", "b3", avoid=["b1"])           # {"paths": [], "truncated": False, "kind": ...}

calls = ControlFlowGraph("service_call_graph.toml", "calls", view="callgraph", group_by="library",
                         render_engine="svg", format="html")
calls.build()
calls.exposure()["reach_both"]                                     # functions reaching an input and a sink
```

#### Constructor Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `inputfile` | str | required | Path to configuration file (TOML, JSON, or YAML) |
| `outputfile` | str | required | Output file path (without extension) |
| `format` | str | `"png"` | `"png"`, `"svg"`, `"pdf"`, `"dot"` (Graphviz); `"html"` with the SVG engine |
| `styleid` | str | `None` | `cf_default`, `cf_dark`, `cf_print`, `cf_minimal`, `cf_ida` (Graphviz) or `sv_*` (SVG engine) |
| `view` | str | `"function"` | `"function"` or `"callgraph"` |
| `function` | str | `None` | Function view: the function drawn (default `[cfg] entry`, else the first declared non-external function) |
| `code` | str | `"auto"` | Instructions per block: `"auto"` (full up to 40 drawn blocks, short up to 150, none above), `"full"`, `"short"` (first and last), `"none"` |
| `focus` | str | `"all"` | Function view: `"all"`, `"sinks"` (the shortest path from the entry to each sink call) or a block id / address (its neighbourhood) |
| `radius` | int | `2` | With `focus=<block>`: edges kept around it |
| `group_by` | str | `None` | Call graph: `"library"`, `"section"` or `"prefix"` clusters (default: imports by library) |
| `collapse` | bool / str / list | `None` | Call graph: `False` / `"none"`, `True` / `"all"`, `"auto"`, or group names (`"libc.so.6"`, a list or comma-separated): draw a group as one summary card |
| `max_nodes` | int | `300` | Call graph: node target for `collapse="auto"` (largest groups first) |
| `render_engine` | str | `"graphviz"` | `"graphviz"` or `"svg"` |

#### Methods

| Method | Returns |
|--------|---------|
| `get_stats()` | Totals, per-function stats (`complexity`, `loops`, `max_loop_depth`, `irreducible`, `unreachable`, `indirect_jumps`, `tail_calls`, `sinks`, `sources`), `loops`, `sinks`, `sources`, `fortified`, `call_graph` (fan-in / fan-out, recursion, externals by library), `exposure`, `paths`, `catalog_version`, `warnings` |
| `validate()` | Problems: duplicate ids, edges to unknown blocks, `call` / `return` edges, unknown `cfg.entry`, implicit externals and unreachable blocks (warnings) |
| `analyze_function(fn)` | `blocks`, `edges`, `instructions`, `complexity` (decisions + 1 per connected component; E − N + 2P for single-exit functions, not undercounted with several exits), `loops` (header, blocks, depth, size), `irreducible`, `unreachable`, `back_edges`, `indirect_jumps`, `tail_calls`, `entry`, `exits` |
| `find_paths(fn, source, target, avoid=None, max_paths=10, max_length=200, timeout=2.0)` | Simple block paths, shortest first; blocks by id, `<function>::<block>` or address |
| `find_function_paths(source, target, avoid=None, max_paths=10, max_length=200, timeout=2.0)` | The same over the call graph |
| `api_calls()` | `{"sinks": [...], "sources": [...], "fortified": [...]}`, one entry per matching call |
| `classify_api(name)` | The catalog entry of a (decorated) name, or `None` |
| `exposure()` | `reach_source`, `reach_sink`, `reach_both`: functions reaching an input, a sink, or both through their callees |
| `block_graph(fn)`, `call_graph()` | networkx `DiGraph`s |

Paths are **control-flow reachability, not data flow** (not taint): each result carries `"kind": "control-flow reachability (not data flow)"` and `truncated` when a bound was hit.

- The catalog is `usecvislib/models/controlflow_apis.json` (sinks: memory copy, unbounded string, format string, command execution, memory / code injection, dynamic loading, weak crypto; sources: input; entry points: the entry block of `main`, `wmain`, `WinMain` and the like is the source `argv`, the program's arguments). `usecvislib.controlflow.normalize_api_name(name)` strips import / thunk prefixes, PLT and symbol versions, a leading `_` and Windows `A` / `W` suffixes, and returns `(name, fortified)`; `__memcpy_chk` is the fortified `memcpy`, not reported unless `[analysis] report_fortified = true`.
- `[analysis]` in the file adds `sinks` / `sources` and removes `ignore` entries (`ignore = ["argv"]` leaves the program arguments out).
- Interactive model: block (or function) details, `loop` / `calls` / `sink category` (or `role` / `library`) filters, **Loops**, **Sinks**, **Inputs**, **Unreachable**, **Complexity** and **Exposure** overlays, precomputed paths (`views.paths`) and in-browser path search (`views.path_search`); what-if **Remove block**, **Remove function**, **Block edge**. `details="minimal"` drops instructions and tags. The HTML report lists sink calls with their paths, input calls, loops, unreachable blocks and indirect jumps (function view), or functions by complexity and exposure (call graph).
- Drift: `render_diff(old, new, "control_flow", module_options={"view": ..., "function": ...})`; see [Drift Picture](#drift-picture).

#### Importers

```python
from usecvislib.importers.radare2 import import_exports
from usecvislib.utils import serialize_content

# r2 / rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F' ./binary > export.json   (+ agCj / agC json)
with open("export.json", encoding="utf-8") as f:
    config = import_exports(f.read(), only=["main"])     # only: keep these functions' blocks
open("binary_cfg.toml", "w").write(serialize_content(config, "toml"))
```

`parse_exports(text)` sorts the JSON documents of an export; `from_radare2(functions, function_list=None, call_graph=None, name="", binary="", arch="", entry="", only=None, runtime=False)` builds the config (`runtime=True` keeps the C runtime start-up functions, `RUNTIME_FUNCTIONS`, left out by default). Both raise `ValueError` on an unusable export (not JSON, rizin's `agf json` text graph, no function blocks) or an `only` that matches nothing. The tool is never run.

---

### CVSS Module

Calculate and parse CVSS scores. Supports CVSS 3.0 and 3.1 (base and temporal metrics) and CVSS 4.0 (base, threat and environmental metrics), scored as the FIRST specifications define them. The parse, calculate and validate functions return a tuple with a success flag and an error message rather than raising.

#### Unified Interface (Recommended)

The unified module auto-detects CVSS version and handles both 3.1 and 4.0 vectors:

```python
from usecvislib import (
    parse_cvss_vector_unified,
    calculate_cvss_from_vector_unified,
    validate_cvss_vector_unified,
    get_cvss_score_unified,
    detect_cvss_version,
    is_cvss4_vector,
    is_cvss3_vector,
)

# Auto-detect and parse any CVSS vector
success, vector, error = parse_cvss_vector_unified("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
if success:
    print(f"Score: {vector.calculate_score()}")  # 9.3

# Works with 3.1 vectors too
success, vector, error = parse_cvss_vector_unified("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
if success:
    print(f"Score: {vector.calculate_score()}")  # 9.8

# Detect version from vector string
version = detect_cvss_version("CVSS:4.0/AV:N/AC:L/...")  # "4.0"
version = detect_cvss_version("CVSS:3.1/AV:N/AC:L/...")  # "3.1"

# Check version
is_cvss4_vector("CVSS:4.0/...")  # True
is_cvss3_vector("CVSS:3.1/...")  # True

# Calculate score from any version vector
success, score, error = calculate_cvss_from_vector_unified(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)  # (True, 9.3, None)

# Get score from value or vector (version-agnostic); a vector wins over a value
score, error = get_cvss_score_unified(None, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
score, error = get_cvss_score_unified(7.5, None)  # (7.5, None)
```

#### CVSS 4.0 Module

CVSS 4.0 scoring as the FIRST specification defines it (MacroVector lookup and severity-distance interpolation):

```python
from usecvislib import (
    CVSSVector4,
    parse_cvss4_vector,
    calculate_cvss4_from_vector,
    validate_cvss4_vector,
)

# Parse a CVSS 4.0 vector
success, vector, error = parse_cvss4_vector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)

if success:
    print(f"Attack Vector: {vector.attack_vector}")       # AttackVector.NETWORK
    print(f"Attack Requirements: {vector.attack_requirements}")  # AttackRequirements.NONE
    print(f"Vuln Confidentiality: {vector.vuln_conf}")    # ImpactMetric.HIGH
    print(f"Subseq Confidentiality: {vector.subseq_conf}")  # ImpactMetric.NONE

    # Calculate score (threat and environmental metrics included when present)
    score = vector.calculate_score()
    print(f"Score: {score}")  # 9.3

    # Severity label: see Severity Helpers below
    severity = cvss_to_severity_label(score)  # "Critical"

    # Generate vector string
    vector_str = vector.to_vector_string()

# Validate a 4.0 vector
is_valid, error = validate_cvss4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")

# Direct score calculation
success, score, error = calculate_cvss4_from_vector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P"
)  # (True, 8.9, None)
```

**CVSS 4.0 Base Metrics (11 required):**

| Metric | Values | Description |
|--------|--------|-------------|
| AV | N, A, L, P | Attack Vector |
| AC | L, H | Attack Complexity |
| AT | N, P | Attack Requirements (new in 4.0) |
| PR | N, L, H | Privileges Required |
| UI | N, P, A | User Interaction (expanded in 4.0) |
| VC | H, L, N | Vulnerable System Confidentiality |
| VI | H, L, N | Vulnerable System Integrity |
| VA | H, L, N | Vulnerable System Availability |
| SC | H, L, N | Subsequent System Confidentiality |
| SI | H, L, N | Subsequent System Integrity |
| SA | H, L, N | Subsequent System Availability |

**Optional Threat Metric:**

| Metric | Values | Description |
|--------|--------|-------------|
| E | X, A, P, U | Exploit Maturity |

**Optional Environmental Metrics:** CR, IR, AR (X, H, M, L: security requirements) and the modified base metrics MAV, MAC, MAT, MPR, MUI, MVC, MVI, MVA, MSC, MSI, MSA (MSI and MSA also take S, Safety).

#### CVSS 3.x Module

For direct CVSS 3.0 / 3.1 operations:

```python
from usecvislib.cvss import (
    CVSSVersion,
    CVSSVector,
    parse_cvss_vector,
    calculate_cvss_from_vector,
    validate_cvss_vector,
    get_cvss_score
)

# Parse a CVSS 3.1 vector string, with its optional temporal metrics
success, vector, error = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C")

print(f"Version: {vector.version}")                # CVSSVersion.V3_1
print(f"Base Score: {vector.base_score()}")        # 9.8
print(f"Temporal Score: {vector.temporal_score()}")  # 8.8
print(f"Score: {vector.calculate_score()}")        # 8.8: the temporal score
print(f"Attack Vector: {vector.attack_vector}")    # AttackVector.NETWORK
print(f"Scope: {vector.scope}")                    # Scope.UNCHANGED

# Calculate score
success, score, error = calculate_cvss_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")  # (True, 6.1, None)

# Validate
is_valid, error = validate_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
```

A vector's score (the one attack trees, attack graphs and threat models use) is its temporal score: the base score when it has no temporal metrics. The temporal metrics follow the base metrics, each optional, in this order:

| Metric | Values | Description |
|--------|--------|-------------|
| E | X, H, F, P, U | Exploit Code Maturity |
| RL | X, U, W, T, O | Remediation Level |
| RC | X, C, R, U | Report Confidence |

Environmental metrics (CR, IR, AR, MAV...) are not supported for CVSS 3.x: such a vector is invalid.

#### CVSS Enums

```python
# CVSS 3.1 Enums
from usecvislib.cvss import (
    CVSSVersion,      # V3_0, V3_1
    AttackVector,     # NETWORK, ADJACENT, LOCAL, PHYSICAL
    AttackComplexity, # LOW, HIGH
    PrivilegesRequired,  # NONE, LOW, HIGH
    UserInteraction,  # NONE, REQUIRED (3.1) / NONE, PASSIVE, ACTIVE (4.0)
    Scope,            # UNCHANGED, CHANGED (3.1 only)
    Impact            # NONE, LOW, HIGH
)

# CVSS 4.0 Enums
from usecvislib.cvss4 import (
    AttackRequirements,  # NONE, PRESENT (new in 4.0)
    UserInteraction,     # NONE, PASSIVE, ACTIVE (expanded)
    ExploitMaturity,     # NOT_DEFINED, ATTACKED, POC, UNREPORTED
    ImpactMetric,        # HIGH, LOW, NONE
)
```

#### Severity Helpers

```python
from usecvislib.constants import (
    cvss_to_color,
    cvss_to_severity_label,
    cvss_to_risk_level,
    validate_cvss_score
)

# Get severity color (works with both 3.1 and 4.0 scores)
color = cvss_to_color(9.8)  # "#8b0000" (dark red for Critical)

# Get severity label
label = cvss_to_severity_label(9.8)  # "Critical"

# Validate score range
is_valid = validate_cvss_score(9.8)  # True (0.0-10.0)
```

---

### Settings Module

Manage display settings including CVSS visibility.

#### Import

```python
from usecvislib.settings import DisplaySettings
```

#### Get Settings Instance

```python
# DisplaySettings is a singleton
settings = DisplaySettings()
```

#### CVSS Display Control

```python
settings = DisplaySettings()

# Check if CVSS is enabled globally
if settings.is_cvss_enabled():
    print("CVSS display is enabled")

# Check for specific visualization type
if settings.is_cvss_enabled("attack_graph"):
    print("CVSS enabled for attack graphs")

# Enable/disable for specific type
settings.set_cvss_enabled("attack_tree", True)
settings.set_cvss_enabled("threat_model", False)

# Enable/disable all
settings.enable_cvss_all()
settings.disable_cvss_all()

# Reset to defaults
settings.reset()
```

#### Get/Set All Settings

```python
# Get current settings as dict
current = settings.get_cvss_display()
# {
#     "enabled": True,
#     "attack_tree": True,
#     "attack_graph": True,
#     "threat_model": True
# }

# Update settings
settings.set_cvss_display({
    "enabled": True,
    "attack_tree": True,
    "attack_graph": False,
    "threat_model": True
})
```

#### Export/Import Settings

```python
# Export to dict
data = settings.to_dict()

# Import from dict
settings.from_dict(data)
```

---

### Templates

Access built-in configuration templates.

#### Available Templates

| Category | Templates |
|----------|-----------|
| Attack Trees | `insider_threat`, `ransomware_attack`, `web_application_attack` |
| Attack Graphs | `cloud_infrastructure`, `corporate_network`, `simple_network` |
| Threat Models | `banking_api`, `cicd_pipeline`, `cloud_infrastructure`, `ecommerce_platform`, `healthcare_system`, `iot_system`, `microservices_architecture`, `saas_multitenant` |

#### Loading Templates

```python
from usecvislib import AttackTrees

# Load from templates directory
at = AttackTrees("templates/attack-trees/ransomware_attack.tml", "output")
at.BuildAttackTree()
```

#### Template Formats

All templates are available in three formats:
- TOML (`.tml`)
- JSON (`.json`)
- YAML (`.yaml`)

#### Template Metadata

Templates include metadata fields:

```python
from usecvislib import AttackGraphs

ag = AttackGraphs("templates/attack-graphs/corporate_network.tml", "output")
ag.load()

# Get metadata
metadata = ag.get_metadata()
print(metadata)
# TemplateMetadata(
#     name="Corporate Network Attack",
#     description="Attack paths through corporate infrastructure",
#     version="1.0.0",
#     engineversion="0.4.1",
#     type="Attack Graph",
#     date="2025-12-25",
#     last_modified="2025-12-27",
#     author="VULNEX",
#     email="info@vulnex.com",
#     url="https://www.vulnex.com"
# )
```

---

### TrendChart

Metric-over-time small multiples: one panel per metric, all panels on a shared time axis. Built for tracking an engagement across snapshots (hosts, vulnerabilities by severity, exploitable paths, ...). Matplotlib, PNG / SVG / PDF, six `tr_*` presets (`tr_default`, `tr_light`, `tr_dark`, `tr_print`, `tr_minimal`, `tr_corporate`). Output is byte-reproducible in every format.

```python
from usecvislib import TrendChart

chart = TrendChart("metrics.toml", "trend", format="svg", styleid="tr_dark")
chart.build()
chart.get_stats()["series"]["Hosts"]   # {"first": 10, "last": 23, "min": 10, "max": 24, "change": 13, ...}
```

Input (TOML / JSON / YAML):

```toml
[trend]
name = "Engagement metrics"

[panels."Vulnerabilities by severity"]   # optional, per panel
stacked = true                            # stack the panel's series
unit = "findings"

[[series]]
name = "Hosts"
unit = "hosts"                            # y-axis label
kind = "line"                             # line (default) | area | step | bar
points = [
    {t = "2026-10-01T09:00:00Z", value = 10},
    {t = "2026-10-02T09:00:00Z", value = 15},
]

[[series]]
name = "Critical"
panel = "Vulnerabilities by severity"     # share a panel (default: a panel of its own)
severity = "critical"                     # severity color (critical/high/medium/low/info/none)
# color = "#3d5a80"                       # or any hex color; otherwise the preset palette
points = [...]

[[rows]]                                  # alternative tidy form: one row per value
t = "2026-10-01T09:00:00Z"
metric = "Exploitable paths"
value = 3
```

- Times are ISO-8601 (a trailing `Z` is UTC; time zones are normalized to UTC; a date alone is midnight). Points are sorted; a series can have any number of points, including one.
- A stacked panel uses the union of its series' timestamps; a series with no value at one of them counts as 0 there.
- Each series is labelled with its latest value (presets can turn this off: `value.show`); panels whose values are all non-negative start at 0.
- `validate()` reports series without points and the warnings found while loading (duplicate names or timestamps, unknown kind / severity, a color that is not hex). `get_stats()` gives per-series first / last / min / max / change and the time span.
- Example: `templates/trends/engagement_metrics.toml`.

## Fluent Interface

All visualization classes support method chaining for cleaner code:

### Method Chaining

```python
from usecvislib import AttackGraphs

# Chain methods together
ag = (
    AttackGraphs("network.toml", "output")
    .load()
    .render()
    .draw()
)

# Or use build() as shorthand for load().render().draw()
ag = AttackGraphs("network.toml", "output").build()
```

### Context Manager

```python
from usecvislib import AttackTrees

with AttackTrees("attack.toml", "output") as at:
    at.build()
    stats = at.get_stats()
    # Resources cleaned up automatically
```

### Available Methods

| Method | Description | Returns |
|--------|-------------|---------|
| `load()` | Load configuration file | `self` |
| `render()` | Build visualization graph | `self` |
| `draw()` | Save to output file | `self` |
| `build()` | Shorthand for load().render().draw() | `self` |
| `validate()` | Check configuration validity | `List[str]` |
| `get_stats()` | Get statistics | `Dict` |

---

## Builder Pattern

Create visualizations programmatically without configuration files:

### AttackTreeBuilder

```python
from usecvislib import AttackTreeBuilder

tree = (
    AttackTreeBuilder("API Security Attack", "Compromise API")
    .add_node("Compromise API", fillcolor="#e74c3c", fontcolor="white")
    .add_node("Authentication Bypass", fillcolor="#3498db")
    .add_node("Broken Auth", fillcolor="#5dade2")
    .add_node("Token Theft", fillcolor="#5dade2")
    .add_edge("Compromise API", "Authentication Bypass")
    .add_edge("Authentication Bypass", "Broken Auth", label="OR")
    .add_edge("Authentication Bypass", "Token Theft", label="OR")
    .to_attack_tree("output", format="png")
    .build()
)
```

#### Methods

| Method | Description |
|--------|-------------|
| `add_node(id, label=None, **attrs)` | Add a node with attributes |
| `add_edge(from_node, to_node, label="", **attrs)` | Add an edge |
| `set_params(**params)` | Set graph parameters (rankdir, etc.) |
| `build()` | Get the data dictionary |
| `to_attack_tree(output, format="png")` | Create AttackTrees instance |

### AttackGraphBuilder

```python
from usecvislib import AttackGraphBuilder

graph = (
    AttackGraphBuilder("Corporate Network")
    .add_host("attacker", "External Attacker", zone="external")
    .add_host("webserver", "Web Server", ip="10.0.1.10", zone="dmz")
    .add_host("database", "Database", ip="10.0.2.10", zone="internal")
    .add_vulnerability("vuln_rce", "RCE", cvss=9.8, affected_host="webserver")
    .add_privilege("priv_shell", "Shell Access", host="webserver", level="user")
    .add_service("svc_http", "HTTP", host="webserver", port=80)
    .add_exploit("exploit_rce", "Exploit RCE",
                 vulnerability="vuln_rce",
                 precondition="attacker",
                 postcondition="priv_shell")
    .add_network_edge("attacker", "webserver", label="Internet")
    .to_attack_graph("output")
    .build()
)
```

Grouping: hosts get `zone="internal"` unless given one, so `set_grouping()` groups by zone by default.

```python
builder.set_grouping("zone", collapse="auto", max_nodes=200)   # or group_by="ip/24"
builder.add_group("dmz", label="DMZ", color="#fde68a", collapsed=False)
```

### ThreatModelBuilder

```python
from usecvislib import ThreatModelBuilder

model = (
    ThreatModelBuilder("E-Commerce System")
    .add_external("customer", "Customer", isAdmin=False)
    .add_external("admin", "Administrator", isAdmin=True)
    .add_process("webserver", "Web Server",
                 authenticatesSource=True, sanitizesInput=True)
    .add_datastore("userdb", "User Database",
                   isSQL=True, isEncrypted=True, storesPII=True)
    .add_dataflow("customer", "webserver", "HTTPS Request",
                  protocol="HTTPS", isEncrypted=True)
    .add_dataflow("webserver", "userdb", "SQL Queries",
                  protocol="PostgreSQL", isEncrypted=True)
    .add_boundary("dmz", "DMZ", elements=["webserver"])
    .to_threat_model("output")
    .build()
)
```

### ComponentDiagramBuilder

```python
from usecvislib import ComponentDiagramBuilder

diagram = (
    ComponentDiagramBuilder("Web Application Architecture")
    .add_layer("client", "Client Tier", order=1)
    .add_component("browser", "Web Browser", layer="client",
                   type="frontend", tech="React SPA")
    .add_layer("api", "API Tier", order=2)
    .add_component("gateway", "API Gateway", layer="api",
                   type="service", tech="Nginx + Lua")
    .add_connection("browser", "gateway", label="HTTPS", style="sync")
    .to_component_diagram("output", format="png", styleid="cd_default")
    .build()
)
```

### DependencyGraphBuilder

```python
from usecvislib import DependencyGraphBuilder

graph = (
    DependencyGraphBuilder("Module Dependencies")
    .add_module("app_main", "app.main", group="core", sloc=350)
    .add_module("routes", "routes.users", group="api", sloc=280)
    .add_module("fastapi", "fastapi", type="external")
    .add_dependency("app_main", "routes", type="import", weight="heavy")
    .add_dependency("routes", "fastapi", type="framework", weight="medium")
    .mark_circular(["config", "logging"], severity="low")
    .to_dependency_graph("output", format="png", styleid="dg_default")
    .build()
)
```

---

### PrivilegeGradientBuilder

```python
from usecvislib import PrivilegeGradientBuilder

pg = (
    PrivilegeGradientBuilder("AD tiers", use_default_zones=False)
    .add_zone("tier2", "Tier 2 - Workstations", 0)
    .add_zone("tier0", "Tier 0 - Identity", 2)
    .add_component("ws_0101", "WS-0101", "tier2", role="workstation")
    .add_component("dc_01", "DC-01", "tier0", role="domain_controller")
    .add_control_influence("ws_0101", "dc_01", "RDP as Domain Admin")   # an inversion
    .set_grouping("role", collapse="auto", max_nodes=200)
    .add_group("tier2/workstation", label="Tier 2 workstations", collapsed=True)
    .to_privilege_gradient("tiers", format="svg", render_engine="svg")
)
pg.build()
```

`set_grouping(group_by="role", collapse=None, max_nodes=None, keep=None, keep_ids=None)` and `add_group(group_id, label=None, color=None, collapsed=None)` write the `[gradient]` grouping keys and the `[groups]` table.

---

### TrendBuilder

```python
from datetime import datetime, timedelta
from usecvislib import TrendBuilder

day = datetime(2026, 10, 1)
chart = (
    TrendBuilder("Engagement metrics")
    .add_series("Hosts", [(day, 10), (day + timedelta(days=1), 15)], unit="hosts")
    .add_series("Critical", [{"t": "2026-10-01", "value": 2}], panel="Vulnerabilities", severity="critical")
    .add_series("High", [{"t": "2026-10-01", "value": 5}], panel="Vulnerabilities", severity="high")
    .add_panel("Vulnerabilities", stacked=True, unit="findings")
    .to_trend_chart("trend", format="png", styleid="tr_default")
)
chart.build()
```

Points are `(time, value)` pairs or `{"t": ..., "value": ...}` mappings; times are datetimes or ISO strings. The builder's temporary input file is removed as soon as the chart is loaded.

### ControlFlowBuilder

```python
from usecvislib import ControlFlowBuilder

cfg = (
    ControlFlowBuilder("parse_packet", binary="libpkt.so", arch="x86_64", entry="parse_packet")
    .add_function("parse_packet", address=0x401000, tags={"cwe": ["CWE-120"]})
    .add_block("parse_packet", "b0", address=0x401000, instructions=["cmp rsi, 8", "jb 0x401090"])
    .add_block("parse_packet", "b1", address=0x401010, calls=["memcpy"], instructions=["call memcpy"])
    .add_block("parse_packet", "b2", address=0x401090, instructions=["ret"])
    .add_edge("parse_packet", "b0", "b2", "true")
    .add_edge("parse_packet", "b0", "b1", "false")
    .add_edge("parse_packet", "b1", "b2", "fall")
    .add_function("memcpy", external=True, library="libc.so.6")
    .set_analysis(sinks=["custom_copy"], ignore=["memset"])
    .to_control_flow("parse_packet", format="svg", view="function", code="full")
)
cfg.build()
```

`add_function(function_id, name="", address=None, external=False, library="", section="", tags=None, size=None, signature="", attrs=None)`, `add_block(function_id, block_id, address=None, instructions=None, calls=None, kind="", indirect=False, tail_call="", size=None, attrs=None)` (adds the function on first use; an external function takes no blocks), `add_edge(function_id, source, target, edge_type="jump", label="")`, `add_call(caller, callee)` (a top-level `[[calls]]` entry) and `set_analysis(sinks=None, sources=None, ignore=None, report_fortified=None)`. `to_control_flow(outputfile, format="png", styleid="", **options)` passes the class's options; the temporary input file is removed with the object.

## Result Classes

Structured result objects for analysis operations:

### ValidationResult

```python
from usecvislib import ValidationResult, ValidationIssue, Severity

# Returned by validate() methods
result = ag.validate()

if not result.is_valid:
    for issue in result.errors:
        print(f"ERROR: {issue.message} at {issue.location}")
    for issue in result.warnings:
        print(f"WARNING: {issue.message}")
```

#### Properties

| Property | Type | Description |
|----------|------|-------------|
| `is_valid` | `bool` | True if no errors |
| `issues` | `List[ValidationIssue]` | All issues |
| `errors` | `List[ValidationIssue]` | Error-level issues |
| `warnings` | `List[ValidationIssue]` | Warning-level issues |

### AnalysisResult

```python
from usecvislib import AnalysisResult

# Generic analysis result
result = AnalysisResult(
    stats={"nodes": 10, "edges": 15},
    recommendations=["Consider adding authentication"],
    risk_score=7.5
)

print(result.stats)
print(result.risk_score)
```

### PathResult

```python
from usecvislib import PathResult

# Path finding results
result = PathResult(
    source="attacker",
    target="database",
    paths=[["attacker", "web", "db"], ["attacker", "vpn", "db"]],
    shortest_path=["attacker", "web", "db"],
    shortest_length=3
)

print(f"Found {result.total_paths} paths")
print(f"Shortest: {result.shortest_length} hops")
```

### CriticalNodeResult

```python
from usecvislib import CriticalNodeResult, CriticalNode

# Critical node analysis
result = CriticalNodeResult(
    nodes=[
        CriticalNode(id="web", label="Web Server",
                    node_type="host", criticality_score=8.5)
    ],
    analysis_method="degree_centrality"
)

for node in result.top(5):
    print(f"{node.label}: {node.criticality_score}")
```

### STRIDEResult

```python
from usecvislib import STRIDEResult, STRIDEThreat

# STRIDE analysis results
result = tm.analyze_stride()

# Get all threats
print(f"Total threats: {result.total_count}")

# Filter by severity
critical = result.by_severity("critical")

# Get threats for specific element
webserver_threats = result.for_element("webserver")
```

### RenderResult

```python
from usecvislib import RenderResult

result = RenderResult(
    success=True,
    output_file="output.png",
    format="png",
    render_time=0.45
)
```

---

## Batch Processing

Process multiple visualization files efficiently:

### BatchProcessor

```python
from usecvislib import BatchProcessor, BatchResult

# Initialize processor
processor = BatchProcessor(
    module_type="attack_graph",  # attack_tree, attack_graph, threat_model, binary
    output_dir="./output",
    format="png",
    style="ag_security",
    max_workers=4
)

# Process list of files
result = processor.process_files([
    "network1.toml",
    "network2.toml",
    "network3.toml"
])

# Or process entire directory
result = processor.process_directory(
    "./configs",
    extensions=[".toml", ".json"],
    recursive=True
)

# Check results
print(f"Total: {result.total}")
print(f"Success: {result.success_count}")
print(f"Failed: {result.failure_count}")
print(f"Success rate: {result.success_percentage:.1f}%")

# Get details
for filename, data in result.successes.items():
    print(f"✓ {filename}: {data.get('stats', {})}")

for filename, error in result.failures.items():
    print(f"✗ {filename}: {error}")
```

### Progress Callback

```python
def on_progress(filename, success, error):
    status = "✓" if success else "✗"
    print(f"{status} {filename}")

result = processor.process_files(
    files,
    on_progress=on_progress
)
```

### Aggregate Statistics

```python
# Get combined stats across all files
aggregated = processor.aggregate_stats(result)
print(f"Total nodes: {aggregated['total_nodes']}")
print(f"Total edges: {aggregated['total_edges']}")
```

### Convenience Function

```python
from usecvislib import process_batch

result = process_batch(
    "attack_graph",
    ["file1.toml", "file2.toml"],
    "./output"
)
```

---

## Export Functionality

Export visualization data to various formats:

### ExportMixin Methods

All visualization classes include export methods:

```python
from usecvislib import AttackGraphs

ag = AttackGraphs("network.toml", "output")
ag.load()

# Export to JSON
json_str = ag.export_json()  # Returns string
ag.export_json("export.json")  # Saves to file

# Export section to CSV
ag.export_csv("hosts.csv", section="hosts")
ag.export_csv("vulns.csv", section="vulnerabilities")

# Get exportable sections
sections = ag.get_exportable_sections()
print(sections)  # ['hosts', 'vulnerabilities', 'privileges', ...]
```

### Exporter Utility

```python
from usecvislib import Exporter

# Export dictionary to JSON
data = {"key": "value", "count": 42}
Exporter.to_json(data, "output.json", pretty=True)

# Export list of dicts to CSV
rows = [{"name": "Alice", "age": 30}, {"name": "Bob", "age": 25}]
Exporter.to_csv(rows, "users.csv", delimiter=",")

# Export to YAML
Exporter.to_yaml(data, "output.yaml")

# Export to Markdown table
Exporter.to_markdown_table(rows, "users.md")
```

### ReportGenerator

```python
from usecvislib import ReportGenerator, AttackGraphs

ag = AttackGraphs("network.toml", "output")
ag.load()

# Generate comprehensive report
generator = ReportGenerator(ag)
outputs = generator.generate_report(
    output_dir="./reports",
    formats=["json", "csv", "yaml", "md"],
    prefix="security_report"
)

print(outputs)
# {
#     "json": "./reports/security_report.json",
#     "csv_hosts": "./reports/security_report_hosts.csv",
#     "yaml": "./reports/security_report.yaml",
#     "md": "./reports/security_report.md"
# }
```

---

## Async Support

Non-blocking operations for async applications:

### AsyncVisualization Wrapper

```python
import asyncio
from usecvislib import AttackGraphs, AsyncVisualization, async_wrap

async def main():
    # Create sync instance
    ag = AttackGraphs("network.toml", "output")

    # Wrap for async use
    async_ag = AsyncVisualization(ag)
    # Or use convenience function
    async_ag = async_wrap(ag)

    # Async operations
    await async_ag.load()
    await async_ag.render()
    await async_ag.draw()

    # Or use build() shorthand
    await async_ag.build()

    # Get stats asynchronously
    stats = await async_ag.get_stats()

    # Validate asynchronously
    errors = await async_ag.validate()

    # Export asynchronously
    json_data = await async_ag.export_json()

    # Clean up
    await async_ag.close()

    return stats

stats = asyncio.run(main())
```

### Async Context Manager

```python
async def process():
    ag = AttackGraphs("network.toml", "output")
    async with AsyncVisualization(ag) as async_ag:
        await async_ag.build()
        return await async_ag.get_stats()
```

### AsyncBatchProcessor

```python
from usecvislib import AsyncBatchProcessor

async def batch_process():
    processor = AsyncBatchProcessor(
        module_type="attack_graph",
        output_dir="./output",
        max_concurrent=4
    )

    result = await processor.process_files([
        "file1.toml",
        "file2.toml",
        "file3.toml"
    ])

    await processor.close()
    return result

result = asyncio.run(batch_process())
```

### Convenience Function

```python
from usecvislib import process_files_async

async def main():
    result = await process_files_async(
        module_type="attack_graph",
        input_files=["file1.toml", "file2.toml"],
        output_dir="./output",
        format="png",
        max_concurrent=4
    )
    return result
```

---

## Diff and Comparison

Compare visualizations to track changes over time:

### VisualizationDiff

```python
from usecvislib import AttackGraphs, VisualizationDiff

# Load two versions
old_ag = AttackGraphs("network_v1.toml", "old")
new_ag = AttackGraphs("network_v2.toml", "new")

# Create diff
diff = VisualizationDiff(old_ag, new_ag)

# Compare
result = diff.compare()

# Check if changes exist
if result.has_changes:
    print(f"Changes detected!")
    print(f"Added: {result.summary['added']}")
    print(f"Removed: {result.summary['removed']}")
    print(f"Modified: {result.summary['modified']}")

# Get specific changes
for change in result.added():
    print(f"+ {change.path}: {change.new_value}")

for change in result.removed():
    print(f"- {change.path}: {change.old_value}")

for change in result.modified():
    print(f"~ {change.path}: {change.old_value} -> {change.new_value}")

# Filter by path prefix
host_changes = result.by_path_prefix("hosts")
```

### Summary Report

```python
# Generate human-readable report
report = diff.summary_report(include_details=True)
print(report)

# Save report
diff.save_report("diff_report.md", format="md")
diff.save_report("diff_report.json", format="json")
```

### Ignore Paths

```python
# Ignore certain paths during comparison
result = diff.compare(ignore_paths=["metadata", "timestamps"])
```

### Convenience Function

```python
from usecvislib import compare_files

result = compare_files(
    old_file="network_v1.toml",
    new_file="network_v2.toml",
    visualization_type="attack_graph"  # any file-based module, e.g. kill_chain, vuln_tree, maestro
)

print(f"Total changes: {result.summary['total']}")
```

### Series of Versions

`compare_series()` compares an ordered list of files: each consecutive pair, and the net change from first to last. Each file is loaded once.

```python
from usecvislib import compare_series

series = compare_series(
    ["engagement_day1.toml", "engagement_day2.toml", "engagement_day3.toml"],
    "attack_graph",
    ignore_paths=["graph.last_modified"],  # optional, applied to every comparison
)

for step in series.steps:                  # DiffResult per pair: day1->day2, day2->day3
    print(step.old_source, "->", step.new_source, step.summary)

print(series.overall.summary)              # DiffResult, day1 -> day3 (net)
series.to_dict()                           # JSON-ready: sources, per-step and overall
```

Something added in one step and removed in a later one appears in the steps but not in `overall`.

### Drift Picture

`render_diff()` draws what changed between two versions as one image, and returns the `DiffResult` it computed. Attack graphs (`visualization_type="attack_graph"`, the default), privilege gradients (`"privilege_gradient"`) and control flow graphs (`"control_flow"`); other types raise `NotImplementedError`.

```python
from usecvislib import render_diff

result = render_diff(
    "engagement_day1.toml", "engagement_day2.toml",   # paths or loaded AttackGraphs
    output="drift",                                    # -> drift.png
    format="png",
    render_engine="svg",                               # default "graphviz"
    diff_colors={"added": "#e8590c"},                  # optional: added / removed / modified
    ignore_paths=["graph.last_modified"],              # as in compare_files()
    show_unchanged=False,                              # only changes and their neighbours
    group_by="zone", collapse="auto",                  # grouping applies to the merged graph
)
print(result.summary)   # {"added": 3, "removed": 3, "modified": 1, "total": 7}
```

- Both versions are merged so removed elements can still be drawn. Each element is **added** (border in `#d6336c` and a `+` chip), **removed** (faded to 35%, dashed, `−`), **modified** (border in `#7c3aed`, `~`) or unchanged. Fills keep their CVSS colors; a legend is drawn. The Graphviz engine shows the same with border colors, a `+` / `−` / `~` label prefix and the legend under the title.
- `diff_colors` overrides any of the three colors (hex `#rrggbb` or `#rgb`; anything else raises `ValueError`). Precedence: `diff_colors`, then a preset's `diff` block, then the defaults.
- Edges are compared as sets (by endpoints), and an exploit's pre/postcondition lists as sets, so renaming an edge entry or reordering a list is not drift. The returned `DiffResult` is computed on the same normalized data, so it agrees with the picture (`compare_files()` itself is unchanged).
- With grouping, a collapsed group is marked modified when any member changed, with `+N −N ~N` counts.
- SVG output: `usv-diff--added|removed|modified|unchanged` classes and `data-diff` on nodes and edges, `data-changed` (changed fields) on modified nodes.

#### Privilege gradient drift

Example pair: `templates/drift/privilege_gradient_q1.tml` and `privilege_gradient_q2.tml` (attack graphs: `attack_graph_week1.tml` and `attack_graph_week2.tml`).

```python
result = render_diff("tiers_q1.toml", "tiers_q2.toml", "privilege_gradient", output="tiers", format="svg")
result.metadata["inversions"]
# {"new":   [{"from": "web_server", "to": "db", "influence_type": "data", "severity": "high", ...}],
#  "fixed": [...],
#  "changed": [{"from": "app", "to": "db", "influence_type": "data", "from_zone": "dmz", "to_zone": "core",
#               "old_severity": "high", "new_severity": "critical", "old_trust_gap": 2, "new_trust_gap": 3,
#               "label": "SQL"}]}
```

- Zones and components are matched by `id`, influences by `(from, to, type)`: a type change shows as one removed and one added influence. Two influences with the same key in one file collapse into one (a warning is logged).
- Zones get the change border and a `+` / `−` / `~` before their label; a removed zone is faded. A component moved to another zone is modified (`changed: zone`) and drawn in its new zone.
- **Inversions** (a lower-trust component influencing a higher-trust one) are detected in each version separately. One that appeared is labelled `NEW INVERSION` (in the added color); one that disappeared is labelled `FIXED INVERSION` in the removed color, on the surviving influence or on the removed one. One in both versions whose severity or trust gap differs (e.g. after a re-tier) is **changed**: drawn in the modified color and labelled `~ INVERSION (high → critical)`, or `~ INVERSION (critical, gap 3 → 4)` when only the gap changed. `metadata["inversions"]` lists new and fixed ones with the same fields as `detect_inversions()`, and changed ones with their old and new severity and trust gap.
- `show_unchanged=False` keeps changed elements (new, fixed and changed inversions included), their direct neighbours and the zones holding them.
- `group_by` / `collapse` / `max_nodes` group the merged gradient (see "Grouping and collapse" under Privilege Gradients in the template guide). A collapsed group is modified when a member changed, with `+N −N ~N` on its card; its inversion count includes inversions drawn as removed. A re-pointed influence keeps its member's inversion status; a merged one takes the status its members share, or `mixed`, and counts them: `! INVERSION ! (2 new, 1 fixed) · ×12`, SVG `data-inversion="mixed"` with `data-inversion-new` / `-fixed` / `-changed`. `metadata["inversions"]` always lists individual influences, whatever is collapsed. `keep` / `keep_ids` keep components drawn in collapsed groups; `keep="inversions"` also keeps the endpoints of new, fixed and changed inversions, so a fixed violation stays named.
- SVG output: zones (`usv-cluster`) carry `usv-diff--*` / `data-diff` too, and each inversion `data-inversion="new|fixed|changed|unchanged"`; a changed one adds `data-old-severity` and `data-old-trust-gap`.

#### Control flow drift

Example pair: `templates/control-flow/auth_check_v1.toml` and `auth_check_v2.toml` (two builds of a login check).

```python
result = render_diff("auth_check_v1.toml", "auth_check_v2.toml", "control_flow", output="patch", format="svg",
                     module_options={"view": "function", "function": "check_login", "code": "full"})
```

- `module_options` are the module's own drawing options (`view`, `function`, `code`, ...); `interactive_drift()` takes them too. The API's `/diff/render` and `/interactive/drift` take `view` and `function` for control flow.
- Functions match by id, blocks by address (else id), edges by their ends and type, top-level calls by caller and callee. A block is modified when its id, size, instructions, calls, indirect jump, tail call or section changed; a function when a block, an edge or one of its fields changed.
- Both engines draw the marks on blocks and edges (function view) or functions and calls (call graph). `show_unchanged=False` keeps the changed blocks and their neighbours in the function view, and the changed functions (themselves, a block or a call) with their callers and callees in the call graph.

### Change Types

```python
from usecvislib import ChangeType, Change

# ChangeType enum
ChangeType.ADDED      # New element
ChangeType.REMOVED    # Deleted element
ChangeType.MODIFIED   # Changed element
ChangeType.UNCHANGED  # No change

# Change object
change = Change(
    change_type=ChangeType.MODIFIED,
    path="hosts.webserver.ip",
    old_value="10.0.1.10",
    new_value="10.0.1.20"
)
print(str(change))  # "~ hosts.webserver.ip: 10.0.1.10 -> 10.0.1.20"
```

### Interactive Drift

`interactive_drift()` takes the same inputs as `render_diff()` (plus `details`) and returns the drift picture with its interactive model, from one SVG-engine render. This is what Tools > File Compare shows in the web UI.

```python
from usecvislib.diffrender import interactive_drift

drift = interactive_drift("week1.tml", "week2.tml", "attack_graph", details="full")
drift["svg"]                     # the drift picture
drift["model"]["views"]["drift"] # added / removed / modified (and inversions for privilege gradients)
drift["summary"]                 # {"added": ..., "removed": ..., "modified": ..., "total": ...}
```

---

## Engagements and Reports

Both build on the interactive HTML export (SVG engine). See the [Interactive Guide](INTERACTIVE_GUIDE.md#engagements-several-pictures-linked) for the manifest format and the findings each module reports.

### Engagement

An engagement manifest (TOML, JSON or YAML) lists the pictures of one assessment. Building it renders every picture with its interactive model and links what the pictures share: CVE, CWE, MITRE ATT&CK and ATLAS ids, and elements with the same name.

#### Import

```python
from usecvislib.engagement import Engagement
```

#### Constructor

```python
# From a manifest file: config paths are relative to its folder
engagement = Engagement("templates/engagements/log4shell_response/engagement.toml")

# From manifest data: base_dir is required
engagement = Engagement(data, base_dir="configs/")
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `manifest` | `str \| Path \| dict` | Path to the manifest, or its data |
| `base_dir` | `str \| Path` | Folder config paths are relative to (default: the manifest's folder; required with data) |

Config paths must be relative and stay inside `base_dir`. A manifest lists at most 25 pictures.

Elements with the same name in two pictures are linked unless the manifest's `[engagement]` section says otherwise: `ignore_labels = ["Internet", ...]` skips those names (any case), `link_labels = false` links by identifiers only. `validate()` reports other values.

#### Attributes

| Attribute | Description |
|-----------|-------------|
| `name` | `[engagement] name` (default `"Engagement"`) |
| `description` | `[engagement] description` |
| `link_labels` | `[engagement] link_labels` (default `True`): link same-named elements |
| `ignore_labels` | `[engagement] ignore_labels` (default `[]`): names not to link |
| `pictures` | The manifest's pictures, as a list of dicts |

#### Methods

##### `validate() -> List[str]`

Problems with the manifest and with each picture's configuration (`[]` when valid). It checks the options each module takes:

| Module | Options |
|--------|---------|
| Attack trees, threat models, component diagrams, dependency graphs, matrices | none |
| Kill chain, MAESTRO | `view` |
| Incident timeline, vuln tree | `mode` |
| Attack graphs | `group_by`, `collapse`, `max_nodes` |
| Privilege gradients | `group_by`, `collapse`, `max_nodes`, `keep`, `keep_ids` |
| Control flow graphs | `view`, `group_by`, `collapse`, `max_nodes` |

##### `build(details: str = "full") -> Dict[str, Any]`

Renders every picture with its interactive model. Returns `{"name", "description", "pictures": [{"id", "module", "title", "svg", "model"}], "links": [...]}`. `details="minimal"` keeps only labels, kinds, severity and structure. Raises `ValueError` if the manifest has problems.

##### `build_html(details: str = "full") -> str`

One offline interactive page: a tab per picture, with "Also in" links between them.

```python
engagement = Engagement("engagement.toml")
problems = engagement.validate()
if not problems:
    with open("engagement.html", "w", encoding="utf-8") as f:
        f.write(engagement.build_html())
```

### ReportOptions

Turns the interactive HTML export into a report: the picture's findings tables, a title, a logo, a classification banner (top and bottom) and a footer. Set it on any SVG-engine visualization with `format="html"`.

#### Import

```python
from usecvislib.svgengine.report import ReportOptions
```

#### Fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `title` | `str` | `None` | Report title (default: the picture's title) |
| `logo` | `str` | `None` | Image file (PNG, JPEG, GIF, SVG or WebP; at most 512 KB) or a base64 `data:image/...` URI |
| `classification` | `str` | `None` | Banner text at the top and bottom, e.g. `"CONFIDENTIAL"` |
| `footer` | `str` | `None` | Footer text |
| `redact` | `List[str]` | `[]` | Field and list labels to leave out (any case); `"description"` removes descriptions |
| `findings` | `bool` | `True` | `False` leaves the findings tables out |

Redaction removes the named fields from the details, the findings and the embedded model. It does not change the drawn picture.

```python
from usecvislib import AttackGraphs
from usecvislib.svgengine.report import ReportOptions

ag = AttackGraphs("network.tml", "review", format="html", render_engine="svg")
ag.report_options = ReportOptions(
    title="Perimeter review",
    classification="CONFIDENTIAL",
    footer="Q4 assessment",
    logo="logo.png",
    redact=["IP", "Owner"],
)
ag.build()  # writes review.html
```

`report_options` applies to `format="html"` with `render_engine="svg"`; other formats ignore it.

---

## Constants and Enums

Type-safe constants for configuration:

### Output Formats

```python
from usecvislib import OutputFormat

OutputFormat.PNG   # "png"
OutputFormat.PDF   # "pdf"
OutputFormat.SVG   # "svg"
OutputFormat.DOT   # "dot"

# Get all values
print(OutputFormat.values())  # ["png", "pdf", "svg", "dot"]
```

### Configuration Formats

```python
from usecvislib import ConfigFormat

ConfigFormat.TOML  # "toml"
ConfigFormat.JSON  # "json"
ConfigFormat.YAML  # "yaml"
```

### Node Types (Attack Graphs)

```python
from usecvislib import NodeType

NodeType.HOST           # "host"
NodeType.VULNERABILITY  # "vulnerability"
NodeType.PRIVILEGE      # "privilege"
NodeType.SERVICE        # "service"
NodeType.EXPLOIT        # "exploit"
```

### Gate Types (Attack Trees)

```python
from usecvislib import GateType

GateType.AND   # "AND"
GateType.OR    # "OR"
GateType.XOR   # "XOR"
GateType.NAND  # "NAND"
GateType.NOR   # "NOR"
```

### Element Types (Threat Models)

```python
from usecvislib import ElementType

ElementType.PROCESS    # "process"
ElementType.DATASTORE  # "datastore"
ElementType.EXTERNAL   # "external"
ElementType.DATAFLOW   # "dataflow"
ElementType.BOUNDARY   # "boundary"
```

### STRIDE Categories

```python
from usecvislib import STRIDECategory

STRIDECategory.SPOOFING               # "Spoofing"
STRIDECategory.TAMPERING              # "Tampering"
STRIDECategory.REPUDIATION            # "Repudiation"
STRIDECategory.INFORMATION_DISCLOSURE # "Information Disclosure"
STRIDECategory.DENIAL_OF_SERVICE      # "Denial of Service"
STRIDECategory.ELEVATION_OF_PRIVILEGE # "Elevation of Privilege"
```

### Binary Visualization Types

```python
from usecvislib import BinaryVisualization

BinaryVisualization.ENTROPY       # "entropy"
BinaryVisualization.DISTRIBUTION  # "distribution"
BinaryVisualization.WINDROSE      # "windrose"
BinaryVisualization.HEATMAP       # "heatmap"
BinaryVisualization.DIGRAPH       # "digraph"
BinaryVisualization.ALL           # "all"
```

### Risk Levels

```python
from usecvislib import RiskLevel

RiskLevel.CRITICAL  # "critical"
RiskLevel.HIGH      # "high"
RiskLevel.MEDIUM    # "medium"
RiskLevel.LOW       # "low"
RiskLevel.INFO      # "info"
```

### Default Values

```python
from usecvislib import DEFAULTS, COLORS

# Access default configuration
print(DEFAULTS["output_format"])  # OutputFormat.PNG
print(DEFAULTS["max_file_sizes"]["config"])  # 10485760 (10MB)

# Access color schemes
print(COLORS["risk"]["critical"])  # "#e74c3c"
```

---

## Utility Functions

### Configuration

```python
from usecvislib import (
    ConfigModel,
    ReadTomlFile,
    merge_dicts,
    stringify_dict
)

# Load style configurations
config = ConfigModel("config_attacktrees.tml")
style = config.get("at_neon")

# Read TOML file
data = ReadTomlFile("config.toml")

# Merge dictionaries (second takes priority)
base = {"color": "red", "size": 10}
override = {"color": "blue"}
result = merge_dicts(base, override)
# {"color": "blue", "size": 10}

# Convert dict values to strings (for Graphviz)
attrs = {"width": 2.5, "height": 100}
str_attrs = stringify_dict(attrs)
# {"width": "2.5", "height": "100"}
```

### Node Icons and Images

```python
from usecvislib.utils import process_node_image, resolve_icon_path

# Resolve bundled icon path
icon_path = resolve_icon_path("@icon:aws/compute/ec2.png")
# Returns absolute path to bundled icon

# Process node image in attributes dict
node_attrs = {"label": "Web Server", "image": "@icon:aws/compute/ec2.png"}
process_node_image(node_attrs, "webserver", logger)
# Modifies node_attrs in-place:
# - Resolves @icon: prefix to absolute path
# - Sets shape="none" for image display
# - Sets labelloc="b" to place label below image
```

**Using Icons in Templates:**

```toml
# Attack Tree with icons
[nodes]
WebServer = { label = "Web Server", image = "@icon:aws/compute/ec2.png" }
Database = { label = "Database", image = "@icon:aws/database/rds.png" }
Attacker = { label = "Attacker", image = "@icon:bootstrap/person-fill.svg" }

# Attack Graph with icons
[hosts.webserver]
label = "Web Server"
image = "@icon:aws/compute/ec2.png"

# Threat Model with icons
[processes.api]
name = "API Gateway"
image = "@icon:aws/networking/api-gateway.png"
```

**Bundled Icon Libraries:**

| Provider | Path Prefix | Examples |
|----------|-------------|----------|
| AWS | `@icon:aws/` | `aws/compute/ec2.png`, `aws/database/rds.png` |
| Azure | `@icon:azure/` | `azure/compute/vm.svg`, `azure/storage/blob.svg` |
| Bootstrap | `@icon:bootstrap/` | `bootstrap/shield.svg`, `bootstrap/server.svg` |

**Icon Behavior:**
- Icons are automatically sized and positioned
- By default, nodes with icons use `shape="none"` (no background shape)
- Font color is set to black for readability on white backgrounds
- User-specified `fontcolor` in templates takes precedence
- Custom images can use absolute or relative file paths

**Adding a Background Shape to Icon Nodes:**

By default, nodes with icons render cleanly without a background shape. If you want to display both an icon and a background shape (e.g., a colored box behind the icon), explicitly set the `shape` attribute in your configuration:

```toml
# Attack Tree - node with icon AND background shape
[nodes]
WebServer = {
    label = "Web Server",
    image = "@icon:aws/compute/ec2.png",
    shape = "box",           # Explicitly set shape to preserve it
    style = "filled",
    fillcolor = "#3498db"
}

# Attack Graph - host with icon AND background shape
[hosts.webserver]
label = "Web Server"
image = "@icon:aws/compute/ec2.png"
shape = "box3d"              # Explicitly set shape
style = "filled"
fillcolor = "#2ecc71"

# Threat Model - process with icon AND background shape
[processes.api]
name = "API Gateway"
image = "@icon:aws/networking/api-gateway.png"
shape = "ellipse"            # Explicitly set shape
```

When `shape` is explicitly set, the icon is positioned at the top-center of the node using Graphviz's native `image` attribute, allowing both the icon and the background shape to be visible.

---

### Security Utilities

```python
from usecvislib import (
    validate_input_path,
    validate_output_path,
    escape_dot_label,
    sanitize_node_id,
    SecurityError
)

# Validate paths for security
try:
    safe_path = validate_input_path("/path/to/file.toml")
    safe_output = validate_output_path("/path/to/output")
except SecurityError as e:
    print(f"Security violation: {e}")

# Escape special characters in DOT labels (prevents injection)
safe_label = escape_dot_label('User "Admin" <script>')
# 'User \"Admin\" &lt;script&gt;'

# Sanitize node IDs for safe Graphviz usage
safe_id = sanitize_node_id("node with spaces & special!")
# 'node_with_spaces___special_'
```

### Caching Utilities

```python
from usecvislib import (
    cached_result,
    content_hash,
    file_hash,
    StyleManager
)

# Calculate content hash (for cache invalidation)
hash_val = content_hash({"key": "value"})

# Calculate file hash
file_hash_val = file_hash("/path/to/file.toml")

# Cache decorator for expensive operations
@cached_result
def expensive_calculation(data):
    # ... complex computation
    return result

# Style manager with caching
style_mgr = StyleManager()
style = style_mgr.get_style("at_neon", "attacktrees")
```

### Logging

```python
from usecvislib import configure_logging, get_logger

# Configure library logging
configure_logging(level="DEBUG", log_file="usecvislib.log")

# Get a logger instance
logger = get_logger(__name__)
logger.info("Processing started")
logger.debug("Debug details...")
```

---

## Error Handling

### Exception Hierarchy

```python
from usecvislib import (
    USecVisLibError,     # Base exception for all library errors
    ConfigError,         # Configuration parsing/validation errors
    FileError,           # File I/O errors
    SecurityError,       # Security-related errors (path traversal, etc.)
    ValidationError,     # Data validation errors
    RenderError,         # Visualization rendering errors
    AnalysisError,       # Analysis operation errors
    AttackTreeError,     # Attack tree specific errors
    AttackGraphError,    # Attack graph specific errors
)
```

### Exception Handling

```python
from usecvislib import (
    AttackTrees,
    USecVisLibError,
    FileError,
    ConfigError,
    SecurityError,
    ValidationError,
    RenderError
)

try:
    at = AttackTrees("config.toml", "output")
    at.BuildAttackTree()
except FileError as e:
    print(f"File error: {e}")
    # File not found, permission denied, etc.
except ConfigError as e:
    print(f"Configuration error: {e}")
    # Invalid TOML/JSON/YAML syntax, missing required fields
except SecurityError as e:
    print(f"Security error: {e}")
    # Path traversal attempt, unsafe input
except ValidationError as e:
    print(f"Validation error: {e}")
    # Invalid node references, missing required data
except RenderError as e:
    print(f"Render error: {e}")
    # Graphviz errors, output generation failures
except USecVisLibError as e:
    print(f"Library error: {e}")
    # Catch-all for any library error
```

### Validation Before Processing

```python
from usecvislib import AttackGraphs

ag = AttackGraphs("network.toml", "graph")
errors = ag.validate()

if errors:
    print("Validation failed:")
    for error in errors:
        print(f"  - {error}")
else:
    ag.BuildAttackGraph()
```

### Safe Path Validation

```python
from usecvislib import validate_input_path, validate_output_path, SecurityError

try:
    # Validates path is safe (no traversal, within allowed directories)
    safe_input = validate_input_path("/path/to/config.toml")
    safe_output = validate_output_path("/path/to/output")
except SecurityError as e:
    print(f"Unsafe path: {e}")

---

## Advanced Usage

### Custom Workflow

```python
from usecvislib import AttackTrees

at = AttackTrees("attack.toml", "output", styleid="at_neon")

# Step 1: Load data
data = at.load()
print(f"Loaded tree: {data['tree']['name']}")

# Step 2: Validate
errors = at.validate()
if errors:
    raise ValueError(f"Invalid tree: {errors}")

# Step 3: Get stats before rendering
stats = at.get_tree_stats()
print(f"Nodes: {stats['total_nodes']}, Edges: {stats['total_edges']}")

# Step 4: Render to internal graph
at.Render()

# Step 5: Save to multiple formats
for fmt in ["png", "pdf", "svg"]:
    at.format = fmt
    at.draw(f"output_{fmt}")
```

### Loading from String/Dict

```python
from usecvislib import AttackTrees
import json

# Load configuration from API response
api_response = '{"tree": {"name": "Test", "root": "Root"}, "nodes": {...}, "edges": {...}}'
config = json.loads(api_response)

at = AttackTrees("", "output")  # Empty input file
at.inputdata = config  # Set data directly
at.Render()
at.draw()
```

### Batch Processing

```python
from usecvislib import AttackTrees
from pathlib import Path

input_dir = Path("./configs")
output_dir = Path("./output")

for config_file in input_dir.glob("*.toml"):
    output_name = output_dir / config_file.stem

    at = AttackTrees(str(config_file), str(output_name))
    try:
        at.BuildAttackTree()
        print(f"Generated: {output_name}.png")
    except Exception as e:
        print(f"Failed: {config_file} - {e}")
```

### Combining Multiple Analyses

```python
from usecvislib import AttackGraphs

ag = AttackGraphs("network.toml", "graph")
ag.load()

# Get comprehensive analysis
stats = ag.get_graph_stats()
critical = ag.analyze_critical_nodes(top_n=5)

# Find paths to all high-value targets
targets = ["priv_db_admin", "priv_domain_admin", "crown_jewels"]
all_paths = {}

for target in targets:
    paths = ag.find_attack_paths("attacker", target)
    if paths:
        all_paths[target] = {
            "paths": paths,
            "shortest": ag.shortest_path("attacker", target)
        }

# Generate report
print("Security Analysis Report")
print("=" * 50)
print(f"Network: {stats['name']}")
print(f"Hosts: {stats['total_hosts']}")
print(f"Critical vulnerabilities: {stats['critical_vulnerabilities']}")
print(f"\nTop Critical Nodes:")
for node in critical:
    print(f"  - {node['label']}: criticality {node['criticality_score']}")

print(f"\nAttack Paths Found:")
for target, data in all_paths.items():
    print(f"  {target}: {len(data['paths'])} paths, shortest: {len(data['shortest'])}")
```

---

## Integration Examples

### Flask Web Application

```python
from flask import Flask, request, send_file
from usecvislib import AttackTrees
import tempfile
import os

app = Flask(__name__)

@app.route('/generate', methods=['POST'])
def generate_attack_tree():
    config = request.json

    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = os.path.join(tmpdir, "config.json")
        output_file = os.path.join(tmpdir, "output")

        # Save config
        import json
        with open(config_file, 'w') as f:
            json.dump(config, f)

        # Generate visualization
        at = AttackTrees(config_file, output_file, format="png")
        at.BuildAttackTree()

        return send_file(
            f"{output_file}.png",
            mimetype='image/png'
        )
```

### Jupyter Notebook

```python
from usecvislib import BinVis
from IPython.display import Image, display

# Analyze binary
bv = BinVis("sample.bin", "analysis")
bv.BuildBinVis("all")

# Display in notebook
display(Image("analysis_entropy.png"))
display(Image("analysis_distribution.png"))

# Show stats
stats = bv.get_file_stats()
print(f"File size: {stats['file_size']:,} bytes")
print(f"Entropy: {stats['entropy']:.4f}")
```

### CI/CD Pipeline (Security Gate)

```python
#!/usr/bin/env python3
"""Security analysis gate for CI/CD pipeline."""

from usecvislib import AttackGraphs
import sys

def analyze_security(config_file: str, max_critical: int = 0) -> bool:
    """Analyze attack graph and fail if too many critical paths exist."""

    ag = AttackGraphs(config_file, "analysis")
    ag.load()

    # Validate configuration
    errors = ag.validate()
    if errors:
        print("Configuration errors:")
        for e in errors:
            print(f"  - {e}")
        return False

    # Get statistics
    stats = ag.get_graph_stats()

    # Check critical vulnerabilities
    if stats['critical_vulnerabilities'] > max_critical:
        print(f"FAIL: {stats['critical_vulnerabilities']} critical vulnerabilities "
              f"(max allowed: {max_critical})")
        return False

    # Check for paths to crown jewels
    paths = ag.find_attack_paths("attacker", "crown_jewels")
    if paths:
        print(f"WARNING: {len(paths)} attack paths to crown jewels found")
        shortest = ag.shortest_path("attacker", "crown_jewels")
        print(f"  Shortest path: {len(shortest)} steps")

    print("PASS: Security analysis complete")
    return True

if __name__ == "__main__":
    config = sys.argv[1] if len(sys.argv) > 1 else "network.toml"
    success = analyze_security(config)
    sys.exit(0 if success else 1)
```

### Report Generation

```python
from usecvislib import ThreatModeling
from datetime import datetime

def generate_security_report(config_file: str, output_dir: str):
    """Generate comprehensive security report."""

    tm = ThreatModeling(config_file, f"{output_dir}/diagram")
    tm.load()

    # Generate visualization
    tm.BuildThreatModel()

    # Analyze STRIDE threats
    threats = tm.analyze_stride()

    # Generate STRIDE report
    tm.generate_stride_report(f"{output_dir}/stride_report.md")

    # Generate summary
    stats = tm.get_model_stats()

    summary = f"""
# Security Assessment Report

**Generated:** {datetime.now().strftime("%Y-%m-%d %H:%M")}
**Model:** {tm.inputdata['model'].get('name', 'Unknown')}

## System Overview

| Metric | Count |
|--------|-------|
| Processes | {stats['total_processes']} |
| Data Stores | {stats['total_datastores']} |
| External Entities | {stats['total_externals']} |
| Data Flows | {stats['total_dataflows']} |
| Trust Boundaries | {stats['total_boundaries']} |
| Flows Crossing Boundaries | {stats['flows_crossing_boundaries']} |

## Threat Summary

| Category | Count |
|----------|-------|
"""

    for category, threat_list in threats.items():
        summary += f"| {category} | {len(threat_list)} |\n"

    with open(f"{output_dir}/summary.md", "w") as f:
        f.write(summary)

    print(f"Report generated in {output_dir}/")

# Usage
generate_security_report("threat_model.toml", "./reports")
```

---

## See Also

- [CLI Guide](CLI_GUIDE.md) - Command-line interface reference
- [Custom Diagrams Guide](CUSTOM_DIAGRAMS_GUIDE.md) - Custom diagrams documentation
- [README](../README.md) - Project overview and installation
- [Templates](../templates/) - Example configuration files
- [Render Gallery](https://vulnex.github.io/usecvislib-gallery/) - Every template, engine and style preset, rendered

---

**USecVisLib** v0.7.2 - Universal Security Visualization Library
