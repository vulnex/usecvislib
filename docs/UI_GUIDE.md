# USecVisLib Web UI Guide

**Version:** 0.7.2

This guide covers the web-based user interface for USecVisLib.

## Overview

The USecVisLib web application provides an intuitive interface for creating security visualizations. It connects to the FastAPI backend and offers all the same features available through the CLI and Python API.

## Accessing the Web UI

```bash
# Start the API server (from the repository root)
uvicorn api.main:app --reload --port 8000

# Start the frontend (in another terminal)
cd frontend
npm run dev

# Open http://localhost:3000 in your browser
```

Or with Docker:
```bash
docker-compose up -d
# Open http://localhost:3000
```

## Navigation Structure

The UI is organized into three main areas:

### Header Bar

Located at the top of the screen:

| Element | Icon | Description |
|---------|------|-------------|
| Logo | Shield | USecVisLib branding and title |
| Tagline | - | "Universal Security Visualization Library" |
| Documentation | Book | Opens the documentation panel |
| Settings | Gear | Opens application settings |
| Clean | Trash | Resets all visualization panels |

### Primary Tabs

The main navigation tabs for visualization modules:

| Tab | Icon | Description |
|-----|------|-------------|
| **Attack Trees** | 🌳 | Create hierarchical attack scenario diagrams |
| **Attack Graphs** | 🕸️ | Visualize network attack paths |
| **Threat Modeling** | 🔍 | Build Data Flow Diagrams with STRIDE |
| **Custom Diagrams** | 🎨 | Create user-defined diagrams with custom schemas |
| **Mermaid** | 🧜 | Render Mermaid syntax to images |
| **Cloud** | ☁️ | Cloud architecture diagrams with provider icons |
| **Architecture** | 🏗️ | Component diagrams and dependency graphs |
| **Privilege Gradient** | 🛡️ | Trust zone visualization with inversion detection |
| **Matrix** | ▦ | Scorecards and coverage grids: rows by columns, each cell in a named state (SVG engine only) |
| **Trend** | 📈 | Metrics over time across snapshots: hosts, findings by severity, exploitable paths |
| **Control Flow** | 🔀 | A function's basic blocks or the call graph: loops, complexity, dangerous and input calls, paths, drift between builds |
| **Binary Analysis** | 📊 | Analyze binary file patterns |

### Tools Dropdown

Click the "Tools" button to access utility features:

| Tool | Icon | Description |
|------|------|-------------|
| **CVSS Calculator** | Target | Calculate CVSS 3.1 and 4.0 scores with vector import |
| **Format Converter** | Refresh | Convert between TOML, JSON, YAML, and Mermaid |
| **Batch Processing** | Package | Process multiple files at once |
| **Data Export** | Upload | Export data to JSON, CSV, YAML, Markdown, or Mermaid |
| **File Compare** | Split | Compare two configuration files; drift pictures for attack graphs and privilege gradients |
| **Engagement** | Compass | The pictures of one assessment, linked, in one view |

---

## Tools Reference

### CVSS Calculator

Calculate CVSS scores interactively. Supports both CVSS 3.1 and CVSS 4.0.

**Features:**
- **Version Toggle**: Switch between CVSS 4.0 (default) and CVSS 3.1
- **Vector Import**: Paste a vector string to auto-configure all metrics
- **Real-time Calculation**: Score updates as you select metrics
- **Copy Support**: Copy vector string or score to clipboard

**Usage:**
1. Select CVSS version (4.0 is default)
2. Select metric values using the dropdowns or buttons
3. Score calculates automatically in real-time
4. Vector string is generated automatically
5. Copy the vector or score to clipboard

**Vector Import:**
1. Paste a CVSS vector string in the import field (e.g., `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`)
2. Click "Import" or press Enter
3. Version is auto-detected and calculator switches to the correct tab
4. All metrics are populated from the vector

**CVSS 4.0 Metrics (11 base + optional):**
- **Attack Vector (AV)**: Network, Adjacent, Local, Physical
- **Attack Complexity (AC)**: Low, High
- **Attack Requirements (AT)**: None, Present
- **Privileges Required (PR)**: None, Low, High
- **User Interaction (UI)**: None, Passive, Active
- **Vulnerable System Impact**: Confidentiality (VC), Integrity (VI), Availability (VA)
- **Subsequent System Impact**: Confidentiality (SC), Integrity (SI), Availability (SA)
- **Exploit Maturity (E)**: Not Defined, Attacked, POC, Unreported (optional)

**CVSS 3.1 Metrics (8 base):**
- **Attack Vector (AV)**: Network, Adjacent, Local, Physical
- **Attack Complexity (AC)**: Low, High
- **Privileges Required (PR)**: None, Low, High
- **User Interaction (UI)**: None, Required
- **Scope (S)**: Unchanged, Changed
- **Confidentiality (C)**: None, Low, High
- **Integrity (I)**: None, Low, High
- **Availability (A)**: None, Low, High

**Severity Ranges:**
| Score | Severity | Color |
|-------|----------|-------|
| 9.0-10.0 | Critical | Dark Red |
| 7.0-8.9 | High | Red |
| 4.0-6.9 | Medium | Orange |
| 0.1-3.9 | Low | Green |
| 0.0 | None | Blue |

---

### Format Converter

Convert configuration files between TOML, JSON, YAML, and Mermaid formats.

**Usage:**
1. Upload a configuration file (TOML, JSON, or YAML)
2. Source format is auto-detected
3. Select target format from dropdown
4. Click "Convert"
5. Preview the converted content
6. Download or copy to clipboard

**Supported Conversions:**
- TOML → JSON, YAML, Mermaid
- JSON → TOML, YAML, Mermaid
- YAML → TOML, JSON, Mermaid

**Mermaid Export:**
- Mermaid is an **output-only** format (cannot be used as input)
- Output files use `.mmd` extension
- Visualization type is auto-detected (attack tree, threat model, attack graph)
- Mermaid syntax can be rendered in:
  - GitHub/GitLab markdown files
  - VS Code with Mermaid extension
  - Documentation tools (Docusaurus, MkDocs)
  - Online Mermaid Live Editor

**Example Mermaid Output:**
```mermaid
flowchart TD
    %% Attack Tree

    root(["Compromise System"])
    attack1["SQL Injection"]
    attack2["XSS Attack"]

    root --> attack1
    root --> attack2
```

---

### Batch Processing

Process multiple configuration files at once.

**Usage:**
1. Drag & drop multiple files (up to 20)
2. Select visualization mode (Attack Tree, Attack Graph, Threat Model, Binary)
3. Choose output format and style
4. Enable "Collect Statistics" for aggregate stats
5. Click "Process All Files"
6. Download individual results or "Download All"

**Features:**
- Progress bar during processing
- Success/failure indicators per file
- Aggregate statistics (total nodes, edges, CVSS averages)
- Error messages for failed files

---

### Data Export

Export configuration data to various formats for reporting.

**Usage:**
1. Upload a configuration file
2. View detected sections (hosts, vulnerabilities, nodes, etc.)
3. Select export format (JSON, CSV, YAML, Markdown, Mermaid)
4. For CSV/Markdown, optionally select a specific section
5. Enable "Include Statistics" for metadata
6. Click "Export Data"
7. Preview and download

**Export Formats:**
| Format | Best For | Notes |
|--------|----------|-------|
| JSON | Programmatic use | Full structure preserved |
| CSV | Spreadsheets | One section at a time |
| YAML | Human readability | Clean, readable format |
| Markdown | Documentation | Tables for reports |
| Mermaid | Diagrams in docs | .mmd syntax for rendering |

**Mermaid Export:**
- Converts visualization data to Mermaid diagram syntax
- Auto-detects visualization type (attack tree, threat model, attack graph)
- Output can be embedded in GitHub/GitLab README files
- Compatible with documentation tools and Mermaid Live Editor

---

### File Compare

Compare two configuration files (**Two versions**), or an ordered series of
versions (**Series**), to track changes.

**Usage:**
1. Upload the original (old) file
2. Upload the modified (new) file
3. Enable "Generate Markdown Report" if needed
4. Click "Compare Files"
5. Review the diff results
6. Download the report

**Change Types:**
| Type | Color | Symbol |
|------|-------|--------|
| Added | Green | + |
| Removed | Red | - |
| Modified | Yellow | ~ |

**Features:**
- Deep comparison of nested structures
- Smart list matching using ID fields
- Path display (e.g., `hosts.webserver.ip`)
- Old/new value preview
- Summary statistics
- Downloadable Markdown report

**Drift picture:** for two attack graphs, two privilege gradients or two
control flow graphs, File Compare also draws what changed as an interactive picture. Added, removed and
modified elements are marked, and a **change** filter picks them out. Tick
**Only changes and their neighbours** to hide the rest. **Export HTML** saves
the drift picture as an offline page. See
[Drift pictures](INTERACTIVE_GUIDE.md#drift-pictures).

The drift picture takes the same [grouping options](#grouping-attack-graphs-and-privilege-gradients)
as the panels (the groups are those of the modified file); **Redraw** applies
them. For privilege gradients, a **Privilege inversions** table lists the
inversions the modified file adds (**New**), changes (**Changed**: trust gap
or severity) and removes (**Fixed**); clicking a row selects that connection
in the picture. For control flow graphs, a **View** select (function or
call graph) replaces the grouping options; blocks match by address, so a
patch shows as added, removed and modified blocks.

**Series:** add 2 to 20 versions of one configuration (snapshots, weekly
exports...). They are listed sorted by name; the arrows reorder them, oldest
first. **Compare N Versions** shows a row per step (v1 → v2, v2 → v3, ...)
with the counts of added, removed and modified elements, and a **Net** row
from the first version to the last. Something added in one step and removed
in a later one shows in the steps only. **Changes** lists a step's changes;
**Open** compares that pair as two versions, with its drift picture for
attack graphs and privilege gradients.

### Engagement

Show the pictures of one assessment together, linked.

**Usage:**
1. Choose the engagement manifest and the config files it names, together
   (drag and drop or click to browse). Example:
   `templates/engagements/log4shell_response`.
2. Each picture gets its own tab, with the full interactive view.
3. Click an element: its details list **Also in: <picture> · <element>** for
   the same CVE, CWE, MITRE ATT&CK or ATLAS id, or the same name, in another
   picture. A click opens that picture on it.
4. **Export HTML** saves the whole engagement as one offline page with the
   same tabs and links.

See [Engagements](INTERACTIVE_GUIDE.md#engagements-several-pictures-linked)
for the manifest format.

---

## Panel Components

Each visualization panel contains:

### Input Section

1. **File Upload Area**
   - Drag & drop files
   - Click to browse
   - Supports TOML, JSON, and YAML files

2. **Code Editor**
   - Syntax highlighting for TOML/JSON/YAML
   - Real-time validation
   - Line numbers
   - Error indicators

3. **Options Row**
   - Output format selector (PNG, SVG, PDF)
   - Style preset selector
   - Additional module-specific options, e.g. the Incident Timeline's **Mode**, **Time axis** (clock
     time; relative offsets from the first event for runs of milliseconds to minutes; or ordinal,
     one slot per event in order, for bursts in a long run, SVG engine) and **Time
     labels** (clock, relative `+0.42 s`, none). "From file" keeps the file's `[incident]` values.

4. **Action Buttons**
   - Visualize - Generate the diagram
   - Analyze - Get statistics
   - Validate - Check configuration syntax
   - Download - Save the generated image

### Output Section

1. **Visualization Display**
   - Zoomable image viewer
   - Pan controls
   - Fit-to-screen button

2. **Statistics Panel**
   - Node/edge counts
   - CVSS statistics
   - Module-specific metrics

3. **Analysis Results**
   - Validation status
   - STRIDE analysis (threat models)
   - Attack paths (attack graphs)

## Interactive View (SVG Engine)

With **Engine** set to *SVG (modern)*, the preview of the SVG-engine
modules is interactive (the Matrix tab always uses it), whatever the **Output Format** (which only decides
what **Download** saves):

- **Details**: hover for a tooltip, click a node, connection or group for the
  details panel (fields, threats, CVEs, incidents, mitigations...).
- **Search** (`/`, Enter steps through matches), **Filters** (kind, severity,
  group and module dimensions such as zone, coverage, lane, STRIDE).
- **Neighbours** / **2 hops** from the details panel.
- **Reachability**: **Reaches →** shows everything a node leads to, **←
  Reached from** everything that leads to it, with hop counts.
- **Overlays**: STRIDE, coverage, impact, critical nodes, inversions, cycles,
  cross-layer chains, timeline response metrics, loops, sinks, inputs,
  unreachable blocks, complexity and exposure (control flow graphs).
- **Attack paths** (Attack Graphs): pick a source and a target under
  **Paths**; paths are searched in the browser and follow a what-if scenario.
  Control flow graphs have the same **Paths** picker for blocks or functions
  (control-flow reachability, not data flow).
- **What-if**: in the details panel, **Mark patched** (attack-graph
  vulnerabilities and exploits), **Block** (connections), **Remove influence**
  (privilege gradients), **Mitigate** (each threat of a threat model), or
  **Remove block** / **Remove function** / **Block edge** (control flow graphs). A
  scenario bar shows the effect before → after: attack paths, targets still
  reachable, inversions left, open threats. **Undo** or **Reset** takes changes
  back. In an exported page, `#whatif=` links restore a scenario. See
  [What-if scenarios](INTERACTIVE_GUIDE.md#what-if-scenarios).
- **Folding** (Attack Trees): fold to a depth, collapse / expand a node.
- **Export HTML** / **minimal**: download the interactive page.
- **Report ▾**: export the page as a report, with the picture's findings, a
  title, a classification banner, a footer, a logo, and field labels to leave
  out (e.g. `IP, Owner`). See [Reports](INTERACTIVE_GUIDE.md#reports).
- **Keyboard**: arrow keys move between nodes, Enter selects, Esc clears.

A Graphviz preview shows a tip pointing to the SVG engine. Full
reference: [INTERACTIVE_GUIDE.md](INTERACTIVE_GUIDE.md).

---

## Node Icons and Images

USecVisLib supports adding icons and images to nodes in Attack Trees, Attack Graphs, and Threat Models.

### Using Bundled Icons

The library includes 3000+ bundled icons organized by provider:

| Provider | Description | Examples |
|----------|-------------|----------|
| **AWS** | AWS architecture icons | EC2, S3, Lambda, RDS, VPC, CloudFront |
| **Azure** | Microsoft Azure icons | VM, Blob Storage, Functions, SQL Database |
| **Bootstrap** | General-purpose icons | Server, Database, Shield, Lock, User |

**Icon Syntax:**

Use the `@icon:` prefix followed by the path within the icons folder:

```toml
[nodes]
WebServer = { label = "Web Server", image = "@icon:aws/compute/ec2.png" }
Database = { label = "Database", image = "@icon:aws/database/rds.png" }
Firewall = { label = "Firewall", image = "@icon:bootstrap/shield.svg" }
```

### Using Custom Images

You can also use custom images with absolute or relative file paths:

```toml
[nodes]
CustomNode = { label = "My Node", image = "/path/to/custom-icon.png" }
```

### Icon Behavior

When a node has an `image` attribute:
- By default, node shape is set to `shape="none"` (no background)
- Image appears above the node label
- Font color is automatically set to black for readability
- User-specified fontcolor in templates takes precedence

### Adding Background Shapes to Icon Nodes

If you want to display both an icon and a background shape (e.g., a colored box behind the icon), explicitly set the `shape` attribute in your configuration:

```toml
[nodes]
"Web Server" = {
    image = "@icon:aws/compute/ec2.png",
    shape = "box",           # Explicitly set shape to keep it
    style = "filled",
    fillcolor = "#3498db"
}
```

When `shape` is explicitly set, the icon appears at the top-center of the node while the background shape remains visible.

### Icon-Enabled Templates

Several templates include icons by default:
- `network_infrastructure_with_icons.tml` - Network topology with device icons
- `aws_cloud_security.tml` - AWS architecture with service icons

Templates with icons have `_with_icons` in their filename. Non-icon versions are also available for comparison.

---

## Grouping (Attack Graphs and Privilege Gradients)

Large attack graphs and privilege gradients can draw groups of hosts or
components as one summary card. The Attack Graph and Privilege Gradient
panels (and the drift picture in File Compare) have these options, under
the engine and style:

| Option | What it does |
|--------|--------------|
| **Group by** | Attack graphs: a host field (e.g. `zone`, `os`) or `ip/N` (networks such as `ip/24`). Privilege gradients: a component field (e.g. `role`); groups never span zones. Empty: as in the file (`graph.group_by` / `gradient.group_by`). |
| **Collapse** | *As in the file*, *None*, *All groups*, *Largest first, up to a node count* (with **Node target**), or *Chosen groups*: tick the groups to collapse. The list comes from the file and the Group by value. |
| **Keep components in an inversion** | Privilege gradients: the members of a collapsed group that take part in an inversion stay drawn next to its card. |

With the SVG engine, selecting a collapsed card shows **Expand this group**:
the picture is drawn again with that group open and the others still
collapsed. A group the file collapses or opens itself
(`[groups."<id>"] collapsed = true` / `false`) always follows the file: it
shows as *set in the file* in the list, and its card says so instead of
offering Expand. Downloads (PNG, PDF, SVG, Graphviz) use the same options.

## Advanced Graph Analysis (Attack Graphs)

The Attack Graphs panel includes advanced analysis features powered by NetworkX:

### Available Analysis Types

| Feature | Button | Description |
|---------|--------|-------------|
| **Graph Metrics** | Graph Metrics | Density, diameter, cycles, SCCs, DAG status |
| **Centrality** | Centrality Analysis | Betweenness, closeness, and PageRank rankings |
| **Chokepoints** | Find Chokepoints | Critical bottleneck nodes |
| **Attack Surface** | Attack Surface | Entry points with reachability scores |
| **Vulnerability Impact** | Analyze Impact | Impact score for a specific vulnerability |

### Using Advanced Analysis

1. **Upload an attack graph configuration** (TOML, JSON, or YAML)
2. **Scroll to "Advanced Graph Analysis"** section
3. **Click any analysis button** to run that analysis
4. **View results** in the corresponding results panel below

### Understanding Results

#### Graph Metrics
- **Density**: How connected the graph is (0-1)
- **Diameter**: Longest shortest path between any two nodes
- **Cycles**: Number of circular paths (should be 0 for DAGs)
- **SCCs**: Strongly connected components count
- **Is DAG**: Whether the graph is a Directed Acyclic Graph

#### Centrality Rankings
- **B (Betweenness)**: How often a node appears on shortest paths
- **C (Closeness)**: How close a node is to all others
- **PR (PageRank)**: Node importance based on incoming links

#### Chokepoints
- Nodes marked **CRITICAL** have the highest betweenness scores
- In/Out degrees show connectivity
- Securing chokepoints disrupts multiple attack paths

#### Attack Surface
- Entry points sorted by **reachable nodes**
- Higher reachability = larger attack surface
- Direct connections shown as out-degree

#### Vulnerability Impact
- Enter a vulnerability ID from your graph
- **Impact Score**: Calculated from CVSS and reachability
- **Reachable Nodes**: How many nodes can be compromised
- **Affected Hosts**: Number of hosts impacted

## Custom Diagrams Panel

The Custom Diagrams panel allows you to create user-defined diagrams with custom node and edge types.

### Sub-Tabs

The panel has three sub-tabs:

| Tab | Description |
|-----|-------------|
| **Templates** | Browse and select from 6 built-in templates |
| **Import** | Upload an existing TOML/JSON/YAML configuration |
| **Editor** | Write custom diagram configuration from scratch |

### Templates Tab

Pre-built templates to get started quickly:

| Template | Description |
|----------|-------------|
| `simple_flowchart` | Basic process flow with start/end/decision nodes |
| `network_topology` | Three-tier network architecture |
| `process_flow` | Business process diagram |
| `org_chart` | Organizational hierarchy |
| `er_diagram` | Entity-relationship model |
| `state_machine` | State transition diagram |

**Usage:**
1. Click on a template card to select it
2. Template configuration loads into the editor
3. Modify as needed
4. Click "Generate" to create the visualization

### Import Tab

Upload existing configuration files:

1. Drag & drop or click to upload
2. Supports TOML, JSON, and YAML formats
3. Configuration loads into the editor
4. Modify and generate

### Shape Gallery

Click "Shape Gallery" to browse all 55+ available shapes:

| Category | Shapes |
|----------|--------|
| **Basic** | box, ellipse, circle, diamond, triangle, parallelogram |
| **3D** | box3d, cylinder, folder |
| **Arrows** | rarrow, larrow, rpromoter, lpromoter |
| **Special** | star, note, tab, component, cds, signature |
| **Records** | record, Mrecord |
| **Network** | cloud, firewall, server, database, laptop |

**Click any shape** to copy its ID to clipboard for use in your configuration.

### Configuration Options

| Option | Description |
|--------|-------------|
| **Style** | Choose from 6 style presets (default, dark, corporate, neon, blueprint, pastel) |
| **Format** | Output format (PNG, SVG, PDF) |
| **Layout** | Layout algorithm (hierarchical, circular, radial, force) |
| **Direction** | Graph direction (TB, BT, LR, RL) - for hierarchical layout |

### Example Configuration

```toml
[diagram]
title = "My Diagram"
layout = "hierarchical"
direction = "TB"
style = "cd_default"

[schema.nodes.process]
shape = "rectangle"
required_fields = ["name"]
style = { fillcolor = "#3498DB", fontcolor = "white" }

[schema.edges.flow]
style = "solid"
arrowhead = "normal"
color = "#333333"

[[nodes]]
id = "start"
type = "process"
name = "Start Here"

[[nodes]]
id = "end"
type = "process"
name = "End Here"

[[edges]]
from = "start"
to = "end"
type = "flow"
```

---

## Mermaid Diagrams Panel

The Mermaid Diagrams panel renders Mermaid syntax to PNG/SVG images using mermaid-cli.

### Features

- **Live Editor**: Write Mermaid syntax directly with syntax highlighting
- **Template Browser**: Pre-built templates for common diagram types
- **Theme Support**: Choose from default, dark, forest, and neutral themes
- **Background Colors**: Customize diagram background (white, transparent, custom)
- **Zoom Support**: Pan and zoom the generated visualization

### Supported Diagram Types

| Type | Description | Example Use Case |
|------|-------------|------------------|
| **Flowchart** | Process flows and workflows | Software architecture, decision trees |
| **Sequence** | Interaction diagrams | API flows, authentication sequences |
| **Class** | UML class diagrams | Object-oriented design |
| **State** | State machine diagrams | Workflow states, UI states |
| **ER** | Entity-relationship diagrams | Database schemas |
| **Gantt** | Project timelines | Project planning |
| **Pie** | Pie charts | Data visualization |
| **Mindmap** | Mind mapping | Brainstorming, note-taking |
| **Timeline** | Chronological events | History, roadmaps |

### Usage

1. **Select a template** or write Mermaid syntax in the editor
2. **Choose theme** (default, dark, forest, neutral)
3. **Set background** color if needed
4. **Click "Generate"** to render the diagram
5. **Use zoom controls** to explore the visualization
6. **Download** the generated image

### Example Configuration (TOML)

```toml
[mermaid]
title = "User Authentication Flow"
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

### Template Categories

| Category | Templates |
|----------|-----------|
| **Flowcharts** | Basic flowchart, decision tree, process flow |
| **Sequence** | API flow, authentication, microservices |
| **Class** | UML patterns, inheritance, composition |
| **State** | State machines, UI states |
| **ER** | Database schemas, relationships |

---

## Cloud Diagrams Panel

The Cloud Diagrams panel creates cloud architecture visualizations using provider-specific icons.

### Features

- **Multi-Provider Support**: AWS, Azure, GCP, Kubernetes, and generic icons
- **Cluster Support**: Group related components visually
- **Template Browser**: Pre-built architecture patterns
- **Edge Labels**: Annotate connections between components
- **Zoom Support**: Pan and zoom the generated visualization

### Supported Providers

| Provider | Icon Categories |
|----------|-----------------|
| **AWS** | Compute, Database, Network, Security, Storage, Analytics, ML |
| **Azure** | Compute, Database, Network, Security, Storage, AI, DevOps |
| **GCP** | Compute, Database, Network, Security, Storage, ML |
| **Kubernetes** | Pods, Services, Deployments, ConfigMaps, Secrets |
| **Generic** | Servers, databases, users, networks |

### Usage

1. **Select a template** from the template browser or write configuration
2. **Define nodes** with provider icons
3. **Create clusters** to group related components
4. **Add edges** to show connections
5. **Click "Generate"** to render the diagram
6. **Download** the generated image

### Example Configuration (TOML)

```toml
[diagram]
title = "AWS Web Application"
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
    label = "Web Servers"

[[nodes]]
id = "users"
icon = "aws.general.User"
label = "Users"

[[nodes]]
id = "rds"
icon = "aws.database.RDS"
label = "PostgreSQL"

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

### Template Categories

| Category | Templates |
|----------|-----------|
| **Security** | Zero Trust Architecture, Security Monitoring |
| **Microservices** | Container orchestration, service mesh |
| **Infrastructure** | Web apps, data pipelines, serverless |

### Icon Naming Convention

Icons follow the pattern: `provider.category.ServiceName`

Examples:
- `aws.compute.EC2`
- `aws.database.RDS`
- `aws.network.VPC`
- `azure.compute.VirtualMachine`
- `gcp.compute.ComputeEngine`
- `k8s.compute.Pod`

---

## Architecture Panel

The Architecture panel provides two diagram types for software architecture documentation: **Component Diagrams** and **Dependency Graphs**. Switch between them using the diagram type toggle at the top of the panel.

### Diagram Type Toggle

| Type | Description |
|------|-------------|
| **Component Diagram** | Layered architecture views with typed components organized into tiers |
| **Dependency Graph** | Module relationship analysis with SLOC sizing, group coloring, and circular dependency detection |

### Features

- **Diagram Type Selector**: Toggle between Component Diagram and Dependency Graph
- **Dynamic Style Selector**: Shows `cd_*` styles for component diagrams, `dg_*` styles for dependency graphs
- **Template Detection**: Auto-detects config type and suggests correct diagram type if mismatched
- **Config Editor**: Inline TOML/JSON/YAML editor with syntax awareness

### Actions

| Button | Description |
|--------|-------------|
| **Generate Visualization** | Render the selected diagram type as an image |
| **Analyze Structure** | Get statistics without rendering |
| **Validate** | Check configuration for structural errors |

### Results

**Component Diagram stats:**
- Title, total layers, total components, total connections
- Components per layer breakdown

**Dependency Graph stats:**
- Title, total modules, total dependencies, total circular dependencies
- Internal vs external module counts
- Groups list

### Component Diagram Style Presets

| Style ID | Description |
|----------|-------------|
| `cd_default` | Clean professional look with colored layer backgrounds |
| `cd_blueprint` | Technical blueprint style |
| `cd_minimal` | Minimalist grayscale |
| `cd_dark` | Dark theme with light text |

### Dependency Graph Style Presets

| Style ID | Description |
|----------|-------------|
| `dg_default` | Clean professional look with group coloring |
| `dg_dark` | Dark theme |
| `dg_minimal` | Minimalist grayscale |
| `dg_coupling` | Coupling-focused visualization |

### Example Configuration (Component Diagram - TOML)

```toml
title = "Web Application Architecture"

[[layers]]
name = "Client Tier"
order = 1

  [[layers.components]]
  id = "browser"
  name = "Web Browser"
  type = "frontend"
  tech = "React SPA"

[[layers]]
name = "API Tier"
order = 2

  [[layers.components]]
  id = "gateway"
  name = "API Gateway"
  type = "service"
  tech = "Nginx + Lua"

[[connections]]
from = "browser"
to = "gateway"
label = "HTTPS"
style = "sync"
```

### Example Configuration (Dependency Graph - TOML)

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

---

## Trend Panel

The Trend panel draws how metrics evolve across snapshots: one panel per
metric, all sharing the time axis. Series that name the same `panel` are
drawn together, and a panel can stack its series (e.g. findings by
severity). Start from `templates/trends/engagement_metrics.toml`; the
format is described in `usecvislib/trend.py`.

| Control | Description |
|---------|-------------|
| **Output Format** | PNG, SVG or PDF (Matplotlib; there is no interactive view) |
| **Style** | `tr_default`, `tr_light`, `tr_dark`, `tr_print`, `tr_minimal`, `tr_corporate` |
| **Generate Visualization** | Draw the chart |
| **Analyze** | Series, panels, points and time span, and per series its first, last, min, max and change |
| **Validate** | Check the definition (no series, series without points, repeated names, unknown kinds) |

## Control Flow Panel

The Control Flow tab (🔀) draws a control flow graph you supply, written by
hand or imported from radare2, rizin or Ghidra (see
[Importers](CONTROL_FLOW_GUIDE.md#importers-radare2-rizin-and-ghidra); the
panel takes the resulting config): one function's basic blocks with their
instructions, or the call graph. Start from `templates/control-flow/`. Full
guide: [Control Flow Graph Guide](CONTROL_FLOW_GUIDE.md).

| Control | Description |
|---------|-------------|
| **Output Format** | PNG, SVG, PDF (and HTML with the SVG engine) |
| **Engine** | Graphviz, or SVG (modern) for the interactive view |
| **Style** | `cf_default`, `cf_dark`, `cf_print`, `cf_minimal`, `cf_ida` (Graphviz); `sv_default`, `sv_dark`, `sv_print`, `sv_corporate`, `sv_minimal` (SVG engine) |
| **View** | **Function (blocks)** or **Call graph** |
| **Function** | Function view: the function drawn, from the loaded file (default: the entry) |
| **Code** | Function view: **Auto (by size)**, **Full instructions**, **First / last line** or **None** |
| **Blocks** | Function view: **All**, or **Paths to dangerous calls** (the shortest path from the entry to each sink call) |
| **Group functions** | Call graph: imports by library (default), by library, by section or by name prefix |
| **Groups** | Call graph: *Expanded*, or *Collapsed*: each group drawn as one card (calls into it merged; its details list the members) |
| **Generate Visualization** | Draw the picture |
| **Analyze** | Functions, blocks and edges, the highest complexity, loops, dangerous and input calls; functions that read input and reach a dangerous call; a table of dangerous calls (function, block, API, category, CWE) and one of functions (blocks, complexity, loops, dangerous and input calls; complexity above 10 and irreducible loops marked) |
| **Validate** | Check the definition (unknown blocks, duplicate ids, unreachable blocks, implicit externals...) |

**Find paths** searches on the server between two blocks of the drawn
function (by id or address), or two functions of the call graph, with
blocks or functions to **Avoid**. Paths are listed shortest first; a note
says when the search stopped at a bound. They are control-flow
reachability, not data flow: a path says the code can get there, not that
input does.

With the SVG engine the preview is interactive: block details (address,
kind, loop depth, sinks and inputs with CWE / ATT&CK, calls, instructions),
**Loops**, **Sinks**, **Inputs**, **Unreachable**, **Complexity** and
**Exposure** overlays, a **Paths** picker with the precomputed paths to each
dangerous call and a search in the browser, and what-if (**Remove block**,
**Remove function**, **Block edge**).

## Privilege Gradient Panel

The Privilege Gradient panel visualizes trust zone hierarchies and detects privilege gradient inversions — cases where a lower-trust component has influence over a higher-trust component.

### Concept

A privilege gradient graph maps how trust, control, and resources are distributed across security zones. Components are placed within trust zones (rendered as colored columns from low to high trust), connected by typed influence edges. The system automatically detects **inversions** where the expected trust hierarchy is violated.

### Features

- **Trust Zone Columns**: Zones rendered left-to-right from low trust (red) to high trust (blue)
- **Four Influence Types**: Data, Feedback, Resource, and Control with distinct visual styles
- **Automatic Inversion Detection**: Flags where lower-trust components influence higher-trust ones
- **Severity Classification**: Critical (gap >= 3), High (gap >= 2), Medium (gap = 1)
- **Compact Legend**: Inline legend showing influence type colors and inversion marker

Components can be grouped and groups collapsed into summary cards: see
[Grouping](#grouping-attack-graphs-and-privilege-gradients).

### Actions

| Button | Description |
|--------|-------------|
| **Generate Visualization** | Render the privilege gradient graph as an image |
| **Analyze Structure** | Get statistics without rendering (zones, components, influences, inversions) |
| **Detect Inversions** | Find and classify all privilege gradient inversions |
| **Validate** | Check configuration structure for errors |

### Results

- **Visualization**: Zoomable image of the privilege gradient graph
- **Stats Grid**: Zone count, component count, influence count, inversion count, max trust gap
- **Components per Zone**: Horizontal bar chart showing distribution
- **Inversions List**: Each inversion with source/target, zone info, trust gap, and severity badge

### Style Presets

| Style ID | Description |
|----------|-------------|
| `pg_default` | Clean professional (white background, standard colors) |
| `pg_dark` | Dark theme with high contrast |
| `pg_security` | Threat-focused with red/orange emphasis |
| `pg_neon` | Cyberpunk theme with fluorescent colors |
| `pg_corporate` | Enterprise professional (navy/gold) |

### Example Configuration (TOML)

```toml
[gradient]
name = "My Architecture"
description = "Trust zone analysis"

# Define trust zones (low to high)
[[zones]]
id = "untrusted"
label = "Untrusted / External"
trust_level = 0
color = "#ffcccc"
border_color = "#cc0000"
font_color = "#660000"

[[zones]]
id = "dmz"
label = "DMZ"
trust_level = 1
color = "#ffe0b2"
border_color = "#e65100"
font_color = "#663300"

[[zones]]
id = "internal"
label = "Internal"
trust_level = 2
color = "#c8e6c9"
border_color = "#2e7d32"
font_color = "#1b5e20"

# Define components within zones
[[components]]
id = "web_client"
label = "Web Client"
zone = "untrusted"

[[components]]
id = "api_gateway"
label = "API Gateway"
zone = "dmz"

[[components]]
id = "database"
label = "Database"
zone = "internal"

# Define influence types
[[influence_types]]
id = "data"
label = "Data Flow"
color = "#3498db"
style = "solid"
arrowhead = "vee"
penwidth = "1.5"

[[influence_types]]
id = "control"
label = "Control"
color = "#8e44ad"
style = "bold"
arrowhead = "dot"
penwidth = "2"

# Define influences between components
[[influences]]
id = "inf_1"
from = "web_client"
to = "api_gateway"
type = "data"
label = "HTTPS Request"

[[influences]]
id = "inf_2"
from = "api_gateway"
to = "database"
type = "data"
label = "SQL Query"
```

### Built-in Templates

| Template | Description | Zones | Inversions |
|----------|-------------|-------|------------|
| `microservices_auth` | Microservices authentication architecture | 5 | 2 critical |
| `corporate_network` | Enterprise network segmentation | 4 | 1 high (DMZ→DB) |
| `iot_scada` | IEC 62443 Purdue Model for ICS/SCADA | 5 | 2 high |
| `cloud_zero_trust` | NIST 800-207 zero trust architecture | 5 | 1 high |
| `ci_cd_pipeline` | Software supply chain security | 5 | 1 critical |
| `healthcare_ehr` | HIPAA-compliant EHR system | 5 | 1 critical |

### Understanding Inversions

Inversions occur when a lower-trust component has influence over a higher-trust component, violating the expected privilege hierarchy:

| Severity | Trust Gap | Example |
|----------|-----------|---------|
| **Critical** | >= 3 levels | External user → Root of Trust |
| **High** | 2 levels | DMZ server → Database server |
| **Medium** | 1 level | Edge component → Application tier |

Inversions represent potential security risks: misconfigurations, missing access controls, or architectural weaknesses that should be reviewed.

---

## Settings Panel

Access via the gear icon in the header.

### API Authentication

Configure your API key for authenticated access to the backend.

| Element | Description |
|---------|-------------|
| **API Key Input** | Enter your API key (password-style with show/hide toggle) |
| **Status Indicator** | Shows if an API key is configured |
| **Save API Key** | Store the key in browser localStorage |
| **Clear API Key** | Remove the stored key |

**How to configure:**

1. Get an API key from your administrator or generate one:
   ```bash
   python -c "import secrets; print(f'usecvis_{secrets.token_urlsafe(32)}')"
   ```
2. Open Settings (gear icon)
3. Enter the key in the "API Key" field
4. Click "Save API Key"
5. The key is automatically included in all API requests

**Notes:**
- The key is stored in browser localStorage (persists across sessions)
- If you see authentication errors, check that your key matches the server configuration
- When authentication is disabled on the server, no key is required

### API Connection

- Connection status indicator
- API URL and version display
- Test connection button

### Module Status

Shows availability of:
- Attack Trees
- Attack Graphs
- Threat Modeling
- Custom Diagrams
- Mermaid Diagrams
- Cloud Diagrams
- Privilege Gradient
- Binary Visualization

### Display Settings

- **Default Output Format** - PNG, SVG, or PDF
- **Theme** - Dark (default), Light (coming soon)

### CVSS Display Settings

Control CVSS visibility in visualizations:

| Setting | Description |
|---------|-------------|
| **Global Toggle** | Master on/off for all CVSS display |
| **Attack Trees** | Show CVSS scores and severity colors |
| **Attack Graphs** | Show CVSS on vulnerability nodes |
| **Threat Models** | Include CVSS in STRIDE reports |

Quick actions:
- **Enable All** - Turn on CVSS for all types
- **Disable All** - Turn off CVSS everywhere
- **Reset to Defaults** - Restore default settings

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl/Cmd + Enter` | Generate visualization |
| `Ctrl/Cmd + S` | Download image |
| `Escape` | Close dropdown menus |

## Responsive Design

The UI adapts to different screen sizes:

- **Desktop** (> 900px): Full navigation with text labels
- **Tablet** (768-900px): Compact navigation
- **Mobile** (< 768px): Icon-only tabs, stacked layout

## Troubleshooting

### API Connection Failed

1. Verify the API server is running on port 8000
2. Check browser console for CORS errors
3. Click "Test Connection" in Settings

### Visualization Not Generating

1. Check the validation status
2. Verify syntax in the code editor
3. Ensure required fields are present

### File Upload Issues

1. Check file extension (.toml, .json, .yaml, .yml)
2. Verify file size (< 1MB for configs)
3. Check file content is valid

### Authentication Errors

If you see "Missing API key" or "Invalid API key" errors:

1. **Check if auth is required** - The server may have authentication enabled
2. **Configure your API key**:
   - Go to Settings (gear icon)
   - Enter your API key in the "API Authentication" section
   - Click "Save API Key"
3. **Verify the key is correct** - Ensure it matches the server's configured key
4. **Clear and re-enter** - Try clearing the key and entering it again
5. **Check server logs** - The server logs show auth success/failure

To disable authentication for local development, start the server with:
```bash
USECVISLIB_AUTH_ENABLED=false python -m uvicorn api.main:app
```

## Related Documentation

- [CLI Guide](CLI_GUIDE.md) - Command line interface
- [Python API](PYTHON_API.md) - Python library usage
- [Control Flow Graph Guide](CONTROL_FLOW_GUIDE.md) - Control flow graphs, importers and paths
- API Docs - REST API reference: `http://localhost:8003/docs` with Docker Compose, `http://localhost:8000/docs` with a local uvicorn
