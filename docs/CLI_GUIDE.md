# USecVisLib CLI Guide

Complete command-line interface reference for the Universal Security Visualization Library.

---

## Table of Contents

1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [Command Reference](#command-reference)
4. [Visualization Modes](#visualization-modes)
   - [Attack Trees (Mode 0)](#attack-trees-mode-0)
   - [Threat Modeling (Mode 1)](#threat-modeling-mode-1)
   - [Binary Visualization (Mode 2)](#binary-visualization-mode-2)
   - [Attack Graphs (Mode 3)](#attack-graphs-mode-3)
   - [Mermaid Diagrams (Mode 4)](#mermaid-diagrams-mode-4)
   - [Cloud Diagrams (Mode 5)](#cloud-diagrams-mode-5)
   - [Component Diagrams (Mode 7)](#component-diagrams-mode-7)
   - [Dependency Graphs (Mode 8)](#dependency-graphs-mode-8)
   - [More Modes (6, 9, 10, 11, 12)](#more-modes-6-9-10-11-12)
   - [Control Flow Graphs (Mode 14)](#control-flow-graphs-mode-14)
   - [Custom Diagrams (no CLI mode)](#custom-diagrams-no-cli-mode)
5. [Image Support for Nodes](#image-support-for-nodes)
6. [Configuration File Formats](#configuration-file-formats)
7. [Available Styles](#available-styles)
8. [Examples](#examples)
9. [Using Templates](#using-templates)
10. [CVSS Support](#cvss-support)
11. [Troubleshooting](#troubleshooting)

---

## Installation

### Prerequisites

```bash
# Install Graphviz (required for graph visualizations)
# macOS
brew install graphviz

# Ubuntu/Debian
sudo apt-get install graphviz

# Windows
choco install graphviz
```

### Install USecVisLib

```bash
# Clone the repository
git clone https://github.com/vulnex/usecvislib.git
cd usecvislib

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install the package
pip install -e .

# Verify installation
usecvis --help
```

---

## Quick Start

```bash
# Generate an attack tree from TOML configuration
usecvis -i attack.toml -o output -m 0

# Generate a threat model with STRIDE report
usecvis -i threat.toml -o diagram -m 1 -r

# Analyze a binary file
usecvis -i binary.exe -o analysis -m 2 -v all

# Generate an attack graph with path analysis
usecvis -i network.toml -o graph -m 3 -p attacker,database -c

# Render Mermaid syntax to image
usecvis -i flowchart.mmd -o output -m 4

# Generate cloud architecture diagram
usecvis -i architecture.toml -o output -m 5
```

---

## Command Reference

### Synopsis

```
usecvis [options]
```

### Options

| Option | Long Form | Description | Required |
|--------|-----------|-------------|----------|
| `-h` | `--help` | Show help message | No |
| `-i` | `--ifile <file>` | Input file path | Yes |
| `-o` | `--ofile <file>` | Output file path (without extension) | Yes |
| `-f` | `--format <format>` | Output format: `png`, `pdf`, `svg`, `dot`, `html` (interactive page; needs `--render-engine svg`) | No (default: `png`) |
| `-m` | `--mode <mode>` | Visualization mode (0-14) | No (default: `0`) |
| `-s` | `--styleid <id>` | Style identifier from config | No |
| `-S` | `--stylefile <file>` | Custom style file path | No |
| `-v` | `--visualization <type>` | Binary visualization type, or the view of modes 10, 11, 12 and 14 (mode 14: `function` or `callgraph`) | No |
| `-r` | `--report` | Generate the STRIDE Markdown report (not `--html-report`) | No (mode 1 only) |
| `-p` | `--paths <src,tgt>` | Find attack paths | No (mode 3 only) |
| `-c` | `--critical` | Analyze critical nodes | No (mode 3 only) |
| | `--render-engine <eng>` | Rendering engine: `graphviz` (default) or `svg` | No |
| | `--details <level>` | `-f html` and `--engagement` only: `full` (default) or `minimal` (labels, kinds, severity and structure, for sharing) | No |
| | `--engagement` | `-i` is an engagement manifest: write one offline interactive page, a tab per picture, linked (`-o <file>[.html]`, no `-m`) | No |
| | `--html-report` | `-f html` as a report: the picture's findings tables | No |
| | `--report-title <text>` | Report title (default: the picture's title) | No (`-f html` only) |
| | `--report-logo <file>` | Report logo: PNG, JPEG, GIF, SVG or WebP, at most 512 KB | No (`-f html` only) |
| | `--classification <text>` | Classification banner at the top and bottom (e.g. `CONFIDENTIAL`) | No (`-f html` only) |
| | `--report-footer <text>` | Report footer | No (`-f html` only) |
| | `--redact <labels>` | Comma-separated field labels to leave out of details, findings and the embedded model (e.g. `IP,Owner`) | No (`-f html` only) |
| | `--function <name>` | Mode 14: the function to draw (default: the file's entry); with `--import`, comma-separated functions whose blocks are kept | No |
| | `--code <level>` | Mode 14: instructions per block: `auto` (default, by block count), `full`, `short` (first and last), `none` | No |
| | `--focus <what>` | Mode 14: `all` (default), `sinks` (the shortest path to each dangerous call), or a block id / address | No |
| | `--radius <n>` | Mode 14 with `--focus <block>`: blocks drawn around it (default 2) | No |
| | `--import <tool>` | `radare2` or `rizin`: turn the tool's JSON export (`-i`) into a control flow config (`-o`) | No |
| | `--shine` | **Deprecated**: modernize Graphviz SVG output (fonts, shadows); use `--render-engine svg` | No (requires `-f svg`) |

### Visualization Modes

| Mode | Name | Description |
|------|------|-------------|
| `0` | Attack Trees | Hierarchical attack scenario diagrams |
| `1` | Threat Modeling | Data Flow Diagrams with STRIDE analysis |
| `2` | Binary Visualization | Binary file pattern analysis |
| `3` | Attack Graphs | Network attack path visualization |
| `4` | Mermaid Diagrams | Render Mermaid syntax to images |
| `5` | Cloud Diagrams | Cloud architecture with provider icons |
| `6` | Privilege Gradient Graphs | Privilege levels across zones, with inversions |
| `7` | Component Diagrams | Layered software architecture visualization |
| `8` | Dependency Graphs | Module dependency analysis with SLOC sizing |
| `9` | Kill Chain / MITRE ATT&CK | Attack phases and techniques, with detection and mitigation coverage |
| `10` | Incident Timeline | Incident events, phases and response metrics |
| `11` | Vulnerability Dependency Tree | Dependencies and the CVEs that reach them |
| `12` | MAESTRO Agentic Threat Model | Threats to agentic AI systems by layer |
| `13` | Matrix / Scorecard | Rows by columns, each cell in a named state (always the SVG engine) |
| `14` | Control Flow Graph | A function's basic blocks or the call graph, with loops, complexity, dangerous calls and paths |

Custom diagrams have no CLI mode: use the Python library, the web UI or the REST API (see [Custom Diagrams](#custom-diagrams-no-cli-mode)).

### Output Formats

| Format | Description | Use Case |
|--------|-------------|----------|
| `png` | Portable Network Graphics | Web, presentations |
| `pdf` | Portable Document Format | Documentation, printing |
| `svg` | Scalable Vector Graphics | Web, high-quality scaling |
| `dot` | Graphviz DOT language | Further processing, editing |
| `html` | Interactive page (SVG engine only) | Sharing an explorable picture; works offline. See [INTERACTIVE_GUIDE.md](INTERACTIVE_GUIDE.md) |

### Rendering Engines

USecVisLib has two rendering engines, selected with `--render-engine`:

| Engine | Description |
|--------|-------------|
| `graphviz` | Default. Classic Graphviz rendering; all modes, all formats, all existing styles. |
| `svg` | Modern hand-painted SVG: gradient cards, drop shadows, CVSS badges, interactive in the web UI and as `-f html`. Formats: `png`, `pdf`, `svg`, `html` (not `dot`). Modes 0, 1, 3, 6, 7, 8, 9, 10, 11, 12 (MAESTRO graph view) and 14; mode 13 always uses it. |

The SVG engine uses its own style presets: `sv_default`, `sv_dark`, `sv_neon`,
`sv_corporate`, `sv_minimal`. Graphviz presets (`at_*`) and SVG presets are not
interchangeable — mixing them produces a clear error. The SVG engine renders
attack trees without requiring the Graphviz system binary.

```bash
# Modern SVG output with the dark preset
usecvis -i attack.toml -o output -m 0 -f svg --render-engine svg -s sv_dark

# Deprecated: quick polish for classic Graphviz SVG output (prefer --render-engine svg)
usecvis -i attack.toml -o output -m 0 -f svg --shine

# Interactive HTML page (details, search, filters, overlays; works offline)
usecvis -i attack.toml -o output -m 0 -f html --render-engine svg
usecvis -i model.tml -o model -m 1 -f html --render-engine svg --details minimal
```

### Engagements

An engagement manifest lists the pictures of one assessment. `--engagement`
builds them all into one offline HTML page: a tab per picture, with links
between elements that share a CVE, CWE, MITRE ATT&CK or ATLAS id, or a name.
The manifest is checked first; problems are listed and nothing is written.

```bash
# One page for the bundled example: writes log4shell.html
usecvis -i templates/engagements/log4shell_response/engagement.toml -o log4shell --engagement

# Without the details, for sharing
usecvis -i engagement.toml -o log4shell --engagement --details minimal
```

No `-m` is needed: the manifest names each picture's module. See
[Engagements](INTERACTIVE_GUIDE.md#engagements-several-pictures-linked) for
the manifest format.

### HTML Reports

`--html-report` turns the interactive page (`-f html --render-engine svg`)
into a report: the picture's findings, each row selecting its element. The
`--report-*`, `--classification` and `--redact` options add branding and
leave fields out; any of them also makes a report. They apply to `-f html`
only. This is not `-r` / `--report`, which writes the STRIDE Markdown report
of a threat model.

```bash
# A report with a title, logo, classification banner and footer
usecvis -i network.tml -o review -m 3 -f html --render-engine svg --html-report \
        --report-title "Perimeter review" --report-logo logo.png \
        --classification "CONFIDENTIAL" --report-footer "Q4 assessment"

# Leave IP addresses and owners out of the details, findings and embedded data
usecvis -i model.tml -o model-report -m 1 -f html --render-engine svg --html-report --redact "IP,Owner"
```

Redaction does not change the drawn picture: keep values you must not share
out of labels. See [Reports](INTERACTIVE_GUIDE.md#reports) for the findings
each module reports.

---

## Visualization Modes

The [render gallery](https://vulnex.github.io/usecvislib-gallery/) shows the output of every mode below for each bundled template, engine (`--render-engine`), view (`-v`) and style preset (`-s`).

### Attack Trees (Mode 0)

Attack trees represent security threats as hierarchical structures showing how an attacker might achieve goals.

#### Basic Usage

```bash
usecvis -m 0 -i attack_tree.toml -o output
```

#### With Style

```bash
usecvis -m 0 -i attack_tree.toml -o output -s at_neon -f png
```

#### Supported Input Formats

- TOML (`.toml`, `.tml`)
- JSON (`.json`)
- YAML (`.yaml`, `.yml`)

#### Output

- Visualization file (e.g., `output.png`)
- Console output with tree statistics

#### Example Configuration (TOML)

```toml
[tree]
name = "Web Application Attack"
root = "Compromise Web App"
params = { rankdir = "TB" }

[nodes]
"Compromise Web App" = {style="filled", fillcolor="red", fontcolor="white"}
"SQL Injection" = {style="filled", fillcolor="orange"}
"XSS Attack" = {style="filled", fillcolor="orange"}
"Data Breach" = {style="filled", fillcolor="red", fontcolor="white"}

[edges]
"Compromise Web App" = [
    {to = "SQL Injection", label = "OR"},
    {to = "XSS Attack", label = "OR"}
]
"SQL Injection" = [{to = "Data Breach"}]
"XSS Attack" = [{to = "Data Breach"}]
```

#### Available Styles

| Style ID | Description |
|----------|-------------|
| `at_default` | Default blue/red theme |
| `at_white_black` | White background, black nodes |
| `at_black_white` | Black background, white nodes |
| `at_corporate` | Professional corporate colors |
| `at_neon` | Vibrant neon colors |
| `at_pastel` | Soft pastel colors |
| `at_forest` | Green nature theme |
| `at_fire` | Red/orange fire theme |
| `at_blueprint` | Technical blueprint style |
| `at_sunset` | Warm sunset colors |
| `at_hacker` | Green on black terminal style |
| `at_minimal` | Clean minimal design |
| `at_plain` | No styling |

---

### Threat Modeling (Mode 1)

Create Data Flow Diagrams (DFD) with STRIDE threat analysis.

#### Basic Usage

```bash
usecvis -m 1 -i threat_model.toml -o diagram
```

#### With STRIDE Report

```bash
usecvis -m 1 -i threat_model.toml -o diagram -r
```

This generates:
- `diagram.png` - The DFD visualization
- `diagram_stride_report.md` - STRIDE threat analysis report

#### With Custom Style

```bash
usecvis -m 1 -i threat_model.toml -o diagram -s tm_stride -f pdf
```

#### Example Configuration (TOML)

```toml
[model]
name = "E-Commerce Platform"
description = "Online shopping system threat model"

[externals.customer]
label = "Customer"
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
hasAccessControl = true

[processes.api]
label = "API Service"
authenticatesSource = true
sanitizesInput = true
checksInputBounds = true

[datastores.userdb]
label = "User Database"
isSQL = true
isEncrypted = true
storesPII = true
storesCredentials = true
hasBackup = true

[dataflows.customer_to_web]
from = "customer"
to = "webserver"
label = "HTTPS Request"
protocol = "HTTPS"
isEncrypted = true

[dataflows.web_to_api]
from = "webserver"
to = "api"
label = "Internal API"
protocol = "gRPC"
isEncrypted = true

[dataflows.api_to_db]
from = "api"
to = "userdb"
label = "SQL Queries"
protocol = "PostgreSQL"
isEncrypted = true
sanitizesInput = true

[boundaries.dmz]
label = "DMZ"
elements = ["webserver"]

[boundaries.internal]
label = "Internal Network"
elements = ["api", "userdb"]
```

#### STRIDE Categories

The STRIDE report analyzes threats in these categories:

| Category | Description |
|----------|-------------|
| **S**poofing | Impersonating something or someone |
| **T**ampering | Modifying data or code |
| **R**epudiation | Denying actions |
| **I**nformation Disclosure | Exposing sensitive information |
| **D**enial of Service | Denying service availability |
| **E**levation of Privilege | Gaining unauthorized access |

#### Available Styles

| Style ID | Description |
|----------|-------------|
| `tm_default` | Default DFD colors |
| `tm_stride` | STRIDE-focused coloring |
| `tm_dark` | Dark theme |
| `tm_corporate` | Professional business style |
| `tm_neon` | Vibrant neon colors |
| `tm_minimal` | Clean minimal design |
| `tm_ocean` | Blue ocean theme |
| `tm_sunset` | Warm sunset colors |
| `tm_forest` | Green nature theme |
| `tm_blueprint` | Technical blueprint style |
| `tm_hacker` | Terminal green on black |
| `tm_plain` | No styling |

---

### Binary Visualization (Mode 2)

Analyze and visualize binary file patterns, entropy, and structure.

#### Basic Usage (All Visualizations)

```bash
usecvis -m 2 -i binary.exe -o analysis -v all
```

#### Specific Visualization

```bash
# Entropy analysis
usecvis -m 2 -i binary.exe -o analysis -v entropy

# Byte distribution
usecvis -m 2 -i binary.exe -o analysis -v distribution

# Wind rose (byte values in polar form)
usecvis -m 2 -i binary.exe -o analysis -v windrose

# File structure heatmap
usecvis -m 2 -i binary.exe -o analysis -v heatmap

# Byte-pair digraph
usecvis -m 2 -i binary.exe -o analysis -v digraph
```

#### Visualization Types

| Type | Description | Output File |
|------|-------------|-------------|
| `entropy` | Sliding window entropy analysis | `*_entropy.png` |
| `distribution` | Byte frequency histogram | `*_distribution.png` |
| `windrose` | Polar histogram of byte values (log scale) | `*_windrose.png` |
| `heatmap` | 2D file structure visualization | `*_heatmap.png` |
| `digraph` | Byte-pair plot: how often byte B follows byte A (256x256, log scale) | `*_digraph.png` |
| `all` | Generate all visualizations | All of the above |

#### Output Statistics

The CLI displays file statistics after visualization:

```
File Statistics:
  Size: 1,234,567 bytes
  Entropy: 7.4523 bits
  Unique bytes: 256/256
  Null bytes: 2.34%
  Printable ASCII: 45.67%
```

#### Interpreting Entropy

| Entropy Range | Typical Content |
|---------------|-----------------|
| 0.0 - 1.0 | Sparse data, repeated patterns |
| 1.0 - 4.0 | Text, code, structured data |
| 4.0 - 6.0 | Mixed content |
| 6.0 - 7.5 | Compressed or complex data |
| 7.5 - 8.0 | Encrypted or highly compressed |

#### Custom Configuration

Use a TOML configuration file to customize visualization parameters:

```bash
usecvis -m 2 -i binary.exe -o analysis -v entropy -C custom_config.toml
```

Example configuration file:

```toml
# custom_config.toml
[entropy]
window_size = 128
step = 32
show_thresholds = true

[[entropy.thresholds]]
value = 7.5
label = "Encrypted"
color = "red"

[distribution]
bar_width = 0.9
show_regions = true

[heatmap]
block_size = 512
dpi = 200
```

#### Available Styles

| Style ID | Description |
|----------|-------------|
| `bv_default` | Default visualization colors |
| `bv_dark` | Dark theme |
| `bv_security` | Security-focused colors |
| `bv_ocean` | Blue ocean theme |
| `bv_forest` | Green nature theme |
| `bv_sunset` | Warm colors |
| `bv_cyber` | Cyberpunk style |
| `bv_minimal` | Clean minimal design |
| `bv_corporate` | Professional style |
| `bv_fire` | Red/orange fire theme |
| `bv_purple` | Purple theme |
| `bv_rainbow` | Full spectrum colors |

---

### Attack Graphs (Mode 3)

Visualize network attack paths and analyze critical nodes.

#### Basic Usage

```bash
usecvis -m 3 -i network.toml -o graph
```

#### With Path Analysis

```bash
# Find paths from attacker to database
usecvis -m 3 -i network.toml -o graph -p attacker,database
```

#### With Critical Node Analysis

```bash
usecvis -m 3 -i network.toml -o graph -c
```

#### Combined Analysis

```bash
usecvis -m 3 -i network.toml -o graph -p attacker,priv_db_admin -c
```

#### Grouping and Collapse

```bash
# Cluster hosts by their zone field
usecvis -m 3 -i network.toml -o graph --group-by zone

# Group a scan by /24 subnet and collapse the largest subnets until 200 nodes remain
usecvis -m 3 -i scan.toml -o overview --group-by ip/24 --collapse auto --max-nodes 200

# Collapse every group, or just some
usecvis -m 3 -i network.toml -o graph --group-by zone --collapse all
usecvis -m 3 -i network.toml -o graph --group-by zone --collapse users,servers
```

The flags override `group_by` / `collapse` / `max_nodes` in the file's `[graph]` section. See "Grouping and collapse" in the template guide.

The same flags group a privilege gradient's components within their zone (mode 6; group ids are `<zone>/<value>`):

```bash
# Group AD computers by role, collapse the largest groups until 200 components remain
usecvis -m 6 -i ad_tiers.toml -o tiers --group-by role --collapse auto --max-nodes 200

# Collapse only the Tier 2 workstations
usecvis -m 6 -i ad_tiers.toml -o tiers --group-by role --collapse tier2/workstation

# Collapse everything, but keep named machines visible next to their group's card
usecvis -m 6 -i ad_tiers.toml -o tiers --group-by role --collapse all --keep-ids ws_0103,srv_jump1
usecvis -m 6 -i ad_tiers.toml -o tiers --group-by role --collapse auto --keep inversions
```

The flags override the file's `[gradient]` section; the statistics list each group's members and inversions. See "Privilege Gradients" in the template guide.

#### Drift Between Two Versions

```bash
# What changed from day1 to day2 (-i is the later version, --diff the earlier one)
usecvis -m 3 -i day2.toml --diff day1.toml -o drift

# Only the changes and their neighbours, SVG engine, custom colors
usecvis -m 3 -i day2.toml --diff day1.toml -o drift --render-engine svg -f svg \
    --changes-only --diff-colors added=#e8590c,modified=#0ea5e9

# Combine with grouping: collapsed zones show how many members changed
usecvis -m 3 -i day2.toml --diff day1.toml -o drift --group-by zone --collapse all

# Privilege gradient (mode 6): also lists the inversions that appeared, were fixed or changed severity
usecvis -m 6 -i tiers_q2.toml --diff tiers_q1.toml -o tiers
```

Added elements are outlined in pink-red with a `+`, removed ones faded and dashed with a `−`, modified ones outlined in violet with a `~`. The command prints the added / removed / modified counts and, for mode 6, each new, fixed or changed inversion (e.g. `Changed inversion: app -> db (high -> critical)`). See "Drift Picture" in the Python API guide.

Control flow graphs (mode 14) have a drift picture too: blocks match by address, so a patch shows as added, removed and modified blocks; see [Control Flow Graphs (Mode 14)](#control-flow-graphs-mode-14).

Two ready-made version pairs are in `templates/drift/`: `attack_graph_week1.tml` / `attack_graph_week2.tml` (a finding fixed, a VPN gateway exposed, a CVSS change, a segmented link) and `privilege_gradient_q1.tml` / `privilege_gradient_q2.tml` (one new, two fixed and one changed inversion). Each file's header has the command; the rendered results are in the [gallery](https://vulnex.github.io/usecvislib-gallery/#drift).

#### Example Configuration (TOML)

```toml
[graph]
name = "Corporate Network Attack Graph"
description = "Attack paths through corporate infrastructure"

# Hosts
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

[[hosts]]
id = "database"
label = "Database Server"
ip = "10.0.2.10"
zone = "internal"

# Vulnerabilities
[[vulnerabilities]]
id = "vuln_web_rce"
label = "Web RCE (CVE-2024-1234)"
cvss = 9.8
affected_host = "webserver"

[[vulnerabilities]]
id = "vuln_sqli"
label = "SQL Injection"
cvss = 8.5
affected_host = "database"

# Privileges
[[privileges]]
id = "priv_web_shell"
label = "Web Shell"
host = "webserver"
level = "user"

[[privileges]]
id = "priv_db_admin"
label = "DB Admin"
host = "database"
level = "admin"

# Services
[[services]]
id = "svc_http"
label = "HTTP"
host = "webserver"
port = 80

[[services]]
id = "svc_mysql"
label = "MySQL"
host = "database"
port = 3306

# Exploits
[[exploits]]
id = "exploit_rce"
label = "Exploit Web RCE"
vulnerability = "vuln_web_rce"
precondition = "attacker"
postcondition = "priv_web_shell"

[[exploits]]
id = "exploit_sqli"
label = "SQL Injection Attack"
vulnerability = "vuln_sqli"
precondition = "priv_web_shell"
postcondition = "priv_db_admin"

# Network Connectivity
[[network_edges]]
from = "attacker"
to = "webserver"
label = "Internet Access"

[[network_edges]]
from = "webserver"
to = "database"
label = "Internal Network"
```

#### Output Statistics

```
Graph Statistics:
  Name: Corporate Network Attack Graph
  Hosts: 3
  Vulnerabilities: 2
  Privileges: 2
  Services: 2
  Exploits: 2
  Total nodes: 9
  Total edges: 6
  Average CVSS: 9.2
  Critical vulns (CVSS >= 9.0): 1
```

#### Path Analysis Output

```
Attack Paths from 'attacker' to 'priv_db_admin':
  1. attacker -> exploit_rce -> priv_web_shell -> exploit_sqli -> priv_db_admin (length: 5)

  Shortest path length: 5
```

#### Critical Node Analysis Output

```
Top Critical Nodes (by degree centrality):
  1. webserver (host)
     In-degree: 2, Out-degree: 3
     Criticality score: 5
  2. priv_web_shell (privilege)
     In-degree: 1, Out-degree: 2
     Criticality score: 3
```

#### Advanced Graph Analysis (NetworkX)

Additional analysis features are available via the Python API and Web UI:

| Feature | Description |
|---------|-------------|
| **Centrality Analysis** | Betweenness, closeness, and PageRank centrality |
| **Graph Metrics** | Density, diameter, cycle count, SCCs |
| **Chokepoints** | Critical network bottlenecks |
| **Attack Surface** | Entry points and reachability analysis |
| **Vulnerability Impact** | Network-wide impact scoring |

See [Python API Guide](PYTHON_API.md#networkx-advanced-analysis) for programmatic access.

#### Available Styles

| Style ID | Description |
|----------|-------------|
| `ag_default` | Default network colors |
| `ag_dark` | Dark theme |
| `ag_security` | Security-focused (red vulnerabilities) |
| `ag_network` | Network diagram style |
| `ag_minimal` | Clean minimal design |
| `ag_neon` | Vibrant neon colors |
| `ag_corporate` | Professional business style |
| `ag_hacker` | Terminal green on black |
| `ag_blueprint` | Technical blueprint style |
| `ag_plain` | No styling |

---

### Mermaid Diagrams (Mode 4)

Render Mermaid syntax to PNG/SVG images using mermaid-cli.

#### Basic Usage

```bash
usecvis -m 4 -i flowchart.mmd -o output
```

#### With Theme

```bash
usecvis -m 4 -i diagram.toml -o output --theme dark
```

#### Supported Input Formats

- Raw Mermaid syntax (`.mmd`, `.mermaid`)
- TOML configuration (`.toml`, `.tml`)
- JSON configuration (`.json`)
- YAML configuration (`.yaml`, `.yml`)

#### Output

- Visualization file (e.g., `output.png`)
- Console output with diagram statistics

#### Example Configuration (TOML)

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
    participant DB

    User->>App: Login Request
    App->>Auth: Validate Credentials
    Auth->>DB: Query User
    DB-->>Auth: User Data
    Auth-->>App: Token
    App-->>User: Session Created
"""
```

#### Raw Mermaid Syntax

You can also use raw Mermaid syntax directly:

```bash
cat > flowchart.mmd << 'EOF'
flowchart TD
    A[Start] --> B{Decision}
    B -->|Yes| C[Process]
    B -->|No| D[Reject]
    C --> E[End]
    D --> E
EOF

usecvis -m 4 -i flowchart.mmd -o flowchart
```

#### Supported Diagram Types

| Type | Description | Keywords |
|------|-------------|----------|
| **Flowchart** | Process flows | `flowchart`, `graph` |
| **Sequence** | Interaction diagrams | `sequenceDiagram` |
| **Class** | UML class diagrams | `classDiagram` |
| **State** | State machines | `stateDiagram` |
| **ER** | Entity-relationship | `erDiagram` |
| **Gantt** | Project timelines | `gantt` |
| **Pie** | Pie charts | `pie` |
| **Mindmap** | Mind mapping | `mindmap` |
| **Timeline** | Chronological events | `timeline` |

#### Available Themes

| Theme | Description |
|-------|-------------|
| `default` | Standard Mermaid colors |
| `dark` | Dark background theme |
| `forest` | Green nature theme |
| `neutral` | Neutral grayscale |

#### Background Options

| Background | Description |
|------------|-------------|
| `white` | White background |
| `transparent` | Transparent background |
| Custom | Any CSS color value |

---

### Cloud Diagrams (Mode 5)

Create cloud architecture diagrams with provider-specific icons using the Python `diagrams` library.

#### Basic Usage

```bash
usecvis -m 5 -i architecture.toml -o output
```

#### With Direction

```bash
usecvis -m 5 -i architecture.toml -o output --direction LR
```

#### Supported Input Formats

- TOML configuration (`.toml`, `.tml`)
- JSON configuration (`.json`)
- YAML configuration (`.yaml`, `.yml`)

#### Output

- Visualization file (e.g., `output.png`)
- Console output with diagram statistics

#### Example Configuration (TOML)

```toml
[diagram]
title = "AWS Web Application"
direction = "TB"
outformat = "png"

# Cluster for VPC components
[[clusters]]
id = "vpc"
label = "VPC"

    [[clusters.nodes]]
    id = "alb"
    icon = "aws.network.ElasticLoadBalancing"
    label = "Load Balancer"

    [[clusters.nodes]]
    id = "ec2_1"
    icon = "aws.compute.EC2"
    label = "Web Server 1"

    [[clusters.nodes]]
    id = "ec2_2"
    icon = "aws.compute.EC2"
    label = "Web Server 2"

# External nodes
[[nodes]]
id = "users"
icon = "aws.general.User"
label = "Users"

[[nodes]]
id = "rds"
icon = "aws.database.RDS"
label = "PostgreSQL"

[[nodes]]
id = "s3"
icon = "aws.storage.S3"
label = "Static Assets"

# Connections
[[edges]]
from = "users"
to = "alb"

[[edges]]
from = "alb"
to = "ec2_1"

[[edges]]
from = "alb"
to = "ec2_2"

[[edges]]
from = "ec2_1"
to = "rds"
label = "SQL"

[[edges]]
from = "ec2_2"
to = "rds"
label = "SQL"

[[edges]]
from = "ec2_1"
to = "s3"

[[edges]]
from = "ec2_2"
to = "s3"
```

#### Supported Providers

| Provider | Prefix | Example Icons |
|----------|--------|---------------|
| **AWS** | `aws.` | `aws.compute.EC2`, `aws.database.RDS`, `aws.network.VPC` |
| **Azure** | `azure.` | `azure.compute.VirtualMachine`, `azure.database.SQLDatabase` |
| **GCP** | `gcp.` | `gcp.compute.ComputeEngine`, `gcp.database.CloudSQL` |
| **Kubernetes** | `k8s.` | `k8s.compute.Pod`, `k8s.network.Service` |
| **Generic** | `generic.` | `generic.compute.Server`, `generic.database.Database` |

#### Icon Categories

**AWS:**
- `compute`: EC2, Lambda, ECS, EKS, Fargate
- `database`: RDS, DynamoDB, Aurora, Redshift
- `network`: VPC, ELB, CloudFront, Route53, APIGateway
- `storage`: S3, EBS, EFS, Glacier
- `security`: IAM, Cognito, WAF, Shield, GuardDuty
- `analytics`: Athena, EMR, Kinesis, Glue

**Azure:**
- `compute`: VirtualMachine, Functions, AKS
- `database`: SQLDatabase, CosmosDB
- `network`: VirtualNetwork, LoadBalancer, ApplicationGateway
- `storage`: BlobStorage, FileStorage

**GCP:**
- `compute`: ComputeEngine, CloudFunctions, GKE
- `database`: CloudSQL, Firestore, BigQuery
- `network`: VPC, LoadBalancing, CDN
- `storage`: CloudStorage

#### Direction Options

| Direction | Description |
|-----------|-------------|
| `TB` | Top to bottom (default) |
| `BT` | Bottom to top |
| `LR` | Left to right |
| `RL` | Right to left |

#### Available Templates

| Category | Templates |
|----------|-----------|
| **Security** | Zero Trust Architecture, Security Monitoring |
| **Microservices** | Container orchestration, service mesh |
| **Infrastructure** | Web apps, data pipelines, serverless |

---

### Component Diagrams (Mode 7)

Create layered software architecture diagrams with typed components and connections.

#### Basic Usage

```bash
usecvis -m 7 -i architecture.toml -o output
```

#### With Style

```bash
usecvis -m 7 -i architecture.toml -o output -f svg -s cd_blueprint
```

#### Supported Input Formats

- TOML configuration (`.toml`, `.tml`)
- JSON configuration (`.json`)
- YAML configuration (`.yaml`, `.yml`)

#### Output

- Visualization file (e.g., `output.png`)
- Console output with diagram statistics (layers, components, connections)

#### Example Configuration (TOML)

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

#### Component Types

| Type | Shape | Description |
|------|-------|-------------|
| `frontend` | Rounded box | Client-side applications |
| `service` | Rounded box | Backend services and APIs |
| `database` | Cylinder | Databases |
| `cache` | Rounded box | Caching layers |
| `storage` | Folder | File/object storage |
| `queue` | Rounded box | Message queues |
| `external_service` | Dashed ellipse | Third-party services |
| `cli` | Rounded box | Command-line tools |

#### Connection Styles

| Style | Appearance | Description |
|-------|------------|-------------|
| `sync` | Solid arrow | Synchronous request/response |
| `async` | Dashed, open head | Asynchronous messaging |
| `bidirectional` | Both arrows | Two-way communication |
| `event` | Dotted arrow | Event-driven messaging |

#### Style Presets

| Style ID | Description |
|----------|-------------|
| `cd_default` | Clean professional look |
| `cd_blueprint` | Technical blueprint style |
| `cd_minimal` | Minimalist grayscale |
| `cd_dark` | Dark theme |

---

### Dependency Graphs (Mode 8)

Visualize module dependencies with SLOC-based sizing, group coloring, and circular dependency detection.

#### Basic Usage

```bash
usecvis -m 8 -i dependencies.toml -o output
```

#### With Style

```bash
usecvis -m 8 -i dependencies.toml -o output -f svg -s dg_coupling
```

#### Output

- Visualization file using force-directed layout (fdp engine)
- Console output with module/dependency/circular counts

#### Example Configuration (TOML)

```toml
title = "Module Dependencies"

[[modules]]
id = "app_main"
name = "app.main"
group = "core"
sloc = 350

[[modules]]
id = "routes_users"
name = "routes.users"
group = "api"
sloc = 280

[[modules]]
id = "fastapi"
name = "fastapi"
type = "external"
sloc = 0

[[dependencies]]
from = "app_main"
to = "routes_users"
type = "import"
weight = "heavy"

[[dependencies]]
from = "routes_users"
to = "fastapi"
type = "framework"
weight = "medium"

# Circular dependency declarations
[[circular]]
cycle = ["config", "logging"]
severity = "low"
```

#### Module Fields

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Unique identifier |
| `name` | Yes | Display name |
| `group` | No | Group for clustering (core, features, api, infrastructure, tests, utils) |
| `type` | No | `"internal"` (default) or `"external"` |
| `sloc` | No | Source lines of code (determines node size) |

#### Dependency Types

| Type | Edge Style | Description |
|------|------------|-------------|
| `import` | Solid | Direct module import |
| `framework` | Dotted | Framework/library dependency |
| `runtime` | Dashed | Runtime-only dependency |

#### Edge Weights

| Weight | Penwidth | Description |
|--------|----------|-------------|
| `light` | 1px | Weak coupling |
| `medium` | 2px | Moderate coupling |
| `heavy` | 3px | Strong coupling |

#### Style Presets

| Style ID | Description |
|----------|-------------|
| `dg_default` | Clean professional look |
| `dg_dark` | Dark theme |
| `dg_minimal` | Minimalist grayscale |
| `dg_coupling` | Coupling-focused visualization |

---

### More Modes (6, 9, 10, 11, 12)

These modes work like the others: `-s` picks a style (`usecvis -h` lists them per mode; `sv_*` presets need `--render-engine svg`) and, where a mode has several views, `-v` picks one.

```bash
# Privilege gradient (mode 6); grouping options under Attack Graphs above
usecvis -m 6 -i templates/privilege-gradient/corporate_network.tml -o gradient

# Kill chain / MITRE ATT&CK (mode 9), coverage style; [killchain.legend] in the file
# renames the coverage wording (e.g. "observed" instead of "detected")
usecvis -m 9 -i templates/kill-chains/apt_intrusion.tml -o killchain -s kc_coverage

# Incident timeline (mode 10): -v swimlane (default), gantt, vertical or compact
usecvis -m 10 -i templates/timelines/ransomware_incident.tml -o timeline -v gantt
# A program run of milliseconds to minutes: put axis = "relative" under [incident] in the
# file for offset ticks (+0 ms, +200 ms, ...), or axis = "ordinal" (one slot per event,
# with --render-engine svg) for bursts in a long run; time_format = "relative" | "none" |
# a strftime pattern sets the labels. See Incident Timelines in TEMPLATE_GUIDE.md

# Vulnerability dependency tree (mode 11): -v tree (default), vulnerable_only or critical_path
usecvis -m 11 -i templates/vuln-trees/java_log4shell.tml -o vulns -v critical_path

# MAESTRO agentic threat model (mode 12): -v layered (default), graph or heatmap
usecvis -m 12 -i templates/maestro/multi-agent-support.toml -o maestro -v graph

# Matrix / scorecard (mode 13): always drawn by the SVG engine (no --render-engine needed; no -f dot)
usecvis -m 13 -i templates/matrices/hardening_scorecard.toml -o scorecard -f html
```

All of them except Binary Visualization, Mermaid and Cloud also draw with `--render-engine svg`, and with it `-f html` writes the interactive page (see [Rendering Engines](#rendering-engines)). See the [Template Guide](TEMPLATE_GUIDE.md) for each mode's configuration, and [MAESTRO Guide](MAESTRO_GUIDE.md) for mode 12.

---

### Control Flow Graphs (Mode 14)

Draws and analyzes a control flow graph you give it (written by hand, or imported from radare2, rizin or Ghidra): a function's basic blocks with their instructions, or the call graph. It does not disassemble anything. Full guide: [Control Flow Graph Guide](CONTROL_FLOW_GUIDE.md).

#### Basic Usage

```bash
# A function's blocks (default view), the entry function by default
usecvis -m 14 -i templates/control-flow/parse_packet_overflow.toml -o parse_packet

# Another function, first and last instruction per block, disassembler-style colors
usecvis -m 14 -i program.toml -o handler --function handle_request --code short -s cf_ida

# Only the blocks on the paths to dangerous calls, or a block's neighbourhood
usecvis -m 14 -i program.toml -o handler --function handle_request --focus sinks
usecvis -m 14 -i program.toml -o handler --function handle_request --focus 0x401050 --radius 3

# The call graph, imports grouped by library (or section, prefix)
usecvis -m 14 -i templates/control-flow/service_call_graph.toml -o calls -v callgraph --group-by library

# Interactive page (details, loops, sinks, paths, what-if) and a report
usecvis -m 14 -i templates/control-flow/parse_packet_overflow.toml -o parse_packet -f html --render-engine svg --html-report
```

#### Options

| Option | Values | Description |
|--------|--------|-------------|
| `-v` | `function` (default), `callgraph` | The view |
| `--function <name>` | a function id | Function view: the function drawn (default: `[cfg] entry`, else the first declared non-external function) |
| `--code <level>` | `auto` (default), `full`, `short`, `none` | Instructions per block; `auto` is full up to 40 drawn blocks, short up to 150, none above |
| `--focus <what>` | `all` (default), `sinks`, a block id or address | Draw every block, the shortest path from the entry to each dangerous call, or the blocks around one block |
| `--radius <n>` | integer, default 2 | With `--focus <block>`: edges kept around it |
| `--group-by <field>` | `library`, `section`, `prefix` | Call graph: cluster the functions (default: imports by library) |
| `--collapse <which>` | `none`, `all`, `auto`, group names `a,b` | Call graph: draw groups as one summary card (calls into it merged) |
| `--max-nodes <n>` | integer, default 300 | Call graph: card target for `--collapse auto` |

The command prints the statistics: functions and blocks, the drawn function's complexity, loops and unreachable blocks, up to 10 dangerous calls (sinks) with their CWE / ATT&CK ids, and the functions that reach both an input call and a sink. Paths are control-flow reachability, not data flow (not taint): a path says the code can get there, not that input does.

#### Drift Between Two Builds

```bash
# What changed in check_login between two builds (-i the later build, --diff the earlier one)
usecvis -m 14 -i templates/control-flow/auth_check_v2.toml --diff templates/control-flow/auth_check_v1.toml -o patch

# Only the changed blocks and their neighbours; the call graph's drift with the SVG engine
usecvis -m 14 -i auth_v2.toml --diff auth_v1.toml -o patch --changes-only
usecvis -m 14 -i build2.toml --diff build1.toml -o patch -v callgraph --render-engine svg -f svg
```

Blocks match by address (else id); a block whose instructions, calls or other fields changed is modified. `--function` and `--code` apply to the drift picture too; `--changes-only` keeps the changed blocks (function view) or changed functions (call graph) and their neighbours.

#### Importing radare2 / rizin Exports

```bash
# Export (the same recipe for both tools; rizin 0.9 has no agfj)
r2    -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agCj'     ./binary > export.json
rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agC json' ./binary > export.json

# Convert to a config: binary_cfg.toml (or .json / .yaml from -o, or --convert json)
usecvis -i export.json -o binary_cfg --import radare2

# Keep only some functions' blocks (id, name or address)
usecvis -i export.json -o binary_cfg --import rizin --function main,sym._handle

# The C runtime's start-up code (_init, _start, register_tm_clones, ...) and PLT stubs
# are left out; keep them with --keep-runtime
usecvis -i export.json -o binary_cfg --import radare2 --keep-runtime

# Draw it
usecvis -m 14 -i binary_cfg.toml -o main_cfg -f svg
```

The export is parsed, never run. rizin's `agf json` (a text graph without branch types) is refused with a hint. For Ghidra, run `scripts/ghidra/ExportControlFlow.py` headless or from the Script Manager; see [Importers](CONTROL_FLOW_GUIDE.md#importers-radare2-rizin-and-ghidra).

#### Available Styles

| Style | Engine | Description |
|-------|--------|-------------|
| `cf_default` | Graphviz | Clean light board |
| `cf_dark` | Graphviz | Slate reversing board |
| `cf_print` | Graphviz | Black on white, for reports and paper |
| `cf_minimal` | Graphviz | Flat, hairline borders, short code |
| `cf_ida` | Graphviz | Disassembler graph: green taken, red not taken, blue unconditional |
| `sv_default`, `sv_dark`, `sv_print`, `sv_corporate`, `sv_minimal` | SVG engine | Interactive pictures, HTML export and reports |

Templates: `templates/control-flow/` (`parse_packet_overflow`, `malware_unpacker_stub`, `auth_check_v1` / `auth_check_v2`, `service_call_graph`, `switch_dispatch`).

---

### Custom Diagrams (no CLI mode)

Create flexible, schema-driven diagrams with custom node and edge types. `usecvis` has no mode for them: build them with the Python library, the web UI (Custom Diagrams tab) or the REST API.

#### Python

```python
from usecvislib import CustomDiagrams

cd = CustomDiagrams()
cd.load("diagram.toml")          # the style is the config's [diagram] style (e.g. "cd_corporate")
result = cd.BuildCustomDiagram(output="output", output_format="png")
print(result.stats)

check = cd.validate(raise_on_error=False)  # check a configuration without drawing it
```

#### REST API

```bash
curl -X POST "http://localhost:8003/custom-diagrams/visualize?format=png&style=cd_corporate" \
  -H "X-API-Key: $USECVISLIB_API_KEY" \
  -F "file=@diagram.toml" --output diagram.png
```

#### Supported Input Formats

- TOML (`.toml`, `.tml`)
- JSON (`.json`)
- YAML (`.yaml`, `.yml`)

#### Output

- Visualization file (e.g., `output.png`)
- Diagram statistics in `result.stats`

#### Example Configuration (TOML)

```toml
[diagram]
title = "System Architecture"
layout = "hierarchical"
direction = "TB"
style = "cd_default"
splines = "ortho"

# Define node types
[schema.nodes.server]
shape = "server"
required_fields = ["name", "ip"]
style = { fillcolor = "#3498DB", fontcolor = "white" }
label_template = "{name}\n{ip}"

[schema.nodes.database]
shape = "database"
required_fields = ["name"]
style = { fillcolor = "#27AE60", fontcolor = "white" }

# Define edge types
[schema.edges.connection]
style = "solid"
arrowhead = "normal"
color = "#333333"

# Diagram data
[[nodes]]
id = "web"
type = "server"
name = "Web Server"
ip = "10.0.1.10"

[[nodes]]
id = "db"
type = "database"
name = "PostgreSQL"

[[edges]]
from = "web"
to = "db"
type = "connection"
label = "SQL"
```

#### Available Templates

| Template | Description | Path |
|----------|-------------|------|
| Flowchart | Basic flowchart | `custom-diagrams/general/flowchart.toml` |
| Mind Map | Radial mind mapping | `custom-diagrams/general/mindmap.toml` |
| Architecture | System architecture | `custom-diagrams/software/architecture.toml` |
| Class Diagram | UML class diagram | `custom-diagrams/software/class-diagram.toml` |
| Network Topology | Network diagram | `custom-diagrams/network/topology.toml` |
| Risk Matrix | Risk assessment | `custom-diagrams/security/risk-matrix.toml` |
| Org Chart | Organization chart | `custom-diagrams/business/org-chart.toml` |

#### Using Templates

```python
from usecvislib import CustomDiagrams

# Generate from a template file
CustomDiagrams().load("templates/custom-diagrams/general/flowchart.toml").BuildCustomDiagram(output="flowchart")
CustomDiagrams().load("templates/custom-diagrams/software/architecture.toml").BuildCustomDiagram(output="arch")
```

#### Shape Categories

| Category | Example Shapes |
|----------|----------------|
| basic | rectangle, circle, diamond, ellipse, hexagon, star |
| security | server, database, firewall, cloud, user, attacker |
| network | router, switch, endpoint, laptop, mobile, storage |
| flow | process, decision, document, terminator |
| uml | class, interface, package, component, actor |

#### Available Styles

| Style ID | Description |
|----------|-------------|
| `cd_default` | Default light theme |
| `cd_dark` | Dark theme with light text |
| `cd_corporate` | Professional corporate colors |
| `cd_neon` | Vibrant neon colors |
| `cd_minimal` | Clean minimal design |
| `cd_blueprint` | Technical blueprint style |
| `cd_hacker` | Green on black terminal style |
| `cd_pastel` | Soft pastel colors |
| `cd_plain` | No styling (black and white) |

See [Custom Diagrams Guide](CUSTOM_DIAGRAMS_GUIDE.md) for complete documentation.

---

## Image Support for Nodes

USecVisLib supports adding images/icons to nodes in visualizations. Images can make diagrams more intuitive by using familiar icons for servers, databases, firewalls, etc.

### Bundled Icon Libraries

USecVisLib includes 3000+ bundled icons organized by provider:

| Provider | Path Prefix | Description |
|----------|-------------|-------------|
| **AWS** | `@icon:aws/` | AWS architecture icons (EC2, S3, Lambda, RDS, etc.) |
| **Azure** | `@icon:azure/` | Microsoft Azure service icons |
| **Bootstrap** | `@icon:bootstrap/` | General-purpose icons |

Use the `@icon:` prefix to reference bundled icons:

```toml
[nodes]
"Web Server" = { image = "@icon:aws/compute/ec2.png" }
"Database" = { image = "@icon:aws/database/rds.png" }
"Firewall" = { image = "@icon:bootstrap/shield.svg" }
```

### Using Custom Images

Add an `image` attribute with a file path for custom images:

```toml
[nodes]
"Web Server" = {
    style = "filled",
    fillcolor = "#3498DB",
    image = "/path/to/server.png"
}

"Database" = {
    style = "filled",
    fillcolor = "#27AE60",
    image = "relative/path/database.png"
}
```

### Supported Image Formats

- PNG (recommended)
- JPG/JPEG
- GIF
- BMP
- SVG

### Image Validation

For security, all image paths are validated:

1. **File must exist** - Path is checked at render time
2. **Extension check** - Only supported image formats allowed
3. **Size limit** - Maximum 5 MB per image
4. **Path security** - No path traversal or null byte injection

If an image path is invalid, a warning is logged and the node renders without the image.

### Example Usage

**Attack Tree with Icons:**
```toml
[tree]
name = "Infrastructure Attack"
root = "Compromise System"

[nodes]
"Compromise System" = { fillcolor = "#E74C3C" }
"Web Server" = { image = "@icon:aws/compute/ec2.png" }
"Database" = { image = "@icon:aws/database/rds.png" }
```

**Attack Graph with Icons:**
```toml
[[hosts]]
id = "web_server"
label = "Web Server"
image = "@icon:aws/compute/ec2.png"
zone = "dmz"
```

**Threat Model with Icons:**
```toml
[processes.api]
name = "API Gateway"
image = "@icon:aws/networking/api-gateway.png"

[datastores.db]
name = "Database"
image = "@icon:aws/database/rds.png"
```

**Custom Diagram with Icons:**
```toml
[[nodes]]
id = "firewall"
type = "security"
name = "Perimeter Firewall"
image = "@icon:bootstrap/shield.svg"
```

### Icon-Enabled Templates

Several templates include icons by default:
- `templates/attack-graphs/network_infrastructure_with_icons.tml`
- `templates/attack-graphs/aws_cloud_security.tml`

Templates with icons have `_with_icons` in their filename.

### Using the Python API

```python
from usecvislib import validate_image_path, process_node_image

# Validate an image path
path = validate_image_path("icons/server.png")

# Process node attributes (used internally)
node_attrs = {"label": "Server", "image": "icons/server.png"}
process_node_image(node_attrs, "server_node")
```

### Adding a Background Shape to Icon Nodes

By default, nodes with icons render cleanly without a background shape (`shape="none"`). If you want to display both an icon and a background shape (e.g., a colored box behind the icon), explicitly set the `shape` attribute in your configuration file:

**Attack Tree Example:**
```toml
[nodes]
"Web Server" = {
    image = "@icon:aws/compute/ec2.png",
    shape = "box",           # Explicitly set shape to preserve it
    style = "filled",
    fillcolor = "#3498db"
}
```

**Attack Graph Example:**
```toml
[hosts.webserver]
label = "Web Server"
image = "@icon:aws/compute/ec2.png"
shape = "box3d"              # Explicitly set shape
style = "filled"
fillcolor = "#2ecc71"
```

**Threat Model Example:**
```toml
[processes.api]
name = "API Gateway"
image = "@icon:aws/networking/api-gateway.png"
shape = "ellipse"            # Explicitly set shape
```

When `shape` is explicitly set, the icon is positioned at the top-center of the node, allowing both the icon and the background shape to be visible.

### Tips

- Use consistent icon sizes for best results (e.g., 64x64 or 128x128 pixels)
- Store icons in a dedicated `icons/` directory alongside your config files
- Use transparent PNG for better integration with node styling
- For large diagrams, consider using smaller icons to avoid clutter
- To add a background shape to icon nodes, explicitly set `shape` in your config

---

## Configuration File Formats

USecVisLib supports three configuration formats:

### TOML (Recommended)

```toml
[section]
key = "value"
number = 42
boolean = true

[[array_section]]
id = "item1"
name = "First Item"
```

### JSON

```json
{
  "section": {
    "key": "value",
    "number": 42,
    "boolean": true
  },
  "array_section": [
    {"id": "item1", "name": "First Item"}
  ]
}
```

### YAML

```yaml
section:
  key: value
  number: 42
  boolean: true

array_section:
  - id: item1
    name: First Item
```

### Format Detection

The format is auto-detected from the file extension:

| Extensions | Format |
|------------|--------|
| `.toml`, `.tml` | TOML |
| `.json` | JSON |
| `.yaml`, `.yml` | YAML |

---

## Examples

### Complete Attack Tree Workflow

```bash
# 1. Create attack tree configuration
cat > my_attack.toml << 'EOF'
[tree]
name = "API Security Attack"
root = "Compromise API"
params = { rankdir = "TB" }

[nodes]
"Compromise API" = {style="filled", fillcolor="#e74c3c", fontcolor="white"}
"Authentication Bypass" = {style="filled", fillcolor="#3498db"}
"Broken Auth" = {style="filled", fillcolor="#5dade2"}
"Token Theft" = {style="filled", fillcolor="#5dade2"}
"Data Exfiltration" = {style="filled", fillcolor="#e74c3c", fontcolor="white"}

[edges]
"Compromise API" = [{to = "Authentication Bypass"}]
"Authentication Bypass" = [{to = "Broken Auth", label="OR"}, {to = "Token Theft", label="OR"}]
"Broken Auth" = [{to = "Data Exfiltration"}]
"Token Theft" = [{to = "Data Exfiltration"}]
EOF

# 2. Generate visualization with neon style
usecvis -m 0 -i my_attack.toml -o api_attack -s at_neon -f png

# 3. Also generate PDF for documentation
usecvis -m 0 -i my_attack.toml -o api_attack -s at_corporate -f pdf
```

### Complete Threat Model Workflow

```bash
# 1. Generate threat model visualization
usecvis -m 1 -i threat_model.toml -o threat_diagram -s tm_stride

# 2. Generate with STRIDE report
usecvis -m 1 -i threat_model.toml -o threat_diagram -s tm_stride -r

# 3. View the generated report
cat threat_diagram_stride_report.md
```

### Complete Binary Analysis Workflow

```bash
# 1. Generate all visualizations for a suspicious file
usecvis -m 2 -i suspicious.bin -o suspicious_analysis -v all

# 2. Focus on entropy to detect packed/encrypted sections
usecvis -m 2 -i suspicious.bin -o entropy_check -v entropy -s bv_security

# 3. Check byte distribution for anomalies
usecvis -m 2 -i suspicious.bin -o dist_check -v distribution
```

### Complete Attack Graph Workflow

```bash
# 1. Generate the attack graph
usecvis -m 3 -i network.toml -o network_graph -s ag_security

# 2. Find all attack paths to the crown jewels
usecvis -m 3 -i network.toml -o network_graph -p attacker,crown_jewels

# 3. Identify critical nodes for hardening priorities
usecvis -m 3 -i network.toml -o network_graph -c

# 4. Combined analysis for security report
usecvis -m 3 -i network.toml -o full_analysis -p attacker,crown_jewels -c
```

---

## Using Templates

USecVisLib includes ready-to-use templates for all visualization types.

### List Available Templates

```bash
ls templates/attack-trees/
ls templates/attack-graphs/
ls templates/threat-models/
ls templates/custom-diagrams/
ls templates/mermaid/
ls templates/cloud/
ls templates/control-flow/
```

### Generate from Template

```bash
# Attack tree from template
usecvis -m 0 -i templates/attack-trees/ransomware_attack.tml -o ransomware -s at_neon

# Attack graph from template
usecvis -m 3 -i templates/attack-graphs/corporate_network.tml -o corp_network -s ag_security

# Threat model from template
usecvis -m 1 -i templates/threat-models/banking_api.tml -o banking -s tm_stride -r
```

### Template Formats

All templates are available in TOML, JSON, and YAML:

```bash
# Use any format
usecvis -m 3 -i templates/attack-graphs/corporate_network.json -o output
usecvis -m 3 -i templates/attack-graphs/corporate_network.yaml -o output
```

### Available Templates

| Category | Templates |
|----------|-----------|
| Attack Trees | `insider_threat`, `ransomware_attack`, `web_application_attack` |
| Attack Graphs | `cloud_infrastructure`, `corporate_network`, `simple_network` |
| Threat Models | `banking_api`, `cicd_pipeline`, `cloud_infrastructure`, `ecommerce_platform`, `healthcare_system`, `iot_system`, `microservices_architecture`, `saas_multitenant` |
| Mermaid | `flowchart`, `sequence`, `class`, `state`, `er`, `gantt`, `pie`, `mindmap` |
| Cloud | `security/zero-trust-architecture`, `microservices/container-orchestration`, `infrastructure/web-app` |
| Control Flow | `parse_packet_overflow`, `malware_unpacker_stub`, `auth_check_v1` / `auth_check_v2`, `service_call_graph`, `switch_dispatch` |

---

## CVSS Support

Attack trees, attack graphs, and threat models support CVSS (Common Vulnerability Scoring System) scores.

### CVSS in Configurations

Add CVSS scores to your configuration files:

#### Attack Graph Vulnerabilities

```toml
[[vulnerabilities]]
id = "vuln_rce"
label = "Remote Code Execution"
cvss = 9.8                    # Numeric score
affected_host = "webserver"

[[vulnerabilities]]
id = "vuln_sqli"
label = "SQL Injection"
cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"  # Or vector string
affected_host = "database"
```

A vector may be CVSS 3.0, 3.1 (base metrics, optionally followed by the temporal metrics E, RL and RC) or CVSS 4.0 (base, threat and environmental metrics). The score is calculated as the FIRST specification defines it; with temporal or threat metrics, they count.

#### Attack Tree Nodes

```toml
[nodes]
"SQL Injection" = {style="filled", fillcolor="orange", cvss=8.5}
"Phishing Attack" = {style="filled", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"}
```

#### Threat Model Threats

```toml
[threats.sql_injection]
category = "Tampering"
description = "SQL injection attack on database"
cvss = 8.5
severity = "High"
```

### CVSS in Output

When generating visualizations:
- **Attack Graphs**: Vulnerability nodes are color-coded by severity
- **Attack Trees**: Nodes with CVSS show scores and severity badges
- **Statistics**: Average CVSS, critical count, and high-risk nodes reported

```bash
# Generate attack graph - CVSS colors applied automatically
usecvis -m 3 -i network_with_cvss.toml -o output

# Output includes CVSS statistics:
# Average CVSS: 8.43
# Critical vulnerabilities (CVSS >= 9.0): 2
# High vulnerabilities (CVSS >= 7.0): 4
```

### Severity Colors

| CVSS Range | Severity | Color |
|------------|----------|-------|
| 9.0 - 10.0 | Critical | Dark Red |
| 7.0 - 8.9 | High | Red |
| 4.0 - 6.9 | Medium | Orange |
| 0.1 - 3.9 | Low | Green |
| 0.0 | None | Blue |

---

## Troubleshooting

### Common Issues

#### "Graphviz not found"

```bash
# Install Graphviz
brew install graphviz      # macOS
apt install graphviz       # Ubuntu
choco install graphviz     # Windows
```

#### "Input file not found"

Ensure the path is correct and the file exists:

```bash
ls -la your_config.toml
```

#### "Invalid format"

Supported output formats are: `png`, `pdf`, `svg`, `dot`

```bash
# Correct
usecvis -i config.toml -o output -f png

# Incorrect
usecvis -i config.toml -o output -f jpeg
```

#### "Invalid mode"

Valid modes are 0 to 14 (`usecvis -h` lists them):

```bash
# Correct
usecvis -i config.toml -o output -m 0

# Incorrect
usecvis -i config.toml -o output -m 15
```

#### "Missing required section"

Ensure your configuration file has the required sections:

| Mode | Required Sections |
|------|-------------------|
| 0 (Attack Trees) | `tree`, `nodes`, `edges` |
| 1 (Threat Model) | `model` |
| 2 (Binary) | N/A (just a binary file) |
| 3 (Attack Graph) | `graph`, `hosts` |
| 4 (Custom Diagrams) | `diagram`, `schema`, `nodes` |
| 5 (Mermaid) | `mermaid` or raw Mermaid syntax |
| 6 (Cloud Diagrams) | `diagram`, `nodes` or `clusters` |

### Getting Help

```bash
# Show help message
usecvis --help
usecvis -h
```

---

## Batch Processing

For processing multiple files, use the Python API's batch processing capabilities:

```bash
# Python script for batch processing
python3 -c "
from usecvislib import BatchProcessor, process_batch

# Process all TOML files in a directory
processor = BatchProcessor('attack_graph', './output', format='png')
result = processor.process_directory('./configs')

print(f'Processed: {result.success_count}/{result.total}')
print(f'Success rate: {result.success_percentage:.1f}%')
"
```

See [Python API Guide](PYTHON_API.md#batch-processing) for full batch processing documentation.

---

## Comparing Configurations

Compare two configuration files to track changes:

```bash
# Python script for diffing configurations
python3 -c "
from usecvislib import compare_files

result = compare_files('old_network.toml', 'new_network.toml', 'attack_graph')
print(f'Changes: {result.summary}')

for change in result.added():
    print(f'+ {change.path}')
for change in result.removed():
    print(f'- {change.path}')
"
```

See [Python API Guide](PYTHON_API.md#diff-and-comparison) for full diff documentation.

---

## Running the REST API Server

USecVisLib includes a REST API server for web-based access. The API supports optional authentication.

### Starting the Server

```bash
# Without authentication (local development)
USECVISLIB_AUTH_ENABLED=false python -m uvicorn api.main:app --port 8000

# With authentication
export USECVISLIB_API_KEY=your-secure-key-here
python -m uvicorn api.main:app --port 8000
```

### Generating an API Key

```bash
python -c "import secrets; print(f'usecvis_{secrets.token_urlsafe(32)}')"
```

### Authentication Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `USECVISLIB_AUTH_ENABLED` | `true` | Enable/disable authentication |
| `USECVISLIB_API_KEY` | (none) | Single API key |
| `USECVISLIB_API_KEYS` | (none) | Multiple keys (comma-separated) |

### Making Authenticated Requests

```bash
# With authentication enabled (the uvicorn above; with Docker Compose the API is on localhost:8003)
curl -H "X-API-Key: your-key" http://localhost:8000/health

# Check available styles
curl -H "X-API-Key: your-key" http://localhost:8000/styles
```

### Docker Deployment

```bash
# Copy environment template
cp .env.example .env

# Edit .env and set your API key
# USECVISLIB_API_KEY=your-secure-key-here

# Start services
docker-compose up -d
```

See [UI Guide](UI_GUIDE.md#api-authentication) for configuring authentication in the web interface.

---

## See Also

- [Python API Guide](PYTHON_API.md) - Programmatic access to USecVisLib
- [Custom Diagrams Guide](CUSTOM_DIAGRAMS_GUIDE.md) - Custom diagrams documentation
- [UI Guide](UI_GUIDE.md) - Web interface documentation
- [README](../README.md) - Project overview and installation
- [Templates](../templates/) - Example configuration files
- [Render Gallery](https://vulnex.github.io/usecvislib-gallery/) - Every template, engine and style preset, rendered

---

**USecVisLib** v0.7.3 - Universal Security Visualization Library
