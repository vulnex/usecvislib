#
# VULNEX -Universal Security Visualization Library-
#
# File: html_export.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Interactive HTML export: one offline file per picture [IV4.1].

The page holds the SVG-engine picture inline, its interactive model as JSON
data, and the interaction core (``static/usv_interactive.js``) with the page
UI (``static/usv_page.js``) as one inline module script. Nothing is fetched:
it opens from ``file://``.

Security: a Content-Security-Policy allows that one script by its SHA-256
hash and nothing else (no other scripts, connections, frames or forms;
images only as data: URIs, which is how the engine embeds icons). The model
sits in a ``<script type="application/json">`` block, which is never run,
with ``<``, ``>``, ``&`` and U+2028/2029 escaped so no label can end the
block. The SVG is the engine's own output (no scripts or event handlers;
config text is XML-escaped), and the page UI sets model text with
``textContent`` only.

Output is deterministic for a given picture, model and library version.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from importlib.resources import files
from typing import Any

STATIC = files("usecvislib.svgengine").joinpath("static")
_IMPORT_LINE = re.compile(r"^import \{[^}]*\} from '\./usv_interactive\.js'\n", re.M)
_XML_DECL = re.compile(r"^\s*<\?xml[^>]*\?>\s*")

PAGE_CSS = """
:root {
  color-scheme: light;
  --page: #f8fafc; --text: #1f2937; --panel: #fff; --view: #fff; --line: #e2e8f0; --control: #cbd5e1;
  --muted: #64748b; --soft: #f1f5f9; --metric: #eef2f7; --mode: #dbeafe; --mode-text: #1e3a8a;
  --scenario: #fef2f2; --scenario-text: #7f1d1d; --scenario-metric: #fee2e2; --better: #dcfce7; --better-text: #14532d;
  --row-hover: #eff6ff;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-usv-scheme="light"]) {
    color-scheme: dark;
    --page: #020617; --text: #e2e8f0; --panel: #111827; --view: #0f172a; --line: #1f2937; --control: #334155;
    --muted: #94a3b8; --soft: #1e293b; --metric: #1e293b; --mode: #1e3a8a; --mode-text: #dbeafe;
    --scenario: #450a0a; --scenario-text: #fecaca; --scenario-metric: #7f1d1d; --better: #14532d; --better-text: #dcfce7;
    --row-hover: #172554;
  }
}
:root[data-usv-scheme="dark"] {
  color-scheme: dark;
  --page: #020617; --text: #e2e8f0; --panel: #111827; --view: #0f172a; --line: #1f2937; --control: #334155;
  --muted: #94a3b8; --soft: #1e293b; --metric: #1e293b; --mode: #1e3a8a; --mode-text: #dbeafe;
  --scenario: #450a0a; --scenario-text: #fecaca; --scenario-metric: #7f1d1d; --better: #14532d; --better-text: #dcfce7;
  --row-hover: #172554;
}
* { box-sizing: border-box; }
body { margin: 0; font: 14px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--text); background: var(--page); }
header { padding: 10px 16px; background: #0f172a; color: #f8fafc; }
header h1 { margin: 0; font-size: 17px; }
header p { margin: 2px 0 0; font-size: 12px; color: #94a3b8; }
header .scheme { margin-left: auto; background: transparent; color: #cbd5e1; border-color: #475569; }
#bar { padding: 6px 16px; background: var(--panel); border-bottom: 1px solid var(--line); font-size: 13px; }
#bar .row, #bar .line { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 3px 0; }
[hidden] { display: none !important; }
#bar .line-title { min-width: 80px; color: var(--muted); }
#bar .search { width: 220px; padding: 4px 8px; border: 1px solid var(--control); border-radius: 4px; background: var(--panel); color: var(--text); }
#bar .count { color: var(--muted); }
.btn, .chip, .close { border: 1px solid var(--control); background: var(--panel); color: var(--text); border-radius: 4px; padding: 2px 9px; cursor: pointer; font: inherit; }
.chip { border-radius: 999px; font-size: 12px; }
.chip.on { background: #2563eb; border-color: #2563eb; color: #fff; }
.mode-chip { padding: 2px 9px; border-radius: 999px; background: var(--mode); color: var(--mode-text); }
.metric { padding: 2px 8px; border-radius: 4px; background: var(--metric); font-size: 12px; }
#bar .scenario { padding: 3px 6px; border-radius: 4px; background: var(--scenario); color: var(--scenario-text); }
#bar .scenario .metric { background: var(--scenario-metric); }
#bar .scenario .metric.better { background: var(--better); color: var(--better-text); }
#details .btn.whatif-on { border-color: #f87171; color: #fca5a5; }
#details .btn.small { margin-left: 6px; padding: 0 6px; font-size: 11px; }
#details li.mitigated { text-decoration: line-through; color: #94a3b8; }
main { display: flex; height: calc(100vh - 130px); min-height: 360px; }
#view { position: relative; flex: 1; min-width: 0; overflow: hidden; background: var(--view); cursor: grab; }
#stage { transform-origin: 0 0; padding: 16px; }
#stage svg { max-width: none; height: auto; display: block; }
#details { width: 340px; overflow-y: auto; padding: 12px 16px; background: #0f172a; color: #e2e8f0; font-size: 13px; }
#details .head { display: flex; justify-content: space-between; align-items: center; }
#details .type { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: #94a3b8; }
#details h2 { margin: 2px 0 6px; font-size: 16px; }
#details h3 { margin: 10px 0 2px; font-size: 13px; }
#details .chips { display: flex; flex-wrap: wrap; gap: 4px; margin: 6px 0; }
#details .tag { padding: 1px 7px; border-radius: 999px; background: #334155; font-size: 11px; }
#details .btn { background: #334155; color: #e2e8f0; border-color: #475569; font-size: 12px; }
#details .close { background: transparent; color: #94a3b8; border: none; font-size: 18px; }
#details .ref { background: transparent; border: none; padding: 0; color: #93c5fd; cursor: pointer; font: inherit; text-align: left; }
#details .tag.ref { background: #334155; padding: 1px 7px; border-radius: 999px; font-size: 11px; }
#details .ref:hover { text-decoration: underline; }
#details ul.refs { list-style: none; padding-left: 0; }
#details dl { display: grid; grid-template-columns: max-content 1fr; gap: 3px 10px; }
#details dt { color: #94a3b8; }
#details dd { margin: 0; word-break: break-word; }
#details a { color: #93c5fd; }
#details ul { margin: 0; padding-left: 18px; }
#details .muted, #details .desc { color: #cbd5e1; white-space: pre-wrap; }
#tip { position: fixed; z-index: 5; max-width: 280px; padding: 5px 8px; border-radius: 6px; background: rgba(15,23,42,.95); color: #f8fafc; font-size: 12px; pointer-events: none; }
#tip strong { display: block; }
#tip span { color: #94a3b8; }
footer { padding: 4px 16px; font-size: 11px; color: #94a3b8; }
header { display: flex; align-items: center; gap: 12px; }
header .logo { max-height: 40px; max-width: 160px; }
.classification { padding: 3px 16px; background: #b91c1c; color: #fff; font-weight: 700; text-align: center; letter-spacing: .08em; text-transform: uppercase; font-size: 12px; }
#findings { padding: 8px 16px 16px; background: var(--panel); border-top: 1px solid var(--line); }
#findings h2 { margin: 6px 0; font-size: 16px; }
#findings h3 { margin: 14px 0 4px; font-size: 14px; }
#findings .count, #findings .muted { color: var(--muted); font-weight: normal; }
#findings table { width: 100%; border-collapse: collapse; font-size: 13px; }
#findings th, #findings td { padding: 4px 8px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
#findings th { background: var(--soft); }
#findings tr[data-ref-id] { cursor: pointer; }
#findings tr[data-ref-id]:hover, #findings tr[data-ref-id]:focus { background: var(--row-hover); outline: none; }
@media print {
  #bar, #details, #tip { display: none !important; }
  main { height: auto; }
  #view { overflow: visible; }
  #findings tr { break-inside: avoid; }
}
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
"""

PAGE = """<!DOCTYPE html>
<html lang="en" data-usv-picture-scheme="{scheme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="generator" content="USecVisLib {version}">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
{banner}<header>{logo}<div><h1>{title}</h1><p>{subtitle}</p></div>{toggle}</header>
<div id="bar"></div>
<main><div id="view"><div id="stage">{svg}</div></div><aside id="details" hidden></aside></main>
<div id="tip" hidden></div>
{findings}<footer>{footer}Interactive export by USecVisLib {version} (VULNEX). Works offline; nothing is loaded from the network.</footer>{banner}
{other}<script type="application/json" id="usv-model">{model}</script>
<script type="module">{script}</script>
</body>
</html>
"""

# Light/dark toggle; the page script shows it
SCHEME_TOGGLE = '<button type="button" id="scheme" class="btn scheme" hidden></button>'

# The picture in the page's own colour scheme is inline (it shows without
# script and prints); the other scheme's picture waits in a <template>, as
# the two share <defs> ids. A switch remounts, and the hash keeps the state.
BOOT = """
const model = JSON.parse(document.getElementById('usv-model').textContent)
const stage = document.getElementById('stage')
const own = document.documentElement.getAttribute('data-usv-picture-scheme')
const pictures = { [own]: stage.querySelector('svg').cloneNode(true) }
const other = document.getElementById('usv-other-scheme')
if (other) pictures[own === 'dark' ? 'light' : 'dark'] = other.content.querySelector('svg')
let ctl = null
let shown = own
mountSchemes(document.getElementById('scheme'), (scheme) => {
  const want = pictures[scheme] ? scheme : own
  if (ctl && want === shown) return
  if (ctl) ctl.unmount()
  if (want !== shown) stage.replaceChildren(pictures[want].cloneNode(true))
  shown = want
  ctl = mountPage({
    stage,
    viewport: document.getElementById('view'),
    bar: document.getElementById('bar'),
    details: document.getElementById('details'),
    tip: document.getElementById('tip'),
    findings: document.getElementById('findings'),
    model
  })
})
"""


def _json_for_html(data: Any) -> str:
    """JSON safe inside a <script> block: no character can close it or break the line."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for raw, escaped in (
        ("&", "\\u0026"),
        ("<", "\\u003c"),
        (">", "\\u003e"),
        ("\u2028", "\\u2028"),
        ("\u2029", "\\u2029"),
    ):
        text = text.replace(raw, escaped)
    return text


def page_script(boot: str = BOOT) -> str:
    """The inline module: interaction core + page UI + boot (deterministic)."""
    core = STATIC.joinpath("usv_interactive.js").read_text(encoding="utf-8")
    page = _IMPORT_LINE.sub("", STATIC.joinpath("usv_page.js").read_text(encoding="utf-8"))
    return f"\n{core}\n{page}\n{boot}"


def script_hash(script: str) -> str:
    """CSP source for an inline script: 'sha256-<base64 digest>'."""
    return "'sha256-" + base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii") + "'"


def build_page(
    svg_text: str,
    model: dict[str, Any],
    title: str = "",
    subtitle: str = "",
    report: Any = None,
    scheme: str = "light",
    other_svg: str | None = None,
) -> str:
    """Assemble the HTML page for a picture and its interactive model.

    ``report`` (a ``report.ReportOptions``) makes it a report: title, logo,
    classification banner, footer, findings, redacted fields.

    The page follows the viewer's light/dark preference and has a toggle.
    ``scheme`` is the colour scheme of ``svg_text``'s preset; ``other_svg``
    is the same picture in the other scheme (without it, only the page
    around the picture changes).
    """
    from .. import __version__
    from . import report as reports

    banner = logo = findings = footer = ""
    if report is not None:
        model = reports.redact(model, report.redact)
        title = report.title or title
        if report.classification:
            banner = f'<div class="classification">{html.escape(report.classification, quote=False)}</div>'
        uri = report.logo_uri()
        if uri:
            logo = f'<img class="logo" alt="" src="{html.escape(uri)}">'
        if report.findings:
            findings = reports.findings_html(reports.findings(model)) + "\n"
        if report.footer:
            footer = f'<span class="report-footer">{html.escape(report.footer, quote=False)}</span> · '

    script = page_script()
    csp = (
        f"default-src 'none'; script-src {script_hash(script)}; style-src 'unsafe-inline'; "
        "img-src data:; font-src data:; base-uri 'none'; form-action 'none'"
    )
    if scheme not in ("light", "dark"):
        raise ValueError(f"Invalid scheme '{scheme}'. Allowed: dark, light")
    other = f'<template id="usv-other-scheme">{_XML_DECL.sub("", other_svg)}</template>\n' if other_svg else ""
    return PAGE.format(
        csp=csp,
        version=html.escape(__version__),
        title=html.escape(title or model.get("title") or "USecVisLib", quote=False),
        subtitle=html.escape(subtitle, quote=False),
        css=PAGE_CSS + STATIC.joinpath("usv_interactive.css").read_text(encoding="utf-8"),
        svg=_XML_DECL.sub("", svg_text),
        model=_json_for_html(model),
        script=script,
        banner=banner,
        logo=logo,
        findings=findings,
        footer=footer,
        scheme=scheme,
        toggle=SCHEME_TOGGLE,
        other=other,
    )


def build(viz: Any, svg_text: str, details: str = "full", report: Any = None) -> str:
    """The interactive HTML page of a visualization whose SVG-engine picture is ``svg_text``.

    The page also holds the picture in the other colour scheme (``sv_dark``
    for a light preset, ``sv_default`` for a dark one) for viewers who
    prefer it.
    """
    from . import render_other_scheme

    scheme, other_svg = render_other_scheme(viz)
    model = viz.interactive_model(svg=svg_text, details=details)
    meta = model.get("metadata", {})
    if report is not None:  # the subtitle shows no metadata the report redacts
        from . import report as reports

        meta = reports.redact({"metadata": meta}, report.redact).get("metadata", {})
    subtitle = " · ".join(
        part
        for part in (
            type(viz).__name__,
            meta.get("description", ""),
            "details: minimal" if details == "minimal" else "",
        )
        if part
    )
    return build_page(
        svg_text, model, model.get("title", ""), subtitle, report=report, scheme=scheme, other_svg=other_svg
    )


# --------------------------------------------------------------- engagements

ENGAGEMENT_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="generator" content="USecVisLib {version}">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
<header><div><h1>{title}</h1><p>{subtitle}</p></div>{toggle}</header>
<nav id="tabs" role="tablist">{tabs}</nav>
<div id="bar"></div>
<main><div id="view"><div id="stage"></div></div><aside id="details" hidden></aside></main>
<div id="tip" hidden></div>
<footer>Interactive engagement export by USecVisLib {version} (VULNEX). Works offline; nothing is loaded from the network.</footer>
{templates}
<script type="application/json" id="usv-engagement">{data}</script>
<script type="module">{script}</script>
</body>
</html>
"""

ENGAGEMENT_CSS = """
#tabs { display: flex; flex-wrap: wrap; gap: 6px; padding: 8px 16px 0; background: var(--panel); }
#tabs button { border: 1px solid var(--control); border-bottom: none; border-radius: 6px 6px 0 0; background: var(--soft); color: var(--text); padding: 5px 12px; cursor: pointer; font: inherit; text-align: left; }
#tabs button.on { background: var(--panel); border-color: #2563eb; box-shadow: inset 0 2px 0 #2563eb; }
#tabs button small { display: block; color: var(--muted); font-size: 11px; }
"""

# One picture in the document at a time: engine SVGs number their <defs> ids,
# so two would clash. The others, and each picture in the other colour
# scheme, wait in inert <template>s.
ENGAGEMENT_BOOT = """
const data = JSON.parse(document.getElementById('usv-engagement').textContent)
const parts = {
  stage: document.getElementById('stage'),
  viewport: document.getElementById('view'),
  bar: document.getElementById('bar'),
  details: document.getElementById('details'),
  tip: document.getElementById('tip')
}
const tabs = [...document.querySelectorAll('#tabs [data-picture]')]
let current = -1
let ctl = null
let scheme = 'light'
function pictureTemplate(index) {
  const other = document.getElementById(`usv-picture-${index}-other`)
  return data.pictures[index].scheme === scheme || !other ? document.getElementById(`usv-picture-${index}`) : other
}
function show(index, target = null, initial = false) {
  if (ctl) ctl.unmount()
  current = index
  const picture = data.pictures[index]
  if (!initial) {
    try {
      history.replaceState(null, '', `#picture=${encodeURIComponent(picture.id)}`)
    } catch {
      // the link just isn't updated
    }
  }
  parts.stage.replaceChildren(pictureTemplate(index).content.cloneNode(true))
  tabs.forEach((tab, i) => {
    tab.classList.toggle('on', i === index)
    tab.setAttribute('aria-selected', String(i === index))
  })
  ctl = mountPage({ ...parts, model: picture.model, hashPrefix: `picture=${encodeURIComponent(picture.id)}&`, alsoIn })
  if (target) ctl.follow(target)
}
function alsoIn(r) {
  return crossReferences(data.links, data.pictures[current].id, r).map((x) => {
    const index = data.pictures.findIndex((p) => p.id === x.picture)
    const picture = data.pictures[index]
    const entry = x.type === 'node' ? picture.model.nodes[x.id] : picture.model.edges.find((e) => e.id === x.id)
    const nameOnly = x.reasons.length === 1 && x.reasons[0] === 'same name' // say so: not an identifier match
    return {
      text: `${picture.title} · ${(entry && entry.label) || x.id}${nameOnly ? ' (same name)' : ''}`,
      title: `Shares ${x.reasons.join(', ')}`,
      go: () => show(index, { type: x.type, id: x.id })
    }
  })
}
tabs.forEach((tab, i) => tab.addEventListener('click', () => show(i)))
const wanted = new URLSearchParams(location.hash.slice(1)).get('picture')
mountSchemes(document.getElementById('scheme'), (chosen) => {
  scheme = chosen
  // A switch repaints the open picture; the hash keeps its selection
  show(current < 0 ? Math.max(0, data.pictures.findIndex((p) => p.id === wanted)) : current, null, true)
})
"""


def build_engagement_page(built: dict[str, Any]) -> str:
    """One offline page for an engagement (``Engagement.build()``): a tab per picture, Also-in links."""
    from .. import __version__

    script = page_script(ENGAGEMENT_BOOT)
    csp = (
        f"default-src 'none'; script-src {script_hash(script)}; style-src 'unsafe-inline'; "
        "img-src data:; font-src data:; base-uri 'none'; form-action 'none'"
    )
    esc = html.escape
    pictures = built["pictures"]
    tabs = "".join(
        f'<button type="button" role="tab" data-picture="{esc(p["id"])}">{esc(p["title"], quote=False)}'
        f"<small>{esc(p['module'].replace('_', ' '), quote=False)}</small></button>"
        for p in pictures
    )
    templates = "\n".join(
        f'<template id="usv-picture-{i}{suffix}">{_XML_DECL.sub("", svg)}</template>'
        for i, p in enumerate(pictures)
        for suffix, svg in (("", p["svg"]), ("-other", p.get("other_svg")))
        if svg
    )
    data = {
        "name": built["name"],
        "pictures": [
            {**{k: p[k] for k in ("id", "title", "module", "model")}, "scheme": p.get("scheme", "light")}
            for p in pictures
        ],
        "links": built["links"],
    }
    links = len(built["links"])
    subtitle = " · ".join(
        part
        for part in (
            built.get("description", ""),
            f"{len(pictures)} pictures, {links} shared reference{'' if links == 1 else 's'}",
        )
        if part
    )
    return ENGAGEMENT_PAGE.format(
        csp=csp,
        version=esc(__version__),
        title=esc(built["name"] or "Engagement", quote=False),
        subtitle=esc(subtitle, quote=False),
        css=PAGE_CSS + ENGAGEMENT_CSS + STATIC.joinpath("usv_interactive.css").read_text(encoding="utf-8"),
        tabs=tabs,
        toggle=SCHEME_TOGGLE,
        templates=templates,
        data=_json_for_html(data),
        script=script,
    )
