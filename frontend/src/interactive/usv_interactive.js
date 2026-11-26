/*
 * VULNEX -Universal Security Visualization Library-
 *
 * File: usv_interactive.js
 * Author: Simon Roses Femerling
 * Created: 2026-11-26
 * Last Modified: 2026-11-26
 * Version: 0.7.0
 * License: Apache-2.0
 * Copyright (c) 2026 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Interaction core for SVG-engine pictures [IV1.1, IV1.2].
 *
 * One framework-free ES module shared by the web UI and the interactive
 * HTML export. Canonical copy: src/usecvislib/svgengine/static/ (package
 * data); scripts/sync_interactive_js.py copies it to frontend/src/interactive/, and
 * a test keeps the two byte-identical.
 *
 * It works through the picture's interactivity contract (g.usv-node
 * [data-node-id], g.usv-edge[data-from][data-to], groups [data-group-id])
 * and the interactive model (svgengine/model.py). It only toggles CSS
 * classes and adds elements to runtime-only layers (g.usv-runtime-*): it
 * never moves drawn geometry, adds no inline handlers (one delegated
 * listener per event), and never parses model text as HTML.
 */

export const MODEL_VERSION = 1

const SVG_NS = 'http://www.w3.org/2000/svg'
const GROUP_SELECTOR = '.usv-cluster[data-group-id], .usv-group[data-group-id], .usv-phase[data-group-id]'
const HIT_WIDTH = 12 // px: edges are 1-2px strokes, too thin to point at

/** A reference to a drawn element: {type: 'node' | 'edge' | 'group', id}. */
function ref(type, id) {
  return id == null ? null : { type, id }
}

function sameRef(a, b) {
  return a === b || (a != null && b != null && a.type === b.type && a.id === b.id)
}

/**
 * Edge ids exactly as the model numbers them: "from>to#n", n counting
 * parallel edges between the same pair in document order.
 */
function indexEdges(root) {
  const counts = new Map()
  const edges = new Map()
  for (const el of root.querySelectorAll('g.usv-edge')) {
    const pair = `${el.getAttribute('data-from')}>${el.getAttribute('data-to')}`
    const n = counts.get(pair) || 0
    counts.set(pair, n + 1)
    edges.set(`${pair}#${n}`, el)
  }
  return edges
}

/**
 * Attach interaction to a rendered SVG-engine picture.
 *
 * @param {SVGSVGElement} svg - the picture's root <svg> (already in the DOM)
 * @param {object|null} model - its interactive model, or null for view-only
 * @param {object} [options]
 * @param {boolean} [options.hitAreas=true] - add wide invisible strokes over edges
 * @returns {object} controller
 */
export function attach(svg, model, options = {}) {
  if (!svg || svg.getAttribute('data-usv-engine') !== 'svg') {
    throw new Error('usv_interactive: not an SVG-engine picture')
  }
  const { hitAreas = true } = options
  // An unknown model version degrades to view-only (select still works on the contract)
  const usable = model && Number(model.version) === MODEL_VERSION ? model : null

  const nodes = new Map()
  for (const el of svg.querySelectorAll('g.usv-node[data-node-id]')) {
    if (!nodes.has(el.getAttribute('data-node-id'))) nodes.set(el.getAttribute('data-node-id'), el)
  }
  const edges = indexEdges(svg)
  const groups = new Map()
  for (const el of svg.querySelectorAll(GROUP_SELECTOR)) groups.set(el.getAttribute('data-group-id'), el)
  const edgeIdOf = new Map([...edges].map(([id, el]) => [el, id]))

  const listeners = { select: new Set(), hover: new Set() }
  let selected = null
  let hovered = null

  // Runtime-only layers, removed by destroy(): hit areas sit above the edges
  // and below the nodes (the canvas paints groups, edges, nodes, badges, labels)
  const runtime = []
  function layer(name, before = null) {
    const g = document.createElementNS(SVG_NS, 'g')
    g.setAttribute('class', `usv-runtime usv-runtime-${name}`)
    svg.insertBefore(g, before)
    runtime.push(g)
    return g
  }
  if (hitAreas && edges.size) {
    const firstNode = [...svg.children].find((c) => c.classList && c.classList.contains('usv-node'))
    const hits = layer('hits', firstNode || null)
    for (const [id, el] of edges) {
      for (const path of el.querySelectorAll('path')) {
        const hit = document.createElementNS(SVG_NS, 'path')
        hit.setAttribute('d', path.getAttribute('d') || '')
        hit.setAttribute('class', 'usv-hit')
        hit.setAttribute('data-edge-ref', id)
        hit.setAttribute('fill', 'none')
        hit.setAttribute('stroke', 'transparent')
        hit.setAttribute('stroke-width', String(HIT_WIDTH))
        hit.setAttribute('pointer-events', 'stroke')
        hits.appendChild(hit)
      }
    }
  }

  function element(r) {
    if (!r) return null
    return (r.type === 'node' ? nodes : r.type === 'edge' ? edges : groups).get(r.id) || null
  }

  /** The drawn element under a DOM event target, as a ref (nodes win over groups). */
  function refFromTarget(target) {
    if (!target || !target.closest) return null
    const hit = target.closest('.usv-hit')
    if (hit) return ref('edge', hit.getAttribute('data-edge-ref'))
    const node = target.closest('g.usv-node')
    if (node) return ref('node', node.getAttribute('data-node-id'))
    const edge = target.closest('g.usv-edge')
    if (edge) return ref('edge', edgeIdOf.get(edge))
    const group = target.closest(GROUP_SELECTOR)
    if (group) return ref('group', group.getAttribute('data-group-id'))
    return null
  }

  function mark(r, cls, on) {
    const el = element(r)
    if (el) el.classList.toggle(cls, on)
  }

  function emit(name, ...args) {
    for (const fn of listeners[name]) fn(...args)
  }

  function select(r) {
    const next = r && element(r) ? { type: r.type, id: r.id } : null
    if (sameRef(next, selected)) return
    mark(selected, 'usv-selected', false)
    selected = next
    mark(selected, 'usv-selected', true)
    svg.classList.toggle('usv-has-selection', selected != null)
    emit('select', selected)
  }

  function onClick(event) {
    select(refFromTarget(event.target))
  }

  function onOver(event) {
    const r = refFromTarget(event.target)
    if (sameRef(r, hovered)) return
    mark(hovered, 'usv-hover', false)
    hovered = r
    mark(hovered, 'usv-hover', true)
    emit('hover', hovered, { clientX: event.clientX, clientY: event.clientY })
  }

  function onMove(event) {
    if (hovered) emit('hover', hovered, { clientX: event.clientX, clientY: event.clientY })
  }

  function onLeave() {
    if (!hovered) return
    mark(hovered, 'usv-hover', false)
    hovered = null
    emit('hover', null, null)
  }

  svg.addEventListener('click', onClick)
  svg.addEventListener('pointerover', onOver)
  svg.addEventListener('pointermove', onMove)
  svg.addEventListener('pointerleave', onLeave)
  svg.classList.add('usv-interactive')

  return {
    /** The model in use (null when view-only). */
    model: usable,
    /** True when the model's version is not one this core understands. */
    viewOnly: !usable,

    get selected() {
      return selected
    },

    /** Select a {type, id} ref (null clears). Unknown refs clear. */
    select,
    clear() {
      select(null)
    },

    /** The drawn element of a ref. */
    element,

    /** The model entry (node / edge / group) of a ref, or null. */
    lookup(r) {
      if (!r || !usable) return null
      if (r.type === 'node') return usable.nodes[r.id] || null
      if (r.type === 'group') return usable.groups[r.id] || null
      return usable.edges.find((e) => e.id === r.id) || null
    },

    /** Display-ready details of a ref for tooltips / panels (see describe()). */
    describe(r) {
      return describe(usable, r)
    },

    /** Subscribe to 'select' (ref|null) or 'hover' (ref|null, {clientX, clientY}); returns unsubscribe. */
    on(name, fn) {
      listeners[name].add(fn)
      return () => listeners[name].delete(fn)
    },

    /** Remove listeners, classes and runtime layers. */
    destroy() {
      svg.removeEventListener('click', onClick)
      svg.removeEventListener('pointerover', onOver)
      svg.removeEventListener('pointermove', onMove)
      svg.removeEventListener('pointerleave', onLeave)
      mark(selected, 'usv-selected', false)
      mark(hovered, 'usv-hover', false)
      svg.classList.remove('usv-interactive', 'usv-has-selection')
      for (const g of runtime) g.remove()
      runtime.length = 0
      listeners.select.clear()
      listeners.hover.clear()
    }
  }
}

/**
 * Display-ready details of a drawn element: plain strings and arrays only,
 * for the UI to set as text (never as HTML).
 *
 * @returns {{type, id, title, kind, severity, cvss, group, description, fields, lists, tags, facets, from, to}|null}
 */
export function describe(model, r) {
  if (!model || !r) return null
  let entry = null
  if (r.type === 'node') entry = model.nodes[r.id]
  else if (r.type === 'group') entry = model.groups[r.id]
  else entry = model.edges.find((e) => e.id === r.id)
  if (!entry) return null

  const label = (id) => (model.nodes[id] && model.nodes[id].label) || id
  let title = entry.label || r.id
  if (r.type === 'edge' && !entry.label) title = `${label(entry.from)} → ${label(entry.to)}`
  return {
    type: r.type,
    id: r.id,
    title: String(title),
    kind: entry.kind || '',
    severity: entry.severity || null,
    cvss: typeof entry.cvss === 'number' ? entry.cvss : null,
    group: entry.group ? (model.groups[entry.group] || {}).label || entry.group : null,
    description: entry.description || null,
    fields: (entry.fields || []).map((f) => ({ label: String(f.label), value: String(f.value) })),
    lists: (entry.lists || []).map((l) => ({ label: String(l.label), items: l.items.map(String) })),
    tags: (entry.tags || []).map(String),
    facets: { ...(entry.facets || {}) },
    from: r.type === 'edge' ? label(entry.from) : null,
    to: r.type === 'edge' ? label(entry.to) : null,
    members: r.type === 'group' ? (entry.members || []).length : null
  }
}

/** http(s) links only: anything else (javascript:, data:, relative) is shown as text. */
export function safeHref(value) {
  try {
    const url = new URL(String(value))
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null
  } catch {
    return null
  }
}
